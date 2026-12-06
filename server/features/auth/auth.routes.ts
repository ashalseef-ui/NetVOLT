import express from "express";
import {
  RequestValidationError,
  validateAuthCredentialsPayload,
  validateChangePasswordPayload,
  validateCreateUserPayload,
  validateRequireAuthPayload,
  validateVaultUnlockPayload,
} from "../../core/validation/schemas.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { SecurityAuditRepo } from "../ops/securityAudit.repo.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { AuthService } from "./auth.service.js";
import {
  getVaultStatus,
  isVaultMasterProtected,
  tryUnlockAndReencrypt,
  verifyMasterPassphrase,
} from "./vault.crypto.js";

export const SESSION_COOKIE_NAME = "netvolt_sid";

export function extractBearerToken(req: express.Request): string | null {
  const hdr = req.headers.authorization;
  if (typeof hdr === "string" && hdr.startsWith("Bearer ")) {
    const token = hdr.slice(7).trim();
    return token || null;
  }
  return null;
}

export function extractCookieToken(
  req: express.Request,
  cookieName = SESSION_COOKIE_NAME
): string | null {
  const raw = req.headers.cookie;
  if (typeof raw !== "string" || !raw.trim()) return null;
  const parts = raw.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== cookieName) continue;
    const val = part.slice(eqIdx + 1).trim();
    if (!val) return null;
    try {
      return decodeURIComponent(val);
    } catch {
      return val;
    }
  }
  return null;
}

export function extractSessionToken(req: express.Request): string | null {
  return extractBearerToken(req) || extractCookieToken(req);
}

function isRequestHttps(req: express.Request): boolean {
  const proto = req.headers["x-forwarded-proto"];
  const protoStr = Array.isArray(proto) ? proto[0] : proto;
  return Boolean(req.secure || (typeof protoStr === "string" && protoStr.split(",")[0].trim() === "https"));
}

export function setSessionCookie(req: express.Request, res: express.Response, token: string): void {
  const https = isRequestHttps(req);
  const attrs = https
    ? `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/api; Max-Age=86400; SameSite=None; Secure; Partitioned`
    : `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/api; Max-Age=86400; SameSite=Lax`;
  res.setHeader("Set-Cookie", attrs);
}

export function clearSessionCookie(req: express.Request, res: express.Response): void {
  const https = isRequestHttps(req);
  const attrs = https
    ? `${SESSION_COOKIE_NAME}=; HttpOnly; Path=/api; Max-Age=0; SameSite=None; Secure; Partitioned`
    : `${SESSION_COOKIE_NAME}=; HttpOnly; Path=/api; Max-Age=0; SameSite=Lax`;
  res.setHeader("Set-Cookie", attrs);
}

export function verifyCookieCsrf(req: express.Request): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;
  if (extractBearerToken(req)) return true;
  if (!extractCookieToken(req)) return true;

  if (req.headers["x-requested-with"] === "NetVOLT") return true;

  const host = typeof req.headers.host === "string" ? req.headers.host.trim().toLowerCase() : "";
  const originHeader =
    typeof req.headers.origin === "string"
      ? req.headers.origin
      : typeof req.headers.referer === "string"
      ? req.headers.referer
      : "";
  if (!host || !originHeader) return false;
  try {
    const parsed = new URL(originHeader);
    return parsed.host.toLowerCase() === host;
  } catch {
    return false;
  }
}

export function createAuthRouter(
  authService: AuthService,
  settingsRepo: SettingsRepo,
  credentialsRepo: CredentialsRepo,
  securityAuditRepo?: SecurityAuditRepo
) {
  const router = express.Router();

  const clientIpOf = (req: express.Request) =>
    req.ip || req.socket.remoteAddress || "127.0.0.1";

  const csrfGuard: express.RequestHandler = (req, res, next) => {
    if (!verifyCookieCsrf(req)) {
      return res.status(403).json({ error: "CSRF validation failed" });
    }
    next();
  };

  router.get("/status", (req, res) => {
    const token = extractSessionToken(req);
    res.json({
      ...authService.getStatus(token),
      vault: getVaultStatus(),
    });
  });

  router.post("/setup", (req, res) => {
    try {
      const { username, password } = validateAuthCredentialsPayload(req.body);
      const result = authService.setupInitialAdmin(username, password, clientIpOf(req));
      setSessionCookie(req, res, result.token);
      res.status(201).json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to initialize admin" });
    }
  });

  router.post("/login", (req, res) => {
    try {
      const { username, password } = validateAuthCredentialsPayload(req.body);
      const result = authService.login(username, password, clientIpOf(req));
      setSessionCookie(req, res, result.token);
      res.json(result);
    } catch (err: any) {
      if (err instanceof RequestValidationError) {
        return res.status(400).json({ error: err.message });
      }
      const msg = err?.message || "Invalid credentials";
      const status = msg.includes("Too many failed") ? 429 : 401;
      res.status(status).json({ error: msg });
    }
  });

  router.post("/sse-ticket", csrfGuard, (req, res) => {
    const token = extractSessionToken(req);
    const user = token ? authService.verifySession(token) : null;
    if (!user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    const ticket = authService.createSseTicket(user.id);
    res.json({ ticket });
  });

  router.post("/logout", csrfGuard, (req, res) => {
    const token = extractSessionToken(req);
    if (token) authService.logout(token, clientIpOf(req));
    clearSessionCookie(req, res);
    res.json({ success: true });
  });

  router.post("/change-password", csrfGuard, (req, res) => {
    const token = extractSessionToken(req);
    const status = authService.getStatus(token);
    if (!status.authenticated || !status.user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    try {
      const { currentPassword, newPassword } = validateChangePasswordPayload(req.body);
      const result = authService.changePassword(
        status.user.id,
        currentPassword,
        newPassword,
        token || undefined,
        clientIpOf(req)
      );
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to update password" });
    }
  });

  router.post("/require-auth", csrfGuard, (req, res) => {
    const status = authService.getStatus(extractSessionToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (status.user && status.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    if (status.needs_admin_setup) {
      return res.status(400).json({ error: "Create an admin account first before enforcing login." });
    }
    try {
      const { enabled } = validateRequireAuthPayload(req.body);
      if (!enabled && authService.isRemoteBindActive()) {
        return res.status(400).json({ error: "Login cannot be disabled when bound to a non-loopback address." });
      }
      settingsRepo.setSetting("require_auth", enabled ? "true" : "false");
      securityAuditRepo?.record({
        event_type: "require_auth_toggled",
        actor: status.user,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: "require_auth",
        details: { enabled },
      });
      res.json({ requires_auth: authService.isAuthRequired() });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Invalid request" });
    }
  });

  router.get("/users", (req, res) => {
    const status = authService.getStatus(extractSessionToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (status.user && status.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    res.json({ users: authService.listUsers() });
  });

  router.post("/users", csrfGuard, (req, res) => {
    const status = authService.getStatus(extractSessionToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (status.user && status.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    try {
      const { username, password, role } = validateCreateUserPayload(req.body);
      const created = authService.createUserAccount(
        username,
        password,
        role,
        status.user,
        clientIpOf(req)
      );
      res.status(201).json(created);
    } catch (err: any) {
      const code = err instanceof RequestValidationError ? 400 : 400;
      res.status(code).json({ error: err?.message || "Failed to create user" });
    }
  });

  router.delete("/users/:id", csrfGuard, (req, res) => {
    const status = authService.getStatus(extractSessionToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (status.user && status.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    try {
      const deleted = authService.deleteUserAccount(req.params.id, status.user, clientIpOf(req));
      if (!deleted) return res.status(404).json({ error: "User not found" });
      res.json({ success: true });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to delete user" });
    }
  });

  router.get("/vault-status", (req, res) => {
    const status = authService.getStatus(extractSessionToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    res.json(getVaultStatus());
  });

  router.post("/vault-unlock", csrfGuard, (req, res) => {
    try {
      const status = authService.getStatus(extractSessionToken(req));
      if (status.requires_auth && !status.authenticated) {
        return res.status(401).json({ error: "Authentication required" });
      }
      if (status.user && status.user.role !== "admin") {
        return res.status(403).json({ error: "Administrator access required" });
      }
      const { passphrase: nextPass, previousPassphrase: prevPass } = validateVaultUnlockPayload(req.body);
      if (!nextPass && isVaultMasterProtected() && !verifyMasterPassphrase(prevPass)) {
        return res.status(400).json({
          error: "Current master passphrase is required to revert to device key encryption.",
        });
      }
      let reencrypted = 0;
      try {
        reencrypted = tryUnlockAndReencrypt(nextPass, () =>
          credentialsRepo.reencryptAllCredentials(prevPass || undefined)
        );
      } catch (err: any) {
        return res.status(400).json({
          error: err?.message || "Existing vault entries could not be decrypted with the supplied previous passphrase.",
        });
      }
      securityAuditRepo?.record({
        event_type: "vault_unlocked",
        actor: status.user,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: nextPass ? "master_key" : "device_cipher",
        details: { reencrypted },
      });
      res.json({ ...getVaultStatus(), reencrypted });
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Vault operation failed" });
    }
  });

  return router;
}
