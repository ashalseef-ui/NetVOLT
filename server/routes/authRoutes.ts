import express from "express";
import { AuthService } from "../security/authService.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import {
  getVaultStatus,
  tryUnlockAndReencrypt,
} from "../security/vaultCrypto.js";

export function extractBearerToken(req: express.Request): string | null {
  const hdr = req.headers.authorization;
  if (typeof hdr === "string" && hdr.startsWith("Bearer ")) {
    return hdr.slice(7).trim();
  }
  if (typeof req.query.token === "string" && req.query.token.trim()) {
    return req.query.token.trim();
  }
  return null;
}

export function createAuthRouter(authService: AuthService, opsRepo: OpsRepo) {
  const router = express.Router();

  router.get("/status", (req, res) => {
    const token = extractBearerToken(req);
    res.json({
      ...authService.getStatus(token),
      vault: getVaultStatus(),
    });
  });

  router.post("/setup", (req, res) => {
    try {
      const { username, password } = req.body || {};
      const result = authService.setupInitialAdmin(String(username || ""), String(password || ""));
      res.status(201).json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to initialize admin" });
    }
  });

  router.post("/login", (req, res) => {
    try {
      const { username, password } = req.body || {};
      const ip = req.ip || req.socket.remoteAddress || "127.0.0.1";
      const result = authService.login(String(username || ""), String(password || ""), ip);
      res.json(result);
    } catch (err: any) {
      const msg = err?.message || "Invalid credentials";
      const status = msg.includes("Too many failed") ? 429 : 401;
      res.status(status).json({ error: msg });
    }
  });

  router.post("/sse-ticket", (req, res) => {
    const token = extractBearerToken(req);
    const user = token ? authService.verifySession(token) : null;
    if (!user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    const ticket = authService.createSseTicket(user.id);
    res.json({ ticket });
  });

  router.post("/logout", (req, res) => {
    const token = extractBearerToken(req);
    if (token) authService.logout(token);
    res.json({ success: true });
  });

  router.post("/change-password", (req, res) => {
    const status = authService.getStatus(extractBearerToken(req));
    if (!status.authenticated || !status.user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    try {
      const { currentPassword, newPassword } = req.body || {};
      const result = authService.changePassword(
        status.user.id,
        String(currentPassword || ""),
        String(newPassword || "")
      );
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to update password" });
    }
  });

  router.post("/require-auth", (req, res) => {
    const status = authService.getStatus(extractBearerToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    if (status.user && status.user.role !== "admin") {
      return res.status(403).json({ error: "Administrator access required" });
    }
    if (status.needs_admin_setup) {
      return res.status(400).json({ error: "Create an admin account first before enforcing login." });
    }
    const enabled = Boolean(req.body?.enabled);
    if (!enabled && authService.isRemoteBindActive()) {
      return res.status(400).json({ error: "Login cannot be disabled when bound to a non-loopback address." });
    }
    opsRepo.setSetting("require_auth", enabled ? "true" : "false");
    res.json({ requires_auth: authService.isAuthRequired() });
  });

  router.get("/vault-status", (req, res) => {
    const status = authService.getStatus(extractBearerToken(req));
    if (status.requires_auth && !status.authenticated) {
      return res.status(401).json({ error: "Authentication required" });
    }
    res.json(getVaultStatus());
  });

  router.post("/vault-unlock", (req, res) => {
    try {
      const status = authService.getStatus(extractBearerToken(req));
      if (status.requires_auth && !status.authenticated) {
        return res.status(401).json({ error: "Authentication required" });
      }
      if (status.user && status.user.role !== "admin") {
        return res.status(403).json({ error: "Administrator access required" });
      }
      const { passphrase, previousPassphrase } = req.body || {};
      const nextPass = String(passphrase || "").trim();
      if (nextPass.length > 0 && nextPass.length < 6) {
        return res.status(400).json({ error: "Master passphrase must be at least 6 characters." });
      }
      let reencrypted = 0;
      try {
        reencrypted = tryUnlockAndReencrypt(nextPass, () =>
          opsRepo.reencryptAllCredentials(previousPassphrase ? String(previousPassphrase) : undefined)
        );
      } catch (err: any) {
        return res.status(400).json({
          error: err?.message || "Existing vault entries could not be decrypted with the supplied previous passphrase.",
        });
      }
      res.json({ ...getVaultStatus(), reencrypted });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Vault operation failed" });
    }
  });

  return router;
}
