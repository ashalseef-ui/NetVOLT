import crypto from "crypto";
import net from "node:net";
import { AuthRepo } from "./auth.repo.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { RecordSecurityAuditInput, SecurityAuditRepo } from "../ops/securityAudit.repo.js";
import { RuntimeConfig } from "../../core/config/runtime.js";

const SESSION_TTL_HOURS = 24;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const parts = stored.split(":");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;
    const [, salt, hexHash] = parts;
    if (!salt || !hexHash || hexHash.length % 2 !== 0) return false;
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hexHash, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export class AuthService {
  private authRepo: AuthRepo;
  private settingsRepo: SettingsRepo;
  private config: RuntimeConfig;
  private securityAuditRepo?: SecurityAuditRepo;

  constructor(
    authRepo: AuthRepo,
    settingsRepo: SettingsRepo,
    config: RuntimeConfig,
    securityAuditRepo?: SecurityAuditRepo
  ) {
    this.authRepo = authRepo;
    this.settingsRepo = settingsRepo;
    this.config = config;
    this.securityAuditRepo = securityAuditRepo;
  }

  private audit(entry: RecordSecurityAuditInput): void {
    try {
      this.securityAuditRepo?.record(entry);
    } catch {
      // ignore audit logging failure so auth flow remains available
    }
  }

  /**
   * Ensures a master admin login exists on first boot (admin / admin, scrypt-hashed)
   * and enables login enforcement by default.
   */
  ensureDefaultAdmin(): void {
    const initialPw = (this.config.initialAdminPassword || "").trim();
    if (initialPw) {
      if (initialPw.length < 12) {
        throw new Error("NETVOLT_INITIAL_ADMIN_PASSWORD must be at least 12 characters.");
      }
      if (initialPw.toLowerCase() === "admin") {
        throw new Error("NETVOLT_INITIAL_ADMIN_PASSWORD cannot be the default administrator password.");
      }
    }

    if (this.authRepo.countUsers() === 0) {
      if (initialPw) {
        const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
        this.authRepo.createUser({
          id,
          username: "admin",
          password_hash: hashPassword(initialPw),
          role: "admin",
          created_at: new Date().toISOString(),
        });
        this.settingsRepo.setSetting("using_default_admin_password", "false");
      } else {
        if (this.isRemoteBindActive() && !this.config.isDevPreviewSandbox) {
          throw new Error(
            "Refusing remote startup while the default administrator password is active. " +
              "Start locally on 127.0.0.1 and change the admin password first, or set NETVOLT_INITIAL_ADMIN_PASSWORD (min 12 chars)."
          );
        }
        const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
        this.authRepo.createUser({
          id,
          username: "admin",
          password_hash: hashPassword("admin"),
          role: "admin",
          created_at: new Date().toISOString(),
        });
        this.settingsRepo.setSetting("using_default_admin_password", "true");
      }
    } else if (initialPw) {
      const adminUser = this.authRepo.getUserByUsername("admin");
      const stillDefault =
        this.settingsRepo.getSetting("using_default_admin_password") === "true" ||
        (adminUser ? verifyPassword("admin", adminUser.password_hash) : false);
      if (adminUser && stillDefault) {
        this.authRepo.updateUserPassword(adminUser.id, hashPassword(initialPw));
        this.settingsRepo.setSetting("using_default_admin_password", "false");
      }
    }

    if (this.settingsRepo.getSetting("require_auth") === null) {
      this.settingsRepo.setSetting("require_auth", "true");
    }
  }

  assertSafeRemoteStartup(): void {
    if (!this.isRemoteBindActive()) return;
    const usingDefaultFlag =
      this.settingsRepo.getSetting("using_default_admin_password") === "true";
    const adminUser = this.authRepo.getUserByUsername("admin");
    const hasDefaultAdminHash = adminUser
      ? verifyPassword("admin", adminUser.password_hash)
      : false;

    if (usingDefaultFlag || hasDefaultAdminHash) {
      if (this.config.isDevPreviewSandbox) {
        console.warn(
          "[NetVOLT] WARNING: Default administrator credentials are active in dev preview. " +
            "Rotate the admin password in Settings or set NETVOLT_INITIAL_ADMIN_PASSWORD before production or remote deployment."
        );
        return;
      }
      throw new Error(
        "Refusing remote startup while the default administrator password is active. " +
          "Start locally on 127.0.0.1 and change the admin password first, or set NETVOLT_INITIAL_ADMIN_PASSWORD (min 12 chars)."
      );
    }
  }

  isRemoteBindActive(): boolean {
    const raw = (this.config.bindHost || "").trim().toLowerCase();
    if (!raw) return true;
    const host = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;

    if (host === "localhost" || host === "::1" || host === "0:0:0:0:0:0:0:1") {
      return false;
    }
    if (net.isIPv4(host) && host.startsWith("127.")) {
      return false;
    }
    if (host.startsWith("::ffff:")) {
      const mapped = host.slice(7);
      if (net.isIPv4(mapped) && mapped.startsWith("127.")) {
        return false;
      }
    }
    return true;
  }

  isAuthRequired(): boolean {
    if (this.isRemoteBindActive()) return true;
    const setting = this.settingsRepo.getSetting("require_auth");
    return setting !== "false";
  }

  getStatus(bearerToken?: string | null) {
    const userCount = this.authRepo.countUsers();
    const requiresAuth = this.isAuthRequired();
    const user = bearerToken ? this.verifySession(bearerToken) : null;
    const usingDefaultPassword =
      this.settingsRepo.getSetting("using_default_admin_password") === "true";

    return {
      requires_auth: requiresAuth,
      remote_bind_active: this.isRemoteBindActive(),
      bind_host: this.config.bindHost,
      needs_admin_setup: userCount === 0,
      using_default_password: usingDefaultPassword,
      authenticated: !requiresAuth || user !== null,
      user: user ? { id: user.id, username: user.username, role: user.role } : null,
    };
  }

  setupInitialAdmin(username: string, password: string, clientIp = "127.0.0.1") {
    const cleanUser = username.trim();
    if (cleanUser.length < 3 || cleanUser.length > 128) {
      throw new Error("Username must be between 3 and 128 characters.");
    }
    if (password.length < 4 || password.length > 256) {
      throw new Error("Password must be between 4 and 256 characters.");
    }
    const created = this.authRepo.runInTransaction(() => {
      if (this.authRepo.countUsers() > 0) {
        throw new Error("Admin account has already been initialized.");
      }
      const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
      const user = this.authRepo.createUser({
        id,
        username: cleanUser,
        password_hash: hashPassword(password),
        role: "admin",
        created_at: new Date().toISOString(),
      });
      this.settingsRepo.setSetting("using_default_admin_password", "false");
      const session = this.createSession(user.id);
      return {
        token: session.token,
        user: { id: user.id, username: user.username, role: user.role },
      };
    });
    this.audit({
      event_type: "admin_setup",
      actor: created.user,
      client_ip: clientIp,
      outcome: "success",
      target: created.user.username,
    });
    return created;
  }

  listUsers() {
    return this.authRepo.listUsers();
  }

  createUserAccount(
    username: string,
    password: string,
    role: "admin" | "viewer",
    actor?: { id?: string; username?: string; role?: string } | null,
    clientIp = "127.0.0.1"
  ) {
    const cleanUser = username.trim();
    if (this.authRepo.getUserByUsername(cleanUser)) {
      throw new Error(`Username '${cleanUser}' already exists.`);
    }
    const user = this.authRepo.createUser({
      id: `usr-${crypto.randomBytes(6).toString("hex")}`,
      username: cleanUser,
      password_hash: hashPassword(password),
      role,
      created_at: new Date().toISOString(),
    });
    this.audit({
      event_type: "user_created",
      actor: actor || null,
      client_ip: clientIp,
      outcome: "success",
      target: cleanUser,
      details: { role, userId: user.id },
    });
    return {
      id: user.id,
      username: user.username,
      role: user.role,
      created_at: user.created_at,
    };
  }

  deleteUserAccount(
    targetUserId: string,
    actor?: { id?: string; username?: string; role?: string } | null,
    clientIp = "127.0.0.1"
  ) {
    const target = this.authRepo.getUserById(targetUserId);
    if (!target) {
      return false;
    }
    if (actor?.id && actor.id === target.id) {
      throw new Error("Cannot delete the currently authenticated user account.");
    }
    if (target.role === "admin" && this.authRepo.countAdmins() <= 1) {
      throw new Error("Cannot delete the last remaining administrator account.");
    }
    this.authRepo.deleteOtherSessionsForUser(target.id);
    const deleted = this.authRepo.deleteUser(target.id);
    if (deleted) {
      this.audit({
        event_type: "user_deleted",
        actor: actor || null,
        client_ip: clientIp,
        outcome: "success",
        target: target.username,
        details: { userId: target.id, role: target.role },
      });
    }
    return deleted;
  }

  changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    currentToken?: string,
    clientIp = "127.0.0.1"
  ) {
    const user = this.authRepo.getUserById(userId);
    if (!user || !verifyPassword(currentPassword, user.password_hash)) {
      this.audit({
        event_type: "password_changed",
        actor: user ? { id: user.id, username: user.username, role: user.role } : { id: userId },
        client_ip: clientIp,
        outcome: "failure",
        target: user?.username || userId,
      });
      throw new Error("Current password is incorrect.");
    }
    if (newPassword.length < 6) {
      throw new Error("New password must be at least 6 characters.");
    }
    this.authRepo.updateUserPassword(user.id, hashPassword(newPassword));
    this.settingsRepo.setSetting("using_default_admin_password", "false");
    this.authRepo.deleteOtherSessionsForUser(
      user.id,
      currentToken ? hashToken(currentToken) : undefined
    );
    this.audit({
      event_type: "password_changed",
      actor: { id: user.id, username: user.username, role: user.role },
      client_ip: clientIp,
      outcome: "success",
      target: user.username,
    });
    return { success: true };
  }

  private loginAttempts = new Map<string, { count: number; resetAt: number }>();
  private sseTickets = new Map<string, { userId: string; expiresAt: number }>();

  private pruneRateLimits(now = Date.now()): void {
    for (const [key, entry] of this.loginAttempts.entries()) {
      if (entry.resetAt <= now) {
        this.loginAttempts.delete(key);
      }
    }
    if (this.loginAttempts.size > 5000) {
      let toDelete = this.loginAttempts.size - 5000;
      for (const key of this.loginAttempts.keys()) {
        this.loginAttempts.delete(key);
        if (--toDelete <= 0) break;
      }
    }
  }

  private pruneSseTickets(now = Date.now()): void {
    for (const [key, entry] of this.sseTickets.entries()) {
      if (entry.expiresAt <= now) {
        this.sseTickets.delete(key);
      }
    }
    if (this.sseTickets.size > 2000) {
      let toDelete = this.sseTickets.size - 2000;
      for (const key of this.sseTickets.keys()) {
        this.sseTickets.delete(key);
        if (--toDelete <= 0) break;
      }
    }
  }

  private getRateLimitKeys(clientIp: string, username?: string): string[] {
    const keys = [`ip:${clientIp || "127.0.0.1"}`];
    const cleanUser = username?.trim().toLowerCase();
    if (cleanUser) {
      keys.push(`acct:${cleanUser}`);
    }
    return keys;
  }

  checkRateLimit(clientIp: string, username?: string): void {
    const now = Date.now();
    this.pruneRateLimits(now);
    for (const key of this.getRateLimitKeys(clientIp, username)) {
      const entry = this.loginAttempts.get(key);
      if (entry && entry.resetAt > now && entry.count >= 5) {
        throw new Error("Too many failed login attempts. Please wait 60 seconds before trying again.");
      }
    }
  }

  recordFailedLogin(clientIp: string, username?: string): void {
    const now = Date.now();
    this.pruneRateLimits(now);
    for (const key of this.getRateLimitKeys(clientIp, username)) {
      const entry = this.loginAttempts.get(key);
      if (!entry || entry.resetAt <= now) {
        this.loginAttempts.set(key, { count: 1, resetAt: now + 60000 });
      } else {
        entry.count++;
      }
    }
  }

  clearRateLimit(clientIp: string, username?: string): void {
    for (const key of this.getRateLimitKeys(clientIp, username)) {
      this.loginAttempts.delete(key);
    }
  }

  createSseTicket(userId: string): string {
    const now = Date.now();
    this.pruneSseTickets(now);
    const ticket = crypto.randomBytes(24).toString("base64url");
    const expiresAt = now + 30000; // 30 seconds expiry
    this.sseTickets.set(ticket, { userId, expiresAt });
    return ticket;
  }

  verifyAndBurnSseTicket(ticket: string) {
    if (!ticket) return null;
    const now = Date.now();
    const entry = this.sseTickets.get(ticket);
    this.sseTickets.delete(ticket);
    this.pruneSseTickets(now);
    if (!entry || entry.expiresAt < now) return null;
    return this.authRepo.getUserById(entry.userId);
  }

  login(username: string, password: string, clientIp = "127.0.0.1") {
    const cleanUser = username.trim();
    try {
      this.checkRateLimit(clientIp, cleanUser);
    } catch (err) {
      this.audit({
        event_type: "login_rate_limited",
        actor: { username: cleanUser },
        client_ip: clientIp,
        outcome: "denied",
        target: cleanUser,
      });
      throw err;
    }
    const user = this.authRepo.getUserByUsername(cleanUser);
    if (!user || !verifyPassword(password, user.password_hash)) {
      this.recordFailedLogin(clientIp, cleanUser);
      this.audit({
        event_type: "login_failed",
        actor: { username: cleanUser },
        client_ip: clientIp,
        outcome: "failure",
        target: cleanUser,
      });
      throw new Error("Invalid username or password.");
    }
    this.clearRateLimit(clientIp, cleanUser);
    const session = this.createSession(user.id);
    this.audit({
      event_type: "login_success",
      actor: { id: user.id, username: user.username, role: user.role },
      client_ip: clientIp,
      outcome: "success",
      target: user.username,
    });
    return {
      token: session.token,
      user: { id: user.id, username: user.username, role: user.role },
      using_default_password:
        this.settingsRepo.getSetting("using_default_admin_password") === "true",
    };
  }

  logout(token: string, clientIp = "127.0.0.1") {
    if (!token) return;
    const tokenHash = hashToken(token);
    const user = this.authRepo.getSessionUser(tokenHash);
    this.authRepo.deleteSession(tokenHash);
    if (user) {
      this.audit({
        event_type: "logout",
        actor: { id: user.id, username: user.username, role: user.role },
        client_ip: clientIp,
        outcome: "success",
        target: user.username,
      });
    }
  }

  createSession(userId: string): { token: string; expiresAt: string } {
    const token = crypto.randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000).toISOString();
    this.authRepo.createSession(hashToken(token), userId, expiresAt);
    return { token, expiresAt };
  }

  verifySession(token: string) {
    if (!token) return null;
    this.authRepo.purgeExpiredSessions();
    return this.authRepo.getSessionUser(hashToken(token));
  }
}
