import crypto from "crypto";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { RuntimeConfig } from "../config/runtime.js";

const SESSION_TTL_HOURS = 24;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexHash, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export class AuthService {
  private opsRepo: OpsRepo;
  private config: RuntimeConfig;

  constructor(opsRepo: OpsRepo, config: RuntimeConfig) {
    this.opsRepo = opsRepo;
    this.config = config;
  }

  /**
   * Ensures a master admin login exists on first boot (admin / admin, scrypt-hashed)
   * and enables login enforcement by default.
   */
  ensureDefaultAdmin(): void {
    if (this.opsRepo.countUsers() === 0) {
      const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
      this.opsRepo.createUser({
        id,
        username: "admin",
        password_hash: hashPassword("admin"),
        role: "admin",
        created_at: new Date().toISOString(),
      });
      this.opsRepo.setSetting("using_default_admin_password", "true");
    }
    if (this.opsRepo.getSetting("require_auth") === null) {
      this.opsRepo.setSetting("require_auth", "true");
    }
  }

  isRemoteBindActive(): boolean {
    return (
      this.config.isStandaloneLocal &&
      this.config.bindHost !== "127.0.0.1" &&
      this.config.bindHost !== "localhost" &&
      this.config.bindHost !== "::1"
    );
  }

  isAuthRequired(): boolean {
    if (this.isRemoteBindActive()) return true;
    const setting = this.opsRepo.getSetting("require_auth");
    return setting !== "false";
  }

  getStatus(bearerToken?: string | null) {
    const userCount = this.opsRepo.countUsers();
    const requiresAuth = this.isAuthRequired();
    const user = bearerToken ? this.verifySession(bearerToken) : null;
    const usingDefaultPassword =
      this.opsRepo.getSetting("using_default_admin_password") === "true";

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

  setupInitialAdmin(username: string, password: string) {
    if (this.opsRepo.countUsers() > 0) {
      throw new Error("Admin account has already been initialized.");
    }
    const cleanUser = username.trim();
    if (cleanUser.length < 3) {
      throw new Error("Username must be at least 3 characters.");
    }
    if (password.length < 4) {
      throw new Error("Password must be at least 4 characters.");
    }
    const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
    const user = this.opsRepo.createUser({
      id,
      username: cleanUser,
      password_hash: hashPassword(password),
      role: "admin",
      created_at: new Date().toISOString(),
    });
    this.opsRepo.setSetting("using_default_admin_password", "false");
    const session = this.createSession(user.id);
    return {
      token: session.token,
      user: { id: user.id, username: user.username, role: user.role },
    };
  }

  changePassword(userId: string, currentPassword: string, newPassword: string) {
    const user = this.opsRepo.getUserById(userId);
    if (!user || !verifyPassword(currentPassword, user.password_hash)) {
      throw new Error("Current password is incorrect.");
    }
    if (newPassword.length < 6) {
      throw new Error("New password must be at least 6 characters.");
    }
    this.opsRepo.updateUserPassword(user.id, hashPassword(newPassword));
    this.opsRepo.setSetting("using_default_admin_password", "false");
    return { success: true };
  }

  private loginAttempts = new Map<string, { count: number; resetAt: number }>();
  private sseTickets = new Map<string, { userId: string; expiresAt: number }>();

  checkRateLimit(clientIp: string): void {
    const now = Date.now();
    const entry = this.loginAttempts.get(clientIp);
    if (entry && entry.resetAt > now) {
      if (entry.count >= 5) {
        throw new Error("Too many failed login attempts. Please wait 60 seconds before trying again.");
      }
    }
  }

  recordFailedLogin(clientIp: string): void {
    const now = Date.now();
    const entry = this.loginAttempts.get(clientIp);
    if (!entry || entry.resetAt <= now) {
      this.loginAttempts.set(clientIp, { count: 1, resetAt: now + 60000 });
    } else {
      entry.count++;
    }
  }

  clearRateLimit(clientIp: string): void {
    this.loginAttempts.delete(clientIp);
  }

  createSseTicket(userId: string): string {
    const ticket = crypto.randomBytes(24).toString("base64url");
    const expiresAt = Date.now() + 30000; // 30 seconds expiry
    this.sseTickets.set(ticket, { userId, expiresAt });
    return ticket;
  }

  verifyAndBurnSseTicket(ticket: string) {
    if (!ticket) return null;
    const now = Date.now();
    const entry = this.sseTickets.get(ticket);
    this.sseTickets.delete(ticket);
    if (!entry || entry.expiresAt < now) return null;
    return this.opsRepo.getUserById(entry.userId);
  }

  login(username: string, password: string, clientIp = "127.0.0.1") {
    this.checkRateLimit(clientIp);
    const user = this.opsRepo.getUserByUsername(username.trim());
    if (!user || !verifyPassword(password, user.password_hash)) {
      this.recordFailedLogin(clientIp);
      throw new Error("Invalid username or password.");
    }
    this.clearRateLimit(clientIp);
    const session = this.createSession(user.id);
    return {
      token: session.token,
      user: { id: user.id, username: user.username, role: user.role },
      using_default_password:
        this.opsRepo.getSetting("using_default_admin_password") === "true",
    };
  }

  logout(token: string) {
    if (!token) return;
    this.opsRepo.deleteSession(hashToken(token));
  }

  createSession(userId: string): { token: string; expiresAt: string } {
    const token = crypto.randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000).toISOString();
    this.opsRepo.createSession(hashToken(token), userId, expiresAt);
    return { token, expiresAt };
  }

  verifySession(token: string) {
    if (!token) return null;
    this.opsRepo.purgeExpiredSessions();
    return this.opsRepo.getSessionUser(hashToken(token));
  }
}
