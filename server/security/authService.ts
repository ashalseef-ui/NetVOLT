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

  isRemoteBindActive(): boolean {
    return (
      this.config.isStandaloneLocal &&
      this.config.bindHost !== "127.0.0.1" &&
      this.config.bindHost !== "localhost" &&
      this.config.bindHost !== "::1"
    );
  }

  isAuthRequired(): boolean {
    const setting = this.opsRepo.getSetting("require_auth");
    if (setting === "true") return true;
    return this.isRemoteBindActive();
  }

  getStatus(bearerToken?: string | null) {
    const userCount = this.opsRepo.countUsers();
    const requiresAuth = this.isAuthRequired();
    const user = bearerToken ? this.verifySession(bearerToken) : null;

    return {
      requires_auth: requiresAuth,
      remote_bind_active: this.isRemoteBindActive(),
      bind_host: this.config.bindHost,
      needs_admin_setup: userCount === 0,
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
    if (password.length < 8) {
      throw new Error("Password must be at least 8 characters.");
    }
    const id = `usr-${crypto.randomBytes(6).toString("hex")}`;
    const user = this.opsRepo.createUser({
      id,
      username: cleanUser,
      password_hash: hashPassword(password),
      role: "admin",
      created_at: new Date().toISOString(),
    });
    const session = this.createSession(user.id);
    return {
      token: session.token,
      user: { id: user.id, username: user.username, role: user.role },
    };
  }

  login(username: string, password: string) {
    const user = this.opsRepo.getUserByUsername(username.trim());
    if (!user || !verifyPassword(password, user.password_hash)) {
      throw new Error("Invalid username or password.");
    }
    const session = this.createSession(user.id);
    return {
      token: session.token,
      user: { id: user.id, username: user.username, role: user.role },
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
