import { SqliteDriver } from "../../core/db/sqliteDriver.js";

export interface AuthUserRow {
  id: string;
  username: string;
  password_hash: string;
  role: "admin" | "viewer";
  created_at: string;
}

export class AuthRepo {
  constructor(private db: SqliteDriver) {}

  countUsers(): number {
    const row = this.db.prepare("SELECT COUNT(*) as cnt FROM users").get<{ cnt: number }>();
    return row ? Number(row.cnt) : 0;
  }

  createUser(user: AuthUserRow): AuthUserRow {
    this.db
      .prepare(
        "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)"
      )
      .run(user.id, user.username, user.password_hash, user.role, user.created_at);
    return user;
  }

  getUserByUsername(username: string): AuthUserRow | null {
    return (
      this.db
        .prepare("SELECT * FROM users WHERE username = ?")
        .get<AuthUserRow>(username) || null
    );
  }

  getUserById(id: string): AuthUserRow | null {
    return (
      this.db
        .prepare("SELECT * FROM users WHERE id = ?")
        .get<AuthUserRow>(id) || null
    );
  }

  updateUserPassword(id: string, passwordHash: string): void {
    this.db
      .prepare("UPDATE users SET password_hash = ? WHERE id = ?")
      .run(passwordHash, id);
  }

  createSession(tokenHash: string, userId: string, expiresAt: string): void {
    this.db
      .prepare(
        "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
      )
      .run(tokenHash, userId, expiresAt, new Date().toISOString());
  }

  getSessionUser(tokenHash: string): AuthUserRow | null {
    return (
      this.db
        .prepare(
          `SELECT u.* FROM sessions s
           JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ? AND s.expires_at > ?`
        )
        .get<AuthUserRow>(tokenHash, new Date().toISOString()) || null
    );
  }

  deleteSession(tokenHash: string): void {
    this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  deleteOtherSessionsForUser(userId: string, keepTokenHash?: string): number {
    if (keepTokenHash) {
      return this.db
        .prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
        .run(userId, keepTokenHash).changes;
    }
    return this.db.prepare("DELETE FROM sessions WHERE user_id = ?").run(userId).changes;
  }

  purgeExpiredSessions(): void {
    this.db
      .prepare("DELETE FROM sessions WHERE expires_at <= ?")
      .run(new Date().toISOString());
  }
}
