import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { SecurityAuditEntry } from "../../core/types/domain.js";
import { sanitizeNetworkText } from "../auth/input.sanitizer.js";

const SECRET_KEYS = new Set([
  "password",
  "currentpassword",
  "newpassword",
  "token",
  "secret",
  "passphrase",
  "previouspassphrase",
  "privatekey",
  "community",
  "snmp_community",
  "authkey",
  "privkey",
]);

function redactDetails(details?: Record<string, unknown>): Record<string, unknown> {
  if (!details) return {};
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(details)) {
    if (SECRET_KEYS.has(k.toLowerCase())) {
      out[k] = "[REDACTED]";
    } else if (typeof v === "string") {
      out[k] = sanitizeNetworkText(v, 512);
    } else if (Array.isArray(v)) {
      out[k] = v.slice(0, 20);
    } else if (v !== undefined && typeof v !== "function") {
      out[k] = v;
    }
  }
  return out;
}

export interface RecordSecurityAuditInput {
  event_type: string;
  actor?: { id?: string | null; username?: string | null; role?: string | null } | null;
  client_ip?: string | null;
  outcome: "success" | "failure" | "denied";
  target?: string;
  details?: Record<string, unknown>;
}

export class SecurityAuditRepo {
  constructor(private db: SqliteDriver) {}

  record(input: RecordSecurityAuditInput): SecurityAuditEntry {
    const id = `aud-${crypto.randomBytes(6).toString("hex")}`;
    const timestamp = new Date().toISOString();
    const safeTarget = sanitizeNetworkText(input.target || "", 256);
    const safeDetails = redactDetails(input.details);
    const detailsJson = JSON.stringify(safeDetails);

    this.db
      .prepare(
        `INSERT INTO security_audit_logs (
          id, timestamp, event_type, actor_user_id, actor_username, actor_role,
          client_ip, outcome, target, details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        timestamp,
        sanitizeNetworkText(input.event_type, 80),
        input.actor?.id ?? null,
        input.actor?.username ? sanitizeNetworkText(input.actor.username, 128) : null,
        input.actor?.role ? sanitizeNetworkText(input.actor.role, 32) : null,
        input.client_ip ? sanitizeNetworkText(input.client_ip, 64) : null,
        input.outcome,
        safeTarget,
        detailsJson
      );

    // Keep audit table bounded to latest 5000 rows
    this.db
      .prepare(
        `DELETE FROM security_audit_logs WHERE id NOT IN (
          SELECT id FROM security_audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT 5000
        )`
      )
      .run();

    const entry: SecurityAuditEntry = {
      id,
      timestamp,
      event_type: input.event_type,
      actor_user_id: input.actor?.id ?? null,
      actor_username: input.actor?.username ?? null,
      actor_role: input.actor?.role ?? null,
      client_ip: input.client_ip ?? null,
      outcome: input.outcome,
      target: safeTarget,
      details: safeDetails,
    };

    if (process.env.NODE_ENV !== "test") {
      console.info(JSON.stringify({ type: "netvolt_security_audit", ...entry }));
    }

    return entry;
  }

  list(limit = 100): SecurityAuditEntry[] {
    const bounded = Math.max(1, Math.min(500, Math.floor(limit || 100)));
    const rows = this.db
      .prepare("SELECT * FROM security_audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT ?")
      .all<any>(bounded);
    return rows.map((r) => {
      let details: Record<string, unknown> = {};
      try {
        details = JSON.parse(r.details_json || "{}") as Record<string, unknown>;
      } catch {
        details = {};
      }
      return {
        id: r.id,
        timestamp: r.timestamp,
        event_type: r.event_type,
        actor_user_id: r.actor_user_id || null,
        actor_username: r.actor_username || null,
        actor_role: r.actor_role || null,
        client_ip: r.client_ip || null,
        outcome: r.outcome,
        target: r.target || "",
        details,
      };
    });
  }
}
