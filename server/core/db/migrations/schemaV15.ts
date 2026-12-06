import { SqlMigration } from "./schemaV1ToV8.js";

export const MIGRATIONS_V15: SqlMigration[] = [
  {
    version: 15,
    name: "tenant_ownership_and_security_audit_logs",
    sql: `
      ALTER TABLE scans ADD COLUMN owner_user_id TEXT;
      ALTER TABLE scan_schedules ADD COLUMN owner_user_id TEXT;
      ALTER TABLE subnets ADD COLUMN owner_user_id TEXT;

      CREATE TABLE IF NOT EXISTS security_audit_logs (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor_user_id TEXT,
        actor_username TEXT,
        actor_role TEXT,
        client_ip TEXT,
        outcome TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}'
      );

      CREATE INDEX IF NOT EXISTS idx_security_audit_ts ON security_audit_logs(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_user_id);
    `,
  },
];
