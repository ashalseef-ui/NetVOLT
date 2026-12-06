import { SqliteDriver } from "../sqliteDriver.js";
import { MIGRATIONS_V1_TO_V8, SqlMigration } from "./schemaV1ToV8.js";
import { MIGRATIONS_V9_TO_V14 } from "./schemaV9ToV14.js";
import { MIGRATIONS_V15 } from "./schemaV15.js";

export type { SqlMigration };

export const MIGRATIONS: SqlMigration[] = [
  ...MIGRATIONS_V1_TO_V8,
  ...MIGRATIONS_V9_TO_V14,
  ...MIGRATIONS_V15,
];

export function runMigrations(db: SqliteDriver): { applied: number[] } {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db
    .prepare("SELECT version FROM schema_migrations ORDER BY version ASC")
    .all<{ version: number }>();
  const appliedSet = new Set(appliedRows.map((r) => r.version));
  const newlyApplied: number[] = [];

  for (const mig of MIGRATIONS) {
    if (appliedSet.has(mig.version)) continue;
    db.transaction(() => {
      db.exec(mig.sql);
      db.prepare(
        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)"
      ).run(mig.version, mig.name, new Date().toISOString());
    });
    newlyApplied.push(mig.version);
  }

  return { applied: newlyApplied };
}
