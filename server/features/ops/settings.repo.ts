import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { AppSettings } from "../../core/types/domain.js";

export class SettingsRepo {
  constructor(private db: SqliteDriver) {}

  getSetting(key: string): string | null {
    const row = this.db
      .prepare("SELECT value FROM app_settings WHERE key = ?")
      .get<{ value: string }>(key);
    return row ? row.value : null;
  }

  setSetting(key: string, value: string): void {
    this.db
      .prepare(
        "INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"
      )
      .run(key, value);
  }

  getAppSettings(defaults: { aiModel: string; bindHost: string }): AppSettings {
    const num = (k: string, def: number) => {
      const v = this.getSetting(k);
      const parsed = v !== null ? Number(v) : NaN;
      return Number.isFinite(parsed) ? parsed : def;
    };
    return {
      stale_after_scans: num("stale_after_scans", 3),
      purge_after_days: num("purge_after_days", 30),
      snapshot_retention: num("snapshot_retention", 10),
      max_cidr_hosts: num("max_cidr_hosts", 65536),
      scan_concurrency: num("scan_concurrency", 256),
      ai_model: this.getSetting("ai_model") || defaults.aiModel,
      bind_host: defaults.bindHost,
    };
  }
}
