import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { AppSettings } from "../../core/types/domain.js";
import { SETTINGS_BOUNDS } from "../../core/validation/schemas.js";

const boundedInt = (value: string | null, fallback: number, min: number, max: number): number => {
  if (value === null) return fallback;
  const n = Number(value);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
};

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
    const rawAiModel = (this.getSetting("ai_model") || "").trim();
    const safeAiModel =
      rawAiModel.length > 0 && rawAiModel.length <= 120 && /^[a-zA-Z0-9._:/-]+$/.test(rawAiModel)
        ? rawAiModel
        : defaults.aiModel;
    return {
      stale_after_scans: boundedInt(
        this.getSetting("stale_after_scans"),
        SETTINGS_BOUNDS.stale_after_scans.fallback,
        SETTINGS_BOUNDS.stale_after_scans.min,
        SETTINGS_BOUNDS.stale_after_scans.max
      ),
      purge_after_days: boundedInt(
        this.getSetting("purge_after_days"),
        SETTINGS_BOUNDS.purge_after_days.fallback,
        SETTINGS_BOUNDS.purge_after_days.min,
        SETTINGS_BOUNDS.purge_after_days.max
      ),
      snapshot_retention: boundedInt(
        this.getSetting("snapshot_retention"),
        SETTINGS_BOUNDS.snapshot_retention.fallback,
        SETTINGS_BOUNDS.snapshot_retention.min,
        SETTINGS_BOUNDS.snapshot_retention.max
      ),
      max_cidr_hosts: boundedInt(
        this.getSetting("max_cidr_hosts"),
        SETTINGS_BOUNDS.max_cidr_hosts.fallback,
        SETTINGS_BOUNDS.max_cidr_hosts.min,
        SETTINGS_BOUNDS.max_cidr_hosts.max
      ),
      scan_concurrency: boundedInt(
        this.getSetting("scan_concurrency"),
        SETTINGS_BOUNDS.scan_concurrency.fallback,
        SETTINGS_BOUNDS.scan_concurrency.min,
        SETTINGS_BOUNDS.scan_concurrency.max
      ),
      ai_model: safeAiModel,
      bind_host: defaults.bindHost,
    };
  }
}
