import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import {
  AssetSnapshot,
  ChangeEvent,
  EndpointArtifact,
  EndpointConnection,
  GoldenBaselinePin,
  HardwareComponent,
  SoftwareItem,
} from "../../types/domain.js";
import { sanitizeNetworkText } from "../../security/inputSanitizer.js";

export class AuditRepo {
  constructor(private db: SqliteDriver) {}

  listHardware(assetId?: string): HardwareComponent[] {
    const sql = assetId
      ? "SELECT * FROM hardware_components WHERE asset_id = ? ORDER BY component_type, name"
      : "SELECT * FROM hardware_components ORDER BY asset_id, component_type";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({
      ...r,
      details: safeJson(r.details_json, {}),
    }));
  }

  replaceHardwareForAsset(
    assetId: string,
    items: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    const deduped = new Map<string, Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>();
    for (const item of items) {
      const name = sanitizeNetworkText(item.name, 256);
      const serial = sanitizeNetworkText(item.serial_number || "", 128);
      const model = sanitizeNetworkText(item.model || "", 128);
      const key = `${item.component_type}|${name.toLowerCase()}|${serial.toLowerCase() || model.toLowerCase()}`;
      if (!deduped.has(key)) {
        deduped.set(key, item);
      }
    }
    this.db.transaction(() => {
      this.db.prepare("DELETE FROM hardware_components WHERE asset_id = ?").run(assetId);
      const stmt = this.db.prepare(`
        INSERT INTO hardware_components (
          id, asset_id, component_type, name, manufacturer, model, serial_number,
          capacity_bytes, details_json, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const item of deduped.values()) {
        const id = `hw-${crypto.randomBytes(6).toString("hex")}`;
        stmt.run(
          id,
          assetId,
          item.component_type,
          sanitizeNetworkText(item.name, 256),
          sanitizeNetworkText(item.manufacturer || "", 128),
          sanitizeNetworkText(item.model || "", 128),
          sanitizeNetworkText(item.serial_number || "", 128),
          item.capacity_bytes ?? null,
          JSON.stringify(item.details || {}),
          now
        );
      }
    });
  }

  listSoftware(assetId?: string): SoftwareItem[] {
    const sql = assetId
      ? "SELECT * FROM software_items WHERE asset_id = ? ORDER BY name ASC"
      : "SELECT * FROM software_items ORDER BY name ASC, version ASC";
    return assetId
      ? this.db.prepare(sql).all<SoftwareItem>(assetId)
      : this.db.prepare(sql).all<SoftwareItem>();
  }

  replaceSoftwareForAsset(
    assetId: string,
    items: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    this.db.transaction(() => {
      this.db.prepare("DELETE FROM software_items WHERE asset_id = ?").run(assetId);
      const stmt = this.db.prepare(`
        INSERT OR IGNORE INTO software_items (
          id, asset_id, name, version, publisher, install_date, source_type, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const item of items) {
        const id = `sw-${crypto.randomBytes(6).toString("hex")}`;
        stmt.run(
          id,
          assetId,
          sanitizeNetworkText(item.name, 256),
          sanitizeNetworkText(item.version || "", 128),
          sanitizeNetworkText(item.publisher || "", 128),
          sanitizeNetworkText(item.install_date || "", 64),
          item.source_type || "package",
          now
        );
      }
    });
  }

  listSnapshots(assetId: string): AssetSnapshot[] {
    return this.db
      .prepare("SELECT * FROM asset_snapshots WHERE asset_id = ? ORDER BY created_at DESC")
      .all<AssetSnapshot>(assetId);
  }

  listRecentSnapshots(limit = 100): Array<AssetSnapshot & { asset_ip: string; asset_hostname: string }> {
    return this.db
      .prepare(
        `SELECT s.*, a.ip AS asset_ip, a.hostname AS asset_hostname
         FROM asset_snapshots s
         JOIN assets a ON a.id = s.asset_id
         ORDER BY s.created_at DESC
         LIMIT ?`
      )
      .all<AssetSnapshot & { asset_ip: string; asset_hostname: string }>(limit);
  }

  getSnapshotById(id: string): AssetSnapshot | null {
    return this.db.prepare("SELECT * FROM asset_snapshots WHERE id = ?").get<AssetSnapshot>(id) || null;
  }

  getLatestSnapshot(assetId: string): AssetSnapshot | null {
    return (
      this.db
        .prepare("SELECT * FROM asset_snapshots WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1")
        .get<AssetSnapshot>(assetId) || null
    );
  }

  saveSnapshot(
    snapshot: Omit<AssetSnapshot, "id" | "created_at">,
    retentionLimit = 10
  ): AssetSnapshot {
    const id = `snp-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();

    this.db.transaction(() => {
      this.db
        .prepare(
          `INSERT INTO asset_snapshots (
            id, asset_id, scan_id, hardware_hash, software_hash, ports_hash, snapshot_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          snapshot.asset_id,
          snapshot.scan_id ?? null,
          snapshot.hardware_hash,
          snapshot.software_hash,
          snapshot.ports_hash,
          snapshot.snapshot_json,
          created_at
        );

      // Retain only the last N snapshots per asset
      const all = this.db
        .prepare("SELECT id FROM asset_snapshots WHERE asset_id = ? ORDER BY created_at DESC")
        .all<{ id: string }>(snapshot.asset_id);
      if (all.length > retentionLimit) {
        const delStmt = this.db.prepare("DELETE FROM asset_snapshots WHERE id = ?");
        for (const old of all.slice(retentionLimit)) {
          delStmt.run(old.id);
        }
      }
    });

    return { id, created_at, ...snapshot };
  }

  listChangeEvents(assetId?: string, limit = 200): ChangeEvent[] {
    const sql = assetId
      ? "SELECT * FROM change_events WHERE asset_id = ? ORDER BY created_at DESC LIMIT ?"
      : "SELECT * FROM change_events ORDER BY created_at DESC LIMIT ?";
    return assetId
      ? this.db.prepare(sql).all<ChangeEvent>(assetId, limit)
      : this.db.prepare(sql).all<ChangeEvent>(limit);
  }

  recordChangeEvents(events: Array<Omit<ChangeEvent, "id" | "created_at">>): ChangeEvent[] {
    if (events.length === 0) return [];
    const now = new Date().toISOString();
    const saved: ChangeEvent[] = [];

    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO change_events (
          id, asset_id, asset_ip, asset_hostname, event_type, severity,
          summary, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const e of events) {
        const id = `chg-${crypto.randomBytes(6).toString("hex")}`;
        stmt.run(
          id,
          e.asset_id,
          e.asset_ip,
          sanitizeNetworkText(e.asset_hostname, 128),
          e.event_type,
          e.severity,
          sanitizeNetworkText(e.summary, 512),
          e.details_json || "{}",
          now
        );
        saved.push({ id, created_at: now, ...e });
      }
    });

    return saved;
  }

  listConnections(assetId?: string): EndpointConnection[] {
    const sql = assetId
      ? "SELECT * FROM endpoint_connections WHERE asset_id = ? ORDER BY state DESC, local_port ASC, remote_ip ASC"
      : "SELECT * FROM endpoint_connections ORDER BY asset_id, state DESC, local_port ASC";
    return assetId
      ? this.db.prepare(sql).all<EndpointConnection>(assetId)
      : this.db.prepare(sql).all<EndpointConnection>();
  }

  replaceConnectionsForAsset(
    assetId: string,
    items: Array<Omit<EndpointConnection, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    const deduped = new Map<string, Omit<EndpointConnection, "id" | "asset_id" | "last_seen">>();
    for (const item of items) {
      const proto = item.protocol === "udp" ? "udp" : "tcp";
      const key = `${proto}|${item.state}|${item.local_ip}|${item.local_port}|${item.remote_ip}|${item.remote_port ?? ""}|${item.pid ?? ""}`;
      if (!deduped.has(key)) deduped.set(key, item);
    }
    this.db.transaction(() => {
      this.db.prepare("DELETE FROM endpoint_connections WHERE asset_id = ?").run(assetId);
      const stmt = this.db.prepare(`
        INSERT INTO endpoint_connections (
          id, asset_id, protocol, state, local_ip, local_port, remote_ip, remote_port,
          pid, process_name, process_path, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const item of deduped.values()) {
        const id = `epc-${crypto.randomBytes(6).toString("hex")}`;
        stmt.run(
          id,
          assetId,
          item.protocol === "udp" ? "udp" : "tcp",
          sanitizeNetworkText(item.state || "ESTABLISHED", 32),
          sanitizeNetworkText(item.local_ip || "", 64),
          Number.isFinite(item.local_port) ? item.local_port : 0,
          sanitizeNetworkText(item.remote_ip || "", 64),
          item.remote_port !== null && Number.isFinite(item.remote_port) ? item.remote_port : null,
          item.pid !== null && Number.isFinite(item.pid) ? item.pid : null,
          sanitizeNetworkText(item.process_name || "", 128),
          sanitizeNetworkText(item.process_path || "", 260),
          now
        );
      }
    });
  }

  listArtifacts(assetId?: string): EndpointArtifact[] {
    const sql = assetId
      ? "SELECT * FROM endpoint_artifacts WHERE asset_id = ? ORDER BY is_unmanaged DESC, artifact_kind ASC, name ASC"
      : "SELECT * FROM endpoint_artifacts ORDER BY is_unmanaged DESC, artifact_kind ASC, name ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({
      ...r,
      is_unmanaged: Boolean(r.is_unmanaged),
      details: safeJson(r.details_json, {}),
    }));
  }

  replaceArtifactsForAsset(
    assetId: string,
    items: Array<Omit<EndpointArtifact, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    const deduped = new Map<string, Omit<EndpointArtifact, "id" | "asset_id" | "last_seen">>();
    for (const item of items) {
      const key = `${item.artifact_kind}|${sanitizeNetworkText(item.name, 180)}|${sanitizeNetworkText(item.path || "", 320)}|${sanitizeNetworkText(item.trigger_schedule || "", 180)}`;
      if (!deduped.has(key)) deduped.set(key, item);
    }
    this.db.transaction(() => {
      this.db.prepare("DELETE FROM endpoint_artifacts WHERE asset_id = ?").run(assetId);
      const stmt = this.db.prepare(`
        INSERT INTO endpoint_artifacts (
          id, asset_id, artifact_kind, name, version, path, publisher,
          trigger_schedule, is_unmanaged, details_json, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const item of deduped.values()) {
        const id = `epa-${crypto.randomBytes(6).toString("hex")}`;
        stmt.run(
          id,
          assetId,
          item.artifact_kind,
          sanitizeNetworkText(item.name, 180),
          sanitizeNetworkText(item.version || "", 128),
          sanitizeNetworkText(item.path || "", 320),
          sanitizeNetworkText(item.publisher || "", 128),
          sanitizeNetworkText(item.trigger_schedule || "", 180),
          item.is_unmanaged ? 1 : 0,
          JSON.stringify(item.details || {}),
          now
        );
      }
    });
  }

  listGoldenBaselines(): GoldenBaselinePin[] {
    return this.db
      .prepare("SELECT * FROM golden_baselines ORDER BY cohort_key ASC")
      .all<GoldenBaselinePin>();
  }

  upsertGoldenBaseline(cohortKey: string, goldenAssetId: string, notes = ""): GoldenBaselinePin {
    const now = new Date().toISOString();
    const cleanKey = sanitizeNetworkText(cohortKey, 180);
    const cleanNotes = sanitizeNetworkText(notes, 512);
    this.db
      .prepare(
        `INSERT INTO golden_baselines (cohort_key, golden_asset_id, notes, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cohort_key) DO UPDATE SET
           golden_asset_id = excluded.golden_asset_id,
           notes = excluded.notes,
           updated_at = excluded.updated_at`
      )
      .run(cleanKey, goldenAssetId, cleanNotes, now);
    return this.db
      .prepare("SELECT * FROM golden_baselines WHERE cohort_key = ?")
      .get<GoldenBaselinePin>(cleanKey)!;
  }

  deleteGoldenBaseline(cohortKey: string): boolean {
    return this.db.prepare("DELETE FROM golden_baselines WHERE cohort_key = ?").run(cohortKey).changes > 0;
  }
}

function safeJson<T>(str: string, fallback: T): T {
  try {
    return JSON.parse(str) as T;
  } catch {
    return fallback;
  }
}
