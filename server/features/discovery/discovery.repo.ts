import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import {
  ScanLogEntry,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  Subnet,
} from "../../core/types/domain.js";
import { maskSnmpCommunity, sanitizeNetworkText } from "../auth/input.sanitizer.js";

function safeJson<T>(str: string, fallback: T): T {
  try {
    return JSON.parse(str) as T;
  } catch {
    return fallback;
  }
}

export class DiscoveryRepo {
  constructor(private db: SqliteDriver) {}

  listSubnets(viewerUserId?: string | null): Subnet[] {
    if (viewerUserId) {
      return this.db
        .prepare("SELECT * FROM subnets WHERE owner_user_id IS NULL OR owner_user_id = ? ORDER BY created_at DESC")
        .all<Subnet>(viewerUserId);
    }
    return this.db.prepare("SELECT * FROM subnets ORDER BY created_at DESC").all<Subnet>();
  }

  getSubnet(id: string): Subnet | null {
    return this.db.prepare("SELECT * FROM subnets WHERE id = ?").get<Subnet>(id) || null;
  }

  createSubnet(input: {
    name: string;
    cidr: string;
    description?: string;
    vlan_id?: number | null;
    owner_user_id?: string | null;
  }): Subnet {
    const id = `sub-${crypto.randomBytes(5).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO subnets (id, name, cidr, description, vlan_id, owner_user_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        sanitizeNetworkText(input.cidr, 64),
        sanitizeNetworkText(input.description || "", 512),
        input.vlan_id ?? null,
        input.owner_user_id ?? null,
        created_at
      );
    return this.db.prepare("SELECT * FROM subnets WHERE id = ?").get<Subnet>(id)!;
  }

  updateSubnet(
    id: string,
    input: { name?: string; cidr?: string; description?: string; vlan_id?: number | null }
  ): Subnet | null {
    const cur = this.db.prepare("SELECT * FROM subnets WHERE id = ?").get<Subnet>(id);
    if (!cur) return null;
    const next = {
      name: input.name !== undefined ? sanitizeNetworkText(input.name, 128) : cur.name,
      cidr: input.cidr !== undefined ? sanitizeNetworkText(input.cidr, 64) : cur.cidr,
      description: input.description !== undefined ? sanitizeNetworkText(input.description, 512) : cur.description,
      vlan_id: input.vlan_id !== undefined ? input.vlan_id : cur.vlan_id,
    };
    this.db
      .prepare("UPDATE subnets SET name = ?, cidr = ?, description = ?, vlan_id = ? WHERE id = ?")
      .run(next.name, next.cidr, next.description, next.vlan_id ?? null, id);
    return this.db.prepare("SELECT * FROM subnets WHERE id = ?").get<Subnet>(id)!;
  }

  deleteSubnet(id: string): boolean {
    return this.db.prepare("DELETE FROM subnets WHERE id = ?").run(id).changes > 0;
  }

  listScans(limit = 30, viewerUserId?: string | null): ScanTask[] {
    const rows = viewerUserId
      ? this.db
          .prepare("SELECT * FROM scans WHERE owner_user_id IS NULL OR owner_user_id = ? ORDER BY created_at DESC LIMIT ?")
          .all<any>(viewerUserId, limit)
      : this.db
          .prepare("SELECT * FROM scans ORDER BY created_at DESC LIMIT ?")
          .all<any>(limit);
    return rows.map((r) => this.hydrateScan(r));
  }

  getScan(id: string): ScanTask | null {
    const row = this.db.prepare("SELECT * FROM scans WHERE id = ?").get<any>(id);
    return row ? this.hydrateScan(row) : null;
  }

  upsertScan(scan: ScanTask): void {
    this.db
      .prepare(
        `INSERT INTO scans (
          id, targets_json, resolved_host_count, methods_json, ports,
          credential_profile_id, snmp_community, owner_user_id, status, progress, stage,
          devices_found, hosts_scanned, created_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET
          resolved_host_count = excluded.resolved_host_count,
          owner_user_id = COALESCE(scans.owner_user_id, excluded.owner_user_id),
          status = excluded.status,
          progress = excluded.progress,
          stage = excluded.stage,
          devices_found = excluded.devices_found,
          hosts_scanned = excluded.hosts_scanned,
          completed_at = excluded.completed_at`
      )
      .run(
        scan.id,
        JSON.stringify(scan.targets),
        scan.resolved_host_count,
        JSON.stringify(scan.methods),
        scan.ports,
        scan.credential_profile_id ?? null,
        maskSnmpCommunity(scan.snmp_community),
        scan.owner_user_id ?? null,
        scan.status,
        scan.progress,
        sanitizeNetworkText(scan.stage, 512),
        scan.devices_found,
        scan.hosts_scanned,
        scan.created_at,
        scan.completed_at ?? null
      );
  }

  appendScanLog(scanId: string, entry: ScanLogEntry): void {
    this.db
      .prepare("INSERT INTO scan_logs (scan_id, timestamp, level, message) VALUES (?, ?, ?, ?)")
      .run(scanId, entry.timestamp, entry.level, sanitizeNetworkText(entry.message, 1024));
  }

  failStaleRunningScans(reason = "Interrupted by server restart"): number {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        "UPDATE scans SET status = 'failed', stage = ?, completed_at = ? WHERE status IN ('running', 'paused', 'queued')"
      )
      .run(sanitizeNetworkText(reason, 512), now);
    return res.changes;
  }

  private hydrateScan(row: any): ScanTask {
    const logs = this.db
      .prepare("SELECT timestamp, level, message FROM scan_logs WHERE scan_id = ? ORDER BY id ASC")
      .all<ScanLogEntry>(row.id);
    const maskedComm = maskSnmpCommunity(row.snmp_community);
    return {
      id: row.id,
      targets: safeJson(row.targets_json, []),
      resolved_host_count: row.resolved_host_count || 0,
      methods: safeJson(row.methods_json, []),
      ports: row.ports || "",
      credential_profile_id: row.credential_profile_id || null,
      snmp_community: maskedComm,
      owner_user_id: row.owner_user_id || null,
      status: row.status,
      progress: row.progress || 0,
      stage: row.stage || "",
      devices_found: row.devices_found || 0,
      hosts_scanned: row.hosts_scanned || 0,
      logs,
      created_at: row.created_at,
      completed_at: row.completed_at || undefined,
    };
  }

  listSchedules(viewerUserId?: string | null): ScanSchedule[] {
    const rows = viewerUserId
      ? this.db
          .prepare("SELECT * FROM scan_schedules WHERE owner_user_id IS NULL OR owner_user_id = ? ORDER BY created_at DESC")
          .all<any>(viewerUserId)
      : this.db
          .prepare("SELECT * FROM scan_schedules ORDER BY created_at DESC")
          .all<any>();
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      targets: safeJson<string[]>(r.targets_json, []),
      methods: safeJson<ScanMethod[]>(r.methods_json, []),
      ports: r.ports,
      credential_profile_id: r.credential_profile_id || null,
      owner_user_id: r.owner_user_id || null,
      interval_minutes: r.interval_minutes,
      enabled: Boolean(r.enabled),
      last_run_at: r.last_run_at || null,
      next_run_at: r.next_run_at,
      created_at: r.created_at,
    }));
  }

  getSchedule(id: string): ScanSchedule | null {
    const r = this.db.prepare("SELECT * FROM scan_schedules WHERE id = ?").get<any>(id);
    if (!r) return null;
    return {
      id: r.id,
      name: r.name,
      targets: safeJson<string[]>(r.targets_json, []),
      methods: safeJson<ScanMethod[]>(r.methods_json, []),
      ports: r.ports,
      credential_profile_id: r.credential_profile_id || null,
      owner_user_id: r.owner_user_id || null,
      interval_minutes: r.interval_minutes,
      enabled: Boolean(r.enabled),
      last_run_at: r.last_run_at || null,
      next_run_at: r.next_run_at,
      created_at: r.created_at,
    };
  }

  upsertSchedule(input: {
    id?: string;
    name: string;
    targets: string[];
    methods: ScanMethod[];
    ports: string;
    credential_profile_id?: string | null;
    owner_user_id?: string | null;
    interval_minutes: number;
    enabled: boolean;
  }): ScanSchedule {
    const id = input.id || `sch-${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date();
    const interval = Math.max(5, Number(input.interval_minutes) || 60);
    const nextRun = new Date(now.getTime() + interval * 60000).toISOString();

    this.db
      .prepare(
        `INSERT INTO scan_schedules (
          id, name, targets_json, methods_json, ports, credential_profile_id,
          owner_user_id, interval_minutes, enabled, last_run_at, next_run_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
        ON CONFLICT (id) DO UPDATE SET
          name = excluded.name,
          targets_json = excluded.targets_json,
          methods_json = excluded.methods_json,
          ports = excluded.ports,
          credential_profile_id = excluded.credential_profile_id,
          interval_minutes = excluded.interval_minutes,
          enabled = excluded.enabled,
          next_run_at = excluded.next_run_at`
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        JSON.stringify(input.targets),
        JSON.stringify(input.methods),
        sanitizeNetworkText(input.ports, 256),
        input.credential_profile_id ?? null,
        input.owner_user_id ?? null,
        interval,
        input.enabled ? 1 : 0,
        nextRun,
        now.toISOString()
      );

    return this.getSchedule(id)!;
  }

  markScheduleExecuted(id: string, intervalMinutes: number): void {
    const now = new Date();
    const next = new Date(now.getTime() + Math.max(5, intervalMinutes) * 60000);
    this.db
      .prepare("UPDATE scan_schedules SET last_run_at = ?, next_run_at = ? WHERE id = ?")
      .run(now.toISOString(), next.toISOString(), id);
  }

  deleteSchedule(id: string): boolean {
    return this.db.prepare("DELETE FROM scan_schedules WHERE id = ?").run(id).changes > 0;
  }
}
