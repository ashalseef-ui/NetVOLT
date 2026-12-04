import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import {
  AppSettings,
  CredentialKind,
  CredentialProfileSecret,
  CredentialProfileSummary,
  ScanLogEntry,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  Subnet,
} from "../../types/domain.js";
import {
  buildCredentialPreview,
  decryptCredentialPayload,
  encryptCredentialPayload,
} from "../../security/vaultCrypto.js";
import { maskSnmpCommunity, sanitizeNetworkText } from "../../security/inputSanitizer.js";

export interface AuthUserRow {
  id: string;
  username: string;
  password_hash: string;
  role: "admin" | "viewer";
  created_at: string;
}

export class OpsRepo {
  constructor(private db: SqliteDriver) {}

  // --- Subnets ---
  listSubnets(): Subnet[] {
    return this.db.prepare("SELECT * FROM subnets ORDER BY created_at DESC").all<Subnet>();
  }

  createSubnet(input: { name: string; cidr: string; description?: string; vlan_id?: number | null }): Subnet {
    const id = `sub-${crypto.randomBytes(5).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO subnets (id, name, cidr, description, vlan_id, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        sanitizeNetworkText(input.cidr, 64),
        sanitizeNetworkText(input.description || "", 512),
        input.vlan_id ?? null,
        created_at
      );
    return this.db.prepare("SELECT * FROM subnets WHERE id = ?").get<Subnet>(id)!;
  }

  updateSubnet(id: string, input: { name?: string; cidr?: string; description?: string; vlan_id?: number | null }): Subnet | null {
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

  // --- Scans & Logs ---
  listScans(limit = 30): ScanTask[] {
    const rows = this.db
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
          credential_profile_id, snmp_community, status, progress, stage,
          devices_found, hosts_scanned, created_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET
          resolved_host_count = excluded.resolved_host_count,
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
        "UPDATE scans SET status = 'failed', stage = ?, completed_at = ? WHERE status = 'running'"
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

  // --- Credential Vault ---
  listCredentialSummaries(): CredentialProfileSummary[] {
    return this.db
      .prepare(
        "SELECT id, name, kind, preview, protection_mode, created_at, updated_at FROM credential_profiles ORDER BY name ASC"
      )
      .all<CredentialProfileSummary>();
  }

  saveCredentialProfile(input: {
    id?: string;
    name: string;
    kind: CredentialKind;
    secret: CredentialProfileSecret;
  }): CredentialProfileSummary {
    const id = input.id || `crd-${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    const { encrypted_payload, protection_mode } = encryptCredentialPayload(input.secret);
    const preview = buildCredentialPreview(input.kind, input.secret);

    this.db
      .prepare(
        `INSERT INTO credential_profiles (
          id, name, kind, encrypted_payload, preview, protection_mode, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET
          name = excluded.name,
          kind = excluded.kind,
          encrypted_payload = excluded.encrypted_payload,
          preview = excluded.preview,
          protection_mode = excluded.protection_mode,
          updated_at = excluded.updated_at`
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        input.kind,
        encrypted_payload,
        preview,
        protection_mode,
        now,
        now
      );

    return this.db
      .prepare(
        "SELECT id, name, kind, preview, protection_mode, created_at, updated_at FROM credential_profiles WHERE id = ?"
      )
      .get<CredentialProfileSummary>(id)!;
  }

  getDecryptedCredential(
    id: string
  ): { kind: CredentialKind; secret: CredentialProfileSecret } | null {
    const row = this.db
      .prepare("SELECT kind, encrypted_payload FROM credential_profiles WHERE id = ?")
      .get<{ kind: CredentialKind; encrypted_payload: string }>(id);
    if (!row) return null;
    return {
      kind: row.kind,
      secret: decryptCredentialPayload(row.encrypted_payload),
    };
  }

  reencryptAllCredentials(previousPassphrase?: string): number {
    const rows = this.db
      .prepare("SELECT id, encrypted_payload FROM credential_profiles")
      .all<{ id: string; encrypted_payload: string }>();
    let count = 0;
    this.db.transaction(() => {
      const stmt = this.db.prepare(
        "UPDATE credential_profiles SET encrypted_payload = ?, protection_mode = ?, updated_at = ? WHERE id = ?"
      );
      const now = new Date().toISOString();
      for (const row of rows) {
        const secret = decryptCredentialPayload(row.encrypted_payload, previousPassphrase);
        const enc = encryptCredentialPayload(secret);
        stmt.run(enc.encrypted_payload, enc.protection_mode, now, row.id);
        count++;
      }
    });
    return count;
  }

  upgradeLegacyObfuscatedCredentials(): number {
    const rows = this.db
      .prepare("SELECT id, encrypted_payload FROM credential_profiles WHERE protection_mode = 'obfuscated'")
      .all<{ id: string; encrypted_payload: string }>();
    if (rows.length === 0) return 0;
    let upgraded = 0;
    this.db.transaction(() => {
      const stmt = this.db.prepare(
        "UPDATE credential_profiles SET encrypted_payload = ?, protection_mode = ?, updated_at = ? WHERE id = ?"
      );
      const now = new Date().toISOString();
      for (const row of rows) {
        try {
          const secret = decryptCredentialPayload(row.encrypted_payload);
          const enc = encryptCredentialPayload(secret);
          stmt.run(enc.encrypted_payload, enc.protection_mode, now, row.id);
          upgraded++;
        } catch {
          // leave untouched if unable to decrypt
        }
      }
    });
    return upgraded;
  }

  deleteCredentialProfile(id: string): boolean {
    return this.db.prepare("DELETE FROM credential_profiles WHERE id = ?").run(id).changes > 0;
  }

  // --- Schedules ---
  listSchedules(): ScanSchedule[] {
    return this.db
      .prepare("SELECT * FROM scan_schedules ORDER BY created_at DESC")
      .all<any>()
      .map((r) => ({
        id: r.id,
        name: r.name,
        targets: safeJson<string[]>(r.targets_json, []),
        methods: safeJson<ScanMethod[]>(r.methods_json, []),
        ports: r.ports,
        credential_profile_id: r.credential_profile_id || null,
        interval_minutes: r.interval_minutes,
        enabled: Boolean(r.enabled),
        last_run_at: r.last_run_at || null,
        next_run_at: r.next_run_at,
        created_at: r.created_at,
      }));
  }

  upsertSchedule(input: {
    id?: string;
    name: string;
    targets: string[];
    methods: ScanMethod[];
    ports: string;
    credential_profile_id?: string | null;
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
          interval_minutes, enabled, last_run_at, next_run_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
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
        interval,
        input.enabled ? 1 : 0,
        nextRun,
        now.toISOString()
      );

    return this.listSchedules().find((s) => s.id === id)!;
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

  // --- Settings & Auth Users ---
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

function safeJson<T>(str: string, fallback: T): T {
  try {
    return JSON.parse(str) as T;
  } catch {
    return fallback;
  }
}
