import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { ipToInt } from "../../core/net/ipRange.js";
import {
  Asset,
  DeviceRole,
  IndustrialProtocolRecord,
  LifecycleState,
  OpenPort,
  ProvenanceSource,
} from "../../core/types/domain.js";
import { sanitizeNetworkText } from "../auth/input.sanitizer.js";
import { AssetRow, ScanMergePatch, rowToAsset } from "./asset.normalizer.js";
import { DeduplicateResult, deduplicateAssetInventory } from "./asset.dedup.js";

export type { ScanMergePatch };

export class AssetsRepo {
  constructor(private db: SqliteDriver) {}

  listAll(): Asset[] {
    const rows = this.db.prepare("SELECT * FROM assets").all<AssetRow>();
    return rows
      .map(rowToAsset)
      .sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));
  }

  getById(id: string): Asset | null {
    const row = this.db
      .prepare("SELECT * FROM assets WHERE id = ?")
      .get<AssetRow>(id);
    return row ? rowToAsset(row) : null;
  }

  getByIp(ip: string): Asset | null {
    const row = this.db
      .prepare("SELECT * FROM assets WHERE ip = ?")
      .get<AssetRow>(ip);
    return row ? rowToAsset(row) : null;
  }

  getByMac(mac: string): Asset | null {
    const row = this.db
      .prepare("SELECT * FROM assets WHERE UPPER(mac) = UPPER(?)")
      .get<AssetRow>(mac);
    return row ? rowToAsset(row) : null;
  }

  /**
   * Merge-don't-wipe upsert:
   * Preserves user-edited fields (provenance === 'user').
   */
  mergeDiscoveredAsset(ip: string, patch: ScanMergePatch): Asset {
    const now = new Date().toISOString();
    const existing = this.getByIp(ip);
    const provSource: ProvenanceSource = patch.provenanceType || "scan";

    if (!existing) {
      const id = `ast-${crypto.randomBytes(6).toString("hex")}`;
      const provenance: Record<string, ProvenanceSource> = {
        hostname: provSource,
        mac: provSource,
        role: provSource,
        os_family: provSource,
        manufacturer: provSource,
        model: provSource,
        serial_number: provSource,
      };
      const cleanHost = patch.hostname && patch.hostname.trim() !== ip ? patch.hostname.trim() : "";
      const cleanMac =
        patch.mac && patch.mac !== "Unknown" && patch.mac !== "N/A" ? patch.mac : "N/A";
      const cleanVendor =
        patch.vendor &&
        patch.vendor !== "Unknown" &&
        patch.vendor !== "Unknown Vendor" &&
        patch.vendor !== "N/A"
          ? patch.vendor
          : "N/A";
      const newAsset: Asset = {
        id,
        ip,
        hostname: sanitizeNetworkText(cleanHost, 128),
        mac: cleanMac,
        vendor: sanitizeNetworkText(cleanVendor, 128),
        role: patch.role || "unknown",
        os_family: sanitizeNetworkText(patch.os_family || "", 64),
        os_version: sanitizeNetworkText(patch.os_version || "", 128),
        kernel_version: sanitizeNetworkText(patch.kernel_version || "", 128),
        architecture: sanitizeNetworkText(patch.architecture || "", 64),
        firmware_version: sanitizeNetworkText(patch.firmware_version || "", 128),
        domain_workgroup: sanitizeNetworkText(patch.domain_workgroup || "", 128),
        uptime: sanitizeNetworkText(patch.uptime || "", 128),
        manufacturer: sanitizeNetworkText(patch.manufacturer || "", 128),
        model: sanitizeNetworkText(patch.model || "", 128),
        serial_number: sanitizeNetworkText(patch.serial_number || "", 128),
        asset_tag: "",
        lifecycle_state: "active",
        state: patch.state || "up",
        latency_ms: patch.latency_ms ?? null,
        open_ports: patch.open_ports || [],
        industrial_info: patch.industrial_info || [],
        snmp: patch.snmp || null,
        ssh_host_key: patch.ssh_host_key || null,
        source: sanitizeNetworkText(patch.sourceMethod, 128),
        provenance,
        tags: [],
        notes: "",
        pos_x: null,
        pos_y: null,
        missed_scans: 0,
        first_seen: now,
        last_seen: now,
      };
      this.insertAsset(newAsset);
      return newAsset;
    }

    const prov = { ...existing.provenance };
    const pick = <K extends keyof Asset>(
      field: K,
      incoming: Asset[K] | undefined | null,
      isMeaningful = (v: any) =>
        Boolean(v) && v !== "Unknown" && v !== "unknown" && v !== "Unknown Vendor" && v !== "N/A"
    ): Asset[K] => {
      if (prov[String(field)] === "user") {
        return existing[field];
      }
      if (incoming !== undefined && incoming !== null && isMeaningful(incoming)) {
        prov[String(field)] = provSource;
        return incoming;
      }
      return existing[field];
    };

    // Merge open ports (union by port+protocol)
    const portMap = new Map<string, OpenPort>();
    for (const p of existing.open_ports) {
      portMap.set(`${p.protocol}:${p.port}`, p);
    }
    for (const p of patch.open_ports || []) {
      const key = `${p.protocol}:${p.port}`;
      const prev = portMap.get(key);
      portMap.set(key, {
        ...prev,
        ...p,
        product: p.product || prev?.product,
        banner: p.banner || prev?.banner,
        tlsSubject: p.tlsSubject || prev?.tlsSubject,
        tlsIssuer: p.tlsIssuer || prev?.tlsIssuer,
        tlsExpiresAt: p.tlsExpiresAt || prev?.tlsExpiresAt,
      });
    }

    // Merge industrial protocol findings (union by protocol:port)
    const indMap = new Map<string, IndustrialProtocolRecord>();
    for (const ind of existing.industrial_info || []) {
      indMap.set(`${ind.protocol}:${ind.port}`, ind);
    }
    for (const ind of patch.industrial_info || []) {
      const key = `${ind.protocol}:${ind.port}`;
      const prev = indMap.get(key);
      indMap.set(key, {
        ...prev,
        ...ind,
        vendor: ind.vendor || prev?.vendor,
        productName: ind.productName || prev?.productName,
        productCode: ind.productCode || prev?.productCode,
        revision: ind.revision || prev?.revision,
        serialNumber: ind.serialNumber || prev?.serialNumber,
        deviceType: ind.deviceType || prev?.deviceType,
        deviceId: ind.deviceId || prev?.deviceId,
        firmwareVersion: ind.firmwareVersion || prev?.firmwareVersion,
        details: { ...(prev?.details || {}), ...(ind.details || {}) },
      });
    }

    const sourceTokens = new Set(
      existing.source
        .split("+")
        .map((s) => s.trim())
        .filter(Boolean)
    );
    for (const tok of patch.sourceMethod.split("+")) {
      if (tok.trim()) sourceTokens.add(tok.trim());
    }

    const updated: Asset = {
      ...existing,
      hostname: sanitizeNetworkText(
        pick("hostname", patch.hostname, (v) => Boolean(v) && v !== ip && v !== "N/A"),
        128
      ),
      mac: pick("mac", patch.mac),
      vendor: sanitizeNetworkText(
        pick(
          "vendor",
          patch.vendor,
          (v) => Boolean(v) && v !== "Unknown" && v !== "Unknown Vendor" && v !== "N/A"
        ),
        128
      ),
      role: pick("role", patch.role),
      os_family: sanitizeNetworkText(pick("os_family", patch.os_family), 64),
      os_version: sanitizeNetworkText(pick("os_version", patch.os_version), 128),
      kernel_version: sanitizeNetworkText(pick("kernel_version", patch.kernel_version), 128),
      architecture: sanitizeNetworkText(pick("architecture", patch.architecture), 64),
      firmware_version: sanitizeNetworkText(pick("firmware_version", patch.firmware_version), 128),
      domain_workgroup: sanitizeNetworkText(pick("domain_workgroup", patch.domain_workgroup), 128),
      uptime: sanitizeNetworkText(pick("uptime", patch.uptime), 128),
      manufacturer: sanitizeNetworkText(pick("manufacturer", patch.manufacturer), 128),
      model: sanitizeNetworkText(pick("model", patch.model), 128),
      serial_number: sanitizeNetworkText(pick("serial_number", patch.serial_number), 128),
      state: patch.state || "up",
      lifecycle_state:
        existing.lifecycle_state === "stale" ? "active" : existing.lifecycle_state,
      latency_ms: patch.latency_ms ?? existing.latency_ms,
      open_ports: Array.from(portMap.values()).sort((a, b) => a.port - b.port),
      industrial_info: Array.from(indMap.values()).sort((a, b) => a.port - b.port),
      snmp: patch.snmp ? { ...(existing.snmp || {}), ...patch.snmp } : existing.snmp,
      ssh_host_key: patch.ssh_host_key || existing.ssh_host_key,
      source: Array.from(sourceTokens).join("+"),
      provenance: prov,
      missed_scans: 0,
      last_seen: now,
    };

    this.updateAssetRow(updated);
    return updated;
  }

  updateUserFields(
    ipOrId: string,
    updates: {
      hostname?: string;
      role?: DeviceRole;
      asset_tag?: string;
      lifecycle_state?: LifecycleState;
      tags?: string[];
      notes?: string;
    }
  ): Asset | null {
    const asset = this.getByIp(ipOrId) || this.getById(ipOrId);
    if (!asset) return null;

    const prov = { ...asset.provenance };
    if (updates.hostname !== undefined) {
      const cleaned = sanitizeNetworkText(updates.hostname, 128);
      asset.hostname = cleaned === "N/A" ? "" : cleaned;
      prov.hostname = "user";
    }
    if (updates.role !== undefined) {
      asset.role = updates.role;
      prov.role = "user";
    }
    if (updates.asset_tag !== undefined) {
      asset.asset_tag = sanitizeNetworkText(updates.asset_tag, 64);
      prov.asset_tag = "user";
    }
    if (updates.lifecycle_state !== undefined) {
      asset.lifecycle_state = updates.lifecycle_state;
      prov.lifecycle_state = "user";
    }
    if (updates.tags !== undefined) {
      asset.tags = updates.tags.map((t) => sanitizeNetworkText(t, 48)).filter(Boolean);
    }
    if (updates.notes !== undefined) {
      asset.notes = sanitizeNetworkText(updates.notes, 4096);
    }

    asset.provenance = prov;
    this.updateAssetRow(asset);
    return asset;
  }

  saveCoordinates(positions: Array<{ id: string; x: number; y: number }>): void {
    this.db.transaction(() => {
      const stmt = this.db.prepare("UPDATE assets SET pos_x = ?, pos_y = ? WHERE id = ?");
      for (const p of positions) {
        stmt.run(p.x, p.y, p.id);
      }
    });
  }

  markMissedInScope(scannedIps: string[], discoveredIps: Set<string>, staleAfterScans: number): void {
    if (scannedIps.length === 0) return;
    this.db.transaction(() => {
      const incStmt = this.db.prepare(
        "UPDATE assets SET missed_scans = missed_scans + 1, state = 'down', lifecycle_state = CASE WHEN missed_scans + 1 >= ? AND lifecycle_state = 'active' THEN 'stale' ELSE lifecycle_state END WHERE ip = ?"
      );
      for (const ip of scannedIps) {
        if (!discoveredIps.has(ip)) {
          incStmt.run(staleAfterScans, ip);
        }
      }
    });
  }

  deleteByIp(ip: string): boolean {
    const res = this.db.prepare("DELETE FROM assets WHERE ip = ?").run(ip);
    return res.changes > 0;
  }

  clearAll(): void {
    this.db.exec("DELETE FROM assets;");
  }

  deduplicateInventory(): DeduplicateResult {
    return deduplicateAssetInventory(this.db, this);
  }

  private insertAsset(a: Asset): void {
    this.db
      .prepare(
        `INSERT INTO assets (
          id, ip, hostname, mac, vendor, role, os_family, os_version,
          kernel_version, architecture, firmware_version, domain_workgroup, uptime,
          manufacturer, model, serial_number, asset_tag, lifecycle_state,
          state, latency_ms, open_ports_json, industrial_json, snmp_json, ssh_host_key,
          source, provenance_json, tags_json, notes, pos_x, pos_y, missed_scans, first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        a.id,
        a.ip,
        a.hostname,
        a.mac,
        a.vendor,
        a.role,
        a.os_family,
        a.os_version,
        a.kernel_version,
        a.architecture,
        a.firmware_version,
        a.domain_workgroup,
        a.uptime,
        a.manufacturer,
        a.model,
        a.serial_number,
        a.asset_tag,
        a.lifecycle_state,
        a.state,
        a.latency_ms ?? null,
        JSON.stringify(a.open_ports),
        JSON.stringify(a.industrial_info || []),
        a.snmp ? JSON.stringify(a.snmp) : null,
        a.ssh_host_key ?? null,
        a.source,
        JSON.stringify(a.provenance),
        JSON.stringify(a.tags),
        a.notes,
        a.pos_x ?? null,
        a.pos_y ?? null,
        a.missed_scans,
        a.first_seen,
        a.last_seen
      );
  }

  private updateAssetRow(a: Asset): void {
    this.db
      .prepare(
        `UPDATE assets SET
          hostname = ?, mac = ?, vendor = ?, role = ?, os_family = ?, os_version = ?,
          kernel_version = ?, architecture = ?, firmware_version = ?, domain_workgroup = ?, uptime = ?,
          manufacturer = ?, model = ?, serial_number = ?, asset_tag = ?, lifecycle_state = ?,
          state = ?, latency_ms = ?, open_ports_json = ?, industrial_json = ?, snmp_json = ?, ssh_host_key = ?,
          source = ?, provenance_json = ?, tags_json = ?, notes = ?,
          pos_x = ?, pos_y = ?, missed_scans = ?, last_seen = ?
        WHERE id = ?`
      )
      .run(
        a.hostname,
        a.mac,
        a.vendor,
        a.role,
        a.os_family,
        a.os_version,
        a.kernel_version,
        a.architecture,
        a.firmware_version,
        a.domain_workgroup,
        a.uptime,
        a.manufacturer,
        a.model,
        a.serial_number,
        a.asset_tag,
        a.lifecycle_state,
        a.state,
        a.latency_ms ?? null,
        JSON.stringify(a.open_ports),
        JSON.stringify(a.industrial_info || []),
        a.snmp ? JSON.stringify(a.snmp) : null,
        a.ssh_host_key ?? null,
        a.source,
        JSON.stringify(a.provenance),
        JSON.stringify(a.tags),
        a.notes,
        a.pos_x ?? null,
        a.pos_y ?? null,
        a.missed_scans,
        a.last_seen,
        a.id
      );
  }
}
