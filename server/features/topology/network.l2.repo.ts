import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import {
  FdbEntry,
  StpBridgeInfo,
  TopologyLink,
  TopologyLinkType,
  TopologyProtocol,
  VlanDefinition,
} from "../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../auth/input.sanitizer.js";
import { NetworkInterfacesRepo } from "./network.interfaces.repo.js";

function safeJsonArray<T = any>(raw: unknown): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (typeof raw !== "string" || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

export class NetworkL2Repo {
  constructor(
    private db: SqliteDriver,
    private interfacesRepo: NetworkInterfacesRepo
  ) {}

  upsertFdbEntries(
    switchAssetId: string,
    entries: Array<{
      if_index: number | null;
      port_name: string;
      mac_address: string;
      vlan_id: number | null;
    }>,
    staleAfterScans = 3
  ): void {
    const now = new Date().toISOString();
    const seenKeys = new Set<string>();
    const ifaces = this.interfacesRepo.listInterfaces(switchAssetId);
    const byIfIndex = new Map(ifaces.map((i) => [i.if_index, i]));

    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO fdb_entries (
          id, switch_asset_id, interface_id, if_index, port_name, mac_address,
          vlan_id, missed_scans, stale, first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
        ON CONFLICT (switch_asset_id, mac_address, vlan_id) DO UPDATE SET
          interface_id = excluded.interface_id,
          if_index = excluded.if_index,
          port_name = excluded.port_name,
          missed_scans = 0,
          stale = 0,
          last_seen = excluded.last_seen
      `);

      for (const e of entries) {
        const mac = normalizeMacAddress(e.mac_address);
        const vlan = e.vlan_id ?? 1;
        seenKeys.add(`${mac}|${vlan}`);
        const iface = e.if_index !== null ? byIfIndex.get(e.if_index) : undefined;
        const portName = sanitizeNetworkText(e.port_name || iface?.name || `Port ${e.if_index ?? "?"}`, 128);
        const id = `fdb-${crypto.createHash("sha1").update(`${switchAssetId}:${mac}:${vlan}`).digest("hex").slice(0, 14)}`;

        stmt.run(
          id,
          switchAssetId,
          iface?.id ?? null,
          e.if_index ?? null,
          portName,
          mac,
          vlan,
          now,
          now
        );
      }

      const existing = this.db
        .prepare("SELECT id, mac_address, vlan_id, missed_scans FROM fdb_entries WHERE switch_asset_id = ?")
        .all<{ id: string; mac_address: string; vlan_id: number | null; missed_scans: number }>(switchAssetId);
      const updStmt = this.db.prepare(
        "UPDATE fdb_entries SET missed_scans = ?, stale = ? WHERE id = ?"
      );
      for (const row of existing) {
        const k = `${row.mac_address}|${row.vlan_id ?? 1}`;
        if (!seenKeys.has(k)) {
          const nextMissed = row.missed_scans + 1;
          updStmt.run(nextMissed, nextMissed >= staleAfterScans ? 1 : 0, row.id);
        }
      }
    });
  }

  listFdbEntries(switchAssetId?: string): FdbEntry[] {
    const sql = switchAssetId
      ? "SELECT * FROM fdb_entries WHERE switch_asset_id = ? ORDER BY stale ASC, port_name ASC"
      : "SELECT * FROM fdb_entries ORDER BY stale ASC, last_seen DESC";
    const rows = switchAssetId
      ? this.db.prepare(sql).all<any>(switchAssetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({ ...r, stale: Boolean(r.stale) }));
  }

  listTopologyLinks(): TopologyLink[] {
    return this.db
      .prepare("SELECT * FROM topology_links ORDER BY stale ASC, confidence DESC, last_seen DESC")
      .all<any>()
      .map((r) => ({ ...r, stale: Boolean(r.stale) }));
  }

  upsertTopologyLink(input: {
    source_asset_id: string;
    source_interface_id?: string | null;
    source_port_name: string;
    target_asset_id: string;
    target_interface_id?: string | null;
    target_port_name: string;
    protocol: TopologyProtocol;
    link_type: TopologyLinkType;
    confidence: number;
    notes?: string;
  }): TopologyLink {
    const now = new Date().toISOString();
    const id = `lnk-${crypto
      .createHash("sha1")
      .update(
        `${input.source_asset_id}:${input.source_port_name}:${input.target_asset_id}:${input.target_port_name}:${input.protocol}`
      )
      .digest("hex")
      .slice(0, 14)}`;

    this.db
      .prepare(
        `INSERT INTO topology_links (
          id, source_asset_id, source_interface_id, source_port_name,
          target_asset_id, target_interface_id, target_port_name,
          protocol, link_type, confidence, missed_scans, stale, notes, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
        ON CONFLICT (source_asset_id, source_port_name, target_asset_id, target_port_name, protocol) DO UPDATE SET
          source_interface_id = COALESCE(excluded.source_interface_id, topology_links.source_interface_id),
          target_interface_id = COALESCE(excluded.target_interface_id, topology_links.target_interface_id),
          link_type = excluded.link_type,
          confidence = MAX(topology_links.confidence, excluded.confidence),
          notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE topology_links.notes END,
          missed_scans = 0,
          stale = 0,
          last_seen = excluded.last_seen`
      )
      .run(
        id,
        input.source_asset_id,
        input.source_interface_id ?? null,
        sanitizeNetworkText(input.source_port_name, 128),
        input.target_asset_id,
        input.target_interface_id ?? null,
        sanitizeNetworkText(input.target_port_name, 128),
        input.protocol,
        input.link_type,
        input.confidence,
        sanitizeNetworkText(input.notes || "", 512),
        now
      );

    return this.db
      .prepare("SELECT * FROM topology_links WHERE id = ?")
      .get<any>(id);
  }

  deleteTopologyLink(id: string): boolean {
    return this.db.prepare("DELETE FROM topology_links WHERE id = ?").run(id).changes > 0;
  }

  upsertVlans(
    assetId: string,
    vlans: Array<Omit<VlanDefinition, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO vlans (
          id, asset_id, vlan_id, name, status, tagged_ports_json, untagged_ports_json, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (asset_id, vlan_id) DO UPDATE SET
          name = CASE WHEN excluded.name != '' THEN excluded.name ELSE vlans.name END,
          status = excluded.status,
          tagged_ports_json = excluded.tagged_ports_json,
          untagged_ports_json = excluded.untagged_ports_json,
          last_seen = excluded.last_seen
      `);
      for (const v of vlans) {
        const id = `vlan-${assetId}-${v.vlan_id}`;
        stmt.run(
          id,
          assetId,
          v.vlan_id,
          sanitizeNetworkText(v.name || `VLAN ${v.vlan_id}`, 128),
          sanitizeNetworkText(v.status || "active", 32),
          JSON.stringify(v.tagged_ports || []),
          JSON.stringify(v.untagged_ports || []),
          now
        );
      }
    });
  }

  listVlans(assetId?: string): VlanDefinition[] {
    const sql = assetId
      ? "SELECT * FROM vlans WHERE asset_id = ? ORDER BY vlan_id ASC"
      : "SELECT * FROM vlans ORDER BY vlan_id ASC, asset_id ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({
      id: r.id,
      asset_id: r.asset_id,
      vlan_id: r.vlan_id,
      name: r.name,
      status: r.status,
      tagged_ports: safeJsonArray<string>(r.tagged_ports_json),
      untagged_ports: safeJsonArray<string>(r.untagged_ports_json),
      last_seen: r.last_seen,
    }));
  }

  upsertStpBridge(
    assetId: string,
    bridge: Omit<StpBridgeInfo, "asset_id" | "last_seen">
  ): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO stp_bridges (
          asset_id, bridge_id, root_bridge_id, root_cost, root_port, priority, is_root, protocol_spec, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (asset_id) DO UPDATE SET
          bridge_id = excluded.bridge_id,
          root_bridge_id = excluded.root_bridge_id,
          root_cost = excluded.root_cost,
          root_port = excluded.root_port,
          priority = excluded.priority,
          is_root = excluded.is_root,
          protocol_spec = excluded.protocol_spec,
          last_seen = excluded.last_seen`
      )
      .run(
        assetId,
        sanitizeNetworkText(bridge.bridge_id || "", 64),
        sanitizeNetworkText(bridge.root_bridge_id || "", 64),
        Number(bridge.root_cost || 0),
        bridge.root_port ?? null,
        bridge.priority ?? null,
        bridge.is_root ? 1 : 0,
        sanitizeNetworkText(bridge.protocol_spec || "stp", 32),
        now
      );
  }

  listStpBridges(assetId?: string): StpBridgeInfo[] {
    const sql = assetId
      ? "SELECT * FROM stp_bridges WHERE asset_id = ?"
      : "SELECT * FROM stp_bridges ORDER BY is_root DESC, root_cost ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({
      ...r,
      is_root: Boolean(r.is_root),
    }));
  }
}
