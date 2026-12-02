import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import {
  ArpEntry,
  AssetInterface,
  FdbEntry,
  TopologyLink,
  TopologyLinkType,
  TopologyProtocol,
} from "../../types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../security/inputSanitizer.js";

export class NetworkRepo {
  constructor(private db: SqliteDriver) {}

  listInterfaces(assetId?: string): AssetInterface[] {
    const sql = assetId
      ? "SELECT * FROM interfaces WHERE asset_id = ? ORDER BY if_index ASC"
      : "SELECT * FROM interfaces ORDER BY asset_id, if_index ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({
      ...r,
      is_uplink: Boolean(r.is_uplink),
    }));
  }

  upsertInterfaces(
    assetId: string,
    items: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO interfaces (
          id, asset_id, if_index, name, description, mac, speed_mbps,
          admin_status, oper_status, vlan_id, duplex, ip_address, is_uplink, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (asset_id, if_index) DO UPDATE SET
          name = excluded.name,
          description = excluded.description,
          mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE interfaces.mac END,
          speed_mbps = COALESCE(excluded.speed_mbps, interfaces.speed_mbps),
          admin_status = excluded.admin_status,
          oper_status = excluded.oper_status,
          vlan_id = COALESCE(excluded.vlan_id, interfaces.vlan_id),
          duplex = CASE WHEN excluded.duplex != '' THEN excluded.duplex ELSE interfaces.duplex END,
          ip_address = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE interfaces.ip_address END,
          is_uplink = MAX(interfaces.is_uplink, excluded.is_uplink),
          last_seen = excluded.last_seen
      `);
      for (const item of items) {
        const id = `if-${assetId}-${item.if_index}`;
        stmt.run(
          id,
          assetId,
          item.if_index,
          sanitizeNetworkText(item.name || `if-${item.if_index}`, 128),
          sanitizeNetworkText(item.description || "", 256),
          item.mac ? normalizeMacAddress(item.mac) : "",
          item.speed_mbps ?? null,
          item.admin_status || "unknown",
          item.oper_status || "unknown",
          item.vlan_id ?? null,
          sanitizeNetworkText(item.duplex || "", 32),
          sanitizeNetworkText(item.ip_address || "", 64),
          item.is_uplink ? 1 : 0,
          now
        );
      }
    });
  }

  markUplinkInterfaces(interfaceIds: string[]): void {
    if (interfaceIds.length === 0) return;
    this.db.transaction(() => {
      const stmt = this.db.prepare("UPDATE interfaces SET is_uplink = 1 WHERE id = ?");
      for (const id of interfaceIds) stmt.run(id);
    });
  }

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
    const ifaces = this.listInterfaces(switchAssetId);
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

      // Increment missed_scans for FDB entries on this switch not present in current walk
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

  upsertArpEntries(
    routerAssetId: string,
    entries: Array<{ ip_address: string; mac_address: string; interface_name: string }>,
    staleAfterScans = 3
  ): void {
    const now = new Date().toISOString();
    const seenKeys = new Set<string>();

    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO arp_entries (
          id, router_asset_id, ip_address, mac_address, interface_name,
          missed_scans, stale, last_seen
        ) VALUES (?, ?, ?, ?, ?, 0, 0, ?)
        ON CONFLICT (router_asset_id, ip_address, mac_address) DO UPDATE SET
          interface_name = excluded.interface_name,
          missed_scans = 0,
          stale = 0,
          last_seen = excluded.last_seen
      `);

      for (const e of entries) {
        const mac = normalizeMacAddress(e.mac_address);
        seenKeys.add(`${e.ip_address}|${mac}`);
        const id = `arp-${crypto.createHash("sha1").update(`${routerAssetId}:${e.ip_address}:${mac}`).digest("hex").slice(0, 14)}`;
        stmt.run(id, routerAssetId, e.ip_address, mac, sanitizeNetworkText(e.interface_name, 64), now);
      }

      const existing = this.db
        .prepare("SELECT id, ip_address, mac_address, missed_scans FROM arp_entries WHERE router_asset_id = ?")
        .all<{ id: string; ip_address: string; mac_address: string; missed_scans: number }>(routerAssetId);
      const updStmt = this.db.prepare("UPDATE arp_entries SET missed_scans = ?, stale = ? WHERE id = ?");
      for (const row of existing) {
        if (!seenKeys.has(`${row.ip_address}|${row.mac_address}`)) {
          const nextMissed = row.missed_scans + 1;
          updStmt.run(nextMissed, nextMissed >= staleAfterScans ? 1 : 0, row.id);
        }
      }
    });
  }

  listArpEntries(): ArpEntry[] {
    return this.db
      .prepare("SELECT * FROM arp_entries ORDER BY stale ASC, last_seen DESC")
      .all<any>()
      .map((r) => ({ ...r, stale: Boolean(r.stale) }));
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

  purgeStaleRecords(purgeAfterDays: number): { deletedFdb: number; deletedArp: number; deletedLinks: number } {
    const cutoff = new Date(Date.now() - purgeAfterDays * 86400 * 1000).toISOString();
    const deletedFdb = this.db
      .prepare("DELETE FROM fdb_entries WHERE stale = 1 AND last_seen < ?")
      .run(cutoff).changes;
    const deletedArp = this.db
      .prepare("DELETE FROM arp_entries WHERE stale = 1 AND last_seen < ?")
      .run(cutoff).changes;
    const deletedLinks = this.db
      .prepare("DELETE FROM topology_links WHERE stale = 1 AND protocol != 'Manual' AND last_seen < ?")
      .run(cutoff).changes;
    return { deletedFdb, deletedArp, deletedLinks };
  }
}
