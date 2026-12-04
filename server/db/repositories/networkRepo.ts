import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import {
  ArpEntry,
  AssetInterface,
  FdbEntry,
  IpRouteEntry,
  L3SubnetSummary,
  RoutingPeer,
  StpBridgeInfo,
  TopologyLink,
  TopologyLinkType,
  TopologyProtocol,
  TrafficActivityPoint,
  VlanDefinition,
} from "../../types/domain.js";
import { cidrContainsIp, isValidIPv4 } from "../../ipRange.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../security/inputSanitizer.js";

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
      tagged_vlans: safeJsonArray<number>(r.tagged_vlans_json),
    }));
  }

  upsertInterfaces(
    assetId: string,
    items: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    const nowMs = Date.now();
    const prevRows = this.db
      .prepare(
        "SELECT if_index, name, in_octets, out_octets, speed_mbps, last_seen FROM interfaces WHERE asset_id = ?"
      )
      .all<{
        if_index: number;
        name: string;
        in_octets: number;
        out_octets: number;
        speed_mbps: number | null;
        last_seen: string;
      }>(assetId);
    const prevByIndex = new Map(prevRows.map((r) => [r.if_index, r]));

    this.db.transaction(() => {
      const trafficStmt = this.db.prepare(`
        INSERT INTO snmp_traffic_history (
          id, asset_id, interface_name, in_mbps, out_mbps, interval_sec, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      const stmt = this.db.prepare(`
        INSERT INTO interfaces (
          id, asset_id, if_index, name, description, mac, speed_mbps,
          admin_status, oper_status, vlan_id, duplex, ip_address, is_uplink,
          if_type, mtu, subnet_mask, cidr,
          in_errors, out_errors, in_discards, out_discards, in_octets, out_octets,
          stp_state, stp_role, lag_group,
          poe_status, poe_power_mw, media_type,
          optical_rx_dbm, optical_tx_dbm, optical_temp_c,
          tagged_vlans_json, last_change, last_seen
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?
        )
        ON CONFLICT (asset_id, if_index) DO UPDATE SET
          name = excluded.name,
          description = CASE WHEN excluded.description != '' THEN excluded.description ELSE interfaces.description END,
          mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE interfaces.mac END,
          speed_mbps = COALESCE(excluded.speed_mbps, interfaces.speed_mbps),
          admin_status = excluded.admin_status,
          oper_status = excluded.oper_status,
          vlan_id = COALESCE(excluded.vlan_id, interfaces.vlan_id),
          duplex = CASE WHEN excluded.duplex != '' THEN excluded.duplex ELSE interfaces.duplex END,
          ip_address = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE interfaces.ip_address END,
          is_uplink = MAX(interfaces.is_uplink, excluded.is_uplink),
          if_type = CASE WHEN excluded.if_type != '' THEN excluded.if_type ELSE interfaces.if_type END,
          mtu = COALESCE(excluded.mtu, interfaces.mtu),
          subnet_mask = CASE WHEN excluded.subnet_mask != '' THEN excluded.subnet_mask ELSE interfaces.subnet_mask END,
          cidr = CASE WHEN excluded.cidr != '' THEN excluded.cidr ELSE interfaces.cidr END,
          in_errors = CASE WHEN excluded.in_errors > 0 THEN excluded.in_errors ELSE interfaces.in_errors END,
          out_errors = CASE WHEN excluded.out_errors > 0 THEN excluded.out_errors ELSE interfaces.out_errors END,
          in_discards = CASE WHEN excluded.in_discards > 0 THEN excluded.in_discards ELSE interfaces.in_discards END,
          out_discards = CASE WHEN excluded.out_discards > 0 THEN excluded.out_discards ELSE interfaces.out_discards END,
          in_octets = CASE WHEN excluded.in_octets > 0 THEN excluded.in_octets ELSE interfaces.in_octets END,
          out_octets = CASE WHEN excluded.out_octets > 0 THEN excluded.out_octets ELSE interfaces.out_octets END,
          stp_state = CASE WHEN excluded.stp_state != '' THEN excluded.stp_state ELSE interfaces.stp_state END,
          stp_role = CASE WHEN excluded.stp_role != '' THEN excluded.stp_role ELSE interfaces.stp_role END,
          lag_group = CASE WHEN excluded.lag_group != '' THEN excluded.lag_group ELSE interfaces.lag_group END,
          poe_status = CASE WHEN excluded.poe_status != '' THEN excluded.poe_status ELSE interfaces.poe_status END,
          poe_power_mw = COALESCE(excluded.poe_power_mw, interfaces.poe_power_mw),
          media_type = CASE WHEN excluded.media_type != '' THEN excluded.media_type ELSE interfaces.media_type END,
          optical_rx_dbm = COALESCE(excluded.optical_rx_dbm, interfaces.optical_rx_dbm),
          optical_tx_dbm = COALESCE(excluded.optical_tx_dbm, interfaces.optical_tx_dbm),
          optical_temp_c = COALESCE(excluded.optical_temp_c, interfaces.optical_temp_c),
          tagged_vlans_json = CASE WHEN excluded.tagged_vlans_json != '[]' THEN excluded.tagged_vlans_json ELSE interfaces.tagged_vlans_json END,
          last_change = CASE WHEN excluded.last_change != '' THEN excluded.last_change ELSE interfaces.last_change END,
          last_seen = excluded.last_seen
      `);
      for (const item of items) {
        const id = `if-${assetId}-${item.if_index}`;
        const taggedJson = JSON.stringify(
          Array.isArray(item.tagged_vlans) ? item.tagged_vlans.filter((v) => Number.isInteger(v)) : []
        );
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
          sanitizeNetworkText(item.if_type || "", 64),
          item.mtu ?? null,
          sanitizeNetworkText(item.subnet_mask || "", 64),
          sanitizeNetworkText(item.cidr || "", 64),
          Number(item.in_errors ?? 0),
          Number(item.out_errors ?? 0),
          Number(item.in_discards ?? 0),
          Number(item.out_discards ?? 0),
          Number(item.in_octets ?? 0),
          Number(item.out_octets ?? 0),
          sanitizeNetworkText(item.stp_state || "", 32),
          sanitizeNetworkText(item.stp_role || "", 32),
          sanitizeNetworkText(item.lag_group || "", 64),
          sanitizeNetworkText(item.poe_status || "", 32),
          item.poe_power_mw ?? null,
          sanitizeNetworkText(item.media_type || "", 64),
          item.optical_rx_dbm ?? null,
          item.optical_tx_dbm ?? null,
          item.optical_temp_c ?? null,
          taggedJson,
          sanitizeNetworkText(item.last_change || "", 64),
          now
        );

        const prev = prevByIndex.get(item.if_index);
        const newIn = Number(item.in_octets ?? 0);
        const newOut = Number(item.out_octets ?? 0);
        if (prev && (prev.in_octets > 0 || prev.out_octets > 0) && (newIn > 0 || newOut > 0)) {
          const prevMs = new Date(prev.last_seen).getTime();
          const intervalSec = (nowMs - prevMs) / 1000;
          if (Number.isFinite(intervalSec) && intervalSec >= 1 && newIn >= prev.in_octets && newOut >= prev.out_octets) {
            const maxMbps = (item.speed_mbps ?? prev.speed_mbps ?? 100000) * 1.1;
            const rawInMbps = ((newIn - prev.in_octets) * 8) / (intervalSec * 1_000_000);
            const rawOutMbps = ((newOut - prev.out_octets) * 8) / (intervalSec * 1_000_000);
            const inMbps = Number(Math.min(maxMbps, Math.max(0, rawInMbps)).toFixed(3));
            const outMbps = Number(Math.min(maxMbps, Math.max(0, rawOutMbps)).toFixed(3));
            const trId = `trf-${crypto.randomBytes(6).toString("hex")}`;
            trafficStmt.run(
              trId,
              assetId,
              sanitizeNetworkText(item.name || prev.name || `if-${item.if_index}`, 128),
              inMbps,
              outMbps,
              Number(intervalSec.toFixed(1)),
              now
            );
          }
        }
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

  upsertIpRoutes(
    assetId: string,
    routes: Array<Omit<IpRouteEntry, "id" | "asset_id" | "stale" | "last_seen">>,
    staleAfterScans = 3
  ): void {
    const now = new Date().toISOString();
    const seen = new Set<string>();
    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO ip_routes (
          id, asset_id, destination, prefix_len, cidr, next_hop, interface_name, protocol, metric, stale, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        ON CONFLICT (asset_id, cidr, next_hop, interface_name) DO UPDATE SET
          protocol = excluded.protocol,
          metric = excluded.metric,
          stale = 0,
          last_seen = excluded.last_seen
      `);
      for (const r of routes) {
        const cidr = sanitizeNetworkText(r.cidr || `${r.destination}/${r.prefix_len}`, 64);
        const nh = sanitizeNetworkText(r.next_hop || "", 64);
        const ifName = sanitizeNetworkText(r.interface_name || "", 64);
        seen.add(`${cidr}|${nh}|${ifName}`);
        const id = `rt-${crypto
          .createHash("sha1")
          .update(`${assetId}:${cidr}:${nh}:${ifName}`)
          .digest("hex")
          .slice(0, 14)}`;
        stmt.run(
          id,
          assetId,
          sanitizeNetworkText(r.destination, 64),
          Number(r.prefix_len),
          cidr,
          nh,
          ifName,
          sanitizeNetworkText(r.protocol || "static", 32),
          Number(r.metric || 0),
          now
        );
      }

      if (staleAfterScans > 0) {
        const existing = this.db
          .prepare("SELECT id, cidr, next_hop, interface_name FROM ip_routes WHERE asset_id = ?")
          .all<{ id: string; cidr: string; next_hop: string; interface_name: string }>(assetId);
        const upd = this.db.prepare("UPDATE ip_routes SET stale = 1 WHERE id = ?");
        for (const row of existing) {
          if (!seen.has(`${row.cidr}|${row.next_hop}|${row.interface_name}`)) {
            upd.run(row.id);
          }
        }
      }
    });
  }

  listIpRoutes(assetId?: string): IpRouteEntry[] {
    const sql = assetId
      ? "SELECT * FROM ip_routes WHERE asset_id = ? ORDER BY stale ASC, prefix_len DESC, metric ASC"
      : "SELECT * FROM ip_routes ORDER BY stale ASC, asset_id ASC, prefix_len DESC, metric ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({ ...r, stale: Boolean(r.stale) }));
  }

  upsertRoutingPeers(
    assetId: string,
    peers: Array<Omit<RoutingPeer, "id" | "asset_id" | "stale" | "last_seen">>
  ): void {
    const now = new Date().toISOString();
    const seen = new Set<string>();
    this.db.transaction(() => {
      const stmt = this.db.prepare(`
        INSERT INTO routing_peers (
          id, asset_id, protocol, neighbor_ip, neighbor_id, local_as, remote_as,
          area_id, state, interface_name, vrid, priority, stale, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        ON CONFLICT (asset_id, protocol, neighbor_ip, interface_name) DO UPDATE SET
          neighbor_id = CASE WHEN excluded.neighbor_id != '' THEN excluded.neighbor_id ELSE routing_peers.neighbor_id END,
          local_as = COALESCE(excluded.local_as, routing_peers.local_as),
          remote_as = COALESCE(excluded.remote_as, routing_peers.remote_as),
          area_id = CASE WHEN excluded.area_id != '' THEN excluded.area_id ELSE routing_peers.area_id END,
          state = excluded.state,
          vrid = COALESCE(excluded.vrid, routing_peers.vrid),
          priority = COALESCE(excluded.priority, routing_peers.priority),
          stale = 0,
          last_seen = excluded.last_seen
      `);
      for (const p of peers) {
        const ifName = sanitizeNetworkText(p.interface_name || "", 64);
        const nh = sanitizeNetworkText(p.neighbor_ip, 64);
        seen.add(`${p.protocol}|${nh}|${ifName}`);
        const id = `rp-${crypto
          .createHash("sha1")
          .update(`${assetId}:${p.protocol}:${nh}:${ifName}`)
          .digest("hex")
          .slice(0, 14)}`;
        stmt.run(
          id,
          assetId,
          p.protocol,
          nh,
          sanitizeNetworkText(p.neighbor_id || "", 64),
          p.local_as ?? null,
          p.remote_as ?? null,
          sanitizeNetworkText(p.area_id || "", 64),
          sanitizeNetworkText(p.state || "unknown", 32),
          ifName,
          p.vrid ?? null,
          p.priority ?? null,
          now
        );
      }

      const existing = this.db
        .prepare("SELECT id, protocol, neighbor_ip, interface_name FROM routing_peers WHERE asset_id = ?")
        .all<{ id: string; protocol: string; neighbor_ip: string; interface_name: string }>(assetId);
      const upd = this.db.prepare("UPDATE routing_peers SET stale = 1 WHERE id = ?");
      for (const row of existing) {
        if (!seen.has(`${row.protocol}|${row.neighbor_ip}|${row.interface_name}`)) {
          upd.run(row.id);
        }
      }
    });
  }

  listRoutingPeers(assetId?: string): RoutingPeer[] {
    const sql = assetId
      ? "SELECT * FROM routing_peers WHERE asset_id = ? ORDER BY stale ASC, protocol ASC, neighbor_ip ASC"
      : "SELECT * FROM routing_peers ORDER BY stale ASC, protocol ASC, neighbor_ip ASC";
    const rows = assetId
      ? this.db.prepare(sql).all<any>(assetId)
      : this.db.prepare(sql).all<any>();
    return rows.map((r) => ({ ...r, stale: Boolean(r.stale) }));
  }

  listL3Subnets(): L3SubnetSummary[] {
    const interfaces = this.listInterfaces();
    const assets = this.db.prepare("SELECT id, ip, hostname, role FROM assets").all<{
      id: string;
      ip: string;
      hostname: string;
      role: string;
    }>();
    const savedSubnets = this.db.prepare("SELECT cidr, vlan_id FROM subnets").all<{
      cidr: string;
      vlan_id: number | null;
    }>();
    const assetById = new Map(assets.map((a) => [a.id, a]));

    const cidrBuckets = new Map<
      string,
      { vlanIds: Set<number>; ifCount: number; gwCandidates: Array<{ id: string; ip: string; name: string; score: number }> }
    >();

    const ensureBucket = (cidr: string) => {
      if (!cidrBuckets.has(cidr)) {
        cidrBuckets.set(cidr, { vlanIds: new Set(), ifCount: 0, gwCandidates: [] });
      }
      return cidrBuckets.get(cidr)!;
    };

    for (const s of savedSubnets) {
      if (!s.cidr || !s.cidr.includes("/")) continue;
      const b = ensureBucket(s.cidr);
      if (s.vlan_id) b.vlanIds.add(s.vlan_id);
    }

    for (const iface of interfaces) {
      if (!iface.cidr || !iface.cidr.includes("/") || iface.cidr.endsWith("/32")) continue;
      if (iface.cidr.startsWith("127.")) continue;
      const b = ensureBucket(iface.cidr);
      b.ifCount++;
      if (iface.vlan_id) b.vlanIds.add(iface.vlan_id);
      const owner = assetById.get(iface.asset_id);
      if (owner) {
        const isL3Role = owner.role === "router" || owner.role === "firewall" ? 100 : owner.role === "switch" ? 60 : 10;
        const lastOctet = Number((iface.ip_address || owner.ip).split(".")[3] || "0");
        const ipScore = lastOctet === 1 || lastOctet === 254 ? 20 : 0;
        b.gwCandidates.push({
          id: owner.id,
          ip: iface.ip_address || owner.ip,
          name: owner.hostname || owner.ip,
          score: isL3Role + ipScore,
        });
      }
    }

    // Fallback: group remaining assets without an exact discovered CIDR into /24
    for (const a of assets) {
      if (!isValidIPv4(a.ip) || a.ip.startsWith("127.")) continue;
      const alreadyCovered = Array.from(cidrBuckets.keys()).some((c) => cidrContainsIp(c, a.ip));
      if (!alreadyCovered) {
        const prefix24 = `${a.ip.split(".").slice(0, 3).join(".")}.0/24`;
        ensureBucket(prefix24);
      }
    }

    const summaries: L3SubnetSummary[] = [];
    for (const [cidr, data] of cidrBuckets.entries()) {
      const hostMatches = assets.filter((a) => isValidIPv4(a.ip) && cidrContainsIp(cidr, a.ip));
      for (const h of hostMatches) {
        if (h.role === "router" || h.role === "firewall") {
          data.gwCandidates.push({
            id: h.id,
            ip: h.ip,
            name: h.hostname || h.ip,
            score: 95,
          });
        }
      }
      data.gwCandidates.sort((a, b) => b.score - a.score);
      const topGw = data.gwCandidates[0] || null;
      summaries.push({
        cidr,
        gateway_asset_id: topGw?.id ?? null,
        gateway_ip: topGw?.ip ?? null,
        gateway_name: topGw?.name ?? null,
        vlan_ids: Array.from(data.vlanIds).sort((a, b) => a - b),
        host_count: hostMatches.length,
        interface_count: data.ifCount,
      });
    }

    return summaries.sort((a, b) => b.host_count - a.host_count || a.cidr.localeCompare(b.cidr));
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
    this.db.prepare("DELETE FROM ip_routes WHERE stale = 1 AND last_seen < ?").run(cutoff);
    this.db.prepare("DELETE FROM routing_peers WHERE stale = 1 AND last_seen < ?").run(cutoff);
    this.db.prepare("DELETE FROM snmp_traffic_history WHERE recorded_at < ?").run(cutoff);
    return { deletedFdb, deletedArp, deletedLinks };
  }

  listSnmpTrafficSeries(hours = 24): TrafficActivityPoint[] {
    const cutoff = new Date(Date.now() - Math.max(1, hours) * 3600 * 1000).toISOString();
    const rows = this.db
      .prepare(
        `SELECT recorded_at, SUM(in_mbps) AS total_in, SUM(out_mbps) AS total_out
         FROM snmp_traffic_history
         WHERE recorded_at >= ?
         GROUP BY substr(recorded_at, 1, 16)
         ORDER BY recorded_at ASC
         LIMIT 96`
      )
      .all<{ recorded_at: string; total_in: number; total_out: number }>(cutoff);

    return rows.map((r) => ({
      timestamp: r.recorded_at,
      label: new Date(r.recorded_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      in_mbps: Number((r.total_in || 0).toFixed(2)),
      out_mbps: Number((r.total_out || 0).toFixed(2)),
      source: "snmp_octets" as const,
    }));
  }
}
