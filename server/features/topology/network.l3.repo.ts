import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { cidrContainsIp, isValidIPv4 } from "../../core/net/ipRange.js";
import {
  ArpEntry,
  IpRouteEntry,
  L3SubnetSummary,
  RoutingPeer,
} from "../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../auth/input.sanitizer.js";
import { NetworkInterfacesRepo } from "./network.interfaces.repo.js";

export class NetworkL3Repo {
  constructor(
    private db: SqliteDriver,
    private interfacesRepo: NetworkInterfacesRepo
  ) {}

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
    const interfaces = this.interfacesRepo.listInterfaces();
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
}
