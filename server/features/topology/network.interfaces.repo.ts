import crypto from "crypto";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { AssetInterface, TrafficActivityPoint } from "../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../auth/input.sanitizer.js";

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

export class NetworkInterfacesRepo {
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
