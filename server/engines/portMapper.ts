import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { PortTraceResult } from "../types/domain.js";
import { lookupMacVendor } from "../oui.js";

export interface SwitchPortSummary {
  switch_asset_id: string;
  switch_name: string;
  switch_ip: string;
  stp_is_root?: boolean;
  stp_root_bridge_id?: string;
  ports: Array<{
    interface_id: string;
    if_index: number;
    name: string;
    oper_status: string;
    admin_status: string;
    speed_mbps: number | null;
    duplex?: string;
    mtu?: number | null;
    vlan_id: number | null;
    tagged_vlans?: number[];
    stp_state?: string;
    stp_role?: string;
    lag_group?: string;
    in_errors?: number;
    out_errors?: number;
    in_discards?: number;
    out_discards?: number;
    poe_status?: string;
    poe_power_mw?: number | null;
    optical_rx_dbm?: number | null;
    optical_tx_dbm?: number | null;
    is_uplink: boolean;
    mac_count: number;
    connected_hosts: Array<{ mac: string; ip: string | null; hostname: string | null }>;
  }>;
}

/**
 * Netdisco-style MAC/IP/Hostname/Vendor/VLAN to Switchport Tracer.
 * Automatically identifies and excludes uplink/trunk ports when selecting the true access port.
 */
export class PortMapper {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo
  ) {}

  traceQuery(rawQuery: string): PortTraceResult[] {
    const query = rawQuery.trim().toLowerCase();
    if (!query) return [];

    const assets = this.assetsRepo.listAll();
    const assetById = new Map(assets.map((a) => [a.id, a]));
    const fdbEntries = this.networkRepo.listFdbEntries();
    const arpEntries = this.networkRepo.listArpEntries();
    const interfaces = this.networkRepo.listInterfaces();
    const links = this.networkRepo.listTopologyLinks();

    const ifById = new Map(interfaces.map((i) => [i.id, i]));
    const macCountPerSwitchPort = new Map<string, number>();
    for (const f of fdbEntries) {
      if (f.stale) continue;
      const key = `${f.switch_asset_id}:${f.port_name}`;
      macCountPerSwitchPort.set(key, (macCountPerSwitchPort.get(key) || 0) + 1);
    }

    // Build MAC <-> IP/Hostname/Serial/Asset Tag lookups from Assets + ARP
    const macToInfo = new Map<
      string,
      {
        ip: string | null;
        hostname: string | null;
        vendor: string;
        serial_number: string;
        asset_tag: string;
      }
    >();
    for (const a of assets) {
      if (a.mac && a.mac !== "Unknown" && a.mac !== "N/A") {
        macToInfo.set(a.mac.toUpperCase(), {
          ip: a.ip,
          hostname: a.hostname,
          vendor: a.vendor && a.vendor !== "Unknown" ? a.vendor : "N/A",
          serial_number: a.serial_number || "",
          asset_tag: a.asset_tag || "",
        });
      }
    }
    for (const arp of arpEntries) {
      const mac = arp.mac_address.toUpperCase();
      if (!macToInfo.has(mac)) {
        const matchedAsset = assets.find((a) => a.ip === arp.ip_address);
        macToInfo.set(mac, {
          ip: arp.ip_address,
          hostname: matchedAsset?.hostname || null,
          vendor: lookupMacVendor(mac),
          serial_number: matchedAsset?.serial_number || "",
          asset_tag: matchedAsset?.asset_tag || "",
        });
      }
    }

    // Precompute switch neighbor uplink paths from LLDP/CDP links
    const getUplinkPath = (switchId: string): string[] => {
      const neighbors = links
        .filter(
          (l) =>
            !l.stale &&
            (l.link_type === "Trunk" || l.link_type === "Uplink" || l.protocol === "LLDP" || l.protocol === "CDP") &&
            (l.source_asset_id === switchId || l.target_asset_id === switchId)
        )
        .map((l) => {
          const otherId = l.source_asset_id === switchId ? l.target_asset_id : l.source_asset_id;
          const other = assetById.get(otherId);
          return other ? `${other.hostname || other.ip} (${l.protocol})` : otherId;
        });
      return Array.from(new Set(neighbors));
    };

    const candidates = fdbEntries.filter((f) => {
      const mac = f.mac_address.toUpperCase();
      const info = macToInfo.get(mac);
      const vendor = info?.vendor || lookupMacVendor(mac);
      return (
        mac.toLowerCase().includes(query) ||
        (info?.ip && info.ip.toLowerCase().includes(query)) ||
        (info?.hostname && info.hostname.toLowerCase().includes(query)) ||
        (info?.serial_number && info.serial_number.toLowerCase().includes(query)) ||
        (info?.asset_tag && info.asset_tag.toLowerCase().includes(query)) ||
        vendor.toLowerCase().includes(query) ||
        String(f.vlan_id ?? "").includes(query) ||
        f.port_name.toLowerCase().includes(query)
      );
    });

    // Group by MAC so we prioritize the true access port (non-uplink, lowest MAC fan-out)
    const groupedByMac = new Map<string, typeof candidates>();
    for (const c of candidates) {
      if (!groupedByMac.has(c.mac_address)) groupedByMac.set(c.mac_address, []);
      groupedByMac.get(c.mac_address)!.push(c);
    }

    const results: PortTraceResult[] = [];
    for (const [mac, entries] of groupedByMac.entries()) {
      const sorted = [...entries].sort((a, b) => {
        const ifaceA = a.interface_id ? ifById.get(a.interface_id) : undefined;
        const ifaceB = b.interface_id ? ifById.get(b.interface_id) : undefined;
        const uplinkA = ifaceA?.is_uplink ? 1 : 0;
        const uplinkB = ifaceB?.is_uplink ? 1 : 0;
        if (uplinkA !== uplinkB) return uplinkA - uplinkB; // Non-uplink wins
        const countA = macCountPerSwitchPort.get(`${a.switch_asset_id}:${a.port_name}`) || 1;
        const countB = macCountPerSwitchPort.get(`${b.switch_asset_id}:${b.port_name}`) || 1;
        return countA - countB; // Lowest MAC count port is closest access port
      });

      const best = sorted[0];
      const sw = assetById.get(best.switch_asset_id);
      if (!sw) continue;
      const iface = best.interface_id ? ifById.get(best.interface_id) : undefined;
      const info = macToInfo.get(mac.toUpperCase());
      const macFanout = macCountPerSwitchPort.get(`${best.switch_asset_id}:${best.port_name}`) || 1;
      const confidence = best.stale
        ? 55
        : iface && !iface.is_uplink && macFanout <= 2
        ? info?.ip
          ? 96
          : 88
        : 74;

      results.push({
        query: rawQuery,
        matched_mac: mac,
        matched_ip: info?.ip || null,
        matched_hostname: info?.hostname || null,
        matched_serial: info?.serial_number || null,
        matched_asset_tag: info?.asset_tag || null,
        vendor: info?.vendor || lookupMacVendor(mac),
        vlan_id: best.vlan_id ?? iface?.vlan_id ?? null,
        switch_asset_id: sw.id,
        switch_name: sw.hostname || sw.ip,
        switch_ip: sw.ip,
        port_name: best.port_name,
        if_index: best.if_index,
        oper_status: iface?.oper_status || "unknown",
        speed_mbps: iface?.speed_mbps ?? null,
        duplex: iface?.duplex || "",
        mtu: iface?.mtu ?? null,
        stp_state: iface?.stp_state || "",
        in_errors: iface?.in_errors ?? 0,
        out_errors: iface?.out_errors ?? 0,
        poe_power_mw: iface?.poe_power_mw ?? null,
        is_uplink: Boolean(iface?.is_uplink),
        uplink_path: getUplinkPath(sw.id),
        confidence,
        stale: best.stale,
        last_seen: best.last_seen,
      });
    }

    return results.sort((a, b) => Number(a.stale) - Number(b.stale));
  }

  getSwitchHeatmaps(): SwitchPortSummary[] {
    const assets = this.assetsRepo.listAll();
    const interfaces = this.networkRepo.listInterfaces();
    const fdbEntries = this.networkRepo.listFdbEntries().filter((f) => !f.stale);
    const arpEntries = this.networkRepo.listArpEntries();
    const stpBridges = this.networkRepo.listStpBridges();
    const stpByAsset = new Map(stpBridges.map((s) => [s.asset_id, s]));

    const macToHost = new Map<string, { ip: string | null; hostname: string | null }>();
    for (const a of assets) {
      if (a.mac && a.mac !== "Unknown" && a.mac !== "N/A") {
        macToHost.set(a.mac.toUpperCase(), { ip: a.ip, hostname: a.hostname });
      }
    }
    for (const arp of arpEntries) {
      const m = arp.mac_address.toUpperCase();
      if (!macToHost.has(m)) {
        macToHost.set(m, { ip: arp.ip_address, hostname: null });
      }
    }

    const ifsByAsset = new Map<string, typeof interfaces>();
    for (const iface of interfaces) {
      if (!ifsByAsset.has(iface.asset_id)) ifsByAsset.set(iface.asset_id, []);
      ifsByAsset.get(iface.asset_id)!.push(iface);
    }

    const summaries: SwitchPortSummary[] = [];
    for (const asset of assets) {
      const assetIfs = ifsByAsset.get(asset.id);
      if (!assetIfs || assetIfs.length === 0) continue;
      // Show network infrastructure devices primarily, plus hosts if they have switchports
      const stp = stpByAsset.get(asset.id);
      const fdbForSwitch = fdbEntries.filter((f) => f.switch_asset_id === asset.id);
      summaries.push({
        switch_asset_id: asset.id,
        switch_name: asset.hostname || asset.ip,
        switch_ip: asset.ip,
        stp_is_root: stp?.is_root,
        stp_root_bridge_id: stp?.root_bridge_id,
        ports: assetIfs.map((iface) => {
          const attached = fdbForSwitch.filter(
            (f) => f.interface_id === iface.id || f.if_index === iface.if_index || f.port_name === iface.name
          );
          return {
            interface_id: iface.id,
            if_index: iface.if_index,
            name: iface.name,
            oper_status: iface.oper_status,
            admin_status: iface.admin_status,
            speed_mbps: iface.speed_mbps,
            duplex: iface.duplex,
            mtu: iface.mtu ?? null,
            vlan_id: iface.vlan_id,
            tagged_vlans: iface.tagged_vlans || [],
            stp_state: iface.stp_state,
            stp_role: iface.stp_role,
            lag_group: iface.lag_group,
            in_errors: iface.in_errors ?? 0,
            out_errors: iface.out_errors ?? 0,
            in_discards: iface.in_discards ?? 0,
            out_discards: iface.out_discards ?? 0,
            poe_status: iface.poe_status,
            poe_power_mw: iface.poe_power_mw ?? null,
            optical_rx_dbm: iface.optical_rx_dbm ?? null,
            optical_tx_dbm: iface.optical_tx_dbm ?? null,
            is_uplink: iface.is_uplink || attached.length > 3,
            mac_count: attached.length,
            connected_hosts: attached.map((f) => {
              const info = macToHost.get(f.mac_address.toUpperCase());
              return {
                mac: f.mac_address,
                ip: info?.ip || null,
                hostname: info?.hostname || null,
              };
            }),
          };
        }),
      });
    }

    return summaries;
  }
}
