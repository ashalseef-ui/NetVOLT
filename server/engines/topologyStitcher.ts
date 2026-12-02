import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { SnmpWalkResult } from "../collectors/snmpCollector.js";
import { Asset } from "../types/domain.js";
import { ipToInt } from "../ipRange.js";

/**
 * Stitches discovered LLDP, CDP, Bridge FDB, and Gateway/Subnet observations
 * into deduplicated L2 and L3 topology links inside SQLite.
 */
export class TopologyStitcher {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo
  ) {}

  correlateSnmpDevice(
    sourceAsset: Asset,
    walk: SnmpWalkResult
  ): { linksCreated: number } {
    let linksCreated = 0;
    const allAssets = this.assetsRepo.listAll();
    const byHostname = new Map<string, Asset>();
    const byIp = new Map<string, Asset>();
    const byMac = new Map<string, Asset>();

    for (const a of allAssets) {
      byIp.set(a.ip, a);
      if (a.hostname) byHostname.set(a.hostname.toLowerCase().split(".")[0], a);
      if (a.mac && a.mac !== "Unknown") byMac.set(a.mac.toUpperCase(), a);
    }

    const interfaces = this.networkRepo.listInterfaces(sourceAsset.id);
    const ifByIndex = new Map(interfaces.map((i) => [i.if_index, i]));
    const ifByName = new Map(interfaces.map((i) => [i.name.toLowerCase(), i]));
    const uplinkIfIds: string[] = [];

    // 1. LLDP neighbors
    for (const n of walk.lldpNeighbors) {
      const target =
        (n.remoteMgmtIp ? byIp.get(n.remoteMgmtIp) : undefined) ||
        byHostname.get(n.remoteSysName.toLowerCase().split(".")[0]);
      if (!target || target.id === sourceAsset.id) continue;

      const localIf = ifByIndex.get(n.localPortNum) || ifByName.get(n.localPortName.toLowerCase());
      if (localIf) uplinkIfIds.push(localIf.id);

      const targetIfs = this.networkRepo.listInterfaces(target.id);
      const targetIf = targetIfs.find(
        (i) =>
          i.name.toLowerCase() === n.remotePortId.toLowerCase() ||
          i.description.toLowerCase() === n.remotePortDesc.toLowerCase()
      );
      if (targetIf) uplinkIfIds.push(targetIf.id);

      const isSwitchSwitch =
        (sourceAsset.role === "switch" || sourceAsset.role === "router") &&
        (target.role === "switch" || target.role === "router");

      this.networkRepo.upsertTopologyLink({
        source_asset_id: sourceAsset.id,
        source_interface_id: localIf?.id ?? null,
        source_port_name: localIf?.name || n.localPortName,
        target_asset_id: target.id,
        target_interface_id: targetIf?.id ?? null,
        target_port_name: n.remotePortId || n.remotePortDesc || "port",
        protocol: "LLDP",
        link_type: isSwitchSwitch ? "Trunk" : "L2",
        confidence: 95,
      });
      linksCreated++;
    }

    // 2. CDP neighbors
    for (const c of walk.cdpNeighbors) {
      const target =
        (c.remoteIp ? byIp.get(c.remoteIp) : undefined) ||
        byHostname.get(c.remoteDeviceId.toLowerCase().split(".")[0]);
      if (!target || target.id === sourceAsset.id) continue;

      const localIf = ifByIndex.get(c.localIfIndex);
      if (localIf) uplinkIfIds.push(localIf.id);

      this.networkRepo.upsertTopologyLink({
        source_asset_id: sourceAsset.id,
        source_interface_id: localIf?.id ?? null,
        source_port_name: localIf?.name || `if-${c.localIfIndex}`,
        target_asset_id: target.id,
        target_interface_id: null,
        target_port_name: c.remotePort || "port",
        protocol: "CDP",
        link_type: target.role === "switch" || target.role === "router" ? "Trunk" : "L2",
        confidence: 92,
      });
      linksCreated++;
    }

    // 3. FDB Bridge Table -> Endpoint L2 attachment (excluding uplink/multi-MAC ports)
    const fdbEntries = this.networkRepo.listFdbEntries(sourceAsset.id).filter((e) => !e.stale);
    const macsPerPort = new Map<string, number>();
    for (const f of fdbEntries) {
      macsPerPort.set(f.port_name, (macsPerPort.get(f.port_name) || 0) + 1);
    }

    // Ports seeing > 3 distinct MACs or matched by LLDP/CDP are marked uplink/trunk
    for (const iface of interfaces) {
      if ((macsPerPort.get(iface.name) || 0) > 3) {
        uplinkIfIds.push(iface.id);
      }
    }
    this.networkRepo.markUplinkInterfaces(uplinkIfIds);

    const uplinkSet = new Set(uplinkIfIds);
    for (const f of fdbEntries) {
      const endpoint = byMac.get(f.mac_address.toUpperCase());
      if (!endpoint || endpoint.id === sourceAsset.id) continue;
      if (f.interface_id && uplinkSet.has(f.interface_id)) continue; // Skip trunks for direct access links

      this.networkRepo.upsertTopologyLink({
        source_asset_id: sourceAsset.id,
        source_interface_id: f.interface_id,
        source_port_name: f.port_name,
        target_asset_id: endpoint.id,
        target_interface_id: null,
        target_port_name: `VLAN ${f.vlan_id ?? 1}`,
        protocol: "FDB",
        link_type: "L2",
        confidence: 85,
      });
      linksCreated++;
    }

    return { linksCreated };
  }

  /**
   * Builds L3 Gateway edges for hosts in the same /24 subnet connected to a discovered router/gateway (.1 or .254 or ARP router).
   */
  correlateL3Gateways(): { linksCreated: number } {
    const assets = this.assetsRepo.listAll();
    const arpEntries = this.networkRepo.listArpEntries().filter((a) => !a.stale);
    let linksCreated = 0;

    // Group by /24 prefix
    const byPrefix24 = new Map<string, Asset[]>();
    for (const a of assets) {
      const prefix = a.ip.split(".").slice(0, 3).join(".");
      if (!byPrefix24.has(prefix)) byPrefix24.set(prefix, []);
      byPrefix24.get(prefix)!.push(a);
    }

    for (const [, group] of byPrefix24.entries()) {
      if (group.length < 2) continue;
      // Pick best L3 gateway candidate in this /24
      const gw =
        group.find((a) => a.role === "router" || a.role === "firewall") ||
        group.find((a) => (ipToInt(a.ip) & 0xff) === 1) ||
        group.find((a) => (ipToInt(a.ip) & 0xff) === 254);
      if (!gw) continue;

      const existingLinks = this.networkRepo.listTopologyLinks();
      for (const host of group) {
        if (host.id === gw.id) continue;
        // Avoid adding L3 gateway edge if an L2 edge already connects directly unless gateway is router
        const alreadyLinked = existingLinks.some(
          (l) =>
            (l.source_asset_id === gw.id && l.target_asset_id === host.id) ||
            (l.target_asset_id === gw.id && l.source_asset_id === host.id)
        );
        if (alreadyLinked) continue;

        const hasArpProof = arpEntries.some(
          (e) => e.router_asset_id === gw.id && e.ip_address === host.ip
        );
        this.networkRepo.upsertTopologyLink({
          source_asset_id: gw.id,
          source_port_name: "L3-Gateway",
          target_asset_id: host.id,
          target_port_name: host.ip,
          protocol: "Gateway",
          link_type: "L3",
          confidence: hasArpProof ? 80 : 60,
        });
        linksCreated++;
      }
    }

    return { linksCreated };
  }
}
