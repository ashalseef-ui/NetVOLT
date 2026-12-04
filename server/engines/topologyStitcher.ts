import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { SnmpWalkResult } from "../collectors/snmpCollector.js";
import { Asset, TopologyProtocol } from "../types/domain.js";
import { cidrContainsIp, isValidIPv4 } from "../ipRange.js";

/**
 * Stitches discovered LLDP, CDP, Bridge FDB, Subnet Gateways, IP Routes,
 * and Dynamic Routing Peers (OSPF/BGP/VRRP) into deduplicated L1/L2/L3 topology links.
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
    const allInterfaces = this.networkRepo.listInterfaces();
    const byHostname = new Map<string, Asset>();
    const byIp = new Map<string, Asset>();
    const byMac = new Map<string, Asset>();

    for (const a of allAssets) {
      byIp.set(a.ip, a);
      if (a.hostname && a.hostname !== a.ip) byHostname.set(a.hostname.toLowerCase().split(".")[0], a);
      if (a.mac && a.mac !== "Unknown" && a.mac !== "N/A") byMac.set(a.mac.toUpperCase(), a);
    }
    for (const iface of allInterfaces) {
      const owner = allAssets.find((a) => a.id === iface.asset_id);
      if (!owner) continue;
      if (iface.ip_address && isValidIPv4(iface.ip_address) && !byIp.has(iface.ip_address)) {
        byIp.set(iface.ip_address, owner);
      }
      if (iface.mac && iface.mac !== "Unknown" && iface.mac !== "N/A" && !byMac.has(iface.mac.toUpperCase())) {
        byMac.set(iface.mac.toUpperCase(), owner);
      }
    }

    const existingLinks = this.networkRepo.listTopologyLinks();
    const hasDirectedProtoLink = (srcId: string, dstId: string, proto: TopologyProtocol) =>
      existingLinks.some(
        (l) => l.source_asset_id === srcId && l.target_asset_id === dstId && l.protocol === proto
      );
    const seenNeighborPair = new Set<string>();

    const interfaces = allInterfaces.filter((i) => i.asset_id === sourceAsset.id);
    const ifByIndex = new Map(interfaces.map((i) => [i.if_index, i]));
    const ifByName = new Map(interfaces.map((i) => [i.name.toLowerCase(), i]));
    const uplinkIfIds: string[] = [];

    // 1. LLDP neighbors
    for (const n of walk.lldpNeighbors) {
      const target =
        (n.remoteMgmtIp ? byIp.get(n.remoteMgmtIp) : undefined) ||
        (n.remoteChassisId ? byMac.get(n.remoteChassisId.toUpperCase()) : undefined) ||
        byHostname.get(n.remoteSysName.toLowerCase().split(".")[0]);
      if (!target || target.id === sourceAsset.id) continue;

      const localIf = ifByIndex.get(n.localPortNum) || ifByName.get(n.localPortName.toLowerCase());
      if (localIf) uplinkIfIds.push(localIf.id);

      const targetIfs = allInterfaces.filter((i) => i.asset_id === target.id);
      const targetIf = targetIfs.find(
        (i) =>
          i.name.toLowerCase() === n.remotePortId.toLowerCase() ||
          i.description.toLowerCase() === n.remotePortDesc.toLowerCase()
      );
      if (targetIf) uplinkIfIds.push(targetIf.id);

      const undirectedKey = `LLDP:${[sourceAsset.id, target.id].sort().join("<->")}`;
      if (
        seenNeighborPair.has(undirectedKey) ||
        (!hasDirectedProtoLink(sourceAsset.id, target.id, "LLDP") &&
          hasDirectedProtoLink(target.id, sourceAsset.id, "LLDP"))
      ) {
        continue;
      }
      seenNeighborPair.add(undirectedKey);

      const isSwitchSwitch =
        (sourceAsset.role === "switch" || sourceAsset.role === "router") &&
        (target.role === "switch" || target.role === "router");

      const noteParts: string[] = [];
      if (n.remoteCapabilities) noteParts.push(`Caps: ${n.remoteCapabilities}`);
      if (
        localIf?.duplex &&
        targetIf?.duplex &&
        localIf.duplex !== "unknown" &&
        targetIf.duplex !== "unknown" &&
        localIf.duplex !== targetIf.duplex
      ) {
        noteParts.push(`L1 duplex mismatch (${localIf.duplex} vs ${targetIf.duplex})`);
      }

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
        notes: noteParts.join(" · "),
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

      const targetIfs = allInterfaces.filter((i) => i.asset_id === target.id);
      const targetIf = targetIfs.find(
        (i) => i.name.toLowerCase() === c.remotePort.toLowerCase() || i.description.toLowerCase() === c.remotePort.toLowerCase()
      );

      const undirectedKey = `CDP:${[sourceAsset.id, target.id].sort().join("<->")}`;
      if (
        seenNeighborPair.has(undirectedKey) ||
        (!hasDirectedProtoLink(sourceAsset.id, target.id, "CDP") &&
          hasDirectedProtoLink(target.id, sourceAsset.id, "CDP"))
      ) {
        continue;
      }
      seenNeighborPair.add(undirectedKey);

      const noteParts: string[] = [];
      if (c.remotePlatform) noteParts.push(c.remotePlatform);
      if (c.nativeVlan) noteParts.push(`Native VLAN ${c.nativeVlan}`);
      if (c.duplex && localIf?.duplex && localIf.duplex !== "unknown" && c.duplex !== localIf.duplex) {
        noteParts.push(`L1 duplex mismatch (${localIf.duplex} vs ${c.duplex})`);
      }

      this.networkRepo.upsertTopologyLink({
        source_asset_id: sourceAsset.id,
        source_interface_id: localIf?.id ?? null,
        source_port_name: localIf?.name || `if-${c.localIfIndex}`,
        target_asset_id: target.id,
        target_interface_id: targetIf?.id ?? null,
        target_port_name: c.remotePort || "port",
        protocol: "CDP",
        link_type: target.role === "switch" || target.role === "router" ? "Trunk" : "L2",
        confidence: 92,
        notes: noteParts.join(" · "),
      });
      linksCreated++;
    }

    // 3. FDB Bridge Table -> Endpoint L2 attachment (excluding uplink/multi-MAC/LAG ports)
    const fdbEntries = this.networkRepo.listFdbEntries(sourceAsset.id).filter((e) => !e.stale);
    const macsPerPort = new Map<string, number>();
    for (const f of fdbEntries) {
      macsPerPort.set(f.port_name, (macsPerPort.get(f.port_name) || 0) + 1);
    }

    for (const iface of interfaces) {
      if ((macsPerPort.get(iface.name) || 0) > 3 || iface.lag_group) {
        uplinkIfIds.push(iface.id);
      }
    }
    this.networkRepo.markUplinkInterfaces(uplinkIfIds);

    const uplinkSet = new Set(uplinkIfIds);
    for (const f of fdbEntries) {
      const endpoint = byMac.get(f.mac_address.toUpperCase());
      if (!endpoint || endpoint.id === sourceAsset.id) continue;
      if (f.interface_id && uplinkSet.has(f.interface_id)) continue;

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
   * Builds L3 Topology:
   * 1. CIDR-accurate Subnet -> Gateway links (falling back to /24 when no interface prefix exists)
   * 2. IP Route next-hop links ("Route") between routers/gateways
   * 3. Dynamic Routing & Redundancy neighbor links ("OSPF" | "BGP" | "VRRP")
   */
  correlateL3Gateways(): { linksCreated: number } {
    const assets = this.assetsRepo.listAll();
    const assetById = new Map(assets.map((a) => [a.id, a]));
    const interfaces = this.networkRepo.listInterfaces();
    const arpEntries = this.networkRepo.listArpEntries().filter((a) => !a.stale);
    const routes = this.networkRepo.listIpRoutes().filter((r) => !r.stale);
    const peers = this.networkRepo.listRoutingPeers().filter((p) => !p.stale);
    const subnets = this.networkRepo.listL3Subnets();
    let linksCreated = 0;

    // Build IP -> Asset map using primary IP + every interface IP
    const assetByIp = new Map<string, Asset>();
    for (const a of assets) {
      assetByIp.set(a.ip, a);
    }
    for (const iface of interfaces) {
      if (iface.ip_address && isValidIPv4(iface.ip_address) && !assetByIp.has(iface.ip_address)) {
        const owner = assetById.get(iface.asset_id);
        if (owner) assetByIp.set(iface.ip_address, owner);
      }
    }

    const existingLinks = this.networkRepo.listTopologyLinks();
    const hasLinkBetween = (aId: string, bId: string) =>
      existingLinks.some(
        (l) =>
          (l.source_asset_id === aId && l.target_asset_id === bId) ||
          (l.target_asset_id === aId && l.source_asset_id === bId)
      );

    // 1. Dynamic routing & VRRP peers (highest L3 fidelity)
    for (const peer of peers) {
      const target = assetByIp.get(peer.neighbor_ip);
      if (!target || target.id === peer.asset_id) continue;
      const proto: TopologyProtocol =
        peer.protocol === "OSPF"
          ? "OSPF"
          : peer.protocol === "BGP"
          ? "BGP"
          : "VRRP";
      const noteParts = [`State: ${peer.state}`];
      if (peer.remote_as) noteParts.push(`AS ${peer.remote_as}`);
      if (peer.area_id) noteParts.push(`Area ${peer.area_id}`);
      if (peer.vrid) noteParts.push(`VRID ${peer.vrid}`);

      this.networkRepo.upsertTopologyLink({
        source_asset_id: peer.asset_id,
        source_port_name: peer.interface_name || proto,
        target_asset_id: target.id,
        target_port_name: peer.neighbor_ip,
        protocol: proto,
        link_type: "L3",
        confidence: 94,
        notes: noteParts.join(" · "),
      });
      linksCreated++;
    }

    // 2. IP Route next-hop links
    const routePairSeen = new Set<string>();
    for (const route of routes) {
      if (!route.next_hop || route.next_hop === "0.0.0.0") continue;
      const nextHopAsset = assetByIp.get(route.next_hop);
      if (!nextHopAsset || nextHopAsset.id === route.asset_id) continue;
      const pairKey = `${route.asset_id}->${nextHopAsset.id}:${route.cidr}`;
      if (routePairSeen.has(pairKey)) continue;
      routePairSeen.add(pairKey);

      this.networkRepo.upsertTopologyLink({
        source_asset_id: route.asset_id,
        source_port_name: route.interface_name || "L3-Route",
        target_asset_id: nextHopAsset.id,
        target_port_name: `${route.cidr}`,
        protocol: "Route",
        link_type: "L3",
        confidence: 88,
        notes: `via ${route.next_hop} (${route.protocol}, metric ${route.metric})`,
      });
      linksCreated++;
    }

    // 3. CIDR-based L3 Subnet Gateways
    for (const sub of subnets) {
      if (!sub.gateway_asset_id) continue;
      const gw = assetById.get(sub.gateway_asset_id);
      if (!gw) continue;

      const members = assets.filter((a) => isValidIPv4(a.ip) && cidrContainsIp(sub.cidr, a.ip));
      if (members.length < 2) continue;

      for (const host of members) {
        if (host.id === gw.id) continue;
        if (hasLinkBetween(gw.id, host.id)) continue;

        const hasArpProof = arpEntries.some(
          (e) => e.router_asset_id === gw.id && e.ip_address === host.ip
        );
        this.networkRepo.upsertTopologyLink({
          source_asset_id: gw.id,
          source_port_name: `GW ${sub.cidr}`,
          target_asset_id: host.id,
          target_port_name: host.ip,
          protocol: "Gateway",
          link_type: "L3",
          confidence: hasArpProof ? 82 : 65,
          notes: `Subnet ${sub.cidr}`,
        });
        linksCreated++;
      }
    }

    return { linksCreated };
  }
}
