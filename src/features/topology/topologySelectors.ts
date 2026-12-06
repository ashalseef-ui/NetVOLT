import { Asset, AssetInterface, TopologyLink, TopologyProtocol } from "../../shared/types/netvolt";
import { EndpointClusterBadge } from "./TopologyCanvas";

export const ALL_TOPOLOGY_PROTOCOLS: TopologyProtocol[] = [
  "LLDP",
  "CDP",
  "FDB",
  "Gateway",
  "Route",
  "OSPF",
  "BGP",
  "VRRP",
  "Manual",
];

export type TopologyPerspective =
  | "logical"
  | "physical"
  | "l2"
  | "l3"
  | "dependency"
  | "unmanaged";

export type TopologyViewMode = "map" | "table" | "l1" | "l2_vlans" | "l3_routes";

const SWITCH_CORE_ROLES = new Set(["switch", "router", "firewall"]);
const ENDPOINT_CLUSTER_ROLES = new Set([
  "workstation",
  "mobile",
  "printer",
  "camera",
  "iot",
  "unknown",
]);

export function indexInterfacesById(interfaces: AssetInterface[]): Map<string, AssetInterface> {
  const map = new Map<string, AssetInterface>();
  for (const iface of interfaces) {
    map.set(iface.id, iface);
  }
  return map;
}

export function indexLinksByAssetId(links: TopologyLink[]): Map<string, TopologyLink[]> {
  const map = new Map<string, TopologyLink[]>();
  for (const link of links) {
    let srcList = map.get(link.source_asset_id);
    if (!srcList) {
      srcList = [];
      map.set(link.source_asset_id, srcList);
    }
    srcList.push(link);

    if (link.target_asset_id !== link.source_asset_id) {
      let tgtList = map.get(link.target_asset_id);
      if (!tgtList) {
        tgtList = [];
        map.set(link.target_asset_id, tgtList);
      }
      tgtList.push(link);
    }
  }
  return map;
}

export function indexAssetIdsByVlan(interfaces: AssetInterface[]): Map<number, Set<string>> {
  const map = new Map<number, Set<string>>();
  for (const iface of interfaces) {
    if (iface.vlan_id === null || iface.vlan_id === undefined) continue;
    let set = map.get(iface.vlan_id);
    if (!set) {
      set = new Set<string>();
      map.set(iface.vlan_id, set);
    }
    set.add(iface.asset_id);
  }
  return map;
}

export function filterTopologyAssets(params: {
  assets: Asset[];
  perspective: TopologyPerspective;
  roleFilter: string;
  vlanFilter: string;
  lifecycleFilter: string;
  healthFilter: "all" | "up" | "down";
  sourceFilter: string;
  assetIdsByVlan: Map<number, Set<string>>;
  linksByAssetId: Map<string, TopologyLink[]>;
  interfaceById: Map<string, AssetInterface>;
}): Asset[] {
  const {
    assets,
    perspective,
    roleFilter,
    vlanFilter,
    lifecycleFilter,
    healthFilter,
    sourceFilter,
    assetIdsByVlan,
    linksByAssetId,
    interfaceById,
  } = params;

  const vlanNum = vlanFilter !== "all" ? Number(vlanFilter) : null;
  const matchingVlanAssets = vlanNum !== null ? assetIdsByVlan.get(vlanNum) : undefined;

  return assets.filter((a) => {
    if (perspective === "unmanaged" && (a.snmp || a.role !== "unknown")) return false;
    if (roleFilter !== "all" && a.role !== roleFilter) return false;
    if (vlanNum !== null) {
      const assetLinks = linksByAssetId.get(a.id) || [];
      const touchesVlanLink = assetLinks.some((l) => {
        const srcIf = l.source_interface_id ? interfaceById.get(l.source_interface_id) : undefined;
        const tgtIf = l.target_interface_id ? interfaceById.get(l.target_interface_id) : undefined;
        return srcIf?.vlan_id === vlanNum || tgtIf?.vlan_id === vlanNum;
      });
      if (!matchingVlanAssets?.has(a.id) && !touchesVlanLink) return false;
    }
    if (lifecycleFilter !== "all" && a.lifecycle_state !== lifecycleFilter) return false;
    if (healthFilter !== "all" && a.state !== healthFilter) return false;
    if (sourceFilter !== "all" && a.source !== sourceFilter) return false;
    return true;
  });
}

export function buildEndpointClusters(params: {
  collapseEndpoints: boolean;
  filteredAssets: Asset[];
  linksByAssetId: Map<string, TopologyLink[]>;
  expandedClusterSwitchIds: Set<string>;
}): { canvasAssets: Asset[]; endpointClusters: EndpointClusterBadge[] } {
  const { collapseEndpoints, filteredAssets, linksByAssetId, expandedClusterSwitchIds } = params;
  if (!collapseEndpoints) {
    return { canvasAssets: filteredAssets, endpointClusters: [] };
  }

  const assetByIdLocal = new Map(filteredAssets.map((a) => [a.id, a]));
  const collapsedIds = new Set<string>();
  const clusterMap = new Map<string, { count: number; downCount: number }>();

  for (const a of filteredAssets) {
    if (!ENDPOINT_CLUSTER_ROLES.has(a.role)) continue;
    const assetLinks = linksByAssetId.get(a.id) || [];
    const connectedSwitches: string[] = [];
    for (const l of assetLinks) {
      const peerId = l.source_asset_id === a.id ? l.target_asset_id : l.source_asset_id;
      const peer = assetByIdLocal.get(peerId);
      if (peer && peer.role === "switch") {
        connectedSwitches.push(peerId);
      }
    }
    if (connectedSwitches.length === 1) {
      const swId = connectedSwitches[0];
      if (!expandedClusterSwitchIds.has(swId)) {
        collapsedIds.add(a.id);
        const entry = clusterMap.get(swId) || { count: 0, downCount: 0 };
        entry.count += 1;
        if (a.state === "down") entry.downCount += 1;
        clusterMap.set(swId, entry);
      }
    }
  }

  const clusters: EndpointClusterBadge[] = Array.from(clusterMap.entries()).map(
    ([switchId, stats]) => ({
      switchId,
      count: stats.count,
      downCount: stats.downCount,
    })
  );

  return {
    canvasAssets: filteredAssets.filter((a) => !collapsedIds.has(a.id)),
    endpointClusters: clusters,
  };
}

export function filterTopologyLinks(params: {
  links: TopologyLink[];
  visibleAssetIds: Set<string>;
  perspective: TopologyPerspective;
  enabledProtos: Set<TopologyProtocol>;
}): TopologyLink[] {
  const { links, visibleAssetIds, perspective, enabledProtos } = params;
  return links.filter((l) => {
    if (!visibleAssetIds.has(l.source_asset_id) || !visibleAssetIds.has(l.target_asset_id)) {
      return false;
    }
    if (
      perspective === "physical" &&
      l.link_type !== "L1" &&
      l.link_type !== "L2" &&
      l.link_type !== "Trunk" &&
      l.link_type !== "Uplink"
    ) {
      return false;
    }
    if (
      perspective === "l2" &&
      l.link_type !== "L2" &&
      l.link_type !== "Trunk" &&
      l.link_type !== "Uplink"
    ) {
      return false;
    }
    if (perspective === "l3" && l.link_type !== "L3") return false;
    if (!enabledProtos.has(l.protocol)) return false;
    return true;
  });
}

export function computeSwitchInsight(params: {
  selectedAssetIds: Set<string>;
  filteredLinks: TopologyLink[];
  assetById: Map<string, Asset>;
  impactMode: boolean;
}) {
  const { selectedAssetIds, filteredLinks, assetById, impactMode } = params;
  if (selectedAssetIds.size === 0) {
    return {
      uplinkLinkIds: new Set<string>(),
      downstreamAssetIds: new Set<string>(),
      impactedAssetIds: undefined as Set<string> | undefined,
      uplinkPeers: [] as Array<{ asset: Asset; link: TopologyLink }>,
      downstreamDevices: [] as Array<{ asset: Asset; port: string }>,
    };
  }

  const uplinkLinkIds = new Set<string>();
  const downstreamAssetIds = new Set<string>();
  const uplinkPeers: Array<{ asset: Asset; link: TopologyLink }> = [];
  const downstreamDevices: Array<{ asset: Asset; port: string }> = [];

  for (const rootId of selectedAssetIds) {
    for (const l of filteredLinks) {
      const isSrc = l.source_asset_id === rootId;
      const isTgt = l.target_asset_id === rootId;
      if (!isSrc && !isTgt) continue;
      const otherId = isSrc ? l.target_asset_id : l.source_asset_id;
      const other = assetById.get(otherId);
      if (!other) continue;

      const isUplink =
        l.link_type === "Trunk" ||
        l.link_type === "Uplink" ||
        SWITCH_CORE_ROLES.has(other.role);
      if (isUplink) {
        uplinkLinkIds.add(l.id);
        uplinkPeers.push({ asset: other, link: l });
      } else {
        downstreamAssetIds.add(other.id);
        downstreamDevices.push({
          asset: other,
          port: isSrc ? l.source_port_name : l.target_port_name,
        });
      }
    }
  }

  let impactedAssetIds: Set<string> | undefined;
  if (impactMode || selectedAssetIds.size >= 2) {
    impactedAssetIds = new Set<string>(selectedAssetIds);
    const adj = new Map<string, string[]>();
    for (const l of filteredLinks) {
      if (!adj.has(l.source_asset_id)) adj.set(l.source_asset_id, []);
      if (!adj.has(l.target_asset_id)) adj.set(l.target_asset_id, []);
      adj.get(l.source_asset_id)!.push(l.target_asset_id);
      adj.get(l.target_asset_id)!.push(l.source_asset_id);
    }
    for (const rootId of selectedAssetIds) {
      for (const n of adj.get(rootId) || []) {
        impactedAssetIds.add(n);
      }
    }
  }

  return {
    uplinkLinkIds,
    downstreamAssetIds,
    impactedAssetIds,
    uplinkPeers,
    downstreamDevices,
  };
}
