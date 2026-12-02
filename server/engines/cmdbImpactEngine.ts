import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { CmdbRepo } from "../db/repositories/cmdbRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { Asset } from "../types/domain.js";

export interface ImpactReport {
  root_type: "asset" | "rack" | "connection";
  root_id: string;
  root_label: string;
  directly_affected_assets: Asset[];
  downstream_assets: Array<{
    asset: Asset;
    hop_distance: number;
    path_labels: string[];
  }>;
  affected_connections: Array<{
    id: string;
    name: string;
    connection_type: string;
    vlan_id: number | null;
  }>;
  total_impacted_count: number;
}

/**
 * Kuwaiba-style CMDB Blast Radius / Impact Analysis Engine.
 * Combines explicit CMDB physical/logical circuits, Rack containment, and L2/L3 topology links.
 */
export class CmdbImpactEngine {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private cmdbRepo: CmdbRepo
  ) {}

  analyzeImpact(targetType: "asset" | "rack" | "connection", targetId: string): ImpactReport {
    const assets = this.assetsRepo.listAll();
    const assetById = new Map(assets.map((a) => [a.id, a]));
    const links = this.networkRepo.listTopologyLinks().filter((l) => !l.stale);
    const connections = this.cmdbRepo.listConnections();
    const racks = this.cmdbRepo.listRacks();

    const seedIds: string[] = [];
    let rootLabel = targetId;

    if (targetType === "asset") {
      const a = assetById.get(targetId);
      if (!a) throw new Error("Asset not found for impact analysis");
      seedIds.push(a.id);
      rootLabel = `${a.hostname || a.ip} (${a.ip})`;
    } else if (targetType === "rack") {
      const r = racks.find((rk) => rk.id === targetId);
      if (!r) throw new Error("Rack not found for impact analysis");
      rootLabel = `Rack ${r.name}`;
      for (const a of assets) {
        if (a.rack_id === r.id) seedIds.push(a.id);
      }
    } else if (targetType === "connection") {
      const c = connections.find((cn) => cn.id === targetId);
      if (!c) throw new Error("CMDB connection not found");
      rootLabel = `Circuit ${c.name}`;
      seedIds.push(c.target_asset_id);
    }

    const seedSet = new Set(seedIds);
    const directlyAffected = seedIds
      .map((id) => assetById.get(id))
      .filter((a): a is Asset => Boolean(a));

    // Directed dependency propagation:
    // Switches/routers/firewalls/power sources impact downstream targets along topology_links and cmdb_connections.
    const adj = new Map<string, Array<{ nextId: string; label: string }>>();
    const addEdge = (from: string, to: string, label: string) => {
      if (!adj.has(from)) adj.set(from, []);
      adj.get(from)!.push({ nextId: to, label });
    };

    for (const l of links) {
      addEdge(l.source_asset_id, l.target_asset_id, `${l.protocol} ${l.source_port_name}`);
      // If a core node fails, only propagate from switch/router/firewall roles symmetrically if target is endpoint/access
      const targetAsset = assetById.get(l.target_asset_id);
      const sourceAsset = assetById.get(l.source_asset_id);
      if (
        sourceAsset &&
        targetAsset &&
        (targetAsset.role === "router" || targetAsset.role === "switch" || targetAsset.role === "firewall") &&
        !(sourceAsset.role === "router" || sourceAsset.role === "firewall")
      ) {
        addEdge(l.target_asset_id, l.source_asset_id, `${l.protocol} ${l.target_port_name}`);
      }
    }

    for (const c of connections) {
      addEdge(c.source_asset_id, c.target_asset_id, `${c.name} (${c.connection_type})`);
    }

    const visited = new Set<string>(seedIds);
    const queue: Array<{ id: string; dist: number; path: string[] }> = seedIds.map((id) => ({
      id,
      dist: 0,
      path: [assetById.get(id)?.hostname || id],
    }));

    const downstream: ImpactReport["downstream_assets"] = [];

    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const edge of adj.get(cur.id) || []) {
        if (visited.has(edge.nextId)) continue;
        visited.add(edge.nextId);
        const nextAsset = assetById.get(edge.nextId);
        if (!nextAsset) continue;
        const nextPath = [...cur.path, edge.label, nextAsset.hostname || nextAsset.ip];
        downstream.push({
          asset: nextAsset,
          hop_distance: cur.dist + 1,
          path_labels: nextPath,
        });
        queue.push({ id: edge.nextId, dist: cur.dist + 1, path: nextPath });
      }
    }

    const impactedIdSet = new Set([...seedSet, ...downstream.map((d) => d.asset.id)]);
    const affectedConnections = connections
      .filter(
        (c) => impactedIdSet.has(c.source_asset_id) || impactedIdSet.has(c.target_asset_id)
      )
      .map((c) => ({
        id: c.id,
        name: c.name,
        connection_type: c.connection_type,
        vlan_id: c.vlan_id,
      }));

    return {
      root_type: targetType,
      root_id: targetId,
      root_label: rootLabel,
      directly_affected_assets: directlyAffected,
      downstream_assets: downstream,
      affected_connections: affectedConnections,
      total_impacted_count: impactedIdSet.size,
    };
  }
}
