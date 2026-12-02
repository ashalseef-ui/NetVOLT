import { AssetsRepo } from "../../db/repositories/assetsRepo.js";
import { AuditRepo } from "../../db/repositories/auditRepo.js";
import { NetworkRepo } from "../../db/repositories/networkRepo.js";
import { Asset, EndpointConnection } from "../../types/domain.js";
import { PORT_SERVICE_HINTS } from "./shared.js";

export function buildAppDependencyMap(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo
) {
  const assets = assetsRepo.listAll();
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const ipToAsset = new Map<string, Asset>();
  for (const a of assets) {
    ipToAsset.set(a.ip, a);
  }
  for (const iface of networkRepo.listInterfaces()) {
    if (iface.ip_address && !ipToAsset.has(iface.ip_address)) {
      const parent = assetById.get(iface.asset_id);
      if (parent) ipToAsset.set(iface.ip_address, parent);
    }
  }

  const connections = auditRepo.listConnections();
  const edges: Array<{
    id: string;
    source_asset_id: string;
    source_ip: string;
    source_hostname: string;
    source_role: Asset["role"];
    process_name: string;
    process_path: string;
    pid: number | null;
    protocol: "tcp" | "udp";
    local_port: number;
    remote_ip: string;
    remote_port: number | null;
    target_asset_id: string | null;
    target_hostname: string | null;
    target_role: Asset["role"] | null;
    service_label: string;
    last_seen: string;
  }> = [];

  const inboundCounts = new Map<string, number>();
  const uniqueProcesses = new Set<string>();
  const listeners: EndpointConnection[] = [];

  for (const c of connections) {
    if (c.process_name) uniqueProcesses.add(c.process_name);
    if (c.state === "LISTEN") {
      listeners.push(c);
      continue;
    }
    if (!c.remote_ip || c.remote_ip === "127.0.0.1" || c.remote_ip === "::1") {
      continue;
    }

    const src = assetById.get(c.asset_id);
    if (!src) continue;
    const target = ipToAsset.get(c.remote_ip) || null;
    const portHint = c.remote_port ? PORT_SERVICE_HINTS[c.remote_port] : undefined;

    if (target && c.remote_port) {
      const key = `${target.id}:${c.remote_port}`;
      inboundCounts.set(key, (inboundCounts.get(key) || 0) + 1);
    }

    edges.push({
      id: c.id,
      source_asset_id: src.id,
      source_ip: src.ip,
      source_hostname: src.hostname,
      source_role: src.role,
      process_name: c.process_name || "unknown",
      process_path: c.process_path || "",
      pid: c.pid,
      protocol: c.protocol,
      local_port: c.local_port,
      remote_ip: c.remote_ip,
      remote_port: c.remote_port,
      target_asset_id: target?.id || null,
      target_hostname: target?.hostname || null,
      target_role: target?.role || null,
      service_label:
        portHint ||
        (target?.role === "plc" || target?.role === "scada"
          ? `${target.role.toUpperCase()} (${c.remote_port ?? "?"})`
          : c.remote_port
          ? `${c.protocol.toUpperCase()}/${c.remote_port}`
          : c.protocol.toUpperCase()),
      last_seen: c.last_seen,
    });
  }

  const listeningServices = listeners
    .map((l) => {
      const src = assetById.get(l.asset_id);
      if (!src) return null;
      return {
        asset_id: src.id,
        ip: src.ip,
        hostname: src.hostname,
        role: src.role,
        protocol: l.protocol,
        local_ip: l.local_ip || "0.0.0.0",
        local_port: l.local_port,
        process_name: l.process_name || "unknown",
        pid: l.pid,
        inbound_peer_count: inboundCounts.get(`${src.id}:${l.local_port}`) || 0,
      };
    })
    .filter((x): x is NonNullable<typeof x> => Boolean(x))
    .sort((a, b) => b.inbound_peer_count - a.inbound_peer_count || a.local_port - b.local_port);

  return {
    edges,
    listening_services: listeningServices,
    summary: {
      total_active_edges: edges.length,
      resolved_peer_edges: edges.filter((e) => Boolean(e.target_asset_id)).length,
      external_peer_edges: edges.filter((e) => !e.target_asset_id).length,
      unique_processes: uniqueProcesses.size,
      listening_ports_count: listeningServices.length,
    },
  };
}
