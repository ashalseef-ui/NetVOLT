export * from "../../shared/types";
import type {
  CredentialProfileSummary,
  DeviceRole,
  EndpointArtifact,
  PatchSimulationHostResult,
} from "../../shared/types";

export type WorkspaceTab =
  | "overview"
  | "topology"
  | "tracer"
  | "assets"
  | "endpoints"
  | "software"
  | "cmdb"
  | "discovery"
  | "credentials"
  | "reports";

export type CredentialSummary = CredentialProfileSummary;

export interface SwitchHeatmap {
  switch_asset_id: string;
  switch_name: string;
  switch_ip: string;
  ports: Array<{
    interface_id: string;
    if_index: number;
    name: string;
    oper_status: string;
    admin_status: string;
    speed_mbps: number | null;
    vlan_id: number | null;
    is_uplink: boolean;
    mac_count: number;
    connected_hosts: Array<{ mac: string; ip: string | null; hostname: string | null }>;
  }>;
}

export interface ImpactReport {
  root_type: "asset" | "rack" | "connection";
  root_id: string;
  root_label: string;
  directly_affected_assets: import("../../shared/types").Asset[];
  downstream_assets: Array<{
    asset: import("../../shared/types").Asset;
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

export interface AppDependencyEdge {
  id: string;
  source_asset_id: string;
  source_ip: string;
  source_hostname: string;
  source_role: DeviceRole;
  process_name: string;
  process_path: string;
  pid: number | null;
  protocol: "tcp" | "udp";
  local_port: number;
  remote_ip: string;
  remote_port: number | null;
  target_asset_id: string | null;
  target_hostname: string | null;
  target_role: DeviceRole | null;
  service_label: string;
  last_seen: string;
}

export interface AppDependencyMapResponse {
  edges: AppDependencyEdge[];
  listening_services: Array<{
    asset_id: string;
    ip: string;
    hostname: string;
    role: DeviceRole;
    protocol: "tcp" | "udp";
    local_ip: string;
    local_port: number;
    process_name: string;
    pid: number | null;
    inbound_peer_count: number;
  }>;
  summary: {
    total_active_edges: number;
    resolved_peer_edges: number;
    external_peer_edges: number;
    unique_processes: number;
    listening_ports_count: number;
  };
}

export interface GhostArtifactsResponse {
  summary: {
    total_artifacts: number;
    unmanaged_count: number;
    hosts_with_ghosts: number;
    by_kind: Record<string, number>;
  };
  artifacts: Array<
    EndpointArtifact & {
      asset_ip: string;
      asset_hostname: string;
      asset_role: DeviceRole;
      os_family: string;
    }
  >;
}

export interface PatchSimulationResult {
  patch_name: string;
  target_scope: string;
  summary: {
    evaluated_count: number;
    ready_count: number;
    warning_count: number;
    blocked_count: number;
  };
  hosts: PatchSimulationHostResult[];
}
