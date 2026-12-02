export type WorkspaceTab =
  | "overview"
  | "topology"
  | "tracer"
  | "assets"
  | "software"
  | "cmdb"
  | "discovery"
  | "credentials"
  | "reports"
  | "automation";

export type DeviceRole =
  | "router"
  | "switch"
  | "firewall"
  | "server"
  | "workstation"
  | "printer"
  | "ap"
  | "storage"
  | "unknown";

export type ScanMethod =
  | "icmp"
  | "ports"
  | "arp"
  | "udp_discovery"
  | "snmp"
  | "ssh"
  | "winrm"
  | "nmap";

export interface OpenPort {
  port: number;
  protocol: "tcp" | "udp";
  name: string;
  product?: string;
  banner?: string;
  tlsSubject?: string;
  tlsIssuer?: string;
  tlsExpiresAt?: string;
}

export interface Asset {
  id: string;
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  role: DeviceRole;
  os_family: string;
  os_version: string;
  manufacturer: string;
  model: string;
  serial_number: string;
  asset_tag: string;
  lifecycle_state: "active" | "stale" | "decommissioned" | "planned";
  state: "up" | "down";
  latency_ms?: number | null;
  open_ports: OpenPort[];
  snmp?: {
    sysName?: string;
    sysDescr?: string;
    sysLocation?: string;
    sysUpTime?: string;
    sysContact?: string;
  } | null;
  ssh_host_key?: string | null;
  source: string;
  provenance: Record<string, string>;
  tags: string[];
  notes: string;
  rack_id?: string | null;
  rack_u_start?: number | null;
  rack_u_height?: number | null;
  location_id?: string | null;
  pos_x?: number | null;
  pos_y?: number | null;
  missed_scans: number;
  first_seen: string;
  last_seen: string;
}

export interface AssetInterface {
  id: string;
  asset_id: string;
  if_index: number;
  name: string;
  description: string;
  mac: string;
  speed_mbps: number | null;
  admin_status: string;
  oper_status: string;
  vlan_id: number | null;
  duplex: string;
  ip_address: string;
  is_uplink: boolean;
  last_seen: string;
}

export interface TopologyLink {
  id: string;
  source_asset_id: string;
  source_interface_id: string | null;
  source_port_name: string;
  target_asset_id: string;
  target_interface_id: string | null;
  target_port_name: string;
  protocol: "LLDP" | "CDP" | "FDB" | "Gateway" | "Manual";
  link_type: "L2" | "L3" | "Trunk" | "Uplink";
  confidence: number;
  missed_scans: number;
  stale: boolean;
  notes: string;
  last_seen: string;
}

export interface PortTraceResult {
  query: string;
  matched_mac: string | null;
  matched_ip: string | null;
  matched_hostname: string | null;
  vendor: string;
  vlan_id: number | null;
  switch_asset_id: string;
  switch_name: string;
  switch_ip: string;
  port_name: string;
  if_index: number | null;
  oper_status: string;
  speed_mbps: number | null;
  is_uplink: boolean;
  uplink_path: string[];
  stale: boolean;
  last_seen: string;
}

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

export interface HardwareComponent {
  id: string;
  asset_id: string;
  component_type: string;
  name: string;
  manufacturer: string;
  model: string;
  serial_number: string;
  capacity_bytes: number | null;
  details: Record<string, any>;
}

export interface SoftwareItem {
  id: string;
  asset_id: string;
  name: string;
  version: string;
  publisher: string;
  install_date: string;
  source_type: string;
}

export interface ChangeEvent {
  id: string;
  asset_id: string;
  asset_ip: string;
  asset_hostname: string;
  event_type: string;
  severity: "info" | "warning" | "critical";
  summary: string;
  created_at: string;
}

export interface Subnet {
  id: string;
  name: string;
  cidr: string;
  description: string;
  vlan_id: number | null;
  created_at: string;
}

export interface ScanLogEntry {
  timestamp: string;
  level: "info" | "warn" | "error";
  message: string;
}

export interface ScanTask {
  id: string;
  targets: string[];
  resolved_host_count: number;
  methods: ScanMethod[];
  ports: string;
  credential_profile_id: string | null;
  snmp_community: string;
  status: "running" | "completed" | "failed" | "cancelled";
  progress: number;
  stage: string;
  devices_found: number;
  hosts_scanned: number;
  logs: ScanLogEntry[];
  created_at: string;
  completed_at?: string;
}

export interface ScannerCapability {
  id: ScanMethod;
  name: string;
  available: boolean;
  requiresElevation?: boolean;
  details: string;
}

export interface LocalInterfaceInfo {
  name: string;
  address: string;
  netmask: string;
  cidr: string | null;
  mac: string;
  internal: boolean;
}

export interface CredentialSummary {
  id: string;
  name: string;
  kind: "snmp_v1v2" | "snmp_v3" | "ssh" | "winrm";
  preview: string;
  protection_mode: "master_key" | "obfuscated";
  created_at: string;
  updated_at: string;
}

export interface ScanSchedule {
  id: string;
  name: string;
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  credential_profile_id: string | null;
  interval_minutes: number;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string;
}

export interface CmdbLocation {
  id: string;
  parent_id: string | null;
  name: string;
  location_type: "region" | "site" | "building" | "floor" | "room";
  address: string;
  notes: string;
}

export interface CmdbRack {
  id: string;
  location_id: string;
  name: string;
  total_u: number;
  power_capacity_w: number;
  notes: string;
}

export interface CmdbConnection {
  id: string;
  name: string;
  connection_type: string;
  source_asset_id: string;
  source_port: string;
  target_asset_id: string;
  target_port: string;
  vlan_id: number | null;
  bandwidth_mbps: number | null;
  notes: string;
}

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
