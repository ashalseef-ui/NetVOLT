export type ProvenanceSource = "scan" | "user" | "import";

export type DeviceRole =
  | "router"
  | "switch"
  | "firewall"
  | "server"
  | "workstation"
  | "printer"
  | "ap"
  | "storage"
  | "plc"
  | "scada"
  | "bmc"
  | "ups"
  | "camera"
  | "iot"
  | "unknown";

export type LifecycleState = "active" | "stale" | "decommissioned" | "planned";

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

export interface IndustrialProtocolRecord {
  protocol:
    | "modbus"
    | "ethernetip"
    | "bacnet"
    | "s7comm"
    | "opcua"
    | "dnp3"
    | "mqtt"
    | "ipmi"
    | "redfish"
    | "ups-mib"
    | "rtsp";
  port: number;
  transport: "tcp" | "udp" | "https" | "snmp";
  vendor?: string;
  productName?: string;
  productCode?: string;
  revision?: string;
  serialNumber?: string;
  deviceType?: string;
  deviceId?: string;
  firmwareVersion?: string;
  details?: Record<string, string | number | boolean | null>;
}

export interface SnmpInfo {
  sysName?: string;
  sysDescr?: string;
  sysLocation?: string;
  sysUpTime?: string;
  sysContact?: string;
  sysObjectId?: string;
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
  kernel_version: string;
  architecture: string;
  firmware_version: string;
  domain_workgroup: string;
  uptime: string;
  manufacturer: string;
  model: string;
  serial_number: string;
  asset_tag: string;
  lifecycle_state: LifecycleState;
  state: "up" | "down";
  latency_ms?: number | null;
  open_ports: OpenPort[];
  industrial_info: IndustrialProtocolRecord[];
  snmp?: SnmpInfo | null;
  ssh_host_key?: string | null;
  source: string;
  provenance: Record<string, ProvenanceSource>;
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
  admin_status: "up" | "down" | "testing" | "unknown";
  oper_status: "up" | "down" | "testing" | "dormant" | "unknown";
  vlan_id: number | null;
  duplex: string;
  ip_address: string;
  is_uplink: boolean;
  last_seen: string;
}

export interface FdbEntry {
  id: string;
  switch_asset_id: string;
  interface_id: string | null;
  if_index: number | null;
  port_name: string;
  mac_address: string;
  vlan_id: number | null;
  missed_scans: number;
  stale: boolean;
  first_seen: string;
  last_seen: string;
}

export interface ArpEntry {
  id: string;
  router_asset_id: string;
  ip_address: string;
  mac_address: string;
  interface_name: string;
  missed_scans: number;
  stale: boolean;
  last_seen: string;
}

export type TopologyProtocol = "LLDP" | "CDP" | "FDB" | "Gateway" | "Manual";
export type TopologyLinkType = "L2" | "L3" | "Trunk" | "Uplink";

export interface TopologyLink {
  id: string;
  source_asset_id: string;
  source_interface_id: string | null;
  source_port_name: string;
  target_asset_id: string;
  target_interface_id: string | null;
  target_port_name: string;
  protocol: TopologyProtocol;
  link_type: TopologyLinkType;
  confidence: number;
  missed_scans: number;
  stale: boolean;
  notes: string;
  last_seen: string;
}

export type HardwareComponentType =
  | "cpu"
  | "memory"
  | "disk"
  | "bios"
  | "gpu"
  | "nic"
  | "chassis"
  | "psu"
  | "controller"
  | "sensor"
  | "peripheral";

export interface HardwareComponent {
  id: string;
  asset_id: string;
  component_type: HardwareComponentType;
  name: string;
  manufacturer: string;
  model: string;
  serial_number: string;
  capacity_bytes: number | null;
  details: Record<string, string | number | boolean | null>;
  last_seen: string;
}

export interface SoftwareItem {
  id: string;
  asset_id: string;
  name: string;
  version: string;
  publisher: string;
  install_date: string;
  source_type: "package" | "hotfix" | "service" | "registry";
  last_seen: string;
}

export interface LicensePool {
  id: string;
  software_pattern: string;
  vendor: string;
  purchased_seats: number;
  license_key_masked: string;
  notes: string;
  updated_at: string;
}

export interface AssetSnapshot {
  id: string;
  asset_id: string;
  scan_id: string | null;
  hardware_hash: string;
  software_hash: string;
  ports_hash: string;
  snapshot_json: string;
  created_at: string;
}

export type ChangeEventType =
  | "software_installed"
  | "software_removed"
  | "software_updated"
  | "hardware_changed"
  | "port_opened"
  | "port_closed"
  | "state_changed"
  | "link_changed";

export interface ChangeEvent {
  id: string;
  asset_id: string;
  asset_ip: string;
  asset_hostname: string;
  event_type: ChangeEventType;
  severity: "info" | "warning" | "critical";
  summary: string;
  details_json: string;
  created_at: string;
}

export interface EndpointConnection {
  id: string;
  asset_id: string;
  protocol: "tcp" | "udp";
  state: string;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number | null;
  pid: number | null;
  process_name: string;
  process_path: string;
  last_seen: string;
}

export type EndpointArtifactKind =
  | "runtime"
  | "portable_binary"
  | "scheduled_task"
  | "systemd_timer"
  | "startup_script";

export interface EndpointArtifact {
  id: string;
  asset_id: string;
  artifact_kind: EndpointArtifactKind;
  name: string;
  version: string;
  path: string;
  publisher: string;
  trigger_schedule: string;
  is_unmanaged: boolean;
  details: Record<string, string | number | boolean | null>;
  last_seen: string;
}

export interface GoldenBaselinePin {
  cohort_key: string;
  golden_asset_id: string;
  notes: string;
  updated_at: string;
}

export interface DriftAttributeDelta {
  field: string;
  expected: string;
  actual: string;
  severity: "warning" | "critical" | "info";
}

export interface GoldenCohortHostResult {
  asset_id: string;
  ip: string;
  hostname: string;
  role: DeviceRole;
  matched_checks: number;
  total_checks: number;
  status: "aligned" | "drifted" | "golden_reference";
  deltas: DriftAttributeDelta[];
  missing_baseline_software: Array<{ name: string; expected_version: string }>;
  version_mismatches: Array<{ name: string; expected: string; actual: string }>;
  extra_ports: number[];
}

export interface GoldenTwinCohort {
  cohort_key: string;
  label: string;
  grouping_basis: "hardware_model" | "role_os";
  member_count: number;
  pinned_golden_asset_id: string | null;
  reference_source: "pinned" | "consensus";
  golden_baseline: {
    os_version: string;
    kernel_version: string;
    architecture: string;
    firmware_version: string;
    domain_workgroup: string;
    common_ports: number[];
    baseline_software: Array<{ name: string; version: string; coverage_count: number }>;
  };
  aligned_count: number;
  drifted_count: number;
  members: GoldenCohortHostResult[];
}

export interface PatchSimulationRuleInput {
  target_scope: "all" | "linux" | "windows" | "role" | "custom";
  target_role?: DeviceRole;
  target_asset_ids?: string[];
  patch_name: string;
  min_ram_gb?: number | null;
  min_free_disk_gb?: number | null;
  required_arch?: string;
  required_os_contains?: string;
  min_kernel_prefix?: string;
  required_software?: Array<{ name: string; min_version?: string }>;
  blocking_software?: string[];
  flag_unmanaged_ghosts?: boolean;
}

export interface PatchSimulationHostResult {
  asset_id: string;
  ip: string;
  hostname: string;
  role: DeviceRole;
  os_version: string;
  architecture: string;
  verdict: "ready" | "warning" | "blocked";
  passed_checks: string[];
  blockers: string[];
  warnings: string[];
  inbound_dependents: Array<{
    source_asset_id: string;
    source_ip: string;
    source_hostname: string;
    process_name: string;
    target_port: number | null;
  }>;
  topology_downstream_count: number;
}

export type CmdbLocationType = "region" | "site" | "building" | "floor" | "room";

export interface CmdbLocation {
  id: string;
  parent_id: string | null;
  name: string;
  location_type: CmdbLocationType;
  address: string;
  notes: string;
  created_at: string;
}

export interface CmdbRack {
  id: string;
  location_id: string;
  name: string;
  total_u: number;
  power_capacity_w: number;
  notes: string;
  created_at: string;
}

export type CmdbConnectionType = "fiber" | "copper" | "uplink" | "vlan_circuit" | "wan_circuit" | "power";

export interface CmdbConnection {
  id: string;
  name: string;
  connection_type: CmdbConnectionType;
  source_asset_id: string;
  source_port: string;
  target_asset_id: string;
  target_port: string;
  vlan_id: number | null;
  bandwidth_mbps: number | null;
  notes: string;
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

export type ScanMethod =
  | "icmp"
  | "ports"
  | "arp"
  | "udp_discovery"
  | "snmp"
  | "ssh"
  | "winrm"
  | "nmap";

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

export type CredentialKind = "snmp_v1v2" | "snmp_v3" | "ssh" | "winrm";

export interface CredentialProfileSecret {
  community?: string;
  username?: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  authProtocol?: "none" | "md5" | "sha" | "sha256";
  authKey?: string;
  privProtocol?: "none" | "des" | "aes";
  privKey?: string;
  domain?: string;
  useHttps?: boolean;
}

export interface CredentialProfileSummary {
  id: string;
  name: string;
  kind: CredentialKind;
  preview: string;
  protection_mode: "master_key" | "device_cipher" | "obfuscated";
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
  created_at: string;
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

export interface AppSettings {
  stale_after_scans: number;
  purge_after_days: number;
  snapshot_retention: number;
  max_cidr_hosts: number;
  scan_concurrency: number;
  ai_model: string;
  bind_host: string;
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
