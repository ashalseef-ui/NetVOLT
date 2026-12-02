export interface OpenPort {
  port: number;
  protocol: "tcp" | "udp";
  name: string;
  product?: string;
  banner?: string;
}

export interface SnmpInfo {
  sysName?: string;
  sysDescr?: string;
  sysLocation?: string;
  sysUpTime?: string;
}

export interface Device {
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  state: "up" | "down";
  latency_ms?: number;
  open_ports: OpenPort[];
  snmp?: SnmpInfo;
  source: string;
  last_seen: string;
  tags: string[];
  notes: string;
}

export interface Subnet {
  id: string;
  name: string;
  cidr: string;
  description: string;
  created_at: string;
}

export type ScanMethod = "icmp" | "ports" | "snmp" | "scapy" | "nmap";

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
