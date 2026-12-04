import {
  Asset,
  DeviceRole,
  IndustrialProtocolRecord,
  LifecycleState,
  OpenPort,
  ProvenanceSource,
  SnmpInfo,
} from "../../core/types/domain.js";

export interface AssetRow {
  id: string;
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  role: string;
  os_family: string;
  os_version: string;
  kernel_version?: string;
  architecture?: string;
  firmware_version?: string;
  domain_workgroup?: string;
  uptime?: string;
  manufacturer: string;
  model: string;
  serial_number: string;
  asset_tag: string;
  lifecycle_state: string;
  state: string;
  latency_ms: number | null;
  open_ports_json: string;
  industrial_json?: string;
  snmp_json: string | null;
  ssh_host_key: string | null;
  source: string;
  provenance_json: string;
  tags_json: string;
  notes: string;
  pos_x: number | null;
  pos_y: number | null;
  missed_scans: number;
  first_seen: string;
  last_seen: string;
}

export interface ScanMergePatch {
  hostname?: string;
  mac?: string;
  vendor?: string;
  role?: DeviceRole;
  os_family?: string;
  os_version?: string;
  kernel_version?: string;
  architecture?: string;
  firmware_version?: string;
  domain_workgroup?: string;
  uptime?: string;
  manufacturer?: string;
  model?: string;
  serial_number?: string;
  state?: "up" | "down";
  latency_ms?: number | null;
  open_ports?: OpenPort[];
  industrial_info?: IndustrialProtocolRecord[];
  snmp?: SnmpInfo | null;
  ssh_host_key?: string | null;
  sourceMethod: string;
  provenanceType?: ProvenanceSource;
}

export function normalizeFieldNa(val: string | null | undefined): string {
  const s = (val || "").trim();
  if (!s || s === "Unknown" || s === "Unknown Vendor") return "N/A";
  return s;
}

export function safeJsonParse<T>(str: string, fallback: T): T {
  try {
    return JSON.parse(str) as T;
  } catch {
    return fallback;
  }
}

export function rowToAsset(row: AssetRow): Asset {
  return {
    id: row.id,
    ip: row.ip,
    hostname: row.hostname,
    mac: normalizeFieldNa(row.mac),
    vendor: normalizeFieldNa(row.vendor),
    role: (row.role || "unknown") as DeviceRole,
    os_family: row.os_family,
    os_version: row.os_version,
    kernel_version: row.kernel_version || "",
    architecture: row.architecture || "",
    firmware_version: row.firmware_version || "",
    domain_workgroup: row.domain_workgroup || "",
    uptime: row.uptime || "",
    manufacturer: row.manufacturer,
    model: row.model,
    serial_number: row.serial_number,
    asset_tag: row.asset_tag,
    lifecycle_state: (row.lifecycle_state || "active") as LifecycleState,
    state: row.state === "down" ? "down" : "up",
    latency_ms: row.latency_ms,
    open_ports: safeJsonParse<OpenPort[]>(row.open_ports_json, []),
    industrial_info: row.industrial_json
      ? safeJsonParse<IndustrialProtocolRecord[]>(row.industrial_json, [])
      : [],
    snmp: row.snmp_json ? safeJsonParse<SnmpInfo | null>(row.snmp_json, null) : null,
    ssh_host_key: row.ssh_host_key,
    source: row.source,
    provenance: safeJsonParse<Record<string, ProvenanceSource>>(row.provenance_json, {}),
    tags: safeJsonParse<string[]>(row.tags_json, []),
    notes: row.notes,
    pos_x: row.pos_x,
    pos_y: row.pos_y,
    missed_scans: row.missed_scans || 0,
    first_seen: row.first_seen,
    last_seen: row.last_seen,
  };
}
