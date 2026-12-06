import net from "node:net";
import { isValidIPv4, parsePortList } from "../net/ipRange.js";
import { CredentialKind, DeviceRole, LifecycleState, ScanMethod } from "../types/domain.js";

export class RequestValidationError extends Error {
  public readonly statusCode = 400;
  constructor(message: string) {
    super(message);
    this.name = "RequestValidationError";
  }
}

export const SETTINGS_BOUNDS = {
  stale_after_scans: { min: 1, max: 100, fallback: 3 },
  purge_after_days: { min: 1, max: 3650, fallback: 30 },
  snapshot_retention: { min: 1, max: 500, fallback: 10 },
  max_cidr_hosts: { min: 1, max: 65536, fallback: 65536 },
  scan_concurrency: { min: 1, max: 256, fallback: 256 },
} as const;

export const ALLOWED_SCAN_METHODS = new Set<ScanMethod>([
  "icmp",
  "ports",
  "arp",
  "udp_discovery",
  "snmp",
  "ssh",
  "winrm",
  "nmap",
]);

export const ALLOWED_DEVICE_ROLES = new Set<DeviceRole>([
  "router",
  "switch",
  "firewall",
  "server",
  "workstation",
  "mobile",
  "printer",
  "ap",
  "storage",
  "plc",
  "scada",
  "bmc",
  "ups",
  "camera",
  "iot",
  "unknown",
]);

export const ALLOWED_LIFECYCLE_STATES = new Set<LifecycleState>([
  "active",
  "stale",
  "decommissioned",
  "planned",
]);

export const ALLOWED_CREDENTIAL_KINDS = new Set<CredentialKind>([
  "snmp_v1v2",
  "snmp_v3",
  "ssh",
  "winrm",
]);

export const ALLOWED_LINK_TYPES = new Set(["L2", "L3", "Trunk", "Uplink", "Dependency"]);

export function isIPv6Like(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const unwrapped = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  const hostPart = unwrapped.includes("/") ? unwrapped.split("/")[0] : unwrapped;
  return net.isIPv6(hostPart) || hostPart.includes(":");
}

export function assertIPv4NotIPv6(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (isIPv6Like(trimmed)) {
    throw new RequestValidationError(`${fieldName}: IPv6 addresses are not currently supported; provide IPv4.`);
  }
  return trimmed;
}

export function parseBoundedString(
  raw: unknown,
  field: string,
  minLen: number,
  maxLen: number,
  pattern?: RegExp
): string {
  if (typeof raw !== "string") {
    throw new RequestValidationError(`${field} must be a string.`);
  }
  const trimmed = raw.trim();
  if (trimmed.length < minLen || trimmed.length > maxLen) {
    throw new RequestValidationError(
      `${field} must be between ${minLen} and ${maxLen} characters.`
    );
  }
  if (pattern && !pattern.test(trimmed)) {
    throw new RequestValidationError(`${field} contains invalid characters.`);
  }
  return trimmed;
}

export function parseOptionalString(raw: unknown, field: string, maxLen: number): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string") {
    throw new RequestValidationError(`${field} must be a string.`);
  }
  const trimmed = raw.trim();
  if (trimmed.length > maxLen) {
    throw new RequestValidationError(`${field} exceeds maximum length of ${maxLen} characters.`);
  }
  return trimmed;
}

export function parseBoundedInt(raw: unknown, field: string, min: number, max: number): number {
  const num = typeof raw === "number" ? raw : typeof raw === "string" && raw.trim() !== "" ? Number(raw) : NaN;
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new RequestValidationError(`${field} must be an integer between ${min} and ${max}.`);
  }
  return num;
}

export function parseBoundedFloat(raw: unknown, field: string, min: number, max: number): number {
  const num = typeof raw === "number" ? raw : typeof raw === "string" && raw.trim() !== "" ? Number(raw) : NaN;
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new RequestValidationError(`${field} must be a finite number between ${min} and ${max}.`);
  }
  return num;
}

export function validateSettingsUpdate(body: unknown): Record<string, string> {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Settings payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const allowedKeys = new Set([
    "stale_after_scans",
    "purge_after_days",
    "snapshot_retention",
    "max_cidr_hosts",
    "scan_concurrency",
    "ai_model",
  ]);
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw new RequestValidationError(`Unknown settings field: ${key}`);
    }
  }

  const updates: Record<string, string> = {};
  for (const key of Object.keys(SETTINGS_BOUNDS) as Array<keyof typeof SETTINGS_BOUNDS>) {
    if (obj[key] !== undefined && obj[key] !== null) {
      const b = SETTINGS_BOUNDS[key];
      updates[key] = String(parseBoundedInt(obj[key], key, b.min, b.max));
    }
  }
  if (obj.ai_model !== undefined && obj.ai_model !== null) {
    updates.ai_model = parseBoundedString(obj.ai_model, "ai_model", 1, 120, /^[a-zA-Z0-9._:/-]+$/);
  }
  return updates;
}

export function validateCredentialPayload(body: unknown): {
  id?: string;
  name: string;
  kind: CredentialKind;
  secret: Record<string, unknown>;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Credential payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const name = parseBoundedString(obj.name, "name", 1, 120);
  if (typeof obj.kind !== "string" || !ALLOWED_CREDENTIAL_KINDS.has(obj.kind as CredentialKind)) {
    throw new RequestValidationError("Invalid credential kind.");
  }
  const kind = obj.kind as CredentialKind;
  if (!obj.secret || typeof obj.secret !== "object" || Array.isArray(obj.secret)) {
    throw new RequestValidationError("secret object is required.");
  }

  let cleanId: string | undefined;
  if (obj.id !== undefined && obj.id !== null && String(obj.id).trim() !== "") {
    cleanId = parseBoundedString(String(obj.id), "id", 3, 64, /^[a-zA-Z0-9_-]+$/);
  }

  const rawSecret = obj.secret as Record<string, unknown>;
  const cleanSecret: Record<string, unknown> = {};

  if (kind === "snmp_v1v2") {
    const allowed = new Set(["community", "version"]);
    for (const k of Object.keys(rawSecret)) {
      if (!allowed.has(k)) throw new RequestValidationError(`Unknown secret field '${k}' for snmp_v1v2.`);
    }
    cleanSecret.community = parseBoundedString(rawSecret.community, "secret.community", 1, 128);
    if (rawSecret.version !== undefined) {
      if (rawSecret.version !== "v1" && rawSecret.version !== "v2c") {
        throw new RequestValidationError("secret.version must be 'v1' or 'v2c'.");
      }
      cleanSecret.version = rawSecret.version;
    }
  } else if (kind === "snmp_v3") {
    const allowed = new Set(["username", "authProtocol", "authKey", "privProtocol", "privKey", "securityLevel"]);
    for (const k of Object.keys(rawSecret)) {
      if (!allowed.has(k)) throw new RequestValidationError(`Unknown secret field '${k}' for snmp_v3.`);
    }
    cleanSecret.username = parseBoundedString(rawSecret.username, "secret.username", 1, 128);
    if (rawSecret.authProtocol !== undefined) {
      const v = String(rawSecret.authProtocol);
      if (!["md5", "sha", "sha256", "sha512", "none", ""].includes(v)) {
        throw new RequestValidationError("Invalid SNMPv3 authProtocol.");
      }
      cleanSecret.authProtocol = v;
    }
    if (rawSecret.authKey !== undefined) {
      cleanSecret.authKey = parseOptionalString(rawSecret.authKey, "secret.authKey", 256) ?? "";
    }
    if (rawSecret.privProtocol !== undefined) {
      const v = String(rawSecret.privProtocol);
      if (!["des", "aes", "aes256b", "aes256r", "none", ""].includes(v)) {
        throw new RequestValidationError("Invalid SNMPv3 privProtocol.");
      }
      cleanSecret.privProtocol = v;
    }
    if (rawSecret.privKey !== undefined) {
      cleanSecret.privKey = parseOptionalString(rawSecret.privKey, "secret.privKey", 256) ?? "";
    }
    if (rawSecret.securityLevel !== undefined) {
      const v = String(rawSecret.securityLevel);
      if (!["noAuthNoPriv", "authNoPriv", "authPriv"].includes(v)) {
        throw new RequestValidationError("Invalid SNMPv3 securityLevel.");
      }
      cleanSecret.securityLevel = v;
    }
  } else if (kind === "ssh") {
    const allowed = new Set(["username", "password", "privateKey", "passphrase", "port"]);
    for (const k of Object.keys(rawSecret)) {
      if (!allowed.has(k)) throw new RequestValidationError(`Unknown secret field '${k}' for ssh.`);
    }
    cleanSecret.username = parseBoundedString(rawSecret.username, "secret.username", 1, 128);
    const pw = parseOptionalString(rawSecret.password, "secret.password", 256);
    const pk = parseOptionalString(rawSecret.privateKey, "secret.privateKey", 16384);
    if (!pw && !pk) {
      throw new RequestValidationError("SSH credential requires either secret.password or secret.privateKey.");
    }
    if (pk && !pk.includes("-----BEGIN ")) {
      throw new RequestValidationError("secret.privateKey must be a PEM/OpenSSH private key block.");
    }
    if (pw !== undefined) cleanSecret.password = pw;
    if (pk !== undefined) cleanSecret.privateKey = pk;
    if (rawSecret.passphrase !== undefined) {
      cleanSecret.passphrase = parseOptionalString(rawSecret.passphrase, "secret.passphrase", 256);
    }
    if (rawSecret.port !== undefined && rawSecret.port !== null && rawSecret.port !== "") {
      cleanSecret.port = parseBoundedInt(rawSecret.port, "secret.port", 1, 65535);
    }
  } else if (kind === "winrm") {
    const allowed = new Set(["username", "password", "domain", "useHttps", "allowSelfSigned", "port"]);
    for (const k of Object.keys(rawSecret)) {
      if (!allowed.has(k)) throw new RequestValidationError(`Unknown secret field '${k}' for winrm.`);
    }
    cleanSecret.username = parseBoundedString(rawSecret.username, "secret.username", 1, 128);
    cleanSecret.password = parseBoundedString(rawSecret.password, "secret.password", 1, 256);
    if (rawSecret.domain !== undefined) {
      cleanSecret.domain = parseOptionalString(rawSecret.domain, "secret.domain", 128);
    }
    if (rawSecret.useHttps !== undefined) {
      if (typeof rawSecret.useHttps !== "boolean") {
        throw new RequestValidationError("secret.useHttps must be a boolean.");
      }
      cleanSecret.useHttps = rawSecret.useHttps;
    }
    if (rawSecret.allowSelfSigned !== undefined) {
      if (typeof rawSecret.allowSelfSigned !== "boolean") {
        throw new RequestValidationError("secret.allowSelfSigned must be a boolean.");
      }
      cleanSecret.allowSelfSigned = rawSecret.allowSelfSigned;
    }
    if (rawSecret.port !== undefined && rawSecret.port !== null && rawSecret.port !== "") {
      cleanSecret.port = parseBoundedInt(rawSecret.port, "secret.port", 1, 65535);
    }
  }

  return { id: cleanId, name, kind, secret: cleanSecret };
}

export function validateSubnetPayload(
  body: unknown,
  isUpdate = false
): { name?: string; cidr?: string; description?: string; vlan_id?: number | null } {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Subnet payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const out: { name?: string; cidr?: string; description?: string; vlan_id?: number | null } = {};
  if (!isUpdate || obj.name !== undefined) {
    out.name = parseBoundedString(obj.name, "name", 1, 128);
  }
  if (!isUpdate || obj.cidr !== undefined) {
    const cidr = parseBoundedString(obj.cidr, "cidr", 1, 64);
    assertIPv4NotIPv6(cidr, "cidr");
    out.cidr = cidr;
  }
  if (obj.description !== undefined) {
    out.description = parseOptionalString(obj.description, "description", 512) ?? "";
  }
  if (obj.vlan_id !== undefined) {
    if (obj.vlan_id === null || obj.vlan_id === "") {
      out.vlan_id = null;
    } else {
      out.vlan_id = parseBoundedInt(obj.vlan_id, "vlan_id", 1, 4094);
    }
  }
  return out;
}

export function validateSchedulePayload(body: unknown): {
  id?: string;
  name: string;
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  credential_profile_id: string | null;
  interval_minutes: number;
  enabled: boolean;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Schedule payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const name = parseBoundedString(obj.name, "name", 1, 128);
  if (!Array.isArray(obj.targets) || obj.targets.length === 0 || obj.targets.length > 64) {
    throw new RequestValidationError("targets must be a non-empty array of at most 64 items.");
  }
  const targets = obj.targets.map((t, i) => {
    const str = parseBoundedString(t, `targets[${i}]`, 1, 64);
    return assertIPv4NotIPv6(str, `targets[${i}]`);
  });

  let methods: ScanMethod[] = ["icmp", "ports", "snmp"];
  if (obj.methods !== undefined) {
    if (!Array.isArray(obj.methods) || obj.methods.length === 0) {
      throw new RequestValidationError("methods must be a non-empty array of valid scan methods.");
    }
    const filtered: ScanMethod[] = [];
    for (const m of obj.methods) {
      if (typeof m !== "string" || !ALLOWED_SCAN_METHODS.has(m as ScanMethod)) {
        throw new RequestValidationError(`Invalid scan method: ${String(m)}`);
      }
      if (!filtered.includes(m as ScanMethod)) filtered.push(m as ScanMethod);
    }
    methods = filtered;
  }

  const ports = parseOptionalString(obj.ports, "ports", 512) || "22,80,443,161,3389,5985,8080";
  parsePortList(ports);

  const interval_minutes =
    obj.interval_minutes !== undefined
      ? parseBoundedInt(obj.interval_minutes, "interval_minutes", 5, 43200)
      : 60;

  let credential_profile_id: string | null = null;
  if (obj.credential_profile_id !== undefined && obj.credential_profile_id !== null && obj.credential_profile_id !== "") {
    credential_profile_id = parseBoundedString(obj.credential_profile_id, "credential_profile_id", 1, 64);
  }

  return {
    id: obj.id ? parseBoundedString(String(obj.id), "id", 1, 64, /^[a-zA-Z0-9_-]+$/) : undefined,
    name,
    targets,
    methods,
    ports,
    credential_profile_id,
    interval_minutes,
    enabled: obj.enabled !== false,
  };
}

export function validateScanRequest(body: unknown): {
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  snmp_community: string;
  credential_profile_id: string | null;
  confirm_large_scan: boolean;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Scan payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  let targets: string[] = [];
  if (obj.targets !== undefined) {
    if (!Array.isArray(obj.targets) || obj.targets.length > 64) {
      throw new RequestValidationError("targets must be an array of at most 64 items.");
    }
    targets = obj.targets
      .map((t, i) => {
        if (typeof t !== "string") {
          throw new RequestValidationError(`targets[${i}] must be a string.`);
        }
        const clean = t.trim();
        if (!clean) return "";
        if (clean.length > 64) {
          throw new RequestValidationError(`targets[${i}] exceeds 64 characters.`);
        }
        return assertIPv4NotIPv6(clean, `targets[${i}]`);
      })
      .filter(Boolean);
  }

  let methods: ScanMethod[] = ["icmp", "ports", "arp"];
  if (obj.methods !== undefined) {
    if (!Array.isArray(obj.methods)) {
      throw new RequestValidationError("methods must be an array of scan methods.");
    }
    const deduped: ScanMethod[] = [];
    for (const m of obj.methods) {
      if (typeof m === "string" && ALLOWED_SCAN_METHODS.has(m as ScanMethod)) {
        if (!deduped.includes(m as ScanMethod)) deduped.push(m as ScanMethod);
      } else {
        throw new RequestValidationError(`Invalid scan method: ${String(m)}`);
      }
    }
    methods = deduped;
  }

  const portsRaw = parseOptionalString(obj.ports, "ports", 512);
  const ports = portsRaw && portsRaw.length > 0 ? portsRaw : "22,80,443,161,3389,5985,8080";
  if (methods.includes("ports") || methods.includes("nmap")) {
    parsePortList(ports);
  }

  const snmp_community =
    parseOptionalString(obj.snmp_community, "snmp_community", 128) || "public";
  let credential_profile_id: string | null = null;
  if (obj.credential_profile_id !== undefined && obj.credential_profile_id !== null && String(obj.credential_profile_id).trim() !== "") {
    credential_profile_id = parseBoundedString(String(obj.credential_profile_id), "credential_profile_id", 1, 64);
  }

  return {
    targets,
    methods,
    ports,
    snmp_community,
    credential_profile_id,
    confirm_large_scan: Boolean(obj.confirm_large_scan),
  };
}

export function validateDeviceAuditPayload(body: unknown): {
  credential_profile_id?: string;
  methods?: ScanMethod[];
  snmp_community: string;
  ports: string;
} {
  if (body !== undefined && body !== null && (typeof body !== "object" || Array.isArray(body))) {
    throw new RequestValidationError("Audit payload must be a JSON object.");
  }
  const obj = (body || {}) as Record<string, unknown>;
  const credential_profile_id = parseOptionalString(obj.credential_profile_id, "credential_profile_id", 64);
  let methods: ScanMethod[] | undefined;
  if (obj.methods !== undefined) {
    if (!Array.isArray(obj.methods) || obj.methods.length === 0) {
      throw new RequestValidationError("methods must be a non-empty array of valid scan methods.");
    }
    methods = obj.methods.map((m) => {
      if (typeof m !== "string" || !ALLOWED_SCAN_METHODS.has(m as ScanMethod)) {
        throw new RequestValidationError(`Invalid scan method: ${String(m)}`);
      }
      return m as ScanMethod;
    });
  }
  const portsRaw = parseOptionalString(obj.ports, "ports", 512);
  const ports =
    portsRaw && portsRaw.length > 0
      ? portsRaw
      : "21,22,80,102,135,139,161,443,445,502,554,623,1433,1883,3306,3389,4840,5432,5985,5986,8080,44818,47808";
  parsePortList(ports);
  const snmp_community =
    parseOptionalString(obj.snmp_community, "snmp_community", 128) || "public";
  return { credential_profile_id, methods, snmp_community, ports };
}

export function validateDevicesImportPayload(body: unknown): {
  devices: any[];
  scan?: Record<string, unknown>;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Devices import payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  if (!Array.isArray(obj.devices)) {
    throw new RequestValidationError("Expected devices array");
  }
  if (obj.devices.length > 4096) {
    throw new RequestValidationError("Cannot import more than 4096 devices in a single request.");
  }
  for (let i = 0; i < obj.devices.length; i++) {
    const item = obj.devices[i];
    if (item && typeof item === "object" && typeof (item as any).ip === "string") {
      assertIPv4NotIPv6((item as any).ip, `devices[${i}].ip`);
    }
  }
  return {
    devices: obj.devices,
    scan:
      obj.scan && typeof obj.scan === "object" && !Array.isArray(obj.scan)
        ? (obj.scan as Record<string, unknown>)
        : undefined,
  };
}

export function validateTopologyPositions(body: unknown): Array<{ id: string; x: number; y: number }> {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Topology positions payload must be a JSON object.");
  }
  const positions = (body as Record<string, unknown>).positions;
  if (!Array.isArray(positions)) {
    throw new RequestValidationError("Expected positions array");
  }
  if (positions.length > 5000) {
    throw new RequestValidationError("Too many position entries (max 5000).");
  }
  return positions.map((p, idx) => {
    if (!p || typeof p !== "object" || Array.isArray(p)) {
      throw new RequestValidationError(`positions[${idx}] must be an object.`);
    }
    const item = p as Record<string, unknown>;
    return {
      id: parseBoundedString(item.id, `positions[${idx}].id`, 1, 64),
      x: parseBoundedFloat(item.x, `positions[${idx}].x`, -100000, 100000),
      y: parseBoundedFloat(item.y, `positions[${idx}].y`, -100000, 100000),
    };
  });
}

export function validateManualLink(body: unknown): {
  source_asset_id: string;
  target_asset_id: string;
  source_port_name: string;
  target_port_name: string;
  link_type: string;
  notes: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Manual link payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const source_asset_id = parseBoundedString(obj.source_asset_id, "source_asset_id", 1, 64);
  const target_asset_id = parseBoundedString(obj.target_asset_id, "target_asset_id", 1, 64);
  if (source_asset_id === target_asset_id) {
    throw new RequestValidationError("Distinct source and target assets are required.");
  }
  const source_port_name = parseOptionalString(obj.source_port_name, "source_port_name", 64) || "port";
  const target_port_name = parseOptionalString(obj.target_port_name, "target_port_name", 64) || "port";
  const link_type =
    obj.link_type !== undefined ? parseBoundedString(obj.link_type, "link_type", 1, 32) : "L2";
  if (!ALLOWED_LINK_TYPES.has(link_type)) {
    throw new RequestValidationError("Invalid link_type.");
  }
  const notes = parseOptionalString(obj.notes, "notes", 1024) ?? "";
  return { source_asset_id, target_asset_id, source_port_name, target_port_name, link_type, notes };
}

export function validateL3PathPayload(body: unknown): {
  source_ip?: string;
  destination_ip: string;
  run_live_traceroute: boolean;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("L3 trace payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const destination_ip = assertIPv4NotIPv6(
    parseBoundedString(obj.destination_ip, "destination_ip", 1, 128),
    "destination_ip"
  );
  let source_ip: string | undefined;
  if (obj.source_ip !== undefined && obj.source_ip !== null && String(obj.source_ip).trim() !== "") {
    source_ip = assertIPv4NotIPv6(
      parseBoundedString(obj.source_ip, "source_ip", 1, 128),
      "source_ip"
    );
  }
  return {
    source_ip,
    destination_ip,
    run_live_traceroute: Boolean(obj.run_live_traceroute),
  };
}

export function validateDeviceUpdatePayload(body: unknown): {
  hostname?: string;
  role?: DeviceRole;
  asset_tag?: string;
  lifecycle_state?: LifecycleState;
  tags?: string[];
  notes?: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Device update payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  if (obj.role !== undefined && (typeof obj.role !== "string" || !ALLOWED_DEVICE_ROLES.has(obj.role as DeviceRole))) {
    throw new RequestValidationError("Invalid device role");
  }
  if (
    obj.lifecycle_state !== undefined &&
    (typeof obj.lifecycle_state !== "string" || !ALLOWED_LIFECYCLE_STATES.has(obj.lifecycle_state as LifecycleState))
  ) {
    throw new RequestValidationError("Invalid lifecycle state");
  }
  let tags: string[] | undefined;
  if (obj.tags !== undefined) {
    if (!Array.isArray(obj.tags) || obj.tags.length > 50) {
      throw new RequestValidationError("tags must be an array of at most 50 entries.");
    }
    tags = obj.tags.map((t, i) => parseBoundedString(t, `tags[${i}]`, 1, 64));
  }
  return {
    hostname: parseOptionalString(obj.hostname, "hostname", 255),
    role: obj.role as DeviceRole | undefined,
    asset_tag: parseOptionalString(obj.asset_tag, "asset_tag", 128),
    lifecycle_state: obj.lifecycle_state as LifecycleState | undefined,
    tags,
    notes: parseOptionalString(obj.notes, "notes", 4096),
  };
}

export function validateAiQueryPayload(body: unknown): {
  question: string;
  selectedAssetId?: string;
  activeTab?: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("AI query payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  return {
    question: parseBoundedString(obj.question, "question", 1, 2000),
    selectedAssetId: parseOptionalString(obj.selectedAssetId, "selectedAssetId", 64),
    activeTab: parseOptionalString(obj.activeTab, "activeTab", 64),
  };
}

const MAX_BACKUP_DECODED_BYTES = 25 * 1024 * 1024;
const MAX_BACKUP_BASE64_CHARS = 34_000_000;

export function validateBackupImportPayload(body: unknown): Buffer {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Backup import payload must be a JSON object.");
  }
  const raw = (body as Record<string, unknown>).dataBase64;
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new RequestValidationError("Missing base64 SQLite database payload");
  }
  if (raw.length > MAX_BACKUP_BASE64_CHARS) {
    throw new RequestValidationError("Backup payload exceeds maximum encoded size (25 MB limit).");
  }
  const buffer = Buffer.from(raw, "base64");
  if (buffer.length > MAX_BACKUP_DECODED_BYTES) {
    throw new RequestValidationError("Decoded database backup exceeds maximum size of 25 MB.");
  }
  if (buffer.subarray(0, 15).toString("ascii") !== "SQLite format 3") {
    throw new RequestValidationError("Invalid file header: expected a SQLite 3 database.");
  }
  return buffer;
}

export function validateMasterCleanupPayload(body: unknown): {
  scope: "telemetry" | "factory";
  confirm: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Cleanup payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const scope = obj.scope === undefined ? "telemetry" : obj.scope;
  if (scope !== "telemetry" && scope !== "factory") {
    throw new RequestValidationError("Invalid cleanup scope; expected 'telemetry' or 'factory'.");
  }
  const confirm = typeof obj.confirm === "string" ? obj.confirm : "";
  if (confirm !== "CLEANUP") {
    throw new RequestValidationError("Confirmation token 'CLEANUP' is required.");
  }
  return { scope, confirm };
}

export function validateAuthCredentialsPayload(body: unknown): { username: string; password: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Authentication payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  return {
    username: parseBoundedString(obj.username, "username", 1, 128),
    password: parseBoundedString(obj.password, "password", 1, 256),
  };
}

export function validateChangePasswordPayload(body: unknown): {
  currentPassword: string;
  newPassword: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Password change payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  return {
    currentPassword: parseBoundedString(obj.currentPassword, "currentPassword", 1, 256),
    newPassword: parseBoundedString(obj.newPassword, "newPassword", 6, 256),
  };
}

export function validateVaultUnlockPayload(body: unknown): {
  passphrase: string;
  previousPassphrase: string;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Vault unlock payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const passphrase = parseOptionalString(obj.passphrase, "passphrase", 256) ?? "";
  const previousPassphrase =
    parseOptionalString(obj.previousPassphrase, "previousPassphrase", 256) ?? "";
  if (passphrase.length > 0 && passphrase.length < 6) {
    throw new RequestValidationError("Master passphrase must be at least 6 characters.");
  }
  return { passphrase, previousPassphrase };
}

export function validateRequireAuthPayload(body: unknown): { enabled: boolean } {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("Payload must be a JSON object.");
  }
  const enabled = (body as Record<string, unknown>).enabled;
  if (typeof enabled !== "boolean") {
    throw new RequestValidationError("enabled must be a boolean.");
  }
  return { enabled };
}

export function validateCreateUserPayload(body: unknown): {
  username: string;
  password: string;
  role: "admin" | "viewer";
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new RequestValidationError("User payload must be a JSON object.");
  }
  const obj = body as Record<string, unknown>;
  const username = parseBoundedString(obj.username, "username", 3, 128, /^[a-zA-Z0-9._-]+$/);
  const password = parseBoundedString(obj.password, "password", 8, 256);
  const roleRaw = obj.role === undefined ? "viewer" : obj.role;
  if (roleRaw !== "admin" && roleRaw !== "viewer") {
    throw new RequestValidationError("role must be 'admin' or 'viewer'.");
  }
  return { username, password, role: roleRaw };
}


