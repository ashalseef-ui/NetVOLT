import { isValidIPv4 } from "../../../../core/net/ipRange.js";
import { AssetInterface, DeviceRole } from "../../../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";

export function valueToMac(val: string | number | Buffer): string | null {
  if (Buffer.isBuffer(val) && val.length === 6) {
    const mac = Array.from(val)
      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
      .join(":");
    return mac === "00:00:00:00:00:00" ? null : mac;
  }
  const str = String(val).trim();
  if (/^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(str)) {
    const norm = normalizeMacAddress(str);
    return norm === "00:00:00:00:00:00" ? null : norm;
  }
  return null;
}

export function formatBridgeId(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val) && val.length === 8) {
    const prio = val.readUInt16BE(0);
    const mac = Array.from(val.subarray(2, 8))
      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
      .join(":");
    return `${prio}/${mac}`;
  }
  return sanitizeNetworkText(String(val || ""), 64);
}

export function formatIpv4Value(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val) && val.length === 4) {
    return `${val[0]}.${val[1]}.${val[2]}.${val[3]}`;
  }
  const s = String(val || "").trim();
  return isValidIPv4(s) ? s : sanitizeNetworkText(s, 64);
}

export function decodePortListBitmap(val: string | number | Buffer): number[] {
  let buf: Buffer;
  if (Buffer.isBuffer(val)) {
    buf = val;
  } else {
    const hex = String(val || "").replace(/[^0-9a-fA-F]/g, "");
    if (!hex || hex.length % 2 !== 0) return [];
    buf = Buffer.from(hex, "hex");
  }
  const ports: number[] = [];
  for (let byteIdx = 0; byteIdx < buf.length; byteIdx++) {
    const byte = buf[byteIdx];
    if (byte === 0) continue;
    for (let bit = 0; bit < 8; bit++) {
      if ((byte & (0x80 >> bit)) !== 0) {
        ports.push(byteIdx * 8 + bit + 1);
      }
    }
  }
  return ports;
}

export function formatTicks(val: unknown): string {
  const num = Number(val);
  if (!Number.isFinite(num)) return String(val || "");
  const sec = Math.floor(num / 100);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${d}d ${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function strVal(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val)) return sanitizeNetworkText(val.toString("utf8"), 256);
  return sanitizeNetworkText(String(val), 256);
}

export function decodeIfType(code: number): string {
  switch (code) {
    case 6:
      return "ethernetCsmacd";
    case 24:
      return "softwareLoopback";
    case 53:
      return "propVirtual";
    case 117:
      return "gigabitEthernet";
    case 131:
      return "tunnel";
    case 135:
      return "l2vlan";
    case 136:
      return "l3ipvlan";
    case 161:
      return "ieee8023adLag";
    default:
      return Number.isInteger(code) && code > 0 ? `iana(${code})` : "";
  }
}

export function decodeRouteProto(code: number): string {
  switch (code) {
    case 2:
      return "connected";
    case 3:
      return "static";
    case 8:
      return "rip";
    case 13:
      return "ospf";
    case 14:
      return "bgp";
    default:
      return "other";
  }
}

export function decodeStpPortState(code: number): string {
  switch (code) {
    case 1:
      return "disabled";
    case 2:
      return "blocking";
    case 3:
      return "listening";
    case 4:
      return "learning";
    case 5:
      return "forwarding";
    case 6:
      return "broken";
    default:
      return "";
  }
}

export function decodeOspfState(code: number): string {
  const states: Record<number, string> = {
    1: "down",
    2: "attempt",
    3: "init",
    4: "twoWay",
    5: "exchangeStart",
    6: "exchange",
    7: "loading",
    8: "full",
  };
  return states[code] || `state(${code})`;
}

export function decodeBgpState(code: number): string {
  const states: Record<number, string> = {
    1: "idle",
    2: "connect",
    3: "active",
    4: "opensent",
    5: "openconfirm",
    6: "established",
  };
  return states[code] || `state(${code})`;
}

export function decodeLldpCapabilities(val: string | number | Buffer): string {
  let byte0 = 0;
  if (Buffer.isBuffer(val) && val.length > 0) byte0 = val[0];
  else if (typeof val === "number") byte0 = val & 0xff;
  else return sanitizeNetworkText(String(val || ""), 64);

  const caps: string[] = [];
  if (byte0 & 0x20) caps.push("Repeater");
  if (byte0 & 0x10) caps.push("Bridge");
  if (byte0 & 0x08) caps.push("WLAN");
  if (byte0 & 0x04) caps.push("Router");
  if (byte0 & 0x02) caps.push("Phone");
  if (byte0 & 0x01) caps.push("Station");
  return caps.join(",");
}

export function ensureInterfaceEntry(
  ifMap: Map<number, Partial<AssetInterface>>,
  idx: number
): Partial<AssetInterface> {
  if (!ifMap.has(idx)) {
    ifMap.set(idx, {
      if_index: idx,
      name: `if-${idx}`,
      description: "",
      mac: "",
      speed_mbps: null,
      admin_status: "unknown",
      oper_status: "unknown",
      vlan_id: null,
      duplex: "",
      ip_address: "",
      is_uplink: false,
      if_type: "",
      mtu: null,
      media_type: "",
      in_errors: 0,
      out_errors: 0,
      in_discards: 0,
      out_discards: 0,
      in_octets: 0,
      out_octets: 0,
      poe_status: "",
      poe_power_mw: null,
      optical_rx_dbm: null,
      optical_tx_dbm: null,
      optical_temp_c: null,
      last_change: "",
      stp_state: "",
      stp_role: "",
      lag_group: "",
      tagged_vlans: [],
      subnet_mask: "",
      cidr: "",
    });
  }
  return ifMap.get(idx)!;
}

export function inferSnmpRole(
  descLow: string,
  upsMfg: string | undefined,
  upsModel: string | undefined,
  fdbCount: number,
  arpCount: number,
  routingPeerCount: number,
  routeCount: number
): DeviceRole {
  if (
    upsMfg ||
    upsModel ||
    descLow.includes("smart-ups") ||
    descLow.includes("apc ") ||
    descLow.includes("eaton") ||
    descLow.includes("ups ")
  ) {
    return "ups";
  }
  if (
    descLow.includes("fortigate") ||
    descLow.includes("pfsense") ||
    descLow.includes("opnsense") ||
    descLow.includes("firewall") ||
    descLow.includes("palo alto")
  ) {
    return "firewall";
  }
  if (
    descLow.includes("router") ||
    descLow.includes("mikrotik") ||
    descLow.includes("edgeos") ||
    descLow.includes("routeros") ||
    routingPeerCount > 0 ||
    (arpCount > 4 && fdbCount <= 2) ||
    routeCount > 8
  ) {
    return "router";
  }
  if (
    descLow.includes("scalance") ||
    descLow.includes("stratix") ||
    descLow.includes("hirschmann") ||
    descLow.includes("switch") ||
    descLow.includes("catalyst") ||
    descLow.includes("procurve") ||
    fdbCount > 2
  ) {
    return "switch";
  }
  if (
    descLow.includes("simatic") ||
    descLow.includes("s7-") ||
    descLow.includes("controllogix") ||
    descLow.includes("compactlogix") ||
    descLow.includes("modicon") ||
    descLow.includes("moxa") ||
    descLow.includes("plc")
  ) {
    return "plc";
  }
  if (
    descLow.includes("idrac") ||
    descLow.includes("ilo") ||
    descLow.includes("imm") ||
    descLow.includes("ipmi") ||
    descLow.includes("bmc")
  ) {
    return "bmc";
  }
  if (
    descLow.includes("axis") ||
    descLow.includes("hikvision") ||
    descLow.includes("dahua") ||
    descLow.includes("camera")
  ) {
    return "camera";
  }
  if (descLow.includes("unifi") || descLow.includes("aruba") || descLow.includes("access point")) {
    return "ap";
  }
  if (
    descLow.includes("printer") ||
    descLow.includes("laserjet") ||
    descLow.includes("ricoh") ||
    descLow.includes("brother")
  ) {
    return "printer";
  }
  if (descLow.includes("synology") || descLow.includes("qnap") || descLow.includes("truenas")) {
    return "storage";
  }
  if (descLow.includes("linux") || descLow.includes("windows server") || descLow.includes("vmware esxi")) {
    return "server";
  }
  if (descLow.includes("windows")) {
    return "workstation";
  }
  return "unknown";
}
