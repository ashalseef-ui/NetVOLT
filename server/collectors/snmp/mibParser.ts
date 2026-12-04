import {
  AssetInterface,
  DeviceRole,
  IndustrialProtocolRecord,
} from "../../types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../security/inputSanitizer.js";
import { computeCidr, isValidIPv4, netmaskToPrefixLen } from "../../ipRange.js";
import {
  SnmpCdpNeighbor,
  SnmpLldpNeighbor,
  SnmpWalkResult,
  SnmpWalkVarbind,
} from "./types.js";

function valueToMac(val: string | number | Buffer): string | null {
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

function formatBridgeId(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val) && val.length === 8) {
    const prio = val.readUInt16BE(0);
    const mac = Array.from(val.subarray(2, 8))
      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
      .join(":");
    return `${prio}/${mac}`;
  }
  return sanitizeNetworkText(String(val || ""), 64);
}

function formatIpv4Value(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val) && val.length === 4) {
    return `${val[0]}.${val[1]}.${val[2]}.${val[3]}`;
  }
  const s = String(val || "").trim();
  return isValidIPv4(s) ? s : sanitizeNetworkText(s, 64);
}

function decodePortListBitmap(val: string | number | Buffer): number[] {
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

function formatTicks(val: unknown): string {
  const num = Number(val);
  if (!Number.isFinite(num)) return String(val || "");
  const sec = Math.floor(num / 100);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${d}d ${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function strVal(val: string | number | Buffer): string {
  if (Buffer.isBuffer(val)) return sanitizeNetworkText(val.toString("utf8"), 256);
  return sanitizeNetworkText(String(val), 256);
}

function decodeIfType(code: number): string {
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

function decodeRouteProto(code: number): string {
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

function decodeStpPortState(code: number): string {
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

function decodeOspfState(code: number): string {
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

function decodeBgpState(code: number): string {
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

function decodeLldpCapabilities(val: string | number | Buffer): string {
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

/**
 * Pure MIB interpreter accepting either live SNMP varbinds or recorded walk fixtures for unit testing.
 * Parses L1 physical telemetry, L2 switching/VLAN/STP/LAG/LLDP/CDP, and L3 prefixes/routes/OSPF/BGP/VRRP.
 */
export function parseSnmpWalkFixture(varbinds: SnmpWalkVarbind[]): SnmpWalkResult {
  const map = new Map<string, string | number | Buffer>();
  for (const vb of varbinds) {
    map.set(vb.oid, vb.value);
  }

  const sysDescr = map.has("1.3.6.1.2.1.1.1.0") ? strVal(map.get("1.3.6.1.2.1.1.1.0")!) : undefined;
  const sysObjectId = map.has("1.3.6.1.2.1.1.2.0") ? strVal(map.get("1.3.6.1.2.1.1.2.0")!) : undefined;
  const sysUpTime = map.has("1.3.6.1.2.1.1.3.0") ? formatTicks(map.get("1.3.6.1.2.1.1.3.0")) : undefined;
  const sysContact = map.has("1.3.6.1.2.1.1.4.0") ? strVal(map.get("1.3.6.1.2.1.1.4.0")!) : undefined;
  const sysName = map.has("1.3.6.1.2.1.1.5.0") ? strVal(map.get("1.3.6.1.2.1.1.5.0")!) : undefined;
  const sysLocation = map.has("1.3.6.1.2.1.1.6.0") ? strVal(map.get("1.3.6.1.2.1.1.6.0")!) : undefined;
  const bgpLocalAsRaw = map.has("1.3.6.1.2.1.15.2.0") ? Number(map.get("1.3.6.1.2.1.15.2.0")) : null;
  const bgpLocalAs = bgpLocalAsRaw && Number.isFinite(bgpLocalAsRaw) ? bgpLocalAsRaw : null;

  const ifMap = new Map<number, Partial<AssetInterface>>();
  const ensureIf = (idx: number) => {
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
  };

  const bridgePortToIfIndex = new Map<number, number>();
  const bridgePortPvid = new Map<number, number>();
  const stpPortStates = new Map<number, string>();
  const lagAggMap = new Map<number, number>();
  const poePortMap = new Map<number, { status?: string; classCode?: number; admin?: number }>();
  const vlanStaticMap = new Map<
    number,
    { name?: string; egressBps: number[]; untaggedBps: number[] }
  >();
  const ipAddrMap = new Map<string, { ifIndex?: number; mask?: string }>();
  const arpTable: SnmpWalkResult["arpTable"] = [];
  const fdbRaw: Array<{ bp: number; mac: string; vlan: number | null }> = [];
  const lldpMap = new Map<string, Partial<SnmpLldpNeighbor>>();
  const cdpMap = new Map<string, Partial<SnmpCdpNeighbor>>();
  const swRows = new Map<number, { name?: string; date?: string }>();
  const cpuLoads: number[] = [];
  const storageRows = new Map<number, { type?: string; descr?: string; unit?: number; size?: number; used?: number }>();
  const entityRows = new Map<
    number,
    {
      descr?: string;
      entClass?: number;
      name?: string;
      hwRev?: string;
      fwRev?: string;
      swRev?: string;
      serial?: string;
      mfg?: string;
      model?: string;
    }
  >();
  const sensorRows = new Map<
    number,
    { type?: number; scale?: number; precision?: number; value?: number; units?: string }
  >();

  // L3 routing tables & peers
  const cidrRoutes = new Map<
    string,
    { dest: string; mask: string; nextHop: string; ifIndex?: number; proto?: number; metric?: number }
  >();
  const legacyRoutes = new Map<
    string,
    { dest: string; mask?: string; nextHop?: string; ifIndex?: number; proto?: number; metric?: number }
  >();
  const ospfNbrMap = new Map<
    string,
    { neighborIp: string; rtrId?: string; state?: string; ifIndex?: number }
  >();
  const bgpPeerMap = new Map<
    string,
    { neighborIp: string; state?: string; remoteAs?: number }
  >();
  const vrrpMap = new Map<
    string,
    { ifIndex: number; vrid: number; state?: string; priority?: number; masterIp?: string }
  >();

  // STP bridge globals
  let stpBridgeMac = "";
  let stpPriority: number | null = null;
  let stpDesignatedRoot = "";
  let stpRootCost = 0;
  let stpRootPort: number | null = null;
  let stpProtoSpec = "";

  let serialNumber: string | undefined;
  let model: string | undefined;
  let manufacturer: string | undefined;
  let firmwareVersion: string | undefined;
  let upsMfg: string | undefined;
  let upsModel: string | undefined;
  let upsSwVer: string | undefined;
  let upsAgentVer: string | undefined;

  for (const vb of varbinds) {
    const oid = vb.oid;
    // IF-MIB ifTable
    if (oid.startsWith("1.3.6.1.2.1.2.2.1.2.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.2.".length));
      if (Number.isInteger(idx)) {
        const desc = strVal(vb.value);
        const rec = ensureIf(idx);
        rec.description = desc;
        if (rec.name === `if-${idx}`) rec.name = desc;
      }
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.3.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.3.".length));
      if (Number.isInteger(idx)) ensureIf(idx).if_type = decodeIfType(Number(vb.value));
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.4.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.4.".length));
      const mtu = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(mtu) && mtu > 0) ensureIf(idx).mtu = mtu;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.5.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.5.".length));
      if (Number.isInteger(idx)) {
        const bps = Number(vb.value);
        if (Number.isFinite(bps) && bps > 0 && !ensureIf(idx).speed_mbps) {
          ensureIf(idx).speed_mbps = Math.round(bps / 1_000_000);
        }
      }
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.6.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.6.".length));
      const mac = valueToMac(vb.value);
      if (Number.isInteger(idx) && mac) ensureIf(idx).mac = mac;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.7.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.7.".length));
      const code = Number(vb.value);
      if (Number.isInteger(idx)) {
        ensureIf(idx).admin_status = code === 1 ? "up" : code === 2 ? "down" : "testing";
      }
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.8.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.8.".length));
      const code = Number(vb.value);
      if (Number.isInteger(idx)) {
        ensureIf(idx).oper_status = code === 1 ? "up" : code === 2 ? "down" : code === 5 ? "dormant" : "unknown";
      }
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.9.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.9.".length));
      if (Number.isInteger(idx)) ensureIf(idx).last_change = formatTicks(vb.value);
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.10.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.10.".length));
      const oct = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(oct) && !ensureIf(idx).in_octets) ensureIf(idx).in_octets = oct;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.13.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.13.".length));
      const v = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).in_discards = v;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.14.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.14.".length));
      const v = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).in_errors = v;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.16.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.16.".length));
      const oct = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(oct) && !ensureIf(idx).out_octets) ensureIf(idx).out_octets = oct;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.19.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.19.".length));
      const v = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).out_discards = v;
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.20.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.20.".length));
      const v = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).out_errors = v;
    }
    // IF-MIB ifXTable
    else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.1.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.1.".length));
      if (Number.isInteger(idx)) ensureIf(idx).name = strVal(vb.value);
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.6.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.6.".length));
      const oct = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(oct)) ensureIf(idx).in_octets = oct;
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.10.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.10.".length));
      const oct = Number(vb.value);
      if (Number.isInteger(idx) && Number.isFinite(oct)) ensureIf(idx).out_octets = oct;
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.15.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.15.".length));
      if (Number.isInteger(idx)) {
        const mbps = Number(vb.value);
        if (Number.isFinite(mbps) && mbps > 0) ensureIf(idx).speed_mbps = mbps;
      }
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.18.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.18.".length));
      const alias = strVal(vb.value);
      if (Number.isInteger(idx) && alias && !ensureIf(idx).description) {
        ensureIf(idx).description = alias;
      }
    }
    // EtherLike-MIB duplex
    else if (oid.startsWith("1.3.6.1.2.1.10.7.2.1.19.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.10.7.2.1.19.".length));
      const code = Number(vb.value);
      if (Number.isInteger(idx)) {
        ensureIf(idx).duplex = code === 3 ? "full" : code === 2 ? "half" : "unknown";
      }
    }
    // IP-MIB ipAddrTable (.2 = ifIndex, .3 = netmask)
    else if (oid.startsWith("1.3.6.1.2.1.4.20.1.2.")) {
      const ip = oid.slice("1.3.6.1.2.1.4.20.1.2.".length);
      const idx = Number(vb.value);
      if (Number.isInteger(idx) && isValidIPv4(ip)) {
        const rec = ipAddrMap.get(ip) || {};
        rec.ifIndex = idx;
        ipAddrMap.set(ip, rec);
        ensureIf(idx).ip_address = ip;
      }
    } else if (oid.startsWith("1.3.6.1.2.1.4.20.1.3.")) {
      const ip = oid.slice("1.3.6.1.2.1.4.20.1.3.".length);
      const mask = formatIpv4Value(vb.value);
      if (isValidIPv4(ip) && isValidIPv4(mask)) {
        const rec = ipAddrMap.get(ip) || {};
        rec.mask = mask;
        ipAddrMap.set(ip, rec);
      }
    }
    // ARP
    else if (oid.startsWith("1.3.6.1.2.1.4.22.1.2.")) {
      const rest = oid.slice("1.3.6.1.2.1.4.22.1.2.".length).split(".");
      if (rest.length >= 5) {
        const idx = Number(rest[0]);
        const arpIp = rest.slice(1, 5).join(".");
        const mac = valueToMac(vb.value);
        if (mac) {
          arpTable.push({
            ip_address: arpIp,
            mac_address: mac,
            interface_name: ifMap.get(idx)?.name || `if-${idx}`,
          });
        }
      }
    }
    // IP-FORWARD-MIB ipCidrRouteTable: 1.3.6.1.2.1.4.24.4.1.<col>.<dest4>.<mask4>.<tos>.<nh4>
    else if (oid.startsWith("1.3.6.1.2.1.4.24.4.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.4.24.4.1.".length).split(".");
      if (parts.length >= 14) {
        const col = parts[0];
        const dest = parts.slice(1, 5).join(".");
        const mask = parts.slice(5, 9).join(".");
        const nextHop = parts.slice(10, 14).join(".");
        const key = `${dest}|${mask}|${nextHop}`;
        if (!cidrRoutes.has(key)) cidrRoutes.set(key, { dest, mask, nextHop });
        const entry = cidrRoutes.get(key)!;
        if (col === "5") entry.ifIndex = Number(vb.value);
        else if (col === "7") entry.proto = Number(vb.value);
        else if (col === "11") entry.metric = Number(vb.value);
      }
    }
    // RFC1213 ipRouteTable fallback: 1.3.6.1.2.1.4.21.1.<col>.<dest4>
    else if (oid.startsWith("1.3.6.1.2.1.4.21.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.4.21.1.".length).split(".");
      if (parts.length >= 5) {
        const col = parts[0];
        const dest = parts.slice(1, 5).join(".");
        if (!legacyRoutes.has(dest)) legacyRoutes.set(dest, { dest });
        const entry = legacyRoutes.get(dest)!;
        if (col === "2") entry.ifIndex = Number(vb.value);
        else if (col === "3") entry.metric = Number(vb.value);
        else if (col === "7") entry.nextHop = formatIpv4Value(vb.value);
        else if (col === "9") entry.proto = Number(vb.value);
        else if (col === "11") entry.mask = formatIpv4Value(vb.value);
      }
    }
    // OSPF-MIB ospfNbrTable: 1.3.6.1.2.1.14.10.1.<col>.<ip4>.<ifIndex>
    else if (oid.startsWith("1.3.6.1.2.1.14.10.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.14.10.1.".length).split(".");
      if (parts.length >= 6) {
        const col = parts[0];
        const neighborIp = parts.slice(1, 5).join(".");
        const addrLessIf = Number(parts[5]) || 0;
        const key = `${neighborIp}|${addrLessIf}`;
        if (!ospfNbrMap.has(key)) ospfNbrMap.set(key, { neighborIp, ifIndex: addrLessIf || undefined });
        const rec = ospfNbrMap.get(key)!;
        if (col === "3") rec.rtrId = formatIpv4Value(vb.value);
        else if (col === "6") rec.state = decodeOspfState(Number(vb.value));
      }
    }
    // BGP4-MIB bgpPeerTable: 1.3.6.1.2.1.15.3.1.<col>.<peerIp4>
    else if (oid.startsWith("1.3.6.1.2.1.15.3.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.15.3.1.".length).split(".");
      if (parts.length >= 5) {
        const col = parts[0];
        const neighborIp = parts.slice(1, 5).join(".");
        if (!bgpPeerMap.has(neighborIp)) bgpPeerMap.set(neighborIp, { neighborIp });
        const rec = bgpPeerMap.get(neighborIp)!;
        if (col === "2") rec.state = decodeBgpState(Number(vb.value));
        else if (col === "9") rec.remoteAs = Number(vb.value);
      }
    }
    // VRRP-MIB vrrpOperTable: 1.3.6.1.2.1.68.1.3.1.<col>.<ifIndex>.<vrid>
    else if (oid.startsWith("1.3.6.1.2.1.68.1.3.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.68.1.3.1.".length).split(".");
      if (parts.length >= 3) {
        const col = parts[0];
        const ifIndex = Number(parts[1]);
        const vrid = Number(parts[2]);
        const key = `${ifIndex}|${vrid}`;
        if (!vrrpMap.has(key)) vrrpMap.set(key, { ifIndex, vrid });
        const rec = vrrpMap.get(key)!;
        if (col === "3") {
          const st = Number(vb.value);
          rec.state = st === 3 ? "master" : st === 2 ? "backup" : "initialize";
        } else if (col === "4") {
          rec.masterIp = formatIpv4Value(vb.value);
        } else if (col === "5") {
          rec.priority = Number(vb.value);
        } else if (col === "7" && !rec.masterIp) {
          rec.masterIp = formatIpv4Value(vb.value);
        }
      }
    }
    // BRIDGE-MIB
    else if (oid === "1.3.6.1.2.1.17.1.1.0") {
      stpBridgeMac = valueToMac(vb.value) || "";
    } else if (oid.startsWith("1.3.6.1.2.1.17.1.4.1.2.")) {
      const bp = Number(oid.slice("1.3.6.1.2.1.17.1.4.1.2.".length));
      const ifIdx = Number(vb.value);
      if (Number.isInteger(bp) && Number.isInteger(ifIdx)) bridgePortToIfIndex.set(bp, ifIdx);
    } else if (oid === "1.3.6.1.2.1.17.2.1.0") {
      const spec = Number(vb.value);
      stpProtoSpec = spec === 3 ? "ieee8021d" : spec === 2 ? "decLb100" : "stp";
    } else if (oid === "1.3.6.1.2.1.17.2.2.0") {
      const pr = Number(vb.value);
      if (Number.isFinite(pr)) stpPriority = pr;
    } else if (oid === "1.3.6.1.2.1.17.2.5.0") {
      stpDesignatedRoot = formatBridgeId(vb.value);
    } else if (oid === "1.3.6.1.2.1.17.2.6.0") {
      const c = Number(vb.value);
      if (Number.isFinite(c)) stpRootCost = c;
    } else if (oid === "1.3.6.1.2.1.17.2.7.0") {
      const rp = Number(vb.value);
      if (Number.isFinite(rp)) stpRootPort = rp;
    } else if (oid.startsWith("1.3.6.1.2.1.17.2.15.1.3.")) {
      const bp = Number(oid.slice("1.3.6.1.2.1.17.2.15.1.3.".length));
      const state = decodeStpPortState(Number(vb.value));
      if (Number.isInteger(bp) && state) stpPortStates.set(bp, state);
    }
    // Q-BRIDGE VLANs & PVID
    else if (oid.startsWith("1.3.6.1.2.1.17.7.1.4.5.1.1.")) {
      const bp = Number(oid.slice("1.3.6.1.2.1.17.7.1.4.5.1.1.".length));
      const pvid = Number(vb.value);
      if (Number.isInteger(bp) && Number.isInteger(pvid)) bridgePortPvid.set(bp, pvid);
    } else if (oid.startsWith("1.3.6.1.2.1.17.7.1.4.3.1.")) {
      const rest = oid.slice("1.3.6.1.2.1.17.7.1.4.3.1.".length).split(".");
      if (rest.length === 2) {
        const col = rest[0];
        const vid = Number(rest[1]);
        if (Number.isInteger(vid) && vid > 0) {
          if (!vlanStaticMap.has(vid)) vlanStaticMap.set(vid, { egressBps: [], untaggedBps: [] });
          const v = vlanStaticMap.get(vid)!;
          if (col === "1") v.name = strVal(vb.value);
          else if (col === "2") v.egressBps = decodePortListBitmap(vb.value);
          else if (col === "4") v.untaggedBps = decodePortListBitmap(vb.value);
        }
      }
    } else if (oid.startsWith("1.3.6.1.2.1.17.4.3.1.2.")) {
      const octs = oid.slice("1.3.6.1.2.1.17.4.3.1.2.".length).split(".").map(Number);
      const bp = Number(vb.value);
      if (octs.length === 6 && Number.isInteger(bp) && bp > 0) {
        const mac = octs.map((o) => (o & 0xff).toString(16).padStart(2, "0").toUpperCase()).join(":");
        fdbRaw.push({ bp, mac, vlan: null });
      }
    } else if (oid.startsWith("1.3.6.1.2.1.17.7.1.2.2.1.2.")) {
      const parts = oid.slice("1.3.6.1.2.1.17.7.1.2.2.1.2.".length).split(".").map(Number);
      const bp = Number(vb.value);
      if (parts.length === 7 && Number.isInteger(bp) && bp > 0) {
        const vlan = parts[0];
        const mac = parts.slice(1).map((o) => (o & 0xff).toString(16).padStart(2, "0").toUpperCase()).join(":");
        fdbRaw.push({ bp, mac, vlan });
      }
    }
    // IEEE 802.3ad LAG attached aggregator ID
    else if (oid.startsWith("1.2.840.10006.300.43.1.2.1.1.12.")) {
      const ifIdx = Number(oid.slice("1.2.840.10006.300.43.1.2.1.1.12.".length));
      const aggId = Number(vb.value);
      if (Number.isInteger(ifIdx) && Number.isInteger(aggId) && aggId > 0) {
        lagAggMap.set(ifIdx, aggId);
      }
    }
    // POWER-ETHERNET-MIB pethPsePortTable: 1.3.6.1.2.1.105.1.1.1.<col>.<grp>.<port>
    else if (oid.startsWith("1.3.6.1.2.1.105.1.1.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.105.1.1.1.".length).split(".");
      if (parts.length >= 3) {
        const col = parts[0];
        const port = Number(parts[2]);
        if (Number.isInteger(port)) {
          if (!poePortMap.has(port)) poePortMap.set(port, {});
          const p = poePortMap.get(port)!;
          const code = Number(vb.value);
          if (col === "3") p.admin = code;
          else if (col === "6") {
            p.status =
              code === 3
                ? "delivering"
                : code === 2
                ? "searching"
                : code === 4 || code === 6
                ? "fault"
                : code === 1
                ? "disabled"
                : "unknown";
          } else if (col === "10") p.classCode = code;
        }
      }
    }
    // LLDP
    else if (oid.startsWith("1.0.8802.1.1.2.1.4.1.1.")) {
      const parts = oid.slice("1.0.8802.1.1.2.1.4.1.1.".length).split(".");
      if (parts.length >= 4) {
        const col = parts[0];
        const key = parts.slice(1).join(".");
        const localPortNum = Number(parts[2]) || 0;
        if (!lldpMap.has(key)) lldpMap.set(key, { localPortNum });
        const entry = lldpMap.get(key)!;
        if (col === "5") entry.remoteChassisId = valueToMac(vb.value) || strVal(vb.value);
        else if (col === "7") entry.remotePortId = strVal(vb.value);
        else if (col === "8") entry.remotePortDesc = strVal(vb.value);
        else if (col === "9") entry.remoteSysName = strVal(vb.value);
        else if (col === "10") entry.remoteSysDesc = strVal(vb.value);
        else if (col === "12") entry.remoteCapabilities = decodeLldpCapabilities(vb.value);
      }
    } else if (oid.startsWith("1.0.8802.1.1.2.1.4.2.1.3.")) {
      const parts = oid.slice("1.0.8802.1.1.2.1.4.2.1.3.".length).split(".");
      if (parts.length >= 9) {
        const key = parts.slice(0, 3).join(".");
        const mgmtIp = parts.slice(-4).join(".");
        if (lldpMap.has(key)) lldpMap.get(key)!.remoteMgmtIp = mgmtIp;
      }
    }
    // CDP
    else if (oid.startsWith("1.3.6.1.4.1.9.9.23.1.2.1.1.")) {
      const parts = oid.slice("1.3.6.1.4.1.9.9.23.1.2.1.1.".length).split(".");
      if (parts.length >= 3) {
        const col = parts[0];
        const key = parts.slice(1).join(".");
        const localIfIndex = Number(parts[1]) || 0;
        if (!cdpMap.has(key)) cdpMap.set(key, { localIfIndex });
        const entry = cdpMap.get(key)!;
        if (col === "6") entry.remoteDeviceId = strVal(vb.value);
        else if (col === "7") entry.remotePort = strVal(vb.value);
        else if (col === "8") entry.remotePlatform = strVal(vb.value);
        else if (col === "4" && Buffer.isBuffer(vb.value) && vb.value.length === 4) {
          entry.remoteIp = Array.from(vb.value).join(".");
        } else if (col === "11") {
          const nv = Number(vb.value);
          if (Number.isFinite(nv) && nv > 0) entry.nativeVlan = nv;
        } else if (col === "12") {
          const dup = Number(vb.value);
          entry.duplex = dup === 3 ? "full" : dup === 2 ? "half" : undefined;
        }
      }
    }
    // ENTITY-MIB
    else if (oid.startsWith("1.3.6.1.2.1.47.1.1.1.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.47.1.1.1.1.".length).split(".");
      if (parts.length === 2) {
        const col = parts[0];
        const idx = Number(parts[1]);
        if (Number.isInteger(idx)) {
          if (!entityRows.has(idx)) entityRows.set(idx, {});
          const ent = entityRows.get(idx)!;
          if (col === "2") ent.descr = strVal(vb.value);
          else if (col === "5") ent.entClass = Number(vb.value);
          else if (col === "7") ent.name = strVal(vb.value);
          else if (col === "8") ent.hwRev = strVal(vb.value);
          else if (col === "9") ent.fwRev = strVal(vb.value);
          else if (col === "10") ent.swRev = strVal(vb.value);
          else if (col === "11") ent.serial = strVal(vb.value);
          else if (col === "12") ent.mfg = strVal(vb.value);
          else if (col === "13") ent.model = strVal(vb.value);
        }
      }
    }
    // ENTITY-SENSOR-MIB entPhySensorTable: 1.3.6.1.2.1.99.1.1.1.<col>.<entIdx>
    else if (oid.startsWith("1.3.6.1.2.1.99.1.1.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.99.1.1.1.".length).split(".");
      if (parts.length === 2) {
        const col = parts[0];
        const idx = Number(parts[1]);
        if (Number.isInteger(idx)) {
          if (!sensorRows.has(idx)) sensorRows.set(idx, {});
          const sr = sensorRows.get(idx)!;
          if (col === "1") sr.type = Number(vb.value);
          else if (col === "2") sr.scale = Number(vb.value);
          else if (col === "3") sr.precision = Number(vb.value);
          else if (col === "4") sr.value = Number(vb.value);
          else if (col === "6") sr.units = strVal(vb.value);
        }
      }
    }
    // UPS-MIB & Host Resources
    else if (oid === "1.3.6.1.2.1.33.1.1.1.0") {
      upsMfg = strVal(vb.value);
    } else if (oid === "1.3.6.1.2.1.33.1.1.2.0") {
      upsModel = strVal(vb.value);
    } else if (oid === "1.3.6.1.2.1.33.1.1.3.0") {
      upsSwVer = strVal(vb.value);
    } else if (oid === "1.3.6.1.2.1.33.1.1.4.0") {
      upsAgentVer = strVal(vb.value);
    } else if (oid.startsWith("1.3.6.1.2.1.25.3.3.1.2.")) {
      const load = Number(vb.value);
      if (Number.isFinite(load)) cpuLoads.push(load);
    } else if (oid.startsWith("1.3.6.1.2.1.25.6.3.1.2.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.25.6.3.1.2.".length));
      const swName = strVal(vb.value);
      if (Number.isInteger(idx) && swName) {
        if (!swRows.has(idx)) swRows.set(idx, {});
        swRows.get(idx)!.name = swName;
      }
    } else if (oid.startsWith("1.3.6.1.2.1.25.6.3.1.5.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.25.6.3.1.5.".length));
      if (Number.isInteger(idx)) {
        if (!swRows.has(idx)) swRows.set(idx, {});
        swRows.get(idx)!.date =
          Buffer.isBuffer(vb.value) && vb.value.length >= 4
            ? `${vb.value.readUInt16BE(0)}-${String(vb.value[2]).padStart(2, "0")}-${String(vb.value[3]).padStart(2, "0")}`
            : strVal(vb.value);
      }
    } else if (oid.startsWith("1.3.6.1.2.1.25.2.3.1.")) {
      const parts = oid.slice("1.3.6.1.2.1.25.2.3.1.".length).split(".");
      if (parts.length === 2) {
        const col = parts[0];
        const idx = Number(parts[1]);
        if (!storageRows.has(idx)) storageRows.set(idx, {});
        const st = storageRows.get(idx)!;
        if (col === "2") st.type = strVal(vb.value);
        else if (col === "3") st.descr = strVal(vb.value);
        else if (col === "4") st.unit = Number(vb.value);
        else if (col === "5") st.size = Number(vb.value);
        else if (col === "6") st.used = Number(vb.value);
      }
    }
  }

  // Apply L3 ipAdEntNetMask -> CIDR onto matching interfaces
  for (const [ip, addr] of ipAddrMap.entries()) {
    if (addr.ifIndex !== undefined && addr.mask) {
      const iface = ensureIf(addr.ifIndex);
      iface.ip_address = iface.ip_address || ip;
      iface.subnet_mask = addr.mask;
      iface.cidr = computeCidr(ip, addr.mask) || "";
    }
  }

  // Entity Physical Components + L1 SFP/Optical Transceiver Sensor correlation
  const entityComponents: SnmpWalkResult["entityComponents"] = [];
  const allIfaces = Array.from(ifMap.values());
  const matchIfaceForEntity = (label: string): Partial<AssetInterface> | undefined => {
    const low = label.toLowerCase();
    return allIfaces.find((iface) => {
      const n = (iface.name || "").toLowerCase();
      return n && n !== `if-${iface.if_index}` && low.includes(n);
    });
  };

  for (const [entIdx, ent] of Array.from(entityRows.entries()).sort((a, b) => a[0] - b[0])) {
    if (ent.serial && !serialNumber) serialNumber = ent.serial;
    if (ent.model && !model) model = ent.model;
    if (ent.mfg && !manufacturer) manufacturer = ent.mfg;
    if ((ent.fwRev || ent.swRev) && !firmwareVersion) firmwareVersion = ent.fwRev || ent.swRev;

    const sensor = sensorRows.get(entIdx);
    const labelText = `${ent.name || ""} ${ent.descr || ""} ${ent.model || ""}`.trim();
    const matchedIf = matchIfaceForEntity(labelText);

    if (matchedIf) {
      if (/\b(sfp|qsfp|xfp|10gbase|1000base|25gbase|fiber|transceiver)\b/i.test(labelText)) {
        matchedIf.media_type = sanitizeNetworkText(ent.model || ent.descr || "SFP", 64);
      }
      if (sensor && sensor.value !== undefined && Number.isFinite(sensor.value)) {
        const scaled = sensor.value / Math.pow(10, sensor.precision || 0);
        const unitStr = (sensor.units || "").toLowerCase();
        const lowLabel = labelText.toLowerCase();
        if (unitStr.includes("dbm") || lowLabel.includes("rx power") || lowLabel.includes("tx power")) {
          if (lowLabel.includes("rx") || lowLabel.includes("receive")) {
            matchedIf.optical_rx_dbm = Number(scaled.toFixed(2));
          } else if (lowLabel.includes("tx") || lowLabel.includes("transmit")) {
            matchedIf.optical_tx_dbm = Number(scaled.toFixed(2));
          }
        } else if (sensor.type === 8 || unitStr === "c" || lowLabel.includes("temp")) {
          matchedIf.optical_temp_c = Number(scaled.toFixed(1));
        }
      }
    }

    if (ent.entClass === 10) continue;
    if (ent.descr || ent.model || ent.serial) {
      const cType =
        ent.entClass === 3
          ? "chassis"
          : ent.entClass === 6
          ? "psu"
          : ent.entClass === 8
          ? "sensor"
          : "controller";
      entityComponents.push({
        component_type: cType,
        name: ent.name || ent.descr || ent.model || "Physical Module",
        manufacturer: ent.mfg || "",
        model: ent.model || ent.descr || "",
        serial_number: ent.serial || "",
        capacity_bytes: null,
        details: {
          hw_rev: ent.hwRev || null,
          fw_rev: ent.fwRev || null,
          sw_rev: ent.swRev || null,
        },
      });
    }
  }

  // Apply PoE telemetry to interfaces
  for (const [portIdx, poe] of poePortMap.entries()) {
    const ifIdx = bridgePortToIfIndex.get(portIdx) ?? portIdx;
    if (ifMap.has(ifIdx)) {
      const iface = ifMap.get(ifIdx)!;
      iface.poe_status = poe.status || (poe.admin === 2 ? "disabled" : "searching");
      if (poe.status === "delivering") {
        // Estimate IEEE class budget in mW when only class is exposed in standard RFC 3621
        const classMw: Record<number, number> = { 1: 15400, 2: 4000, 3: 7000, 4: 15400, 5: 30000 };
        iface.poe_power_mw = classMw[poe.classCode || 1] || 15400;
      }
    }
  }

  // Apply LACP LAG group names
  for (const [ifIdx, aggId] of lagAggMap.entries()) {
    if (ifMap.has(ifIdx)) {
      const aggIf = ifMap.get(aggId);
      ifMap.get(ifIdx)!.lag_group = aggIf?.name || `lag-${aggId}`;
    }
  }

  // Apply STP port states and roles
  for (const [bp, st] of stpPortStates.entries()) {
    const ifIdx = bridgePortToIfIndex.get(bp) ?? bp;
    if (ifMap.has(ifIdx)) {
      const iface = ifMap.get(ifIdx)!;
      iface.stp_state = st;
      if (stpRootPort === bp) iface.stp_role = "root";
      else if (st === "blocking") iface.stp_role = "alternate";
      else if (st === "forwarding") iface.stp_role = "designated";
    }
  }

  // Apply PVID & VLAN Static table membership (tagged vs untagged ports)
  for (const [bp, pvid] of bridgePortPvid.entries()) {
    const ifIdx = bridgePortToIfIndex.get(bp) ?? bp;
    if (ifMap.has(ifIdx)) {
      ifMap.get(ifIdx)!.vlan_id = pvid;
    }
  }

  const vlans: SnmpWalkResult["vlans"] = [];
  for (const [vid, rawVlan] of Array.from(vlanStaticMap.entries()).sort((a, b) => a[0] - b[0])) {
    const untaggedSet = new Set(rawVlan.untaggedBps);
    const untaggedPorts: string[] = [];
    const taggedPorts: string[] = [];

    for (const bp of rawVlan.egressBps) {
      const ifIdx = bridgePortToIfIndex.get(bp) ?? bp;
      const iface = ifMap.get(ifIdx);
      const portLabel = iface?.name || `Port ${ifIdx}`;
      if (untaggedSet.has(bp)) {
        untaggedPorts.push(portLabel);
        if (iface && !iface.vlan_id) iface.vlan_id = vid;
      } else {
        taggedPorts.push(portLabel);
        if (iface) {
          iface.tagged_vlans = Array.from(new Set([...(iface.tagged_vlans || []), vid])).sort((a, b) => a - b);
          if (iface.tagged_vlans.length > 1) iface.is_uplink = true;
        }
      }
    }

    vlans.push({
      vlan_id: vid,
      name: rawVlan.name || `VLAN ${vid}`,
      status: "active",
      tagged_ports: taggedPorts,
      untagged_ports: untaggedPorts,
    });
  }

  // Construct STP bridge summary if any STP OID was seen
  let stpBridge: SnmpWalkResult["stpBridge"] = null;
  if (stpDesignatedRoot || stpBridgeMac || stpPortStates.size > 0) {
    const localBridgeId = stpBridgeMac
      ? `${stpPriority ?? 32768}/${stpBridgeMac}`
      : stpPriority !== null
      ? String(stpPriority)
      : "";
    const rootNorm = stpDesignatedRoot.toUpperCase();
    const localNorm = localBridgeId.toUpperCase();
    const isRoot = Boolean(
      (rootNorm && localNorm && rootNorm === localNorm) ||
        (stpRootCost === 0 && (stpRootPort === 0 || stpRootPort === null) && stpDesignatedRoot)
    );
    stpBridge = {
      bridge_id: localBridgeId,
      root_bridge_id: stpDesignatedRoot || localBridgeId,
      root_cost: stpRootCost,
      root_port: stpRootPort,
      priority: stpPriority,
      is_root: isRoot,
      protocol_spec: stpProtoSpec || "ieee8021d",
    };
  }

  // Build L3 IP Routes (prefer RFC2096 ipCidrRouteTable, fallback to RFC1213 ipRouteTable)
  const ipRoutes: SnmpWalkResult["ipRoutes"] = [];
  const seenRoutes = new Set<string>();
  for (const r of cidrRoutes.values()) {
    const prefixLen = netmaskToPrefixLen(r.mask);
    if (prefixLen === null) continue;
    const cidr = computeCidr(r.dest, prefixLen) || `${r.dest}/${prefixLen}`;
    const ifaceName = r.ifIndex ? ifMap.get(r.ifIndex)?.name || `if-${r.ifIndex}` : "";
    const k = `${cidr}|${r.nextHop}|${ifaceName}`;
    if (seenRoutes.has(k)) continue;
    seenRoutes.add(k);
    ipRoutes.push({
      destination: r.dest,
      prefix_len: prefixLen,
      cidr,
      next_hop: r.nextHop === "0.0.0.0" ? "" : r.nextHop,
      interface_name: ifaceName,
      protocol: decodeRouteProto(r.proto || 0),
      metric: Number.isFinite(r.metric) ? Number(r.metric) : 0,
    });
  }
  if (ipRoutes.length === 0) {
    for (const r of legacyRoutes.values()) {
      if (!isValidIPv4(r.dest)) continue;
      const prefixLen = r.mask ? netmaskToPrefixLen(r.mask) ?? 24 : r.dest === "0.0.0.0" ? 0 : 24;
      const cidr = computeCidr(r.dest, prefixLen) || `${r.dest}/${prefixLen}`;
      const ifaceName = r.ifIndex ? ifMap.get(r.ifIndex)?.name || `if-${r.ifIndex}` : "";
      const nh = r.nextHop && r.nextHop !== "0.0.0.0" ? r.nextHop : "";
      const k = `${cidr}|${nh}|${ifaceName}`;
      if (seenRoutes.has(k)) continue;
      seenRoutes.add(k);
      ipRoutes.push({
        destination: r.dest,
        prefix_len: prefixLen,
        cidr,
        next_hop: nh,
        interface_name: ifaceName,
        protocol: decodeRouteProto(r.proto || 0),
        metric: Number.isFinite(r.metric) ? Number(r.metric) : 0,
      });
    }
  }

  // Build L3 Routing Peers (OSPF, BGP, VRRP)
  const routingPeers: SnmpWalkResult["routingPeers"] = [];
  for (const o of ospfNbrMap.values()) {
    routingPeers.push({
      protocol: "OSPF",
      neighbor_ip: o.neighborIp,
      neighbor_id: o.rtrId || o.neighborIp,
      local_as: null,
      remote_as: null,
      area_id: "",
      state: o.state || "unknown",
      interface_name: o.ifIndex ? ifMap.get(o.ifIndex)?.name || `if-${o.ifIndex}` : "",
      vrid: null,
      priority: null,
    });
  }
  for (const b of bgpPeerMap.values()) {
    routingPeers.push({
      protocol: "BGP",
      neighbor_ip: b.neighborIp,
      neighbor_id: b.neighborIp,
      local_as: bgpLocalAs,
      remote_as: b.remoteAs ?? null,
      area_id: "",
      state: b.state || "unknown",
      interface_name: "",
      vrid: null,
      priority: null,
    });
  }
  for (const v of vrrpMap.values()) {
    routingPeers.push({
      protocol: "VRRP",
      neighbor_ip: v.masterIp || "",
      neighbor_id: `VRID-${v.vrid}`,
      local_as: null,
      remote_as: null,
      area_id: "",
      state: v.state || "unknown",
      interface_name: ifMap.get(v.ifIndex)?.name || `if-${v.ifIndex}`,
      vrid: v.vrid,
      priority: v.priority ?? null,
    });
  }

  const installedSoftware: SnmpWalkResult["installedSoftware"] = [];
  for (const sw of swRows.values()) {
    if (!sw.name) continue;
    const verMatch = sw.name.match(/^(.+?)[-\s]+(\d+\.\d+[\w.\-~]*)$/);
    installedSoftware.push({
      name: verMatch ? verMatch[1] : sw.name,
      version: verMatch ? verMatch[2] : "",
      install_date: sw.date || "",
    });
  }

  const industrialRecords: IndustrialProtocolRecord[] = [];
  if (upsMfg || upsModel || upsSwVer) {
    manufacturer = manufacturer || upsMfg;
    model = model || upsModel;
    firmwareVersion = firmwareVersion || upsAgentVer || upsSwVer;
    industrialRecords.push({
      protocol: "ups-mib",
      port: 161,
      transport: "snmp",
      vendor: upsMfg,
      productName: upsModel,
      firmwareVersion: upsAgentVer || upsSwVer,
      deviceType: "SNMP UPS Power Controller",
      details: {
        ups_firmware: upsSwVer || null,
        agent_firmware: upsAgentVer || null,
      },
    });
  }

  const fdbSeen = new Set<string>();
  const fdbTable: SnmpWalkResult["fdbTable"] = [];
  for (const raw of fdbRaw) {
    const ifIdx = bridgePortToIfIndex.get(raw.bp) ?? raw.bp;
    const vlan = raw.vlan ?? bridgePortPvid.get(raw.bp) ?? 1;
    const key = `${raw.mac}|${vlan}`;
    if (fdbSeen.has(key)) continue;
    fdbSeen.add(key);
    const iface = ifMap.get(ifIdx);
    fdbTable.push({
      if_index: ifIdx,
      port_name: iface?.name || `Port ${ifIdx}`,
      mac_address: raw.mac,
      vlan_id: vlan,
    });
  }

  const lldpNeighbors: SnmpLldpNeighbor[] = [];
  for (const n of lldpMap.values()) {
    if (n.remoteSysName) {
      const localName = ifMap.get(n.localPortNum || 0)?.name || `Port ${n.localPortNum}`;
      lldpNeighbors.push({
        localPortNum: n.localPortNum || 0,
        localPortName: localName,
        remoteChassisId: n.remoteChassisId,
        remoteSysName: n.remoteSysName,
        remoteSysDesc: n.remoteSysDesc,
        remotePortId: n.remotePortId || "",
        remotePortDesc: n.remotePortDesc || "",
        remoteMgmtIp: n.remoteMgmtIp,
        remoteCapabilities: n.remoteCapabilities,
      });
    }
  }

  const cdpNeighbors: SnmpCdpNeighbor[] = [];
  for (const c of cdpMap.values()) {
    if (c.remoteDeviceId) {
      cdpNeighbors.push({
        localIfIndex: c.localIfIndex || 0,
        remoteDeviceId: c.remoteDeviceId,
        remotePort: c.remotePort || "",
        remotePlatform: c.remotePlatform || "",
        remoteIp: c.remoteIp,
        nativeVlan: c.nativeVlan,
        duplex: c.duplex,
      });
    }
  }

  let memoryTotalBytes: number | undefined;
  let memoryUsedBytes: number | undefined;
  const disks: SnmpWalkResult["hostResources"]["disks"] = [];
  for (const st of storageRows.values()) {
    if (!st.unit || !st.size || !st.descr) continue;
    const total = st.unit * st.size;
    const used = st.unit * (st.used || 0);
    if (st.type === "1.3.6.1.2.1.25.2.1.2" || st.descr.toLowerCase().includes("physical memory")) {
      memoryTotalBytes = total;
      memoryUsedBytes = used;
    } else if (st.type === "1.3.6.1.2.1.25.2.1.4") {
      disks.push({ name: st.descr, totalBytes: total, usedBytes: used });
    }
  }

  const descLow = (sysDescr || "").toLowerCase();
  const inferredRole = inferSnmpRole(
    descLow,
    upsMfg,
    upsModel,
    fdbTable.length,
    arpTable.length,
    routingPeers.length,
    ipRoutes.length
  );

  const interfaces = Array.from(ifMap.values())
    .sort((a, b) => (a.if_index || 0) - (b.if_index || 0))
    .map((i) => ({
      if_index: i.if_index || 0,
      name: i.name || `if-${i.if_index}`,
      description: i.description || "",
      mac: i.mac || "",
      speed_mbps: i.speed_mbps ?? null,
      admin_status: i.admin_status || "unknown",
      oper_status: i.oper_status || "unknown",
      vlan_id: i.vlan_id ?? null,
      duplex: i.duplex || "",
      ip_address: i.ip_address || "",
      is_uplink: Boolean(i.is_uplink),
      if_type: i.if_type || "",
      mtu: i.mtu ?? null,
      media_type: i.media_type || "",
      in_errors: i.in_errors ?? 0,
      out_errors: i.out_errors ?? 0,
      in_discards: i.in_discards ?? 0,
      out_discards: i.out_discards ?? 0,
      in_octets: i.in_octets ?? 0,
      out_octets: i.out_octets ?? 0,
      poe_status: i.poe_status || "",
      poe_power_mw: i.poe_power_mw ?? null,
      optical_rx_dbm: i.optical_rx_dbm ?? null,
      optical_tx_dbm: i.optical_tx_dbm ?? null,
      optical_temp_c: i.optical_temp_c ?? null,
      last_change: i.last_change || "",
      stp_state: i.stp_state || "",
      stp_role: i.stp_role || "",
      lag_group: i.lag_group || "",
      tagged_vlans: i.tagged_vlans || [],
      subnet_mask: i.subnet_mask || "",
      cidr: i.cidr || "",
    }));

  return {
    reachable: Boolean(sysDescr || sysName || interfaces.length > 0 || upsModel),
    system: { sysDescr, sysObjectId, sysUpTime, sysContact, sysName, sysLocation },
    inferredRole,
    serialNumber,
    model,
    manufacturer,
    firmwareVersion,
    osFamily: descLow.includes("windows") ? "Windows" : descLow.includes("linux") ? "Linux" : undefined,
    osVersion: sysDescr ? sysDescr.slice(0, 128) : undefined,
    interfaces,
    arpTable,
    fdbTable,
    vlans,
    stpBridge,
    ipRoutes,
    routingPeers,
    lldpNeighbors,
    cdpNeighbors,
    installedSoftware,
    entityComponents,
    industrialRecords,
    hostResources: { cpuLoads, memoryTotalBytes, memoryUsedBytes, disks },
  };
}

function inferSnmpRole(
  descLow: string,
  upsMfg: string | undefined,
  upsModel: string | undefined,
  fdbCount: number,
  arpCount: number,
  routingPeerCount: number,
  routeCount: number
): DeviceRole {
  if (upsMfg || upsModel || descLow.includes("smart-ups") || descLow.includes("apc ") || descLow.includes("eaton") || descLow.includes("ups ")) {
    return "ups";
  }
  if (descLow.includes("fortigate") || descLow.includes("pfsense") || descLow.includes("opnsense") || descLow.includes("firewall") || descLow.includes("palo alto")) {
    return "firewall";
  }
  if (descLow.includes("router") || descLow.includes("mikrotik") || descLow.includes("edgeos") || descLow.includes("routeros") || routingPeerCount > 0 || (arpCount > 4 && fdbCount <= 2) || routeCount > 8) {
    return "router";
  }
  if (descLow.includes("scalance") || descLow.includes("stratix") || descLow.includes("hirschmann") || descLow.includes("switch") || descLow.includes("catalyst") || descLow.includes("procurve") || fdbCount > 2) {
    return "switch";
  }
  if (descLow.includes("simatic") || descLow.includes("s7-") || descLow.includes("controllogix") || descLow.includes("compactlogix") || descLow.includes("modicon") || descLow.includes("moxa") || descLow.includes("plc")) {
    return "plc";
  }
  if (descLow.includes("idrac") || descLow.includes("ilo") || descLow.includes("imm") || descLow.includes("ipmi") || descLow.includes("bmc")) {
    return "bmc";
  }
  if (descLow.includes("axis") || descLow.includes("hikvision") || descLow.includes("dahua") || descLow.includes("camera")) {
    return "camera";
  }
  if (descLow.includes("unifi") || descLow.includes("aruba") || descLow.includes("access point")) {
    return "ap";
  }
  if (descLow.includes("printer") || descLow.includes("laserjet") || descLow.includes("ricoh") || descLow.includes("brother")) {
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
