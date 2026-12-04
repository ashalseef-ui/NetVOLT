import { computeCidr, isValidIPv4, netmaskToPrefixLen } from "../../../../core/net/ipRange.js";
import { AssetInterface, IndustrialProtocolRecord } from "../../../../core/types/domain.js";
import {
  decodeBgpState,
  decodeOspfState,
  decodeRouteProto,
  ensureInterfaceEntry,
  formatIpv4Value,
  strVal,
  valueToMac,
} from "./snmp.helpers.js";
import { SnmpWalkResult } from "./snmp.types.js";

export interface L3HostAccumulator {
  ipAddrMap: Map<string, { ifIndex?: number; mask?: string }>;
  arpRaw: Array<{ idx: number; ip_address: string; mac_address: string }>;
  cidrRoutes: Map<
    string,
    { dest: string; mask: string; nextHop: string; ifIndex?: number; proto?: number; metric?: number }
  >;
  legacyRoutes: Map<
    string,
    { dest: string; mask?: string; nextHop?: string; ifIndex?: number; proto?: number; metric?: number }
  >;
  ospfNbrMap: Map<string, { neighborIp: string; rtrId?: string; state?: string; ifIndex?: number }>;
  bgpPeerMap: Map<string, { neighborIp: string; state?: string; remoteAs?: number }>;
  vrrpMap: Map<
    string,
    { ifIndex: number; vrid: number; state?: string; priority?: number; masterIp?: string }
  >;
  swRows: Map<number, { name?: string; date?: string }>;
  cpuLoads: number[];
  storageRows: Map<number, { type?: string; descr?: string; unit?: number; size?: number; used?: number }>;
  upsMfg?: string;
  upsModel?: string;
  upsSwVer?: string;
  upsAgentVer?: string;
}

export function createL3HostAccumulator(): L3HostAccumulator {
  return {
    ipAddrMap: new Map(),
    arpRaw: [],
    cidrRoutes: new Map(),
    legacyRoutes: new Map(),
    ospfNbrMap: new Map(),
    bgpPeerMap: new Map(),
    vrrpMap: new Map(),
    swRows: new Map(),
    cpuLoads: [],
    storageRows: new Map(),
  };
}

export function processL3HostVarbind(
  oid: string,
  value: string | number | Buffer,
  ifMap: Map<number, Partial<AssetInterface>>,
  acc: L3HostAccumulator
): boolean {
  const ensureIf = (idx: number) => ensureInterfaceEntry(ifMap, idx);

  // IP-MIB ipAddrTable (.2 = ifIndex, .3 = netmask)
  if (oid.startsWith("1.3.6.1.2.1.4.20.1.2.")) {
    const ip = oid.slice("1.3.6.1.2.1.4.20.1.2.".length);
    const idx = Number(value);
    if (Number.isInteger(idx) && isValidIPv4(ip)) {
      const rec = acc.ipAddrMap.get(ip) || {};
      rec.ifIndex = idx;
      acc.ipAddrMap.set(ip, rec);
      ensureIf(idx).ip_address = ip;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.4.20.1.3.")) {
    const ip = oid.slice("1.3.6.1.2.1.4.20.1.3.".length);
    const mask = formatIpv4Value(value);
    if (isValidIPv4(ip) && isValidIPv4(mask)) {
      const rec = acc.ipAddrMap.get(ip) || {};
      rec.mask = mask;
      acc.ipAddrMap.set(ip, rec);
    }
    return true;
  }

  // ARP
  if (oid.startsWith("1.3.6.1.2.1.4.22.1.2.")) {
    const rest = oid.slice("1.3.6.1.2.1.4.22.1.2.".length).split(".");
    if (rest.length >= 5) {
      const idx = Number(rest[0]);
      const arpIp = rest.slice(1, 5).join(".");
      const mac = valueToMac(value);
      if (mac) {
        acc.arpRaw.push({ idx, ip_address: arpIp, mac_address: mac });
      }
    }
    return true;
  }

  // IP-FORWARD-MIB ipCidrRouteTable: 1.3.6.1.2.1.4.24.4.1.<col>.<dest4>.<mask4>.<tos>.<nh4>
  if (oid.startsWith("1.3.6.1.2.1.4.24.4.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.4.24.4.1.".length).split(".");
    if (parts.length >= 14) {
      const col = parts[0];
      const dest = parts.slice(1, 5).join(".");
      const mask = parts.slice(5, 9).join(".");
      const nextHop = parts.slice(10, 14).join(".");
      const key = `${dest}|${mask}|${nextHop}`;
      if (!acc.cidrRoutes.has(key)) acc.cidrRoutes.set(key, { dest, mask, nextHop });
      const entry = acc.cidrRoutes.get(key)!;
      if (col === "5") entry.ifIndex = Number(value);
      else if (col === "7") entry.proto = Number(value);
      else if (col === "11") entry.metric = Number(value);
    }
    return true;
  }

  // RFC1213 ipRouteTable fallback: 1.3.6.1.2.1.4.21.1.<col>.<dest4>
  if (oid.startsWith("1.3.6.1.2.1.4.21.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.4.21.1.".length).split(".");
    if (parts.length >= 5) {
      const col = parts[0];
      const dest = parts.slice(1, 5).join(".");
      if (!acc.legacyRoutes.has(dest)) acc.legacyRoutes.set(dest, { dest });
      const entry = acc.legacyRoutes.get(dest)!;
      if (col === "2") entry.ifIndex = Number(value);
      else if (col === "3") entry.metric = Number(value);
      else if (col === "7") entry.nextHop = formatIpv4Value(value);
      else if (col === "9") entry.proto = Number(value);
      else if (col === "11") entry.mask = formatIpv4Value(value);
    }
    return true;
  }

  // OSPF-MIB ospfNbrTable: 1.3.6.1.2.1.14.10.1.<col>.<ip4>.<ifIndex>
  if (oid.startsWith("1.3.6.1.2.1.14.10.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.14.10.1.".length).split(".");
    if (parts.length >= 6) {
      const col = parts[0];
      const neighborIp = parts.slice(1, 5).join(".");
      const addrLessIf = Number(parts[5]) || 0;
      const key = `${neighborIp}|${addrLessIf}`;
      if (!acc.ospfNbrMap.has(key)) {
        acc.ospfNbrMap.set(key, { neighborIp, ifIndex: addrLessIf || undefined });
      }
      const rec = acc.ospfNbrMap.get(key)!;
      if (col === "3") rec.rtrId = formatIpv4Value(value);
      else if (col === "6") rec.state = decodeOspfState(Number(value));
    }
    return true;
  }

  // BGP4-MIB bgpPeerTable: 1.3.6.1.2.1.15.3.1.<col>.<peerIp4>
  if (oid.startsWith("1.3.6.1.2.1.15.3.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.15.3.1.".length).split(".");
    if (parts.length >= 5) {
      const col = parts[0];
      const neighborIp = parts.slice(1, 5).join(".");
      if (!acc.bgpPeerMap.has(neighborIp)) acc.bgpPeerMap.set(neighborIp, { neighborIp });
      const rec = acc.bgpPeerMap.get(neighborIp)!;
      if (col === "2") rec.state = decodeBgpState(Number(value));
      else if (col === "9") rec.remoteAs = Number(value);
    }
    return true;
  }

  // VRRP-MIB vrrpOperTable: 1.3.6.1.2.1.68.1.3.1.<col>.<ifIndex>.<vrid>
  if (oid.startsWith("1.3.6.1.2.1.68.1.3.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.68.1.3.1.".length).split(".");
    if (parts.length >= 3) {
      const col = parts[0];
      const ifIndex = Number(parts[1]);
      const vrid = Number(parts[2]);
      const key = `${ifIndex}|${vrid}`;
      if (!acc.vrrpMap.has(key)) acc.vrrpMap.set(key, { ifIndex, vrid });
      const rec = acc.vrrpMap.get(key)!;
      if (col === "3") {
        const st = Number(value);
        rec.state = st === 3 ? "master" : st === 2 ? "backup" : "initialize";
      } else if (col === "4") {
        rec.masterIp = formatIpv4Value(value);
      } else if (col === "5") {
        rec.priority = Number(value);
      } else if (col === "7" && !rec.masterIp) {
        rec.masterIp = formatIpv4Value(value);
      }
    }
    return true;
  }

  // UPS-MIB
  if (oid === "1.3.6.1.2.1.33.1.1.1.0") {
    acc.upsMfg = strVal(value);
    return true;
  }
  if (oid === "1.3.6.1.2.1.33.1.1.2.0") {
    acc.upsModel = strVal(value);
    return true;
  }
  if (oid === "1.3.6.1.2.1.33.1.1.3.0") {
    acc.upsSwVer = strVal(value);
    return true;
  }
  if (oid === "1.3.6.1.2.1.33.1.1.4.0") {
    acc.upsAgentVer = strVal(value);
    return true;
  }

  // HOST-RESOURCES-MIB
  if (oid.startsWith("1.3.6.1.2.1.25.3.3.1.2.")) {
    const load = Number(value);
    if (Number.isFinite(load)) acc.cpuLoads.push(load);
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.25.6.3.1.2.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.25.6.3.1.2.".length));
    const swName = strVal(value);
    if (Number.isInteger(idx) && swName) {
      if (!acc.swRows.has(idx)) acc.swRows.set(idx, {});
      acc.swRows.get(idx)!.name = swName;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.25.6.3.1.5.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.25.6.3.1.5.".length));
    if (Number.isInteger(idx)) {
      if (!acc.swRows.has(idx)) acc.swRows.set(idx, {});
      acc.swRows.get(idx)!.date =
        Buffer.isBuffer(value) && value.length >= 4
          ? `${value.readUInt16BE(0)}-${String(value[2]).padStart(2, "0")}-${String(value[3]).padStart(2, "0")}`
          : strVal(value);
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.25.2.3.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.25.2.3.1.".length).split(".");
    if (parts.length === 2) {
      const col = parts[0];
      const idx = Number(parts[1]);
      if (!acc.storageRows.has(idx)) acc.storageRows.set(idx, {});
      const st = acc.storageRows.get(idx)!;
      if (col === "2") st.type = strVal(value);
      else if (col === "3") st.descr = strVal(value);
      else if (col === "4") st.unit = Number(value);
      else if (col === "5") st.size = Number(value);
      else if (col === "6") st.used = Number(value);
    }
    return true;
  }

  return false;
}

export function finalizeL3HostData(
  acc: L3HostAccumulator,
  ifMap: Map<number, Partial<AssetInterface>>,
  bgpLocalAs: number | null
): {
  arpTable: SnmpWalkResult["arpTable"];
  ipRoutes: SnmpWalkResult["ipRoutes"];
  routingPeers: SnmpWalkResult["routingPeers"];
  installedSoftware: SnmpWalkResult["installedSoftware"];
  industrialRecords: IndustrialProtocolRecord[];
  hostResources: SnmpWalkResult["hostResources"];
} {
  for (const [ip, addr] of acc.ipAddrMap.entries()) {
    if (addr.ifIndex !== undefined && addr.mask) {
      const iface = ensureInterfaceEntry(ifMap, addr.ifIndex);
      iface.ip_address = iface.ip_address || ip;
      iface.subnet_mask = addr.mask;
      iface.cidr = computeCidr(ip, addr.mask) || "";
    }
  }

  const arpTable: SnmpWalkResult["arpTable"] = acc.arpRaw.map((row) => ({
    ip_address: row.ip_address,
    mac_address: row.mac_address,
    interface_name: ifMap.get(row.idx)?.name || `if-${row.idx}`,
  }));

  const ipRoutes: SnmpWalkResult["ipRoutes"] = [];
  const seenRoutes = new Set<string>();
  for (const r of acc.cidrRoutes.values()) {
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
    for (const r of acc.legacyRoutes.values()) {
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

  const routingPeers: SnmpWalkResult["routingPeers"] = [];
  for (const o of acc.ospfNbrMap.values()) {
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
  for (const b of acc.bgpPeerMap.values()) {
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
  for (const v of acc.vrrpMap.values()) {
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
  for (const sw of acc.swRows.values()) {
    if (!sw.name) continue;
    const verMatch = sw.name.match(/^(.+?)[-\s]+(\d+\.\d+[\w.\-~]*)$/);
    installedSoftware.push({
      name: verMatch ? verMatch[1] : sw.name,
      version: verMatch ? verMatch[2] : "",
      install_date: sw.date || "",
    });
  }

  const industrialRecords: IndustrialProtocolRecord[] = [];
  if (acc.upsMfg || acc.upsModel || acc.upsSwVer) {
    industrialRecords.push({
      protocol: "ups-mib",
      port: 161,
      transport: "snmp",
      vendor: acc.upsMfg,
      productName: acc.upsModel,
      firmwareVersion: acc.upsAgentVer || acc.upsSwVer,
      deviceType: "SNMP UPS Power Controller",
      details: {
        ups_firmware: acc.upsSwVer || null,
        agent_firmware: acc.upsAgentVer || null,
      },
    });
  }

  let memoryTotalBytes: number | undefined;
  let memoryUsedBytes: number | undefined;
  const disks: SnmpWalkResult["hostResources"]["disks"] = [];
  for (const st of acc.storageRows.values()) {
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

  return {
    arpTable,
    ipRoutes,
    routingPeers,
    installedSoftware,
    industrialRecords,
    hostResources: { cpuLoads: acc.cpuLoads, memoryTotalBytes, memoryUsedBytes, disks },
  };
}
