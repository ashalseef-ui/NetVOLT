import { AssetInterface } from "../../../../core/types/domain.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import {
  decodeIfType,
  decodeLldpCapabilities,
  decodePortListBitmap,
  decodeStpPortState,
  ensureInterfaceEntry,
  formatBridgeId,
  formatTicks,
  strVal,
  valueToMac,
} from "./snmp.helpers.js";
import { SnmpCdpNeighbor, SnmpLldpNeighbor, SnmpWalkResult } from "./snmp.types.js";

export interface L1L2Accumulator {
  ifMap: Map<number, Partial<AssetInterface>>;
  bridgePortToIfIndex: Map<number, number>;
  bridgePortPvid: Map<number, number>;
  stpPortStates: Map<number, string>;
  lagAggMap: Map<number, number>;
  poePortMap: Map<number, { status?: string; classCode?: number; admin?: number }>;
  vlanStaticMap: Map<number, { name?: string; egressBps: number[]; untaggedBps: number[] }>;
  fdbRaw: Array<{ bp: number; mac: string; vlan: number | null }>;
  lldpMap: Map<string, Partial<SnmpLldpNeighbor>>;
  cdpMap: Map<string, Partial<SnmpCdpNeighbor>>;
  entityRows: Map<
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
  >;
  sensorRows: Map<
    number,
    { type?: number; scale?: number; precision?: number; value?: number; units?: string }
  >;
  stpBridgeMac: string;
  stpPriority: number | null;
  stpDesignatedRoot: string;
  stpRootCost: number;
  stpRootPort: number | null;
  stpProtoSpec: string;
}

export function createL1L2Accumulator(): L1L2Accumulator {
  return {
    ifMap: new Map(),
    bridgePortToIfIndex: new Map(),
    bridgePortPvid: new Map(),
    stpPortStates: new Map(),
    lagAggMap: new Map(),
    poePortMap: new Map(),
    vlanStaticMap: new Map(),
    fdbRaw: [],
    lldpMap: new Map(),
    cdpMap: new Map(),
    entityRows: new Map(),
    sensorRows: new Map(),
    stpBridgeMac: "",
    stpPriority: null,
    stpDesignatedRoot: "",
    stpRootCost: 0,
    stpRootPort: null,
    stpProtoSpec: "",
  };
}

export function processL1L2Varbind(
  oid: string,
  value: string | number | Buffer,
  acc: L1L2Accumulator
): boolean {
  const ensureIf = (idx: number) => ensureInterfaceEntry(acc.ifMap, idx);

  // IF-MIB ifTable
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.2.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.2.".length));
    if (Number.isInteger(idx)) {
      const desc = strVal(value);
      const rec = ensureIf(idx);
      rec.description = desc;
      if (rec.name === `if-${idx}`) rec.name = desc;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.3.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.3.".length));
    if (Number.isInteger(idx)) ensureIf(idx).if_type = decodeIfType(Number(value));
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.4.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.4.".length));
    const mtu = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(mtu) && mtu > 0) ensureIf(idx).mtu = mtu;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.5.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.5.".length));
    if (Number.isInteger(idx)) {
      const bps = Number(value);
      if (Number.isFinite(bps) && bps > 0 && !ensureIf(idx).speed_mbps) {
        ensureIf(idx).speed_mbps = Math.round(bps / 1_000_000);
      }
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.6.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.6.".length));
    const mac = valueToMac(value);
    if (Number.isInteger(idx) && mac) ensureIf(idx).mac = mac;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.7.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.7.".length));
    const code = Number(value);
    if (Number.isInteger(idx)) {
      ensureIf(idx).admin_status = code === 1 ? "up" : code === 2 ? "down" : "testing";
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.8.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.8.".length));
    const code = Number(value);
    if (Number.isInteger(idx)) {
      ensureIf(idx).oper_status =
        code === 1 ? "up" : code === 2 ? "down" : code === 5 ? "dormant" : "unknown";
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.9.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.9.".length));
    if (Number.isInteger(idx)) ensureIf(idx).last_change = formatTicks(value);
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.10.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.10.".length));
    const oct = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(oct) && !ensureIf(idx).in_octets) {
      ensureIf(idx).in_octets = oct;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.13.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.13.".length));
    const v = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).in_discards = v;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.14.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.14.".length));
    const v = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).in_errors = v;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.16.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.16.".length));
    const oct = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(oct) && !ensureIf(idx).out_octets) {
      ensureIf(idx).out_octets = oct;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.19.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.19.".length));
    const v = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).out_discards = v;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.2.2.1.20.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.20.".length));
    const v = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(v)) ensureIf(idx).out_errors = v;
    return true;
  }

  // IF-MIB ifXTable
  if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.1.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.1.".length));
    if (Number.isInteger(idx)) ensureIf(idx).name = strVal(value);
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.6.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.6.".length));
    const oct = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(oct)) ensureIf(idx).in_octets = oct;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.10.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.10.".length));
    const oct = Number(value);
    if (Number.isInteger(idx) && Number.isFinite(oct)) ensureIf(idx).out_octets = oct;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.15.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.15.".length));
    if (Number.isInteger(idx)) {
      const mbps = Number(value);
      if (Number.isFinite(mbps) && mbps > 0) ensureIf(idx).speed_mbps = mbps;
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.18.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.18.".length));
    const alias = strVal(value);
    if (Number.isInteger(idx) && alias && !ensureIf(idx).description) {
      ensureIf(idx).description = alias;
    }
    return true;
  }

  // EtherLike-MIB duplex
  if (oid.startsWith("1.3.6.1.2.1.10.7.2.1.19.")) {
    const idx = Number(oid.slice("1.3.6.1.2.1.10.7.2.1.19.".length));
    const code = Number(value);
    if (Number.isInteger(idx)) {
      ensureIf(idx).duplex = code === 3 ? "full" : code === 2 ? "half" : "unknown";
    }
    return true;
  }

  // BRIDGE-MIB
  if (oid === "1.3.6.1.2.1.17.1.1.0") {
    acc.stpBridgeMac = valueToMac(value) || "";
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.17.1.4.1.2.")) {
    const bp = Number(oid.slice("1.3.6.1.2.1.17.1.4.1.2.".length));
    const ifIdx = Number(value);
    if (Number.isInteger(bp) && Number.isInteger(ifIdx)) acc.bridgePortToIfIndex.set(bp, ifIdx);
    return true;
  }
  if (oid === "1.3.6.1.2.1.17.2.1.0") {
    const spec = Number(value);
    acc.stpProtoSpec = spec === 3 ? "ieee8021d" : spec === 2 ? "decLb100" : "stp";
    return true;
  }
  if (oid === "1.3.6.1.2.1.17.2.2.0") {
    const pr = Number(value);
    if (Number.isFinite(pr)) acc.stpPriority = pr;
    return true;
  }
  if (oid === "1.3.6.1.2.1.17.2.5.0") {
    acc.stpDesignatedRoot = formatBridgeId(value);
    return true;
  }
  if (oid === "1.3.6.1.2.1.17.2.6.0") {
    const c = Number(value);
    if (Number.isFinite(c)) acc.stpRootCost = c;
    return true;
  }
  if (oid === "1.3.6.1.2.1.17.2.7.0") {
    const rp = Number(value);
    if (Number.isFinite(rp)) acc.stpRootPort = rp;
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.17.2.15.1.3.")) {
    const bp = Number(oid.slice("1.3.6.1.2.1.17.2.15.1.3.".length));
    const state = decodeStpPortState(Number(value));
    if (Number.isInteger(bp) && state) acc.stpPortStates.set(bp, state);
    return true;
  }

  // Q-BRIDGE VLANs, PVID & FDB
  if (oid.startsWith("1.3.6.1.2.1.17.7.1.4.5.1.1.")) {
    const bp = Number(oid.slice("1.3.6.1.2.1.17.7.1.4.5.1.1.".length));
    const pvid = Number(value);
    if (Number.isInteger(bp) && Number.isInteger(pvid)) acc.bridgePortPvid.set(bp, pvid);
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.17.7.1.4.3.1.") || oid.startsWith("1.3.6.1.2.1.17.7.1.4.2.1.")) {
    const prefix = oid.startsWith("1.3.6.1.2.1.17.7.1.4.3.1.")
      ? "1.3.6.1.2.1.17.7.1.4.3.1."
      : "1.3.6.1.2.1.17.7.1.4.2.1.";
    const rest = oid.slice(prefix.length).split(".");
    if (rest.length >= 2) {
      const col = rest[0];
      const vid = Number(rest[rest.length - 1]);
      if (Number.isInteger(vid) && vid > 0 && vid <= 4094) {
        if (!acc.vlanStaticMap.has(vid)) acc.vlanStaticMap.set(vid, { egressBps: [], untaggedBps: [] });
        const v = acc.vlanStaticMap.get(vid)!;
        if (col === "1" && prefix.endsWith(".3.1.")) v.name = strVal(value);
        else if (col === "2" || (col === "4" && prefix.endsWith(".2.1."))) {
          if (v.egressBps.length === 0) v.egressBps = decodePortListBitmap(value);
        } else if (col === "4" && prefix.endsWith(".3.1.") || col === "5") {
          if (v.untaggedBps.length === 0) v.untaggedBps = decodePortListBitmap(value);
        }
      }
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.17.4.3.1.2.")) {
    const octs = oid.slice("1.3.6.1.2.1.17.4.3.1.2.".length).split(".").map(Number);
    const bp = Number(value);
    if (octs.length === 6 && Number.isInteger(bp) && bp > 0) {
      const mac = octs.map((o) => (o & 0xff).toString(16).padStart(2, "0").toUpperCase()).join(":");
      acc.fdbRaw.push({ bp, mac, vlan: null });
    }
    return true;
  }
  if (oid.startsWith("1.3.6.1.2.1.17.7.1.2.2.1.2.")) {
    const parts = oid.slice("1.3.6.1.2.1.17.7.1.2.2.1.2.".length).split(".").map(Number);
    const bp = Number(value);
    if (parts.length === 7 && Number.isInteger(bp) && bp > 0) {
      const vlan = parts[0];
      const mac = parts.slice(1).map((o) => (o & 0xff).toString(16).padStart(2, "0").toUpperCase()).join(":");
      acc.fdbRaw.push({ bp, mac, vlan });
    }
    return true;
  }

  // IEEE 802.3ad LAG attached aggregator ID
  if (oid.startsWith("1.2.840.10006.300.43.1.2.1.1.12.")) {
    const ifIdx = Number(oid.slice("1.2.840.10006.300.43.1.2.1.1.12.".length));
    const aggId = Number(value);
    if (Number.isInteger(ifIdx) && Number.isInteger(aggId) && aggId > 0) {
      acc.lagAggMap.set(ifIdx, aggId);
    }
    return true;
  }

  // POWER-ETHERNET-MIB pethPsePortTable: 1.3.6.1.2.1.105.1.1.1.<col>.<grp>.<port>
  if (oid.startsWith("1.3.6.1.2.1.105.1.1.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.105.1.1.1.".length).split(".");
    if (parts.length >= 3) {
      const col = parts[0];
      const port = Number(parts[2]);
      if (Number.isInteger(port)) {
        if (!acc.poePortMap.has(port)) acc.poePortMap.set(port, {});
        const p = acc.poePortMap.get(port)!;
        const code = Number(value);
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
    return true;
  }

  // LLDP
  if (oid.startsWith("1.0.8802.1.1.2.1.4.1.1.")) {
    const parts = oid.slice("1.0.8802.1.1.2.1.4.1.1.".length).split(".");
    if (parts.length >= 4) {
      const col = parts[0];
      const key = parts.slice(1).join(".");
      const localPortNum = Number(parts[2]) || 0;
      if (!acc.lldpMap.has(key)) acc.lldpMap.set(key, { localPortNum });
      const entry = acc.lldpMap.get(key)!;
      if (col === "5") entry.remoteChassisId = valueToMac(value) || strVal(value);
      else if (col === "7") entry.remotePortId = strVal(value);
      else if (col === "8") entry.remotePortDesc = strVal(value);
      else if (col === "9") entry.remoteSysName = strVal(value);
      else if (col === "10") entry.remoteSysDesc = strVal(value);
      else if (col === "12") entry.remoteCapabilities = decodeLldpCapabilities(value);
    }
    return true;
  }
  if (oid.startsWith("1.0.8802.1.1.2.1.4.2.1.3.")) {
    const parts = oid.slice("1.0.8802.1.1.2.1.4.2.1.3.".length).split(".");
    if (parts.length >= 9) {
      const key = parts.slice(0, 3).join(".");
      const mgmtIp = parts.slice(-4).join(".");
      if (acc.lldpMap.has(key)) acc.lldpMap.get(key)!.remoteMgmtIp = mgmtIp;
    }
    return true;
  }

  // CDP
  if (oid.startsWith("1.3.6.1.4.1.9.9.23.1.2.1.1.")) {
    const parts = oid.slice("1.3.6.1.4.1.9.9.23.1.2.1.1.".length).split(".");
    if (parts.length >= 3) {
      const col = parts[0];
      const key = parts.slice(1).join(".");
      const localIfIndex = Number(parts[1]) || 0;
      if (!acc.cdpMap.has(key)) acc.cdpMap.set(key, { localIfIndex });
      const entry = acc.cdpMap.get(key)!;
      if (col === "6") entry.remoteDeviceId = strVal(value);
      else if (col === "7") entry.remotePort = strVal(value);
      else if (col === "8") entry.remotePlatform = strVal(value);
      else if (col === "4" && Buffer.isBuffer(value) && value.length === 4) {
        entry.remoteIp = Array.from(value).join(".");
      } else if (col === "11") {
        const nv = Number(value);
        if (Number.isFinite(nv) && nv > 0) entry.nativeVlan = nv;
      } else if (col === "12") {
        const dup = Number(value);
        entry.duplex = dup === 3 ? "full" : dup === 2 ? "half" : undefined;
      }
    }
    return true;
  }

  // ENTITY-MIB
  if (oid.startsWith("1.3.6.1.2.1.47.1.1.1.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.47.1.1.1.1.".length).split(".");
    if (parts.length === 2) {
      const col = parts[0];
      const idx = Number(parts[1]);
      if (Number.isInteger(idx)) {
        if (!acc.entityRows.has(idx)) acc.entityRows.set(idx, {});
        const ent = acc.entityRows.get(idx)!;
        if (col === "2") ent.descr = strVal(value);
        else if (col === "5") ent.entClass = Number(value);
        else if (col === "7") ent.name = strVal(value);
        else if (col === "8") ent.hwRev = strVal(value);
        else if (col === "9") ent.fwRev = strVal(value);
        else if (col === "10") ent.swRev = strVal(value);
        else if (col === "11") ent.serial = strVal(value);
        else if (col === "12") ent.mfg = strVal(value);
        else if (col === "13") ent.model = strVal(value);
      }
    }
    return true;
  }

  // ENTITY-SENSOR-MIB entPhySensorTable: 1.3.6.1.2.1.99.1.1.1.<col>.<entIdx>
  if (oid.startsWith("1.3.6.1.2.1.99.1.1.1.")) {
    const parts = oid.slice("1.3.6.1.2.1.99.1.1.1.".length).split(".");
    if (parts.length === 2) {
      const col = parts[0];
      const idx = Number(parts[1]);
      if (Number.isInteger(idx)) {
        if (!acc.sensorRows.has(idx)) acc.sensorRows.set(idx, {});
        const sr = acc.sensorRows.get(idx)!;
        if (col === "1") sr.type = Number(value);
        else if (col === "2") sr.scale = Number(value);
        else if (col === "3") sr.precision = Number(value);
        else if (col === "4") sr.value = Number(value);
        else if (col === "6") sr.units = strVal(value);
      }
    }
    return true;
  }

  return false;
}

export function finalizeL1L2Data(acc: L1L2Accumulator): {
  serialNumber?: string;
  model?: string;
  manufacturer?: string;
  firmwareVersion?: string;
  entityComponents: SnmpWalkResult["entityComponents"];
  vlans: SnmpWalkResult["vlans"];
  stpBridge: SnmpWalkResult["stpBridge"];
  fdbTable: SnmpWalkResult["fdbTable"];
  lldpNeighbors: SnmpLldpNeighbor[];
  cdpNeighbors: SnmpCdpNeighbor[];
} {
  let serialNumber: string | undefined;
  let model: string | undefined;
  let manufacturer: string | undefined;
  let firmwareVersion: string | undefined;

  const entityComponents: SnmpWalkResult["entityComponents"] = [];
  const allIfaces = Array.from(acc.ifMap.values());
  const matchIfaceForEntity = (label: string): Partial<AssetInterface> | undefined => {
    const low = label.toLowerCase();
    return allIfaces.find((iface) => {
      const n = (iface.name || "").toLowerCase();
      return n && n !== `if-${iface.if_index}` && low.includes(n);
    });
  };

  for (const [entIdx, ent] of Array.from(acc.entityRows.entries()).sort((a, b) => a[0] - b[0])) {
    if (ent.serial && !serialNumber) serialNumber = ent.serial;
    if (ent.model && !model) model = ent.model;
    if (ent.mfg && !manufacturer) manufacturer = ent.mfg;
    if ((ent.fwRev || ent.swRev) && !firmwareVersion) firmwareVersion = ent.fwRev || ent.swRev;

    const sensor = acc.sensorRows.get(entIdx);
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

  for (const [portIdx, poe] of acc.poePortMap.entries()) {
    const ifIdx = acc.bridgePortToIfIndex.get(portIdx) ?? portIdx;
    if (acc.ifMap.has(ifIdx)) {
      const iface = acc.ifMap.get(ifIdx)!;
      iface.poe_status = poe.status || (poe.admin === 2 ? "disabled" : "searching");
      if (poe.status === "delivering") {
        const classMw: Record<number, number> = { 1: 15400, 2: 4000, 3: 7000, 4: 15400, 5: 30000 };
        iface.poe_power_mw = classMw[poe.classCode || 1] || 15400;
      }
    }
  }

  for (const [ifIdx, aggId] of acc.lagAggMap.entries()) {
    if (acc.ifMap.has(ifIdx)) {
      const aggIf = acc.ifMap.get(aggId);
      acc.ifMap.get(ifIdx)!.lag_group = aggIf?.name || `lag-${aggId}`;
    }
  }

  for (const [bp, st] of acc.stpPortStates.entries()) {
    const ifIdx = acc.bridgePortToIfIndex.get(bp) ?? bp;
    if (acc.ifMap.has(ifIdx)) {
      const iface = acc.ifMap.get(ifIdx)!;
      iface.stp_state = st;
      if (acc.stpRootPort === bp) iface.stp_role = "root";
      else if (st === "blocking") iface.stp_role = "alternate";
      else if (st === "forwarding") iface.stp_role = "designated";
    }
  }

  for (const [bp, pvid] of acc.bridgePortPvid.entries()) {
    const ifIdx = acc.bridgePortToIfIndex.get(bp) ?? bp;
    if (acc.ifMap.has(ifIdx)) {
      acc.ifMap.get(ifIdx)!.vlan_id = pvid;
    }
  }

  const vlans: SnmpWalkResult["vlans"] = [];
  for (const [vid, rawVlan] of Array.from(acc.vlanStaticMap.entries()).sort((a, b) => a[0] - b[0])) {
    const untaggedSet = new Set(rawVlan.untaggedBps);
    const untaggedPorts: string[] = [];
    const taggedPorts: string[] = [];

    for (const bp of rawVlan.egressBps) {
      const ifIdx = acc.bridgePortToIfIndex.get(bp) ?? bp;
      const iface = acc.ifMap.get(ifIdx);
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

  let stpBridge: SnmpWalkResult["stpBridge"] = null;
  if (acc.stpDesignatedRoot || acc.stpBridgeMac || acc.stpPortStates.size > 0) {
    const localBridgeId = acc.stpBridgeMac
      ? `${acc.stpPriority ?? 32768}/${acc.stpBridgeMac}`
      : acc.stpPriority !== null
      ? String(acc.stpPriority)
      : "";
    const rootNorm = acc.stpDesignatedRoot.toUpperCase();
    const localNorm = localBridgeId.toUpperCase();
    const isRoot = Boolean(
      (rootNorm && localNorm && rootNorm === localNorm) ||
        (acc.stpRootCost === 0 &&
          (acc.stpRootPort === 0 || acc.stpRootPort === null) &&
          acc.stpDesignatedRoot)
    );
    stpBridge = {
      bridge_id: localBridgeId,
      root_bridge_id: acc.stpDesignatedRoot || localBridgeId,
      root_cost: acc.stpRootCost,
      root_port: acc.stpRootPort,
      priority: acc.stpPriority,
      is_root: isRoot,
      protocol_spec: acc.stpProtoSpec || "ieee8021d",
    };
  }

  const fdbSeen = new Set<string>();
  const fdbTable: SnmpWalkResult["fdbTable"] = [];
  for (const raw of acc.fdbRaw) {
    const ifIdx = acc.bridgePortToIfIndex.get(raw.bp) ?? raw.bp;
    const vlan = raw.vlan ?? acc.bridgePortPvid.get(raw.bp) ?? 1;
    const key = `${raw.mac}|${vlan}`;
    if (fdbSeen.has(key)) continue;
    fdbSeen.add(key);
    const iface = acc.ifMap.get(ifIdx);
    fdbTable.push({
      if_index: ifIdx,
      port_name: iface?.name || `Port ${ifIdx}`,
      mac_address: raw.mac,
      vlan_id: vlan,
    });
  }

  const lldpNeighbors: SnmpLldpNeighbor[] = [];
  for (const n of acc.lldpMap.values()) {
    if (n.remoteSysName) {
      const localName = acc.ifMap.get(n.localPortNum || 0)?.name || `Port ${n.localPortNum}`;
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
  for (const c of acc.cdpMap.values()) {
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

  return {
    serialNumber,
    model,
    manufacturer,
    firmwareVersion,
    entityComponents,
    vlans,
    stpBridge,
    fdbTable,
    lldpNeighbors,
    cdpNeighbors,
  };
}
