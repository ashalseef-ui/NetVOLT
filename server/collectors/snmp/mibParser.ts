import {
  AssetInterface,
  DeviceRole,
  IndustrialProtocolRecord,
} from "../../types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../security/inputSanitizer.js";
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

/**
 * Pure MIB interpreter accepting either live SNMP varbinds or recorded walk fixtures for unit testing.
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
      });
    }
    return ifMap.get(idx)!;
  };

  const bridgePortToIfIndex = new Map<number, number>();
  const bridgePortPvid = new Map<number, number>();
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
    if (oid.startsWith("1.3.6.1.2.1.2.2.1.2.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.2.".length));
      if (Number.isInteger(idx)) {
        const desc = strVal(vb.value);
        const rec = ensureIf(idx);
        rec.description = desc;
        if (rec.name === `if-${idx}`) rec.name = desc;
      }
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.1.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.1.".length));
      if (Number.isInteger(idx)) ensureIf(idx).name = strVal(vb.value);
    } else if (oid.startsWith("1.3.6.1.2.1.2.2.1.5.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.2.2.1.5.".length));
      if (Number.isInteger(idx)) {
        const bps = Number(vb.value);
        if (Number.isFinite(bps) && bps > 0) ensureIf(idx).speed_mbps = Math.round(bps / 1_000_000);
      }
    } else if (oid.startsWith("1.3.6.1.2.1.31.1.1.1.15.")) {
      const idx = Number(oid.slice("1.3.6.1.2.1.31.1.1.1.15.".length));
      if (Number.isInteger(idx)) {
        const mbps = Number(vb.value);
        if (Number.isFinite(mbps) && mbps > 0) ensureIf(idx).speed_mbps = mbps;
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
    } else if (oid.startsWith("1.3.6.1.2.1.4.20.1.2.")) {
      const ip = oid.slice("1.3.6.1.2.1.4.20.1.2.".length);
      const idx = Number(vb.value);
      if (Number.isInteger(idx)) ensureIf(idx).ip_address = ip;
    } else if (oid.startsWith("1.3.6.1.2.1.4.22.1.2.")) {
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
    } else if (oid.startsWith("1.3.6.1.2.1.17.1.4.1.2.")) {
      const bp = Number(oid.slice("1.3.6.1.2.1.17.1.4.1.2.".length));
      const ifIdx = Number(vb.value);
      if (Number.isInteger(bp) && Number.isInteger(ifIdx)) bridgePortToIfIndex.set(bp, ifIdx);
    } else if (oid.startsWith("1.3.6.1.2.1.17.7.1.4.5.1.1.")) {
      const bp = Number(oid.slice("1.3.6.1.2.1.17.7.1.4.5.1.1.".length));
      const pvid = Number(vb.value);
      if (Number.isInteger(bp) && Number.isInteger(pvid)) bridgePortPvid.set(bp, pvid);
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
    } else if (oid.startsWith("1.0.8802.1.1.2.1.4.1.1.")) {
      const parts = oid.slice("1.0.8802.1.1.2.1.4.1.1.".length).split(".");
      if (parts.length >= 4) {
        const col = parts[0];
        const key = parts.slice(1).join(".");
        const localPortNum = Number(parts[2]) || 0;
        if (!lldpMap.has(key)) lldpMap.set(key, { localPortNum });
        const entry = lldpMap.get(key)!;
        if (col === "7") entry.remotePortId = strVal(vb.value);
        else if (col === "8") entry.remotePortDesc = strVal(vb.value);
        else if (col === "9") entry.remoteSysName = strVal(vb.value);
      }
    } else if (oid.startsWith("1.0.8802.1.1.2.1.4.2.1.3.")) {
      const parts = oid.slice("1.0.8802.1.1.2.1.4.2.1.3.".length).split(".");
      if (parts.length >= 9) {
        const key = parts.slice(0, 3).join(".");
        const mgmtIp = parts.slice(-4).join(".");
        if (lldpMap.has(key)) lldpMap.get(key)!.remoteMgmtIp = mgmtIp;
      }
    } else if (oid.startsWith("1.3.6.1.4.1.9.9.23.1.2.1.1.")) {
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
        }
      }
    } else if (oid.startsWith("1.3.6.1.2.1.47.1.1.1.1.")) {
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
    } else if (oid === "1.3.6.1.2.1.33.1.1.1.0") {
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

  const entityComponents: SnmpWalkResult["entityComponents"] = [];
  for (const ent of Array.from(entityRows.entries()).sort((a, b) => a[0] - b[0]).map(([, v]) => v)) {
    if (ent.serial && !serialNumber) serialNumber = ent.serial;
    if (ent.model && !model) model = ent.model;
    if (ent.mfg && !manufacturer) manufacturer = ent.mfg;
    if ((ent.fwRev || ent.swRev) && !firmwareVersion) firmwareVersion = ent.fwRev || ent.swRev;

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

  for (const [bp, pvid] of bridgePortPvid.entries()) {
    const ifIdx = bridgePortToIfIndex.get(bp) ?? bp;
    if (ifMap.has(ifIdx)) {
      ifMap.get(ifIdx)!.vlan_id = pvid;
    }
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
        remoteSysName: n.remoteSysName,
        remotePortId: n.remotePortId || "",
        remotePortDesc: n.remotePortDesc || "",
        remoteMgmtIp: n.remoteMgmtIp,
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
  const inferredRole = inferSnmpRole(descLow, upsMfg, upsModel, fdbTable.length, arpTable.length);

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
  arpCount: number
): DeviceRole {
  if (upsMfg || upsModel || descLow.includes("smart-ups") || descLow.includes("apc ") || descLow.includes("eaton") || descLow.includes("ups ")) {
    return "ups";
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
  if (descLow.includes("router") || descLow.includes("mikrotik") || descLow.includes("edgeos") || descLow.includes("routeros") || arpCount > 4) {
    return "router";
  }
  if (descLow.includes("fortigate") || descLow.includes("pfsense") || descLow.includes("opnsense") || descLow.includes("firewall") || descLow.includes("palo alto")) {
    return "firewall";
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
