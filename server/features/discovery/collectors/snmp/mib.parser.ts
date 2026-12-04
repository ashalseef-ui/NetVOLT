import { formatTicks, inferSnmpRole, strVal } from "./snmp.helpers.js";
import { createL1L2Accumulator, finalizeL1L2Data, processL1L2Varbind } from "./snmp.l1l2.parser.js";
import { createL3HostAccumulator, finalizeL3HostData, processL3HostVarbind } from "./snmp.l3host.parser.js";
import { SnmpWalkResult, SnmpWalkVarbind } from "./snmp.types.js";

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

  const l1l2Acc = createL1L2Accumulator();
  const l3Acc = createL3HostAccumulator();

  for (const vb of varbinds) {
    if (processL1L2Varbind(vb.oid, vb.value, l1l2Acc)) continue;
    processL3HostVarbind(vb.oid, vb.value, l1l2Acc.ifMap, l3Acc);
  }

  const l1l2 = finalizeL1L2Data(l1l2Acc);
  const l3 = finalizeL3HostData(l3Acc, l1l2Acc.ifMap, bgpLocalAs);

  const manufacturer = l1l2.manufacturer || l3Acc.upsMfg;
  const model = l1l2.model || l3Acc.upsModel;
  const firmwareVersion =
    l1l2.firmwareVersion || (l3Acc.upsMfg || l3Acc.upsModel || l3Acc.upsSwVer ? l3Acc.upsAgentVer || l3Acc.upsSwVer : undefined);

  const descLow = (sysDescr || "").toLowerCase();
  const inferredRole = inferSnmpRole(
    descLow,
    l3Acc.upsMfg,
    l3Acc.upsModel,
    l1l2.fdbTable.length,
    l3.arpTable.length,
    l3.routingPeers.length,
    l3.ipRoutes.length
  );

  const interfaces = Array.from(l1l2Acc.ifMap.values())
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
    reachable: Boolean(sysDescr || sysName || interfaces.length > 0 || l3Acc.upsModel),
    system: { sysDescr, sysObjectId, sysUpTime, sysContact, sysName, sysLocation },
    inferredRole,
    serialNumber: l1l2.serialNumber,
    model,
    manufacturer,
    firmwareVersion,
    osFamily: descLow.includes("windows") ? "Windows" : descLow.includes("linux") ? "Linux" : undefined,
    osVersion: sysDescr ? sysDescr.slice(0, 128) : undefined,
    interfaces,
    arpTable: l3.arpTable,
    fdbTable: l1l2.fdbTable,
    vlans: l1l2.vlans,
    stpBridge: l1l2.stpBridge,
    ipRoutes: l3.ipRoutes,
    routingPeers: l3.routingPeers,
    lldpNeighbors: l1l2.lldpNeighbors,
    cdpNeighbors: l1l2.cdpNeighbors,
    installedSoftware: l3.installedSoftware,
    entityComponents: l1l2.entityComponents,
    industrialRecords: l3.industrialRecords,
    hostResources: l3.hostResources,
  };
}
