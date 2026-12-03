import {
  AssetInterface,
  DeviceRole,
  HardwareComponent,
  IndustrialProtocolRecord,
  SnmpInfo,
} from "../../types/domain.js";

export interface SnmpWalkVarbind {
  oid: string;
  value: string | number | Buffer;
}

export interface SnmpLldpNeighbor {
  localPortNum: number;
  localPortName: string;
  remoteSysName: string;
  remotePortId: string;
  remotePortDesc: string;
  remoteMgmtIp?: string;
}

export interface SnmpCdpNeighbor {
  localIfIndex: number;
  remoteDeviceId: string;
  remotePort: string;
  remotePlatform: string;
  remoteIp?: string;
}

export interface SnmpWalkResult {
  reachable: boolean;
  system: SnmpInfo;
  inferredRole: DeviceRole;
  serialNumber?: string;
  model?: string;
  manufacturer?: string;
  firmwareVersion?: string;
  osFamily?: string;
  osVersion?: string;
  interfaces: Array<Omit<AssetInterface, "id" | "asset_id" | "last_seen">>;
  arpTable: Array<{ ip_address: string; mac_address: string; interface_name: string }>;
  fdbTable: Array<{
    if_index: number | null;
    port_name: string;
    mac_address: string;
    vlan_id: number | null;
  }>;
  lldpNeighbors: SnmpLldpNeighbor[];
  cdpNeighbors: SnmpCdpNeighbor[];
  installedSoftware: Array<{ name: string; version: string; install_date: string }>;
  entityComponents: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>;
  industrialRecords: IndustrialProtocolRecord[];
  hostResources: {
    cpuLoads: number[];
    memoryTotalBytes?: number;
    memoryUsedBytes?: number;
    disks: Array<{ name: string; totalBytes: number; usedBytes: number }>;
  };
}

export const SYSTEM_OIDS = [
  "1.3.6.1.2.1.1.1.0", // sysDescr
  "1.3.6.1.2.1.1.2.0", // sysObjectID
  "1.3.6.1.2.1.1.3.0", // sysUpTime
  "1.3.6.1.2.1.1.4.0", // sysContact
  "1.3.6.1.2.1.1.5.0", // sysName
  "1.3.6.1.2.1.1.6.0", // sysLocation
];

export const DEEP_WALK_SUBTREE_OIDS = [
  "1.3.6.1.2.1.2.2.1",          // ifTable
  "1.3.6.1.2.1.31.1.1.1",       // ifXTable
  "1.3.6.1.2.1.4.20.1.2",       // ipAdEntIfIndex
  "1.3.6.1.2.1.4.22.1.2",       // ipNetToMediaPhysAddress
  "1.3.6.1.2.1.17.1.4.1.2",     // dot1dBasePortIfIndex
  "1.3.6.1.2.1.17.4.3.1.2",     // dot1dTpFdbPort
  "1.3.6.1.2.1.17.7.1.2.2.1.2", // dot1qTpFdbPort
  "1.3.6.1.2.1.17.7.1.4.5.1.1", // dot1qPvid
  "1.0.8802.1.1.2.1.4.1.1",     // lldpRemTable
  "1.0.8802.1.1.2.1.4.2.1.3",   // lldpRemManAddrIfId
  "1.3.6.1.4.1.9.9.23.1.2.1.1", // cdpCacheTable
  "1.3.6.1.2.1.47.1.1.1.1",     // entPhysicalTable
  "1.3.6.1.2.1.33.1.1",         // upsIdent (UPS-MIB)
  "1.3.6.1.2.1.25.2.3.1",       // hrStorageTable
  "1.3.6.1.2.1.25.3.3.1.2",     // hrProcessorLoad
  "1.3.6.1.2.1.25.6.3.1",       // hrSWInstalledTable (Name + Date)
];
