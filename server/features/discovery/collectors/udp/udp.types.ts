export type UdpRoleHint =
  | "printer"
  | "ap"
  | "storage"
  | "workstation"
  | "router"
  | "camera"
  | "plc"
  | "iot"
  | "bmc"
  | "mobile";

export interface UdpDiscoveryInfo {
  netbiosName?: string;
  netbiosWorkgroup?: string;
  mac?: string;
  ssdpServer?: string;
  ssdpLocation?: string;
  mdnsHostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  osFamily?: string;
  osVersion?: string;
  services?: string[];
  roleHint?: UdpRoleHint;
}

export interface ParsedMdnsPacket {
  ipv4s: string[];
  hostnames: string[];
  serviceInstances: string[];
  txt: Record<string, string>;
}
