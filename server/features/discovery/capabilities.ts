import { ScannerCapability } from "../../core/types/domain.js";
import { checkArpCapability } from "./collectors/arp/arp.collector.js";
import { checkPingCapability } from "./collectors/icmp/icmp.collector.js";
import { checkNmapAvailable } from "./collectors/nmap/nmap.collector.js";
import { getWinRmSupportMatrix } from "./collectors/winrm/winrm.collector.js";

export async function getScannerCapabilities(): Promise<ScannerCapability[]> {
  const [icmp, arp, nmap] = await Promise.all([
    checkPingCapability(),
    checkArpCapability(),
    checkNmapAvailable(),
  ]);
  const winMatrix = getWinRmSupportMatrix();

  return [
    {
      id: "icmp",
      name: "ICMP Ping + PTR DNS",
      available: icmp.available,
      requiresElevation: icmp.requiresElevation,
      details: icmp.details,
    },
    {
      id: "ports",
      name: "TCP Ports + OT / BMC / TLS",
      available: true,
      details:
        "TCP connect + banners (HTTP/SSH/RTSP), TLS X.509, handshake-verified Modbus/TCP (502), EtherNet/IP (44818), OPC-UA HEL (4840), Redfish BMC (443), plus port-classified S7/DNP3/MQTT",
    },
    {
      id: "arp",
      name: "OS ARP / NDP Neighbor Table",
      available: arp.available,
      requiresElevation: arp.requiresElevation,
      details: arp.details,
    },
    {
      id: "udp_discovery",
      name: "UDP Host & Industrial Probes",
      available: true,
      details:
        "NetBIOS (137), mDNS (5353), SSDP (1900), EtherNet/IP CIP (44818), BACnet/IP I-Am (47808), IPMI ASF RMCP (623)",
    },
    {
      id: "snmp",
      name: "SNMP v1/v2c/v3 Walk",
      available: true,
      details:
        "Auto v2c->v1 fallback, sequential walk queries, MIB-II, IF-MIB, BRIDGE/Q-BRIDGE FDB, LLDP, CDP, ENTITY & UPS-MIB",
    },
    {
      id: "ssh",
      name: "Linux / Network SSHv2",
      available: true,
      details:
        "Agentless ssh2 hardware, package, service & socket audit with TOFU SHA-256 host-key checks",
    },
    {
      id: "winrm",
      name: "Windows WinRM / CIM",
      available: winMatrix.remoteWinRmAvailable || winMatrix.localPowerShellCimAvailable,
      details: winMatrix.supportedModes[0],
    },
    {
      id: "nmap",
      name: "Nmap XML Integration",
      available: nmap.available,
      details: nmap.reason,
    },
  ];
}
