import { parseDnsName, parseMdnsResponsePacket, probeMdnsReverse, runLanMdnsBrowse } from "./mdns.parser.js";
import { probeNetBios } from "./netbios.probe.js";
import { extractUpnpXmlMetadata, fetchUpnpDeviceDescription, probeSsdp, runLanSsdpBrowse } from "./ssdp.parser.js";
import type { ParsedMdnsPacket, UdpDiscoveryInfo, UdpRoleHint } from "./udp.types.js";

export type { ParsedMdnsPacket, UdpDiscoveryInfo, UdpRoleHint };
export {
  parseDnsName,
  parseMdnsResponsePacket,
  runLanMdnsBrowse,
  probeMdnsReverse,
  extractUpnpXmlMetadata,
  fetchUpnpDeviceDescription,
  runLanSsdpBrowse,
  probeSsdp,
  probeNetBios,
};

export async function runUdpDiscoveryProbes(ip: string): Promise<UdpDiscoveryInfo> {
  const [nb, ssdp, mdns] = await Promise.all([
    probeNetBios(ip),
    probeSsdp(ip),
    probeMdnsReverse(ip),
  ]);

  let upnpMeta: Partial<UdpDiscoveryInfo> | null = null;
  if (ssdp?.ssdpLocation) {
    upnpMeta = await fetchUpnpDeviceDescription(ssdp.ssdpLocation, ip);
  }

  return {
    netbiosName: nb?.netbiosName,
    netbiosWorkgroup: nb?.netbiosWorkgroup,
    mac: nb?.mac,
    ssdpServer: ssdp?.ssdpServer,
    ssdpLocation: ssdp?.ssdpLocation,
    mdnsHostname: mdns || upnpMeta?.mdnsHostname || undefined,
    manufacturer: upnpMeta?.manufacturer,
    model: upnpMeta?.model,
    serialNumber: upnpMeta?.serialNumber,
    roleHint: upnpMeta?.roleHint || ssdp?.roleHint,
  };
}
