import dgram from "dgram";
import http from "http";
import { normalizeMacAddress, sanitizeNetworkText } from "../security/inputSanitizer.js";
import { isPrivateRfc1918 } from "../ipRange.js";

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

/**
 * Decodes an RFC 1035 DNS wire name including compression pointers (0xC0xx).
 */
export function parseDnsName(
  buf: Buffer,
  startOffset: number
): { name: string; nextOffset: number } | null {
  const labels: string[] = [];
  let offset = startOffset;
  let jumped = false;
  let nextOffset = startOffset;
  let hops = 0;

  while (offset < buf.length && hops < 32) {
    hops++;
    const len = buf[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      return { name: labels.join("."), nextOffset };
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) return null;
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (!jumped) {
        nextOffset = offset + 2;
        jumped = true;
      }
      if (ptr >= buf.length || ptr === offset) return null;
      offset = ptr;
      continue;
    }
    if (len > 63 || offset + 1 + len > buf.length) return null;
    const rawLabel = buf.subarray(offset + 1, offset + 1 + len).toString("utf8");
    labels.push(rawLabel);
    offset += 1 + len;
    if (!jumped) nextOffset = offset;
  }

  return null;
}

function parseDnsTxtRecords(rdata: Buffer): Record<string, string> {
  const txt: Record<string, string> = {};
  let pos = 0;
  while (pos < rdata.length) {
    const len = rdata[pos++];
    if (pos + len > rdata.length) break;
    const entry = rdata.subarray(pos, pos + len).toString("utf8");
    pos += len;
    const eq = entry.indexOf("=");
    if (eq > 0) {
      const k = sanitizeNetworkText(entry.slice(0, eq), 48);
      const v = sanitizeNetworkText(entry.slice(eq + 1), 128);
      if (k && v) txt[k] = v;
    }
  }
  return txt;
}

/**
 * Pure RFC 1035 / RFC 6762 mDNS response parser extracting IPs, hostnames, SRV targets, and TXT metadata.
 */
export function parseMdnsResponsePacket(buf: Buffer): ParsedMdnsPacket | null {
  if (buf.length < 12) return null;
  const qdCount = buf.readUInt16BE(4);
  const anCount = buf.readUInt16BE(6);
  const nsCount = buf.readUInt16BE(8);
  const arCount = buf.readUInt16BE(10);
  const totalRr = anCount + nsCount + arCount;

  let offset = 12;
  for (let i = 0; i < qdCount && offset < buf.length; i++) {
    const qName = parseDnsName(buf, offset);
    if (!qName) return null;
    offset = qName.nextOffset + 4; // QTYPE + QCLASS
  }

  const ipv4s = new Set<string>();
  const hostnames = new Set<string>();
  const serviceInstances = new Set<string>();
  const txt: Record<string, string> = {};

  for (let i = 0; i < totalRr && offset + 10 <= buf.length; i++) {
    const rrName = parseDnsName(buf, offset);
    if (!rrName) break;
    offset = rrName.nextOffset;
    if (offset + 10 > buf.length) break;

    const rrType = buf.readUInt16BE(offset);
    const rdLength = buf.readUInt16BE(offset + 8);
    offset += 10;
    if (offset + rdLength > buf.length) break;

    const rdataStart = offset;
    const rdata = buf.subarray(rdataStart, rdataStart + rdLength);

    if (rrName.name.toLowerCase().endsWith(".local") && !rrName.name.includes("._tcp.") && !rrName.name.includes("._udp.")) {
      const clean = sanitizeNetworkText(rrName.name, 128);
      if (clean) hostnames.add(clean);
    }

    if (rrType === 1 && rdLength === 4) {
      // A record
      ipv4s.add(`${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`);
    } else if (rrType === 12) {
      // PTR record
      const target = parseDnsName(buf, rdataStart);
      if (target?.name) {
        const clean = sanitizeNetworkText(target.name, 128);
        if (clean.includes("._tcp.") || clean.includes("._udp.")) {
          serviceInstances.add(clean);
        } else if (clean.toLowerCase().endsWith(".local")) {
          hostnames.add(clean);
        }
      }
    } else if (rrType === 33 && rdLength > 6) {
      // SRV record: priority(2) + weight(2) + port(2) + target
      const target = parseDnsName(buf, rdataStart + 6);
      if (target?.name) {
        const clean = sanitizeNetworkText(target.name, 128);
        if (clean) hostnames.add(clean);
      }
      if (rrName.name) {
        serviceInstances.add(sanitizeNetworkText(rrName.name, 128));
      }
    } else if (rrType === 16) {
      // TXT record
      const parsedTxt = parseDnsTxtRecords(rdata);
      Object.assign(txt, parsedTxt);
    }

    offset = rdataStart + rdLength;
  }

  return {
    ipv4s: Array.from(ipv4s),
    hostnames: Array.from(hostnames),
    serviceInstances: Array.from(serviceInstances),
    txt,
  };
}

/**
 * Extracts UPnP device description metadata from XML responses at SSDP LOCATION URLs.
 */
export function extractUpnpXmlMetadata(xml: string): {
  friendlyName?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  deviceType?: string;
} {
  const readTag = (tag: string): string | undefined => {
    const match = xml.match(new RegExp(`<${tag}[^>]*>([^<]{1,160})</${tag}>`, "i"));
    if (!match) return undefined;
    const cleaned = sanitizeNetworkText(match[1], 128);
    return cleaned || undefined;
  };

  const friendlyName = readTag("friendlyName");
  const manufacturer = readTag("manufacturer");
  const modelName = readTag("modelName");
  const modelNumber = readTag("modelNumber");
  const serialNumber = readTag("serialNumber");
  const deviceType = readTag("deviceType");

  const model =
    modelName && modelNumber && !modelName.includes(modelNumber)
      ? `${modelName} (${modelNumber})`
      : modelName || modelNumber;

  return { friendlyName, manufacturer, model, serialNumber, deviceType };
}

export async function fetchUpnpDeviceDescription(
  locationUrl: string,
  expectedIp?: string,
  timeoutMs = 850
): Promise<Partial<UdpDiscoveryInfo> | null> {
  try {
    const parsed = new URL(locationUrl);
    if (parsed.protocol !== "http:") return null;
    if (expectedIp && parsed.hostname !== expectedIp) return null;
    if (!isPrivateRfc1918(parsed.hostname) && parsed.hostname !== "127.0.0.1") return null;

    const xml = await new Promise<string | null>((resolve) => {
      const req = http.get(
        locationUrl,
        { timeout: timeoutMs },
        (res) => {
          if (res.statusCode && res.statusCode >= 400) {
            res.resume();
            return resolve(null);
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total <= 32768) chunks.push(chunk);
          });
          res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
          res.on("error", () => resolve(null));
        }
      );
      req.on("timeout", () => {
        req.destroy();
        resolve(null);
      });
      req.on("error", () => resolve(null));
    });

    if (!xml) return null;
    const meta = extractUpnpXmlMetadata(xml);
    const low = `${meta.deviceType || ""} ${meta.model || ""} ${meta.friendlyName || ""}`.toLowerCase();
    let roleHint: UdpRoleHint | undefined;
    if (low.includes("printer")) roleHint = "printer";
    else if (low.includes("internetgateway") || low.includes("router")) roleHint = "router";
    else if (low.includes("camera") || low.includes("nvr")) roleHint = "camera";
    else if (low.includes("nas") || low.includes("mediaserver")) roleHint = "storage";
    else if (low.includes("iphone") || low.includes("ipad") || low.includes("android") || low.includes("phone")) roleHint = "mobile";

    return {
      mdnsHostname: meta.friendlyName,
      manufacturer: meta.manufacturer,
      model: meta.model,
      serialNumber: meta.serialNumber,
      roleHint,
    };
  } catch {
    return null;
  }
}

function classifyMdnsMobileAndDevice(parsed: ParsedMdnsPacket): Partial<UdpDiscoveryInfo> {
  const joined = [
    ...parsed.hostnames,
    ...parsed.serviceInstances,
    ...Object.entries(parsed.txt).map(([k, v]) => `${k}=${v}`),
  ]
    .join(" ")
    .toLowerCase();

  const mdnsHostname =
    parsed.hostnames.find((h) => !h.includes("._")) || parsed.hostnames[0] || parsed.txt.fn;
  const rawModel = parsed.txt.model || parsed.txt.md || parsed.txt.rpMd || parsed.txt.ty;
  const osVersion = parsed.txt.osvers || undefined;
  const services = parsed.serviceInstances.slice(0, 12);

  let manufacturer: string | undefined;
  let osFamily: string | undefined;
  let roleHint: UdpRoleHint | undefined;

  if (
    /iphone|ipad|ipod|_apple-mobdev2|_companion-link/.test(joined) ||
    /^(iphone|ipad)\d/i.test(rawModel || "")
  ) {
    manufacturer = "Apple, Inc.";
    if (/iphone|ipad|ipod/.test(joined) || /^(iphone|ipad)\d/i.test(rawModel || "")) {
      osFamily = /ipad/i.test(joined + (rawModel || "")) ? "iPadOS" : "iOS";
      roleHint = "mobile";
    } else if (/macbook|imac|macmini|macstudio|mac/i.test(rawModel || "")) {
      osFamily = "macOS";
      roleHint = "workstation";
    }
  } else if (/_adb-tls-connect|android|pixel|galaxy|xiaomi|oneplus|redmi/.test(joined)) {
    osFamily = "Android";
    roleHint = "mobile";
    if (joined.includes("pixel")) manufacturer = "Google, Inc.";
    else if (joined.includes("galaxy") || joined.includes("samsung")) manufacturer = "Samsung Electronics";
    else if (joined.includes("xiaomi") || joined.includes("redmi")) manufacturer = "Xiaomi Communications";
    else if (joined.includes("oneplus")) manufacturer = "OnePlus Technology";
  } else if (joined.includes("_ipp.") || joined.includes("_printer.")) {
    roleHint = "printer";
  } else if (joined.includes("_googlecast.")) {
    manufacturer = manufacturer || "Google, Inc.";
    roleHint = roleHint || "iot";
  } else if (joined.includes("_smb.") || joined.includes("_afpovertcp.")) {
    roleHint = roleHint || "storage";
  }

  return {
    mdnsHostname: mdnsHostname ? sanitizeNetworkText(mdnsHostname, 128) : undefined,
    manufacturer,
    model: rawModel ? sanitizeNetworkText(rawModel, 96) : undefined,
    osFamily,
    osVersion,
    services,
    roleHint,
  };
}

function buildMdnsQueryPacket(names: string[], qType = 12): Buffer {
  const header = Buffer.from([
    0x00, 0x00, // mDNS TX ID = 0
    0x00, 0x00, // Standard query
    (names.length >> 8) & 0xff,
    names.length & 0xff,
    0x00, 0x00,
    0x00, 0x00,
    0x00, 0x00,
  ]);

  const chunks: Buffer[] = [header];
  for (const name of names) {
    for (const lbl of name.split(".").filter(Boolean)) {
      const b = Buffer.from(lbl, "utf8");
      chunks.push(Buffer.from([b.length]), b);
    }
    chunks.push(
      Buffer.from([
        0x00,
        (qType >> 8) & 0xff,
        qType & 0xff,
        0x00,
        0x01, // IN (unicast response bit unset so hosts reply cleanly)
      ])
    );
  }
  return Buffer.concat(chunks);
}

/**
 * Broadcasts mDNS browse queries on 224.0.0.251:5353 to discover iOS, Android, macOS, Cast, and smart LAN devices.
 */
export async function runLanMdnsBrowse(
  timeoutMs = 1200
): Promise<Map<string, UdpDiscoveryInfo>> {
  const map = new Map<string, UdpDiscoveryInfo>();

  return new Promise((resolve) => {
    let sock: dgram.Socket | null = null;
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        sock?.close();
      } catch {
        // ignore close error
      }
      resolve(map);
    };

    try {
      sock = dgram.createSocket({ type: "udp4", reuseAddr: true });
    } catch {
      return resolve(map);
    }

    const timer = setTimeout(finish, timeoutMs);
    sock.on("error", () => {
      clearTimeout(timer);
      finish();
    });

    sock.on("message", (msg, rinfo) => {
      const parsed = parseMdnsResponsePacket(msg);
      if (!parsed) return;
      const info = classifyMdnsMobileAndDevice(parsed);
      const targetIps = parsed.ipv4s.length > 0 ? parsed.ipv4s : [rinfo.address];
      for (const ip of targetIps) {
        if (!ip || ip === "0.0.0.0") continue;
        const prev = map.get(ip) || {};
        map.set(ip, {
          ...prev,
          mdnsHostname: prev.mdnsHostname || info.mdnsHostname,
          manufacturer: prev.manufacturer || info.manufacturer,
          model: prev.model || info.model,
          osFamily: prev.osFamily || info.osFamily,
          osVersion: prev.osVersion || info.osVersion,
          roleHint: prev.roleHint || info.roleHint,
          services: Array.from(new Set([...(prev.services || []), ...(info.services || [])])),
        });
      }
    });

    try {
      sock.bind(0, () => {
        try {
          sock?.setMulticastTTL(255);
        } catch {
          // ignore
        }
        const servicesPacket = buildMdnsQueryPacket([
          "_device-info._tcp.local",
          "_companion-link._tcp.local",
          "_apple-mobdev2._tcp.local",
          "_airplay._tcp.local",
          "_googlecast._tcp.local",
          "_adb-tls-connect._tcp.local",
          "_services._dns-sd._udp.local",
        ]);
        try {
          sock?.send(servicesPacket, 5353, "224.0.0.251");
        } catch {
          clearTimeout(timer);
          finish();
        }
      });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}

/**
 * Multicast SSDP M-SEARCH across 239.255.255.250:1900 to spot UPnP phones, TVs, routers, and cameras.
 */
export async function runLanSsdpBrowse(
  timeoutMs = 1000
): Promise<Map<string, UdpDiscoveryInfo>> {
  const map = new Map<string, UdpDiscoveryInfo>();

  return new Promise((resolve) => {
    let sock: dgram.Socket | null = null;
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        sock?.close();
      } catch {
        // ignore
      }
      resolve(map);
    };

    try {
      sock = dgram.createSocket({ type: "udp4", reuseAddr: true });
    } catch {
      return resolve(map);
    }

    const timer = setTimeout(finish, timeoutMs);
    sock.on("error", () => {
      clearTimeout(timer);
      finish();
    });

    sock.on("message", (buf, rinfo) => {
      const text = buf.toString("utf8");
      const serverMatch = text.match(/^SERVER:\s*(.+)$/im);
      const locMatch = text.match(/^LOCATION:\s*(.+)$/im);
      const ssdpServer = serverMatch ? sanitizeNetworkText(serverMatch[1], 128) : undefined;
      const ssdpLocation = locMatch ? sanitizeNetworkText(locMatch[1], 256) : undefined;
      if (!ssdpServer && !ssdpLocation) return;

      const low = (ssdpServer || "").toLowerCase();
      let roleHint: UdpRoleHint | undefined;
      if (low.includes("printer")) roleHint = "printer";
      else if (low.includes("router") || low.includes("igd")) roleHint = "router";
      else if (low.includes("synology") || low.includes("qnap") || low.includes("nas")) roleHint = "storage";
      else if (low.includes("axis") || low.includes("hikvision") || low.includes("dahua") || low.includes("camera") || low.includes("onvif")) roleHint = "camera";
      else if (low.includes("android") || low.includes("ios") || low.includes("darwin")) roleHint = "iot";

      const prev = map.get(rinfo.address) || {};
      map.set(rinfo.address, {
        ...prev,
        ssdpServer: prev.ssdpServer || ssdpServer,
        ssdpLocation: prev.ssdpLocation || ssdpLocation,
        roleHint: prev.roleHint || roleHint,
      });
    });

    try {
      sock.bind(0, () => {
        const msg = Buffer.from(
          `M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n`,
          "ascii"
        );
        try {
          sock?.send(msg, 1900, "239.255.255.250");
        } catch {
          clearTimeout(timer);
          finish();
        }
      });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}

/**
 * Queries NetBIOS Name Service (UDP port 137) NBSTAT * for hostname, workgroup, and MAC.
 */
export async function probeNetBios(ip: string, timeoutMs = 700): Promise<UdpDiscoveryInfo | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;

    const txId = Math.floor(Math.random() * 0xffff);
    const packet = Buffer.from([
      (txId >> 8) & 0xff, txId & 0xff,
      0x00, 0x00,
      0x00, 0x01,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x20,
      0x43, 0x4b,
      ...Array(30).fill(0x41),
      0x00,
      0x00, 0x21,
      0x00, 0x01,
    ]);

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.close();
        resolve(null);
      }
    }, timeoutMs);

    sock.on("error", () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        sock.close();
        resolve(null);
      }
    });

    sock.on("message", (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.close();
      try {
        if (msg.length < 58) return resolve(null);
        const numNames = msg[56];
        let offset = 57;
        let machineName: string | undefined;
        let workgroup: string | undefined;

        for (let i = 0; i < numNames && offset + 18 <= msg.length; i++) {
          const rawName = msg.subarray(offset, offset + 15).toString("ascii").trim();
          const suffix = msg[offset + 15];
          const flags = msg.readUInt16BE(offset + 16);
          const isGroup = (flags & 0x8000) !== 0;

          if (!isGroup && suffix === 0x00 && !machineName) {
            machineName = sanitizeNetworkText(rawName, 64);
          } else if (isGroup && suffix === 0x00 && !workgroup) {
            workgroup = sanitizeNetworkText(rawName, 64);
          }
          offset += 18;
        }

        let mac: string | undefined;
        if (offset + 6 <= msg.length) {
          const macBytes = msg.subarray(offset, offset + 6);
          const candidate = Array.from(macBytes)
            .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
            .join(":");
          if (candidate !== "00:00:00:00:00:00") {
            mac = normalizeMacAddress(candidate);
          }
        }

        if (!machineName && !mac) return resolve(null);
        resolve({
          netbiosName: machineName,
          netbiosWorkgroup: workgroup,
          mac,
        });
      } catch {
        resolve(null);
      }
    });

    sock.send(packet, 137, ip);
  });
}

/**
 * Unicast SSDP/UPnP M-SEARCH probe on UDP port 1900 for routers, NAS, printers, and IoT devices.
 */
export async function probeSsdp(ip: string, timeoutMs = 650): Promise<UdpDiscoveryInfo | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const msg = Buffer.from(
      `M-SEARCH * HTTP/1.1\r\nHOST: ${ip}:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n`,
      "ascii"
    );

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.close();
        resolve(null);
      }
    }, timeoutMs);

    sock.on("error", () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        sock.close();
        resolve(null);
      }
    });

    sock.on("message", (buf) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.close();

      const text = buf.toString("utf8");
      const serverMatch = text.match(/^SERVER:\s*(.+)$/im);
      const locMatch = text.match(/^LOCATION:\s*(.+)$/im);
      const ssdpServer = serverMatch ? sanitizeNetworkText(serverMatch[1], 128) : undefined;
      const ssdpLocation = locMatch ? sanitizeNetworkText(locMatch[1], 256) : undefined;

      let roleHint: UdpRoleHint | undefined;
      const low = (ssdpServer || "").toLowerCase();
      if (low.includes("printer")) roleHint = "printer";
      else if (low.includes("router") || low.includes("igd")) roleHint = "router";
      else if (low.includes("synology") || low.includes("qnap") || low.includes("nas")) roleHint = "storage";
      else if (low.includes("axis") || low.includes("hikvision") || low.includes("dahua") || low.includes("camera") || low.includes("onvif")) roleHint = "camera";
      else if (low.includes("idrac") || low.includes("ilo") || low.includes("bmc")) roleHint = "bmc";
      else if (low.includes("siemens") || low.includes("rockwell") || low.includes("schneider")) roleHint = "plc";

      resolve(ssdpServer || ssdpLocation ? { ssdpServer, ssdpLocation, roleHint } : null);
    });

    sock.send(msg, 1900, ip);
  });
}

/**
 * Unicast mDNS reverse PTR query on UDP 5353 with RFC 1035 packet & compression pointer decoding.
 */
export async function probeMdnsReverse(ip: string, timeoutMs = 600): Promise<string | null> {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const arpaName = `${[...parts].reverse().join(".")}.in-addr.arpa`;

  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const pkt = buildMdnsQueryPacket([arpaName], 12);

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.close();
        resolve(null);
      }
    }, timeoutMs);

    sock.on("error", () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        sock.close();
        resolve(null);
      }
    });

    sock.on("message", (buf) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.close();

      const parsed = parseMdnsResponsePacket(buf);
      if (parsed && parsed.hostnames.length > 0) {
        return resolve(parsed.hostnames[0]);
      }
      resolve(null);
    });

    sock.send(pkt, 5353, ip);
  });
}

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
