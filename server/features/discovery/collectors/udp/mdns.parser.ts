import dgram from "dgram";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { ParsedMdnsPacket, UdpDiscoveryInfo, UdpRoleHint } from "./udp.types.js";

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
    offset = qName.nextOffset + 4;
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
      ipv4s.add(`${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`);
    } else if (rrType === 12) {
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
      const target = parseDnsName(buf, rdataStart + 6);
      if (target?.name) {
        const clean = sanitizeNetworkText(target.name, 128);
        if (clean) hostnames.add(clean);
      }
      if (rrName.name) {
        serviceInstances.add(sanitizeNetworkText(rrName.name, 128));
      }
    } else if (rrType === 16) {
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

export function classifyMdnsMobileAndDevice(parsed: ParsedMdnsPacket): Partial<UdpDiscoveryInfo> {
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
    0x00, 0x00,
    0x00, 0x00,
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
        0x01,
      ])
    );
  }
  return Buffer.concat(chunks);
}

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

export async function probeMdnsReverse(ip: string, timeoutMs = 600): Promise<string | null> {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const arpaName = `${[...parts].reverse().join(".")}.in-addr.arpa`;

  return new Promise((resolve) => {
    let sock: dgram.Socket | null = null;
    let settled = false;
    const pkt = buildMdnsQueryPacket([arpaName], 12);
    let timer: NodeJS.Timeout | null = null;

    const finish = (result: string | null) => {
      if (settled) return;
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      try {
        sock?.close();
      } catch {
        // ignore close error
      }
      resolve(result);
    };

    try {
      sock = dgram.createSocket("udp4");
    } catch {
      return resolve(null);
    }

    timer = setTimeout(() => finish(null), timeoutMs);

    sock.on("error", () => finish(null));

    sock.on("message", (buf) => {
      const parsed = parseMdnsResponsePacket(buf);
      finish(parsed && parsed.hostnames.length > 0 ? parsed.hostnames[0] : null);
    });

    try {
      sock.send(pkt, 5353, ip, (err) => {
        if (err) finish(null);
      });
    } catch {
      finish(null);
    }
  });
}
