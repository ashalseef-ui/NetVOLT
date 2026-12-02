import dgram from "dgram";
import { normalizeMacAddress, sanitizeNetworkText } from "../security/inputSanitizer.js";

export interface UdpDiscoveryInfo {
  netbiosName?: string;
  netbiosWorkgroup?: string;
  mac?: string;
  ssdpServer?: string;
  ssdpLocation?: string;
  mdnsHostname?: string;
  roleHint?: "printer" | "ap" | "storage" | "workstation" | "router" | "camera" | "plc" | "iot" | "bmc";
}

/**
 * Queries NetBIOS Name Service (UDP port 137) NBSTAT * for hostname, workgroup, and MAC.
 */
export async function probeNetBios(ip: string, timeoutMs = 700): Promise<UdpDiscoveryInfo | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;

    // NBSTAT wildcard query (*) packet (50 bytes)
    const txId = Math.floor(Math.random() * 0xffff);
    const packet = Buffer.from([
      (txId >> 8) & 0xff, txId & 0xff,
      0x00, 0x00, // flags
      0x00, 0x01, // 1 question
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x20, // encoded name length 32
      0x43, 0x4b, // '*'
      ...Array(30).fill(0x41), // 'A' padding
      0x00, // root null
      0x00, 0x21, // NBSTAT
      0x00, 0x01, // IN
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
        // Answer header ends around offset 56: num_names byte at index 56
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

      let roleHint: UdpDiscoveryInfo["roleHint"];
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
 * Unicast mDNS reverse PTR query on UDP 5353 for .local Apple/Linux/printer hostnames.
 */
export async function probeMdnsReverse(ip: string, timeoutMs = 600): Promise<string | null> {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const arpaLabels = [...parts.reverse(), "in-addr", "arpa"];

  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;

    const header = Buffer.from([
      0x12, 0x34, // ID
      0x00, 0x00, // standard query
      0x00, 0x01, // 1 question
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    const labelBuffers: Buffer[] = [];
    for (const lbl of arpaLabels) {
      const b = Buffer.from(lbl, "ascii");
      labelBuffers.push(Buffer.from([b.length]), b);
    }
    labelBuffers.push(Buffer.from([0x00, 0x00, 0x0c, 0x00, 0x01])); // PTR IN
    const pkt = Buffer.concat([header, ...labelBuffers]);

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

      // Simple scan for printable ".local" domain label inside DNS answer payload
      const text = buf.toString("latin1");
      const m = text.match(/([A-Za-z0-9][A-Za-z0-9\-]{1,62}\x05local)/);
      if (m) {
        const clean = sanitizeNetworkText(m[1].replace(/\x05local$/, ".local"), 128);
        return resolve(clean);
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
  return {
    netbiosName: nb?.netbiosName,
    netbiosWorkgroup: nb?.netbiosWorkgroup,
    mac: nb?.mac,
    ssdpServer: ssdp?.ssdpServer,
    ssdpLocation: ssdp?.ssdpLocation,
    mdnsHostname: mdns || undefined,
    roleHint: ssdp?.roleHint,
  };
}
