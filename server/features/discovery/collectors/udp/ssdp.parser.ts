import dgram from "dgram";
import http from "http";
import { isPrivateRfc1918 } from "../../../../core/net/ipRange.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { UdpDiscoveryInfo, UdpRoleHint } from "./udp.types.js";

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

export async function probeSsdp(ip: string, timeoutMs = 650): Promise<UdpDiscoveryInfo | null> {
  return new Promise((resolve) => {
    let sock: dgram.Socket | null = null;
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    const msg = Buffer.from(
      `M-SEARCH * HTTP/1.1\r\nHOST: ${ip}:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n`,
      "ascii"
    );

    const finish = (res: UdpDiscoveryInfo | null) => {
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
      resolve(res);
    };

    try {
      sock = dgram.createSocket("udp4");
    } catch {
      return resolve(null);
    }

    timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("error", () => finish(null));

    sock.on("message", (buf) => {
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

      finish(ssdpServer || ssdpLocation ? { ssdpServer, ssdpLocation, roleHint } : null);
    });

    try {
      sock.send(msg, 1900, ip, (err) => {
        if (err) finish(null);
      });
    } catch {
      finish(null);
    }
  });
}
