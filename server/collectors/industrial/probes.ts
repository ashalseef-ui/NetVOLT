import dgram from "dgram";
import https from "https";
import net from "net";
import { sanitizeNetworkText } from "../../security/inputSanitizer.js";
import {
  DeviceRole,
  HardwareComponent,
  IndustrialProtocolRecord,
  OpenPort,
} from "../../types/domain.js";
import {
  buildEtherNetIpListIdentityPacket,
  parseBacnetIam,
  parseEtherNetIpListIdentity,
  parseIpmiRmcpPong,
  parseModbusDeviceIdResponse,
} from "./decoders.js";

export interface IndustrialProbeSummary {
  records: IndustrialProtocolRecord[];
  inferredRole?: DeviceRole;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  firmwareVersion?: string;
  hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>;
}

/**
 * Sends safe read-only Modbus/TCP FC 43 / MEI 14 Read Device Identification (Basic).
 */
export async function probeModbusTcp(
  ip: string,
  port = 502,
  timeoutMs = 1100
): Promise<IndustrialProtocolRecord | null> {
  const req = Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00]);
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(res);
    };

    sock.setTimeout(timeoutMs);
    sock.on("connect", () => sock.write(req));
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      const joined = Buffer.concat(chunks);
      if (joined.length >= 9) {
        const parsed = parseModbusDeviceIdResponse(joined);
        if (parsed) finish(parsed);
      }
    });
    sock.on("end", () => {
      const joined = Buffer.concat(chunks);
      finish(joined.length > 0 ? parseModbusDeviceIdResponse(joined) : null);
    });
    sock.on("timeout", () => {
      const joined = Buffer.concat(chunks);
      finish(joined.length > 0 ? parseModbusDeviceIdResponse(joined) : null);
    });
    sock.on("error", () => finish(null));
    sock.connect(port, ip);
  });
}

export async function probeEtherNetIpUdp(
  ip: string,
  timeoutMs = 750
): Promise<IndustrialProtocolRecord | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const pkt = buildEtherNetIpListIdentityPacket();

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("error", () => {
      clearTimeout(timer);
      finish(null);
    });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      finish(parseEtherNetIpListIdentity(msg, "udp"));
    });
    sock.send(pkt, 44818, ip);
  });
}

export async function probeEtherNetIpTcp(
  ip: string,
  port = 44818,
  timeoutMs = 1000
): Promise<IndustrialProtocolRecord | null> {
  const pkt = buildEtherNetIpListIdentityPacket();
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(res);
    };

    sock.setTimeout(timeoutMs);
    sock.on("connect", () => sock.write(pkt));
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      const parsed = parseEtherNetIpListIdentity(Buffer.concat(chunks), "tcp");
      if (parsed) finish(parsed);
    });
    sock.on("timeout", () => finish(null));
    sock.on("error", () => finish(null));
    sock.connect(port, ip);
  });
}

export async function probeIpmiRmcp(
  ip: string,
  timeoutMs = 650
): Promise<IndustrialProtocolRecord | null> {
  const ping = Buffer.from([
    0x06, 0x00, 0xff, 0x07,
    0x00, 0x00, 0x11, 0xbe,
    0x80, 0x01, 0x00, 0x00,
  ]);
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("error", () => {
      clearTimeout(timer);
      finish(null);
    });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      finish(parseIpmiRmcpPong(msg));
    });
    sock.send(ping, 623, ip);
  });
}

export async function probeBacnetWhoIs(
  ip: string,
  timeoutMs = 700
): Promise<IndustrialProtocolRecord | null> {
  const pkt = Buffer.from([0x81, 0x0a, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08]);
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("error", () => {
      clearTimeout(timer);
      finish(null);
    });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      finish(parseBacnetIam(msg));
    });
    sock.send(pkt, 47808, ip);
  });
}

function fetchHttpsJson(ip: string, port: number, urlPath: string, timeoutMs = 1200): Promise<any | null> {
  return new Promise((resolve) => {
    const req = https.request(
      {
        hostname: ip,
        port,
        path: urlPath,
        method: "GET",
        timeout: timeoutMs,
        rejectUnauthorized: false,
        headers: { Accept: "application/json" },
      },
      (res) => {
        if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          return resolve(null);
        }
        let body = "";
        res.on("data", (c) => {
          body += c.toString("utf8");
          if (body.length > 131072) req.destroy();
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(body));
          } catch {
            resolve(null);
          }
        });
      }
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
    req.end();
  });
}

/**
 * Probes DMTF Redfish read-only root endpoint (/redfish/v1) for server BMCs (iDRAC, iLO, Supermicro, XClarity).
 */
export async function probeRedfishRoot(
  ip: string,
  port = 443
): Promise<IndustrialProtocolRecord | null> {
  const root = await fetchHttpsJson(ip, port, "/redfish/v1");
  if (!root || typeof root !== "object" || (!root.RedfishVersion && !root["@odata.type"])) {
    return null;
  }

  const vendorRaw = root.Vendor || (root.Oem ? Object.keys(root.Oem)[0] : "") || "";
  const vendor = vendorRaw ? sanitizeNetworkText(String(vendorRaw), 64) : undefined;
  const product = root.Product ? sanitizeNetworkText(String(root.Product), 128) : undefined;
  const name = root.Name ? sanitizeNetworkText(String(root.Name), 128) : undefined;
  const redfishVer = root.RedfishVersion ? sanitizeNetworkText(String(root.RedfishVersion), 32) : undefined;

  return {
    protocol: "redfish",
    port,
    transport: "https",
    vendor,
    productName: product || name || "Redfish BMC",
    revision: redfishVer,
    deviceType: "Out-of-Band BMC (Redfish)",
    details: {
      redfish_version: redfishVer || null,
      uuid: root.UUID ? sanitizeNetworkText(String(root.UUID), 64) : null,
    },
  };
}

/**
 * Runs targeted read-only industrial/OT/BMC probes based on open TCP ports discovered on a host.
 */
export async function runIndustrialTcpProbes(
  ip: string,
  openPorts: OpenPort[]
): Promise<IndustrialProbeSummary> {
  const portSet = new Set(openPorts.map((p) => p.port));
  const records: IndustrialProtocolRecord[] = [];
  const hardware: IndustrialProbeSummary["hardware"] = [];

  const tasks: Array<Promise<void>> = [];

  if (portSet.has(502)) {
    tasks.push(
      probeModbusTcp(ip, 502).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }
  if (portSet.has(44818)) {
    tasks.push(
      probeEtherNetIpTcp(ip, 44818).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }
  if (portSet.has(443)) {
    tasks.push(
      probeRedfishRoot(ip, 443).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }

  await Promise.all(tasks);

  const passiveProtocols: Array<{
    port: number;
    protocol: IndustrialProtocolRecord["protocol"];
    deviceType: string;
  }> = [
    { port: 102, protocol: "s7comm", deviceType: "Siemens S7 / ISO-TSAP PLC" },
    { port: 4840, protocol: "opcua", deviceType: "OPC-UA Industrial Server" },
    { port: 20000, protocol: "dnp3", deviceType: "DNP3 SCADA Outstation" },
    { port: 1883, protocol: "mqtt", deviceType: "MQTT IIoT Broker" },
    { port: 8883, protocol: "mqtt", deviceType: "MQTT/TLS IIoT Broker" },
    { port: 554, protocol: "rtsp", deviceType: "RTSP IP Camera / Video Encoder" },
  ];

  for (const pp of passiveProtocols) {
    if (portSet.has(pp.port)) {
      const openPort = openPorts.find((p) => p.port === pp.port);
      records.push({
        protocol: pp.protocol,
        port: pp.port,
        transport: "tcp",
        productName: openPort?.product,
        deviceType: pp.deviceType,
      });
    }
  }

  let inferredRole: DeviceRole | undefined;
  let manufacturer: string | undefined;
  let model: string | undefined;
  let serialNumber: string | undefined;
  let firmwareVersion: string | undefined;

  for (const rec of records) {
    if (rec.vendor && !manufacturer) manufacturer = rec.vendor;
    if (rec.productName && !model) model = rec.productName;
    if (rec.serialNumber && !serialNumber) serialNumber = rec.serialNumber;
    if ((rec.firmwareVersion || rec.revision) && !firmwareVersion) {
      firmwareVersion = rec.firmwareVersion || rec.revision;
    }

    if (rec.protocol === "modbus" || rec.protocol === "s7comm" || rec.protocol === "ethernetip") {
      inferredRole = rec.deviceType?.toLowerCase().includes("hmi") ? "scada" : "plc";
    } else if (rec.protocol === "opcua" || rec.protocol === "dnp3") {
      inferredRole = inferredRole || "scada";
    } else if (rec.protocol === "bacnet" || rec.protocol === "mqtt") {
      inferredRole = inferredRole || "iot";
    } else if (rec.protocol === "redfish" || rec.protocol === "ipmi") {
      inferredRole = inferredRole || "bmc";
    } else if (rec.protocol === "rtsp") {
      inferredRole = inferredRole || "camera";
    }

    if (rec.productName || rec.vendor || rec.serialNumber) {
      hardware.push({
        component_type: "controller",
        name: rec.productName || rec.deviceType || rec.protocol.toUpperCase(),
        manufacturer: rec.vendor || "",
        model: rec.productCode || rec.productName || "",
        serial_number: rec.serialNumber || "",
        capacity_bytes: null,
        details: {
          protocol: rec.protocol,
          firmware: rec.firmwareVersion || rec.revision || null,
        },
      });
    }
  }

  return {
    records,
    inferredRole,
    manufacturer,
    model,
    serialNumber,
    firmwareVersion,
    hardware,
  };
}

export async function probeIndustrialUdp(ip: string): Promise<IndustrialProtocolRecord[]> {
  const [eip, bacnet, ipmi] = await Promise.all([
    probeEtherNetIpUdp(ip),
    probeBacnetWhoIs(ip),
    probeIpmiRmcp(ip),
  ]);
  return [eip, bacnet, ipmi].filter((x): x is IndustrialProtocolRecord => Boolean(x));
}
