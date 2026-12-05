import dgram from "dgram";
import https from "https";
import net from "net";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import {
  DeviceRole,
  HardwareComponent,
  IndustrialProtocolRecord,
  OpenPort,
} from "../../../../core/types/domain.js";
import {
  buildEtherNetIpListIdentityPacket,
  buildOpcUaHelloPacket,
  parseBacnetIam,
  parseEtherNetIpListIdentity,
  parseIpmiRmcpPong,
  parseModbusDeviceIdResponse,
  parseOpcUaAckResponse,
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

export async function probeModbusTcp(
  ip: string,
  port = 502,
  timeoutMs = 1100,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  const req = Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2b, 0x0e, 0x01, 0x00]);
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];
    const onAbort = () => finish(null);

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      sock.destroy();
      resolve(res);
    };

    signal?.addEventListener("abort", onAbort, { once: true });
    sock.setTimeout(timeoutMs);
    sock.on("connect", () => sock.write(req));
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      const joined = Buffer.concat(chunks);
      if (joined.length >= 6) {
        const mbapLen = joined.readUInt16BE(4);
        if (joined.length >= 6 + mbapLen) {
          const parsed = parseModbusDeviceIdResponse(joined);
          if (parsed) finish(parsed);
        }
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
  timeoutMs = 750,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const pkt = buildEtherNetIpListIdentityPacket();

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };
    const onAbort = () => finish(null);

    const timer = setTimeout(() => finish(null), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    sock.on("error", () => finish(null));
    sock.on("message", (msg) => finish(parseEtherNetIpListIdentity(msg, "udp")));
    sock.send(pkt, 44818, ip);
  });
}

export async function probeEtherNetIpTcp(
  ip: string,
  port = 44818,
  timeoutMs = 1000,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  const pkt = buildEtherNetIpListIdentityPacket();
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];
    const onAbort = () => finish(null);

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      sock.destroy();
      resolve(res);
    };

    signal?.addEventListener("abort", onAbort, { once: true });
    sock.setTimeout(timeoutMs);
    sock.on("connect", () => sock.write(pkt));
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      const joined = Buffer.concat(chunks);
      if (joined.length >= 24) {
        const encapLen = joined.readUInt16LE(2);
        if (joined.length >= 24 + encapLen) {
          const parsed = parseEtherNetIpListIdentity(joined, "tcp");
          if (parsed) finish(parsed);
        }
      }
    });
    sock.on("end", () => {
      const joined = Buffer.concat(chunks);
      finish(joined.length >= 26 ? parseEtherNetIpListIdentity(joined, "tcp") : null);
    });
    sock.on("timeout", () => finish(null));
    sock.on("error", () => finish(null));
    sock.connect(port, ip);
  });
}

export async function probeIpmiRmcp(
  ip: string,
  timeoutMs = 650,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  // RMCP v1.0 header with ASF Message Class 0x06 (per DSP0136 / IPMI v2.0 spec)
  const ping = Buffer.from([
    0x06, 0x00, 0xff, 0x06,
    0x00, 0x00, 0x11, 0xbe,
    0x80, 0x01, 0x00, 0x00,
  ]);
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };
    const onAbort = () => finish(null);
    const timer = setTimeout(() => finish(null), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    sock.on("error", () => finish(null));
    sock.on("message", (msg) => finish(parseIpmiRmcpPong(msg)));
    sock.send(ping, 623, ip);
  });
}

export async function probeBacnetWhoIs(
  ip: string,
  timeoutMs = 700,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  const pkt = Buffer.from([0x81, 0x0a, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08]);
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve(res);
    };
    const onAbort = () => finish(null);
    const timer = setTimeout(() => finish(null), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    sock.on("error", () => finish(null));
    sock.on("message", (msg) => finish(parseBacnetIam(msg)));
    sock.send(pkt, 47808, ip);
  });
}

export async function probeOpcUaHello(
  ip: string,
  port = 4840,
  timeoutMs = 1000,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  if (signal?.aborted) return null;
  const pkt = buildOpcUaHelloPacket(`opc.tcp://${ip}:${port}`);
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];
    const onAbort = () => finish(null);

    const finish = (res: IndustrialProtocolRecord | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      sock.destroy();
      resolve(res);
    };

    signal?.addEventListener("abort", onAbort, { once: true });
    sock.setTimeout(timeoutMs);
    sock.on("connect", () => sock.write(pkt));
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      const joined = Buffer.concat(chunks);
      const parsed = parseOpcUaAckResponse(joined, port);
      if (parsed) finish(parsed);
    });
    sock.on("end", () => {
      const joined = Buffer.concat(chunks);
      finish(joined.length >= 16 ? parseOpcUaAckResponse(joined, port) : null);
    });
    sock.on("timeout", () => finish(null));
    sock.on("error", () => finish(null));
    sock.connect(port, ip);
  });
}

function fetchHttpsJson(
  ip: string,
  port: number,
  urlPath: string,
  timeoutMs = 1200,
  signal?: AbortSignal
): Promise<any | null> {
  if (signal?.aborted) return Promise.resolve(null);
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val: any | null) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      resolve(val);
    };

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
          return finish(null);
        }
        let body = "";
        res.on("data", (c) => {
          body += c.toString("utf8");
          if (body.length > 131072) req.destroy();
        });
        res.on("end", () => {
          try {
            finish(JSON.parse(body));
          } catch {
            finish(null);
          }
        });
      }
    );
    const onAbort = () => {
      req.destroy();
      finish(null);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.on("timeout", () => {
      req.destroy();
      finish(null);
    });
    req.on("error", () => finish(null));
    req.end();
  });
}

export async function probeRedfishRoot(
  ip: string,
  port = 443,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord | null> {
  const root = await fetchHttpsJson(ip, port, "/redfish/v1", 1200, signal);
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
      verification: "protocol_verified",
    },
  };
}

export async function runIndustrialTcpProbes(
  ip: string,
  openPorts: OpenPort[],
  signal?: AbortSignal
): Promise<IndustrialProbeSummary> {
  const portSet = new Set(openPorts.map((p) => p.port));
  const records: IndustrialProtocolRecord[] = [];
  const hardware: IndustrialProbeSummary["hardware"] = [];

  if (signal?.aborted) {
    return { records, hardware };
  }

  const tasks: Array<Promise<void>> = [];
  let opcuaVerified = false;

  if (portSet.has(502)) {
    tasks.push(
      probeModbusTcp(ip, 502, 1100, signal).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }
  if (portSet.has(44818)) {
    tasks.push(
      probeEtherNetIpTcp(ip, 44818, 1000, signal).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }
  if (portSet.has(4840)) {
    tasks.push(
      probeOpcUaHello(ip, 4840, 1000, signal).then((rec) => {
        if (rec) {
          opcuaVerified = true;
          records.push(rec);
        }
      })
    );
  }
  if (portSet.has(443)) {
    tasks.push(
      probeRedfishRoot(ip, 443, signal).then((rec) => {
        if (rec) records.push(rec);
      })
    );
  }

  await Promise.all(tasks);
  if (signal?.aborted) {
    return { records, hardware };
  }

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
    if (pp.port === 4840 && opcuaVerified) continue;
    if (portSet.has(pp.port)) {
      const openPort = openPorts.find((p) => p.port === pp.port);
      const isRtspVerified =
        pp.protocol === "rtsp" && typeof openPort?.banner === "string" && /^RTSP\/\d/i.test(openPort.banner);
      records.push({
        protocol: pp.protocol,
        port: pp.port,
        transport: "tcp",
        productName: openPort?.product,
        deviceType: pp.deviceType,
        details: isRtspVerified
          ? { verification: "protocol_verified", banner: openPort?.banner || null }
          : { verification: "port_only", note: "TCP port open; handshake not verified" },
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
          verification: rec.details?.verification || "port_only",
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

export async function probeIndustrialUdp(
  ip: string,
  signal?: AbortSignal
): Promise<IndustrialProtocolRecord[]> {
  if (signal?.aborted) return [];
  const [eip, bacnet, ipmi] = await Promise.all([
    probeEtherNetIpUdp(ip, 750, signal),
    probeBacnetWhoIs(ip, 700, signal),
    probeIpmiRmcp(ip, 650, signal),
  ]);
  return [eip, bacnet, ipmi].filter((x): x is IndustrialProtocolRecord => Boolean(x));
}
