import { sanitizeNetworkText } from "../../security/inputSanitizer.js";
import { DeviceRole, IndustrialProtocolRecord } from "../../types/domain.js";

// Official ODVA CIP Vendor IDs (subset of common industrial/automation vendors)
export const ODVA_VENDOR_MAP: Record<number, string> = {
  1: "Rockwell Automation / Allen-Bradley",
  2: "Namco Controls",
  7: "SMC Corporation",
  19: "SICK AG",
  40: "WAGO Kontakttechnik",
  47: "Omron Corporation",
  50: "Siemens AG",
  52: "Festo",
  77: "Parker Hannifin",
  90: "Bosch Rexroth",
  108: "ABB",
  145: "Endress+Hauser",
  243: "Schneider Electric",
  256: "Keyence",
  283: "Phoenix Contact",
  289: "Danfoss",
  305: "ProSoft Technology",
  311: "Beckhoff Automation",
  345: "Moxa Inc.",
  400: "Cognex",
  562: "Turck",
  668: "Belden / Hirschmann",
  772: "Mitsubishi Electric",
  808: "B&R Industrial Automation",
  1255: "Red Lion Controls",
};

export const CIP_DEVICE_TYPES: Record<number, { label: string; role: DeviceRole }> = {
  2: { label: "AC Drive", role: "iot" },
  3: { label: "Motor Overload", role: "iot" },
  4: { label: "Limit Switch", role: "iot" },
  7: { label: "General Purpose Discrete I/O", role: "iot" },
  10: { label: "Analog I/O Block", role: "iot" },
  12: { label: "Communications Adapter", role: "plc" },
  14: { label: "Programmable Logic Controller (PLC)", role: "plc" },
  19: { label: "HMI / Operator Interface", role: "scada" },
  22: { label: "Safety Discrete I/O", role: "plc" },
  24: { label: "Human-Machine Interface", role: "scada" },
  43: { label: "Generic CIP Device", role: "iot" },
};

export const BACNET_VENDOR_MAP: Record<number, string> = {
  5: "Johnson Controls",
  7: "Siemens Building Technologies",
  8: "Delta Controls",
  10: "Schneider Electric",
  14: "Honeywell",
  18: "Alerton",
  24: "Automated Logic",
  36: "Trane",
  95: "Reliable Controls",
  171: "Distech Controls",
  260: "Loytec",
};

export function buildEtherNetIpListIdentityPacket(): Buffer {
  const pkt = Buffer.alloc(24, 0);
  pkt.writeUInt16LE(0x0063, 0); // ListIdentity
  return pkt;
}

/**
 * Pure parser for Modbus/TCP FC 43 (0x2B) / MEI 14 (0x0E) Read Device Identification responses.
 */
export function parseModbusDeviceIdResponse(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 9) return null;
  const unitId = buf[6];
  const fc = buf[7];

  if (fc === 0xab && buf.length >= 9) {
    return {
      protocol: "modbus",
      port: 502,
      transport: "tcp",
      deviceType: "Modbus/TCP Server (Exception on MEI 14)",
      details: { unit_id: unitId, exception_code: buf[8] },
    };
  }

  if (fc !== 0x2b || buf.length < 14 || buf[8] !== 0x0e) {
    return null;
  }

  const conformityLevel = buf[10];
  const numObjects = buf[13];
  let offset = 14;
  let vendor: string | undefined;
  let productCode: string | undefined;
  let revision: string | undefined;
  let productName: string | undefined;
  let modelName: string | undefined;

  for (let i = 0; i < numObjects && offset + 2 <= buf.length; i++) {
    const objId = buf[offset];
    const objLen = buf[offset + 1];
    offset += 2;
    if (offset + objLen > buf.length) break;
    const val = sanitizeNetworkText(buf.subarray(offset, offset + objLen).toString("utf8"), 128);
    offset += objLen;

    if (objId === 0x00 && val) vendor = val;
    else if (objId === 0x01 && val) productCode = val;
    else if (objId === 0x02 && val) revision = val;
    else if (objId === 0x04 && val) productName = val;
    else if (objId === 0x05 && val) modelName = val;
  }

  return {
    protocol: "modbus",
    port: 502,
    transport: "tcp",
    vendor,
    productCode,
    productName: productName || modelName || productCode,
    revision,
    firmwareVersion: revision,
    deviceType: "Modbus/TCP Industrial Controller",
    details: { unit_id: unitId, conformity_level: conformityLevel },
  };
}

/**
 * Pure parser for ODVA EtherNet/IP ListIdentity (command 0x0063) response.
 */
export function parseEtherNetIpListIdentity(
  buf: Buffer,
  transport: "tcp" | "udp" = "udp"
): IndustrialProtocolRecord | null {
  if (buf.length < 26) return null;
  const cmd = buf.readUInt16LE(0);
  if (cmd !== 0x0063) return null;

  const itemCount = buf.readUInt16LE(24);
  let offset = 26;
  for (let i = 0; i < itemCount && offset + 4 <= buf.length; i++) {
    const itemType = buf.readUInt16LE(offset);
    const itemLen = buf.readUInt16LE(offset + 2);
    offset += 4;
    if (offset + itemLen > buf.length) break;

    if (itemType === 0x000c && itemLen >= 34) {
      const vendorId = buf.readUInt16LE(offset + 18);
      const deviceTypeCode = buf.readUInt16LE(offset + 20);
      const productCode = buf.readUInt16LE(offset + 22);
      const revMajor = buf[offset + 24];
      const revMinor = buf[offset + 25];
      const status = buf.readUInt16LE(offset + 26);
      const serialNum = buf.readUInt32LE(offset + 28);
      const nameLen = buf[offset + 32];
      const nameEnd = Math.min(offset + 33 + nameLen, offset + itemLen);
      const productName = sanitizeNetworkText(
        buf.subarray(offset + 33, nameEnd).toString("utf8"),
        128
      );
      const stateByte = nameEnd < offset + itemLen ? buf[nameEnd] : null;

      const vendor = ODVA_VENDOR_MAP[vendorId] || `ODVA Vendor #${vendorId}`;
      const devMeta = CIP_DEVICE_TYPES[deviceTypeCode];
      const revision = `${revMajor}.${String(revMinor).padStart(2, "0")}`;
      const serialHex = serialNum.toString(16).toUpperCase().padStart(8, "0");

      return {
        protocol: "ethernetip",
        port: 44818,
        transport,
        vendor,
        productName: productName || undefined,
        productCode: String(productCode),
        revision,
        firmwareVersion: revision,
        serialNumber: serialHex,
        deviceType: devMeta?.label || `CIP Type #${deviceTypeCode}`,
        details: {
          vendor_id: vendorId,
          device_type_code: deviceTypeCode,
          cip_status: status,
          cip_state: stateByte,
        },
      };
    }

    offset += itemLen;
  }

  return null;
}

/**
 * Pure parser for ASF RMCP Presence Pong (IPMI UDP 623).
 */
export function parseIpmiRmcpPong(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 20) return null;
  if (buf[0] !== 0x06 || buf[3] !== 0x07) return null;
  if (buf[8] !== 0x40) return null;

  const iana = buf.readUInt32BE(12);
  const supportedEntities = buf[16];
  const ipmiSupported = (supportedEntities & 0x80) !== 0;

  return {
    protocol: "ipmi",
    port: 623,
    transport: "udp",
    deviceType: ipmiSupported ? "IPMI / BMC Controller" : "ASF RMCP Managed Host",
    details: {
      iana_enterprise: iana,
      ipmi_supported: ipmiSupported,
    },
  };
}

/**
 * Pure parser for BACnet/IP I-Am response (UDP 47808).
 */
export function parseBacnetIam(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 12 || buf[0] !== 0x81) return null;
  let apduOffset = -1;
  for (let i = 4; i < buf.length - 4; i++) {
    if (buf[i] === 0x10 && buf[i + 1] === 0x00) {
      apduOffset = i + 2;
      break;
    }
  }
  if (apduOffset === -1) return null;

  let deviceInstance: number | undefined;
  let vendorId: number | undefined;
  let pos = apduOffset;

  if (pos + 5 <= buf.length && buf[pos] === 0xc4) {
    const rawObj = buf.readUInt32BE(pos + 1);
    deviceInstance = rawObj & 0x3fffff;
    pos += 5;
  }

  let unsignedSeen = 0;
  while (pos < buf.length) {
    const tag = buf[pos++];
    const tagNum = tag >> 4;
    const len = tag & 0x07;
    if (len === 0 || pos + len > buf.length) break;
    if (tagNum === 2) {
      let val = 0;
      for (let k = 0; k < len; k++) val = (val << 8) | buf[pos + k];
      unsignedSeen++;
      if (unsignedSeen === 2) {
        vendorId = val;
        break;
      }
    }
    pos += len;
  }

  const vendor =
    vendorId !== undefined
      ? BACNET_VENDOR_MAP[vendorId] || `BACnet Vendor #${vendorId}`
      : undefined;

  return {
    protocol: "bacnet",
    port: 47808,
    transport: "udp",
    vendor,
    deviceId: deviceInstance !== undefined ? String(deviceInstance) : undefined,
    deviceType: "BACnet/IP Building Automation Controller",
    details: {
      bacnet_instance: deviceInstance ?? null,
      vendor_id: vendorId ?? null,
    },
  };
}
