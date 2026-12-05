import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { DeviceRole, IndustrialProtocolRecord } from "../../../../core/types/domain.js";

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
  pkt.writeUInt16LE(0x0063, 0);
  return pkt;
}

export function parseModbusDeviceIdResponse(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 9) return null;
  // MBAP header: bytes 0-1 transaction ID, bytes 2-3 protocol ID (must be 0x0000), bytes 4-5 remaining length
  const protoId = buf.readUInt16BE(2);
  if (protoId !== 0x0000) return null;
  const mbapLen = buf.readUInt16BE(4);
  if (mbapLen < 3 || buf.length < 6 + mbapLen) return null;

  const unitId = buf[6];
  const fc = buf[7];

  if (fc === 0xab && buf.length >= 9) {
    return {
      protocol: "modbus",
      port: 502,
      transport: "tcp",
      deviceType: "Modbus/TCP Server (Exception on MEI 14)",
      details: {
        unit_id: unitId,
        exception_code: buf[8],
        verification: "protocol_verified",
      },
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
  let vendorUrl: string | undefined;
  let productName: string | undefined;
  let modelName: string | undefined;
  let userAppName: string | undefined;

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
    else if (objId === 0x03 && val) vendorUrl = val;
    else if (objId === 0x04 && val) productName = val;
    else if (objId === 0x05 && val) modelName = val;
    else if (objId === 0x06 && val) userAppName = val;
  }

  return {
    protocol: "modbus",
    port: 502,
    transport: "tcp",
    vendor,
    productCode,
    productName: productName || modelName || userAppName || productCode,
    revision,
    firmwareVersion: revision,
    deviceType: "Modbus/TCP Industrial Controller",
    details: {
      unit_id: unitId,
      conformity_level: conformityLevel,
      vendor_url: vendorUrl || null,
      user_app_name: userAppName || null,
      verification: "protocol_verified",
    },
  };
}

export function parseEtherNetIpListIdentity(
  buf: Buffer,
  transport: "tcp" | "udp" = "udp"
): IndustrialProtocolRecord | null {
  if (buf.length < 26) return null;
  const cmd = buf.readUInt16LE(0);
  if (cmd !== 0x0063) return null;
  const encapLen = buf.readUInt16LE(2);
  const encapStatus = buf.readUInt32LE(8);
  if (encapStatus !== 0 || encapLen < 2 || buf.length < 24 + encapLen) return null;

  const frameEnd = 24 + encapLen;
  const itemCount = buf.readUInt16LE(24);
  let offset = 26;
  for (let i = 0; i < itemCount && offset + 4 <= frameEnd; i++) {
    const itemType = buf.readUInt16LE(offset);
    const itemLen = buf.readUInt16LE(offset + 2);
    offset += 4;
    if (offset + itemLen > frameEnd) break;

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
          verification: "protocol_verified",
        },
      };
    }

    offset += itemLen;
  }

  return null;
}

export function parseIpmiRmcpPong(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 20) return null;
  // RMCP v1.0 (0x06); message class 0x06 = ASF (standard), 0x07 = IPMI (quirky legacy/test)
  if (buf[0] !== 0x06 || (buf[3] !== 0x06 && buf[3] !== 0x07)) return null;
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
      rmcp_class: buf[3],
      verification: "protocol_verified",
    },
  };
}

interface BacnetTag {
  tagNum: number;
  isContext: boolean;
  isOpening: boolean;
  isClosing: boolean;
  valueStart: number;
  valueLength: number;
  nextPos: number;
}

function readBacnetTag(buf: Buffer, pos: number): BacnetTag | null {
  if (pos >= buf.length) return null;
  const tagByte = buf[pos++];
  let tagNum = (tagByte >> 4) & 0x0f;
  const isContext = ((tagByte >> 3) & 0x01) === 1;
  const lvt = tagByte & 0x07;

  if (tagNum === 15) {
    if (pos >= buf.length) return null;
    tagNum = buf[pos++];
  }

  // Opening (6) and Closing (7) tags carry zero payload bytes
  if (isContext && (lvt === 6 || lvt === 7)) {
    return {
      tagNum,
      isContext: true,
      isOpening: lvt === 6,
      isClosing: lvt === 7,
      valueStart: pos,
      valueLength: 0,
      nextPos: pos,
    };
  }

  // Application Boolean (class 0, tag 1) encodes boolean state directly in lvt with 0 payload octets
  if (!isContext && tagNum === 1) {
    return {
      tagNum,
      isContext: false,
      isOpening: false,
      isClosing: false,
      valueStart: pos,
      valueLength: 0,
      nextPos: pos,
    };
  }

  let valueLength = lvt;
  if (lvt === 5) {
    if (pos >= buf.length) return null;
    const extLen = buf[pos++];
    if (extLen === 254) {
      if (pos + 2 > buf.length) return null;
      valueLength = buf.readUInt16BE(pos);
      pos += 2;
    } else if (extLen === 255) {
      if (pos + 4 > buf.length) return null;
      valueLength = buf.readUInt32BE(pos);
      pos += 4;
    } else {
      valueLength = extLen;
    }
  }

  if (pos + valueLength > buf.length) return null;
  return {
    tagNum,
    isContext,
    isOpening: false,
    isClosing: false,
    valueStart: pos,
    valueLength,
    nextPos: pos + valueLength,
  };
}

export function parseBacnetIam(buf: Buffer): IndustrialProtocolRecord | null {
  if (buf.length < 12 || buf[0] !== 0x81) return null;

  const bvlcFunc = buf[1];
  const bvlcLen = buf.readUInt16BE(2);
  if (bvlcLen < 8) return null;
  const frameEnd = buf.length;

  // BVLC header size: 10 bytes for Forwarded-NPDU (0x04), 4 bytes for Unicast/Broadcast (0x0a/0x0b)
  let npduPos = bvlcFunc === 0x04 ? 10 : 4;
  if (npduPos + 4 > frameEnd) return null;

  const npduVersion = buf[npduPos];
  const npduCtrl = buf[npduPos + 1];
  if (npduVersion !== 0x01 || (npduCtrl & 0x80) !== 0) return null;

  let pos = npduPos + 2;
  const hasDest = (npduCtrl & 0x20) !== 0;
  const hasSrc = (npduCtrl & 0x08) !== 0;

  if (hasDest) {
    if (pos + 3 > frameEnd) return null;
    const dlen = buf[pos + 2];
    pos += 3 + dlen;
  }
  if (hasSrc) {
    if (pos + 3 > frameEnd) return null;
    const slen = buf[pos + 2];
    pos += 3 + slen;
  }
  if (hasDest) {
    // Hop count follows SNET/SADR in ASHRAE 135 Clause 6.2.2
    pos += 1;
  }

  if (pos + 2 > frameEnd) return null;
  // Unconfirmed-Request (0x10), Service Choice I-Am (0x00)
  if (buf[pos] !== 0x10 || buf[pos + 1] !== 0x00) return null;
  pos += 2;

  let deviceInstance: number | undefined;
  let vendorId: number | undefined;
  let unsignedSeen = 0;

  while (pos < frameEnd) {
    const tag = readBacnetTag(buf, pos);
    if (!tag) break;
    pos = tag.nextPos;

    // Application Tag 12 (BACnetObjectIdentifier) = Object Type 8 (Device) + 22-bit instance
    if (!tag.isContext && tag.tagNum === 12 && tag.valueLength === 4) {
      const rawObj = buf.readUInt32BE(tag.valueStart);
      if (rawObj >>> 22 === 8) {
        deviceInstance = rawObj & 0x3fffff;
      }
    } else if (!tag.isContext && tag.tagNum === 2 && tag.valueLength > 0 && tag.valueLength <= 4) {
      let val = 0;
      for (let k = 0; k < tag.valueLength; k++) {
        val = (val << 8) | buf[tag.valueStart + k];
      }
      unsignedSeen++;
      // In I-Am, 1st unsigned int is Max APDU Length Accepted, 2nd is Vendor ID
      if (unsignedSeen === 2) {
        vendorId = val;
        break;
      }
    }
  }

  if (deviceInstance === undefined && vendorId === undefined) return null;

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
      verification: "protocol_verified",
    },
  };
}

export function buildOpcUaHelloPacket(endpointUrl: string): Buffer {
  const urlBuf = Buffer.from(endpointUrl, "utf8");
  const totalLen = 8 + 20 + 4 + urlBuf.length;
  const pkt = Buffer.alloc(totalLen, 0);
  pkt.write("HELF", 0, "ascii");
  pkt.writeUInt32LE(totalLen, 4);
  pkt.writeUInt32LE(0, 8); // ProtocolVersion = 0
  pkt.writeUInt32LE(65536, 12); // ReceiveBufferSize
  pkt.writeUInt32LE(65536, 16); // SendBufferSize
  pkt.writeUInt32LE(0, 20); // MaxMessageSize (unlimited)
  pkt.writeUInt32LE(0, 24); // MaxChunkCount (unlimited)
  pkt.writeInt32LE(urlBuf.length, 28);
  urlBuf.copy(pkt, 32);
  return pkt;
}

export function parseOpcUaAckResponse(buf: Buffer, port = 4840): IndustrialProtocolRecord | null {
  if (buf.length < 16) return null;
  const header = buf.subarray(0, 4).toString("ascii");
  const msgSize = buf.readUInt32LE(4);
  if (msgSize < 16 || buf.length < Math.min(msgSize, 28)) return null;

  if (header === "ACKF" && buf.length >= 28) {
    return {
      protocol: "opcua",
      port,
      transport: "tcp",
      deviceType: "OPC-UA Industrial Server",
      details: {
        verification: "protocol_verified",
        ua_protocol_version: buf.readUInt32LE(8),
        receive_buffer_size: buf.readUInt32LE(12),
        send_buffer_size: buf.readUInt32LE(16),
      },
    };
  }

  if (header === "ERRF" && buf.length >= 16) {
    const statusCode = buf.readUInt32LE(8);
    return {
      protocol: "opcua",
      port,
      transport: "tcp",
      deviceType: "OPC-UA Industrial Server",
      details: {
        verification: "protocol_verified",
        ua_status_code: `0x${statusCode.toString(16).toUpperCase().padStart(8, "0")}`,
      },
    };
  }

  return null;
}

