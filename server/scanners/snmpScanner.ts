import dgram from "dgram";
import { SnmpInfo } from "../types.js";

// Pure Node.js BER/ASN.1 SNMP v2c GetRequest encoder & parser (no external binary required)

function encodeLength(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let tmp = len;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);
}

function encodeInt(value: number): Buffer {
  if (value === 0) return encodeTlv(0x02, Buffer.from([0x00]));
  const bytes: number[] = [];
  let tmp = value;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp >>= 8;
  }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return encodeTlv(0x02, Buffer.from(bytes));
}

function encodeOctetString(str: string): Buffer {
  return encodeTlv(0x04, Buffer.from(str, "utf8"));
}

function encodeOid(oidStr: string): Buffer {
  const parts = oidStr.split(".").map(Number);
  const bytes: number[] = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    if (val === 0) {
      bytes.push(0);
      continue;
    }
    const sub: number[] = [];
    while (val > 0) {
      sub.unshift(val & 0x7f);
      val >>>= 7;
    }
    for (let j = 0; j < sub.length - 1; j++) {
      sub[j] |= 0x80;
    }
    bytes.push(...sub);
  }
  return encodeTlv(0x06, Buffer.from(bytes));
}

function buildSnmpGetRequest(
  community: string,
  requestId: number,
  oids: string[],
  version = 1 // 0 = v1, 1 = v2c
): Buffer {
  const varbinds = oids.map((oid) =>
    encodeTlv(0x30, Buffer.concat([encodeOid(oid), encodeTlv(0x05, Buffer.alloc(0))]))
  );
  const varbindList = encodeTlv(0x30, Buffer.concat(varbinds));
  const pduContent = Buffer.concat([
    encodeInt(requestId),
    encodeInt(0), // error-status
    encodeInt(0), // error-index
    varbindList,
  ]);
  const pdu = encodeTlv(0xa0, pduContent); // GetRequest-PDU
  const message = encodeTlv(
    0x30,
    Buffer.concat([encodeInt(version), encodeOctetString(community), pdu])
  );
  return message;
}

interface BerNode {
  tag: number;
  value: Buffer;
  nextOffset: number;
}

function readTlv(buf: Buffer, offset: number): BerNode | null {
  if (offset >= buf.length) return null;
  const tag = buf[offset++];
  if (offset >= buf.length) return null;
  let len = buf[offset++];
  if (len & 0x80) {
    const numBytes = len & 0x7f;
    if (offset + numBytes > buf.length) return null;
    len = 0;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | buf[offset++];
    }
  }
  if (offset + len > buf.length) return null;
  const value = buf.subarray(offset, offset + len);
  return { tag, value, nextOffset: offset + len };
}

function decodeOid(buf: Buffer): string {
  if (buf.length === 0) return "";
  const first = buf[0];
  const parts = [Math.floor(first / 40), first % 40];
  let i = 1;
  while (i < buf.length) {
    let val = 0;
    while (i < buf.length) {
      const b = buf[i++];
      val = (val << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    parts.push(val);
  }
  return parts.join(".");
}

function formatTimeTicks(buf: Buffer): string {
  let ticks = 0;
  for (let i = 0; i < buf.length; i++) {
    ticks = ticks * 256 + buf[i];
  }
  const totalSec = Math.floor(ticks / 100);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return `${days}d ${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function parseSnmpResponse(msg: Buffer): Record<string, string> | null {
  const root = readTlv(msg, 0);
  if (!root || root.tag !== 0x30) return null;

  const ver = readTlv(root.value, 0);
  if (!ver) return null;
  const comm = readTlv(root.value, ver.nextOffset);
  if (!comm) return null;
  const pdu = readTlv(root.value, comm.nextOffset);
  if (!pdu || pdu.tag !== 0xa2) return null; // GetResponse-PDU

  const reqId = readTlv(pdu.value, 0);
  if (!reqId) return null;
  const errStatus = readTlv(pdu.value, reqId.nextOffset);
  if (!errStatus) return null;
  const errIdx = readTlv(pdu.value, errStatus.nextOffset);
  if (!errIdx) return null;
  const varbindList = readTlv(pdu.value, errIdx.nextOffset);
  if (!varbindList || varbindList.tag !== 0x30) return null;

  const results: Record<string, string> = {};
  let offset = 0;
  while (offset < varbindList.value.length) {
    const vb = readTlv(varbindList.value, offset);
    if (!vb || vb.tag !== 0x30) break;
    offset = vb.nextOffset;

    const oidNode = readTlv(vb.value, 0);
    if (!oidNode || oidNode.tag !== 0x06) continue;
    const valNode = readTlv(vb.value, oidNode.nextOffset);
    if (!valNode) continue;

    const oid = decodeOid(oidNode.value);
    if (valNode.tag === 0x04) {
      results[oid] = valNode.value.toString("utf8").replace(/\0/g, "").trim();
    } else if (valNode.tag === 0x43) {
      results[oid] = formatTimeTicks(valNode.value);
    }
  }
  return results;
}

const OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0";
const OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0";
const OID_SYS_NAME = "1.3.6.1.2.1.1.5.0";
const OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0";

export async function querySnmpHost(
  ip: string,
  community = "public",
  timeoutMs = 1200
): Promise<SnmpInfo | null> {
  const oids = [OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME, OID_SYS_LOCATION];

  const attempt = (version: number): Promise<SnmpInfo | null> =>
    new Promise((resolve) => {
      const socket = dgram.createSocket("udp4");
      let settled = false;
      const reqId = Math.floor(Math.random() * 60000) + 1;
      const packet = buildSnmpGetRequest(community, reqId, oids, version);

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            socket.close();
          } catch {}
          resolve(null);
        }
      }, timeoutMs);

      socket.on("message", (msg) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          socket.close();
        } catch {}

        const parsed = parseSnmpResponse(msg);
        if (!parsed) {
          resolve(null);
          return;
        }
        const info: SnmpInfo = {};
        if (parsed[OID_SYS_NAME]) info.sysName = parsed[OID_SYS_NAME];
        if (parsed[OID_SYS_DESCR]) info.sysDescr = parsed[OID_SYS_DESCR];
        if (parsed[OID_SYS_LOCATION]) info.sysLocation = parsed[OID_SYS_LOCATION];
        if (parsed[OID_SYS_UPTIME]) info.sysUpTime = parsed[OID_SYS_UPTIME];

        if (Object.keys(info).length === 0) {
          resolve(null);
        } else {
          resolve(info);
        }
      });

      socket.on("error", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          try {
            socket.close();
          } catch {}
          resolve(null);
        }
      });

      socket.send(packet, 161, ip);
    });

  // Try SNMP v2c first, then v1 if no response
  const v2 = await attempt(1);
  if (v2) return v2;
  return attempt(0);
}
