import dgram from "dgram";
import { normalizeMacAddress, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { UdpDiscoveryInfo } from "./udp.types.js";

export async function probeNetBios(ip: string, timeoutMs = 700): Promise<UdpDiscoveryInfo | null> {
  return new Promise((resolve) => {
    let sock: dgram.Socket | null = null;
    let settled = false;
    let timer: NodeJS.Timeout | null = null;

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

    timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("error", () => finish(null));

    sock.on("message", (msg) => {
      try {
        if (msg.length < 58) return finish(null);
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

        if (!machineName && !mac) return finish(null);
        finish({
          netbiosName: machineName,
          netbiosWorkgroup: workgroup,
          mac,
        });
      } catch {
        finish(null);
      }
    });

    try {
      sock.send(packet, 137, ip, (err) => {
        if (err) finish(null);
      });
    } catch {
      finish(null);
    }
  });
}
