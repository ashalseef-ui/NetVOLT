import fs from "fs/promises";
import os from "os";
import { execFile } from "child_process";
import { promisify } from "util";
import { LocalInterfaceInfo } from "../types.js";
import { intToIp, ipToInt } from "../ipRange.js";

const execFileAsync = promisify(execFile);

export interface ArpEntry {
  ip: string;
  mac: string;
  device: string;
}

export async function checkScapyAvailable(): Promise<{
  available: boolean;
  reason: string;
}> {
  const pyBin = os.platform() === "win32" ? "python" : "python3";
  try {
    await execFileAsync(pyBin, ["-c", "import scapy.all"], {
      timeout: 2000,
    });
    const uid = process.getuid ? process.getuid() : 0;
    if (os.platform() !== "win32" && uid !== 0) {
      return {
        available: false,
        reason:
          "Scapy installed, but raw L2 ARP sockets require root/CAP_NET_RAW. Reading OS ARP neighbor cache.",
      };
    }
    return { available: true, reason: "Scapy Layer-2 ARP ready" };
  } catch {
    return {
      available: false,
      reason: "Reading OS ARP neighbor table & local network interfaces.",
    };
  }
}

export async function readKernelArpTable(): Promise<Map<string, ArpEntry>> {
  const entries = new Map<string, ArpEntry>();

  // 1. Read /proc/net/arp on Linux
  if (os.platform() === "linux") {
    try {
      const content = await fs.readFile("/proc/net/arp", "utf8");
      const lines = content.split("\n").slice(1);
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 6) {
          const ip = parts[0];
          const flags = parts[2];
          const mac = parts[3].toUpperCase();
          const device = parts[5];
          if (
            flags !== "0x0" &&
            mac !== "00:00:00:00:00:00" &&
            /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)
          ) {
            entries.set(ip, { ip, mac, device });
          }
        }
      }
    } catch {
      // ignore
    }
  }

  // 2. Query `arp -a` cross-platform (Windows, macOS, Linux)
  try {
    const { stdout } = await execFileAsync("arp", ["-a"], { timeout: 3000 });
    for (const line of stdout.split(/\r?\n/)) {
      const ipMatch = line.match(/(\d+\.\d+\.\d+\.\d+)/);
      const macMatch = line.match(/([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}/);
      if (ipMatch && macMatch) {
        const ip = ipMatch[1];
        const normMac = macMatch[0]
          .replace(/-/g, ":")
          .toUpperCase()
          .split(":")
          .map((o) => o.padStart(2, "0"))
          .join(":");
        if (normMac !== "00:00:00:00:00:00" && normMac !== "FF:FF:FF:FF:FF:FF") {
          entries.set(ip, { ip, mac: normMac, device: "arp" });
        }
      }
    }
  } catch {
    // arp command unavailable
  }

  // 3. Include local host interface MACs
  const ifaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.family === "IPv4" && addr.mac && addr.mac !== "00:00:00:00:00:00") {
        entries.set(addr.address, {
          ip: addr.address,
          mac: addr.mac.toUpperCase(),
          device: name,
        });
      }
    }
  }

  return entries;
}

function computeNetworkCidr(address: string, netmask: string): string | null {
  try {
    const maskInt = ipToInt(netmask);
    const addrInt = ipToInt(address);
    const networkIp = intToIp((addrInt & maskInt) >>> 0);
    let prefix = 0;
    let m = maskInt;
    while (m & 0x80000000) {
      prefix++;
      m = (m << 1) >>> 0;
    }
    return `${networkIp}/${prefix}`;
  } catch {
    return null;
  }
}

export function getLocalInterfaces(): LocalInterfaceInfo[] {
  const ifaces = os.networkInterfaces();
  const list: LocalInterfaceInfo[] = [];

  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.family === "IPv4") {
        const networkCidr =
          addr.cidr && !addr.internal
            ? computeNetworkCidr(addr.address, addr.netmask) || addr.cidr
            : addr.cidr || null;
        list.push({
          name,
          address: addr.address,
          netmask: addr.netmask,
          cidr: networkCidr,
          mac: addr.mac ? addr.mac.toUpperCase() : "00:00:00:00:00:00",
          internal: addr.internal,
        });
      }
    }
  }
  return list;
}

export async function runScapyArpScan(
  targets: string[]
): Promise<{ entries: ArpEntry[]; error?: string }> {
  const pyBin = os.platform() === "win32" ? "python" : "python3";
  const script = `
import json, sys
from scapy.all import ARP, Ether, srp
results = []
for t in sys.argv[1:]:
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=t), timeout=2, verbose=0)
    for _, rcv in ans:
        results.append({"ip": rcv.psrc, "mac": rcv.hwsrc.upper(), "device": "scapy"})
print(json.dumps(results))
`;
  try {
    const { stdout } = await execFileAsync(pyBin, ["-c", script, ...targets], {
      timeout: 15000,
    });
    const parsed = JSON.parse(stdout) as ArpEntry[];
    return { entries: parsed };
  } catch (err: any) {
    return {
      entries: [],
      error: err?.message || "Scapy Layer-2 ARP scan failed or lacked permissions",
    };
  }
}
