import fs from "fs/promises";
import os from "os";
import { execFile } from "child_process";
import { promisify } from "util";
import { LocalInterfaceInfo } from "../types/domain.js";
import { intToIp, ipToInt, isPrivateRfc1918 } from "../ipRange.js";
import { normalizeMacAddress } from "../security/inputSanitizer.js";

const execFileAsync = promisify(execFile);

export interface KernelArpEntry {
  ip: string;
  mac: string;
  device: string;
}

export async function checkArpCapability(): Promise<{
  available: boolean;
  requiresElevation: boolean;
  details: string;
}> {
  const plat = os.platform();
  if (plat === "linux") {
    try {
      await execFileAsync("ip", ["neigh", "show"], { timeout: 2000 });
      return {
        available: true,
        requiresElevation: false,
        details: "Reading Linux kernel neighbor cache (/proc/net/arp + ip neigh)",
      };
    } catch {
      return {
        available: true,
        requiresElevation: false,
        details: "Reading /proc/net/arp and local interface tables",
      };
    }
  }
  try {
    await execFileAsync("arp", ["-a"], { timeout: 2000 });
    return {
      available: true,
      requiresElevation: false,
      details: "Reading OS ARP neighbor cache (arp -a)",
    };
  } catch {
    return {
      available: false,
      requiresElevation: false,
      details: "OS arp command unavailable; relying on SNMP IP-MIB & local NICs.",
    };
  }
}

export async function readKernelArpTable(): Promise<Map<string, KernelArpEntry>> {
  const entries = new Map<string, KernelArpEntry>();

  if (os.platform() === "linux") {
    try {
      const content = await fs.readFile("/proc/net/arp", "utf8");
      for (const line of content.split("\n").slice(1)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 6) {
          const ip = parts[0];
          const flags = parts[2];
          const mac = normalizeMacAddress(parts[3]);
          const device = parts[5];
          if (flags !== "0x0" && mac !== "00:00:00:00:00:00" && /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) {
            entries.set(ip, { ip, mac, device });
          }
        }
      }
    } catch {
      // ignore
    }

    try {
      const { stdout } = await execFileAsync("ip", ["neigh", "show"], { timeout: 2500 });
      for (const line of stdout.split(/\r?\n/)) {
        const m = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)/);
        if (m && m[4] !== "FAILED") {
          const mac = normalizeMacAddress(m[3]);
          if (mac !== "00:00:00:00:00:00") {
            entries.set(m[1], { ip: m[1], mac, device: m[2] });
          }
        }
      }
    } catch {
      // ip neigh optional
    }
  }

  try {
    const { stdout } = await execFileAsync("arp", ["-a"], { timeout: 3000 });
    for (const line of stdout.split(/\r?\n/)) {
      const ipMatch = line.match(/(\d+\.\d+\.\d+\.\d+)/);
      const macMatch = line.match(/([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}/);
      if (ipMatch && macMatch) {
        const normMac = normalizeMacAddress(macMatch[0]);
        if (normMac !== "00:00:00:00:00:00" && normMac !== "FF:FF:FF:FF:FF:FF") {
          entries.set(ipMatch[1], { ip: ipMatch[1], mac: normMac, device: "arp" });
        }
      }
    }
  } catch {
    // ignore
  }

  const ifaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.family === "IPv4" && addr.mac && addr.mac !== "00:00:00:00:00:00") {
        entries.set(addr.address, {
          ip: addr.address,
          mac: normalizeMacAddress(addr.mac),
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
          mac: addr.mac ? normalizeMacAddress(addr.mac) : "00:00:00:00:00:00",
          internal: addr.internal,
        });
      }
    }
  }
  return list;
}

/**
 * Pure helper: derives scan-safe, deduplicated target CIDRs from local interface records.
 * Skips loopback and APIPA (169.254.x.x), prioritizes RFC1918 LAN interfaces, and clamps
 * ultra-wide masks (< /20, such as /16 or /8) to the host's /24 so auto-filled scans fit safely.
 */
export function computeScanSafeLocalCidrs(ifaces: LocalInterfaceInfo[]): string[] {
  const candidates = ifaces
    .filter((i) => !i.internal && i.address && !i.address.startsWith("169.254.") && i.cidr)
    .sort((a, b) => {
      const aPriv = isPrivateRfc1918(a.address) ? 0 : 1;
      const bPriv = isPrivateRfc1918(b.address) ? 0 : 1;
      return aPriv - bPriv;
    });

  const unique = new Set<string>();
  for (const iface of candidates) {
    const rawCidr = iface.cidr!;
    const slashIdx = rawCidr.indexOf("/");
    if (slashIdx === -1) continue;
    const prefix = Number(rawCidr.slice(slashIdx + 1));
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;

    if (prefix < 20) {
      // Clamp large /16 or /8 NIC masks to the local /24 around the adapter IP
      const octets = iface.address.split(".");
      if (octets.length === 4) {
        unique.add(`${octets[0]}.${octets[1]}.${octets[2]}.0/24`);
      }
    } else {
      unique.add(rawCidr);
    }
  }

  return Array.from(unique);
}

export function getSuggestedLocalCidrs(): string[] {
  return computeScanSafeLocalCidrs(getLocalInterfaces());
}
