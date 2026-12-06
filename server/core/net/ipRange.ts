import dns from "dns/promises";
import net from "node:net";

export const MAX_TOTAL_TARGETS = 4096;
export const MAX_TOTAL_PORTS = 2000;

export function isIPv6Target(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const unwrapped = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  const host = unwrapped.includes("/") ? unwrapped.split("/")[0] : unwrapped;
  return net.isIPv6(host) || host.includes(":");
}

export function isValidIPv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function isPrivateRfc1918(ip: string): boolean {
  if (!isValidIPv4(ip)) return false;
  const [a, b] = ip.split(".").map(Number);
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224) return true; // Multicast + Reserved 224.0.0.0/4 & 240.0.0.0/4
  return false;
}

export function ipToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (
    ((parts[0] << 24) >>> 0) +
    ((parts[1] << 16) >>> 0) +
    ((parts[2] << 8) >>> 0) +
    (parts[3] >>> 0)
  );
}

export function intToIp(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join(".");
}

export function netmaskToPrefixLen(mask: string): number | null {
  if (!isValidIPv4(mask)) return null;
  const val = ipToInt(mask) >>> 0;
  if (val === 0) return 0;
  const inv = (~val) >>> 0;
  if ((inv & (inv + 1)) !== 0) return null;
  let bits = 0;
  let tmp = val;
  while (tmp !== 0) {
    if ((tmp & 0x80000000) !== 0) bits++;
    tmp = (tmp << 1) >>> 0;
  }
  return bits;
}

export function prefixLenToNetmask(prefixLen: number): string {
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) return "255.255.255.0";
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return intToIp(mask);
}

export function computeCidr(ip: string, maskOrPrefix: string | number): string | null {
  if (!isValidIPv4(ip)) return null;
  const prefix =
    typeof maskOrPrefix === "number"
      ? maskOrPrefix
      : /^\d{1,2}$/.test(String(maskOrPrefix).trim())
      ? Number(String(maskOrPrefix).trim())
      : netmaskToPrefixLen(String(maskOrPrefix).trim());
  if (prefix === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const net = (ipToInt(ip) & mask) >>> 0;
  return `${intToIp(net)}/${prefix}`;
}

export function cidrContainsIp(cidr: string, ip: string): boolean {
  const [baseIp, prefixStr] = cidr.split("/");
  if (!isValidIPv4(baseIp) || !isValidIPv4(ip) || !/^\d{1,2}$/.test(prefixStr || "")) return false;
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;
  const mask = (~0 << (32 - prefix)) >>> 0;
  return ((ipToInt(baseIp) & mask) >>> 0) === ((ipToInt(ip) & mask) >>> 0);
}

export function expandTarget(target: string, maxHosts = 65536): string[] {
  const trimmed = target.trim();
  if (!trimmed) return [];

  if (isIPv6Target(trimmed)) {
    throw new Error(`IPv6 targets ("${trimmed}") are not currently supported; provide IPv4 addresses, CIDRs, or ranges.`);
  }

  if (isValidIPv4(trimmed)) {
    return [trimmed];
  }

  if (trimmed.includes("/")) {
    const [baseIp, prefixStr] = trimmed.split("/");
    if (!isValidIPv4(baseIp) || !/^\d{1,2}$/.test(prefixStr)) {
      throw new Error(`Invalid CIDR notation: "${trimmed}"`);
    }
    const prefix = Number(prefixStr);
    if (prefix < 0 || prefix > 32) {
      throw new Error(`Invalid CIDR prefix length /${prefix} in "${trimmed}"`);
    }

    const totalAddresses = prefix === 32 ? 1 : Math.pow(2, 32 - prefix);
    if (totalAddresses > maxHosts) {
      throw new Error(
        `CIDR "${trimmed}" expands to ${totalAddresses} addresses, exceeding cap (${maxHosts}). Split into smaller subnets or increase limit in Settings.`
      );
    }

    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const baseInt = ipToInt(baseIp);
    const networkInt = (baseInt & mask) >>> 0;
    const broadcastInt = (networkInt | (~mask >>> 0)) >>> 0;

    if (prefix === 32) return [intToIp(networkInt)];
    if (prefix === 31) return [intToIp(networkInt), intToIp(broadcastInt)];

    const ips: string[] = [];
    for (let addr = networkInt + 1; addr < broadcastInt; addr++) {
      ips.push(intToIp(addr >>> 0));
    }
    return ips;
  }

  if (trimmed.includes("-")) {
    const [startRaw, endRaw] = trimmed.split("-").map((s) => s.trim());
    if (!isValidIPv4(startRaw)) {
      throw new Error(`Invalid range start IP in "${trimmed}"`);
    }

    let endIp = endRaw;
    if (/^\d{1,3}$/.test(endRaw)) {
      const octets = startRaw.split(".");
      endIp = `${octets[0]}.${octets[1]}.${octets[2]}.${endRaw}`;
    }

    if (!isValidIPv4(endIp)) {
      throw new Error(`Invalid range end IP in "${trimmed}"`);
    }

    const startInt = ipToInt(startRaw);
    const endInt = ipToInt(endIp);
    if (endInt < startInt) {
      throw new Error(`Range end precedes start in "${trimmed}"`);
    }
    const count = endInt - startInt + 1;
    if (count > maxHosts) {
      throw new Error(
        `IP range "${trimmed}" contains ${count} hosts (max ${maxHosts}).`
      );
    }

    const ips: string[] = [];
    for (let addr = startInt; addr <= endInt; addr++) {
      ips.push(intToIp(addr >>> 0));
    }
    return ips;
  }

  throw new Error(`Unrecognized IP target format: "${trimmed}"`);
}

export async function resolveTargetsToIps(
  targets: string[],
  maxTotalHosts = 65536
): Promise<string[]> {
  const uniqueIps = new Set<string>();

  for (const raw of targets) {
    const target = raw.trim();
    if (!target) continue;

    if (isIPv6Target(target)) {
      throw new Error(`IPv6 targets ("${target}") are not currently supported; provide IPv4 addresses, CIDRs, or ranges.`);
    }

    if (
      !isValidIPv4(target) &&
      !target.includes("/") &&
      !target.includes("-")
    ) {
      try {
        const lookup = await dns.lookup(target, { family: 4 });
        uniqueIps.add(lookup.address);
        continue;
      } catch {
        throw new Error(`Cannot resolve hostname or target "${target}"`);
      }
    }

    const expanded = expandTarget(target, maxTotalHosts);
    for (const ip of expanded) {
      uniqueIps.add(ip);
      if (uniqueIps.size > maxTotalHosts) {
        throw new Error(
          `Total scan scope exceeds ${maxTotalHosts} hosts. Reduce target range or adjust setting.`
        );
      }
    }
  }

  return Array.from(uniqueIps);
}

export function parsePortList(portsStr: string, maxTotalPorts = MAX_TOTAL_PORTS): number[] {
  const ports = new Set<number>();
  const tokens = portsStr
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  for (const token of tokens) {
    if (token.includes("-")) {
      const [aStr, bStr] = token.split("-").map((s) => s.trim());
      const a = Number(aStr);
      const b = Number(bStr);
      if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || a > b) {
        throw new Error(`Invalid port range: "${token}"`);
      }
      if (b - a > 1000) {
        throw new Error(`Port range "${token}" exceeds 1000 ports per range`);
      }
      for (let p = a; p <= b; p++) {
        ports.add(p);
        if (ports.size > maxTotalPorts) {
          throw new Error(`Total unique ports cannot exceed ${maxTotalPorts} per scan`);
        }
      }
    } else {
      const p = Number(token);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Invalid port number: "${token}"`);
      }
      ports.add(p);
      if (ports.size > maxTotalPorts) {
        throw new Error(`Total unique ports cannot exceed ${maxTotalPorts} per scan`);
      }
    }
  }

  if (ports.size === 0) {
    throw new Error("At least one valid TCP port must be specified");
  }
  return Array.from(ports).sort((a, b) => a - b);
}
