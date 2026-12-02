import dns from "dns/promises";

const MAX_HOSTS_PER_TARGET = 1024;
const MAX_TOTAL_HOSTS = 2048;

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

export function expandTarget(target: string): string[] {
  const trimmed = target.trim();
  if (!trimmed) return [];

  // 1. Single IPv4
  if (isValidIPv4(trimmed)) {
    return [trimmed];
  }

  // 2. CIDR notation (e.g., 192.168.1.0/24)
  if (trimmed.includes("/")) {
    const [baseIp, prefixStr] = trimmed.split("/");
    if (!isValidIPv4(baseIp) || !/^\d{1,2}$/.test(prefixStr)) {
      throw new Error(`Invalid CIDR notation: "${trimmed}"`);
    }
    const prefix = Number(prefixStr);
    if (prefix < 0 || prefix > 32) {
      throw new Error(`Invalid CIDR prefix length /${prefix} in "${trimmed}"`);
    }
    if (prefix < 22) {
      throw new Error(
        `CIDR "${trimmed}" exceeds maximum scan block size (/22 = 1024 hosts). Split into smaller subnets.`
      );
    }

    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const baseInt = ipToInt(baseIp);
    const networkInt = (baseInt & mask) >>> 0;
    const broadcastInt = (networkInt | (~mask >>> 0)) >>> 0;

    if (prefix === 32) {
      return [intToIp(networkInt)];
    }
    if (prefix === 31) {
      return [intToIp(networkInt), intToIp(broadcastInt)];
    }

    const ips: string[] = [];
    for (let addr = networkInt + 1; addr < broadcastInt; addr++) {
      ips.push(intToIp(addr >>> 0));
    }
    return ips;
  }

  // 3. IP Range (e.g., 10.0.0.1-10.0.0.50 or 10.0.0.1-50)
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
    if (count > MAX_HOSTS_PER_TARGET) {
      throw new Error(
        `IP range "${trimmed}" contains ${count} hosts (max ${MAX_HOSTS_PER_TARGET} per target).`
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

export async function resolveTargetsToIps(targets: string[]): Promise<string[]> {
  const uniqueIps = new Set<string>();

  for (const raw of targets) {
    const target = raw.trim();
    if (!target) continue;

    // Hostname fallback if not IP / CIDR / Range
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

    const expanded = expandTarget(target);
    for (const ip of expanded) {
      uniqueIps.add(ip);
      if (uniqueIps.size > MAX_TOTAL_HOSTS) {
        throw new Error(
          `Total scan scope exceeds ${MAX_TOTAL_HOSTS} hosts. Reduce target range.`
        );
      }
    }
  }

  return Array.from(uniqueIps);
}

export function parsePortList(portsStr: string): number[] {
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
      for (let p = a; p <= b; p++) ports.add(p);
    } else {
      const p = Number(token);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Invalid port number: "${token}"`);
      }
      ports.add(p);
    }
  }

  if (ports.size === 0) {
    throw new Error("At least one valid TCP port must be specified");
  }
  return Array.from(ports).sort((a, b) => a - b);
}
