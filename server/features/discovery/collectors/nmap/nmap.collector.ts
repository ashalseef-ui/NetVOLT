import { execFile } from "child_process";
import { promisify } from "util";
import { isIPv6Target } from "../../../../core/net/ipRange.js";
import { OpenPort } from "../../../../core/types/domain.js";
import { normalizeMacAddress, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";

const execFileAsync = promisify(execFile);

export interface NmapHostResult {
  ip: string;
  hostname?: string;
  mac?: string;
  vendor?: string;
  state: "up" | "down";
  open_ports: OpenPort[];
}

export async function checkNmapAvailable(): Promise<{
  available: boolean;
  version?: string;
  reason: string;
}> {
  try {
    const { stdout } = await execFileAsync("nmap", ["--version"], {
      timeout: 3000,
    });
    const firstLine = stdout.split("\n")[0]?.trim() || "nmap";
    return {
      available: true,
      version: firstLine,
      reason: `${firstLine} installed and ready`,
    };
  } catch {
    return {
      available: false,
      reason: "Optional nmap binary not installed; pure-Node TCP/SNMP/UDP scanners handle discovery.",
    };
  }
}

export async function runNmapScan(
  targets: string[],
  ports?: string
): Promise<{ hosts: NmapHostResult[]; error?: string }> {
  const safeTargets = targets
    .map((t) => t.trim())
    .filter((t) => /^[a-zA-Z0-9./-]+$/.test(t) && !t.startsWith("-") && !isIPv6Target(t));
  if (safeTargets.length === 0) {
    return { hosts: [], error: "No valid Nmap target addresses provided" };
  }

  const args = ["-T3", "-oX", "-"];
  const cleanPorts = ports?.trim();
  if (cleanPorts) {
    if (!/^[\d,\-]+$/.test(cleanPorts)) {
      return { hosts: [], error: "Invalid Nmap port specification" };
    }
    args.push("-p", cleanPorts, "-sV", "--version-light");
  } else {
    args.push("-sn");
  }
  args.push("--", ...safeTargets);

  try {
    const { stdout } = await execFileAsync("nmap", args, {
      timeout: 120000,
      maxBuffer: 10 * 1024 * 1024,
    });
    return { hosts: parseNmapXml(stdout) };
  } catch (err: any) {
    return {
      hosts: [],
      error: err?.message || "nmap execution failed",
    };
  }
}

export function parseNmapXml(xml: string): NmapHostResult[] {
  const hosts: NmapHostResult[] = [];
  const hostBlocks = xml.match(/<host\b[\s\S]*?<\/host>/g) || [];

  for (const block of hostBlocks) {
    const statusMatch = block.match(/<status\s+state="([^"]+)"/);
    const state = statusMatch?.[1] === "up" ? "up" : "down";
    if (state !== "up") continue;

    const ipv4Match = block.match(/<address\s+addr="([^"]+)"\s+addrtype="ipv4"/);
    if (!ipv4Match) continue;
    const ip = ipv4Match[1];

    const macMatch = block.match(
      /<address\s+addr="([^"]+)"\s+addrtype="mac"(?:\s+vendor="([^"]*)")?/
    );
    const mac = macMatch?.[1] ? normalizeMacAddress(macMatch[1]) : undefined;
    const vendor = macMatch?.[2] ? sanitizeNetworkText(macMatch[2], 128) : undefined;

    const hostnameMatch = block.match(/<hostname\s+name="([^"]+)"/);
    const hostname = hostnameMatch?.[1] ? sanitizeNetworkText(hostnameMatch[1], 128) : undefined;

    const open_ports: OpenPort[] = [];
    const portBlocks = block.match(/<port\s+[\s\S]*?<\/port>/g) || [];
    for (const pb of portBlocks) {
      if (!/<state\s+state="open"/.test(pb)) continue;
      const protoPort = pb.match(/<port\s+protocol="([^"]+)"\s+portid="(\d+)"/);
      if (!protoPort) continue;
      const svcMatch = pb.match(/<service\s+([^>]+)>/);
      let name = `tcp-${protoPort[2]}`;
      let product: string | undefined;
      if (svcMatch) {
        const nameAttr = svcMatch[1].match(/name="([^"]+)"/);
        const prodAttr = svcMatch[1].match(/product="([^"]+)"/);
        const verAttr = svcMatch[1].match(/version="([^"]+)"/);
        if (nameAttr) name = sanitizeNetworkText(nameAttr[1], 64);
        if (prodAttr) {
          product = sanitizeNetworkText(
            verAttr ? `${prodAttr[1]} ${verAttr[1]}` : prodAttr[1],
            128
          );
        }
      }
      open_ports.push({
        port: Number(protoPort[2]),
        protocol: protoPort[1] === "udp" ? "udp" : "tcp",
        name,
        product,
      });
    }

    hosts.push({ ip, hostname, mac, vendor, state, open_ports });
  }

  return hosts;
}
