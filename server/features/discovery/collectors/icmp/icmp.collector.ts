import { execFile } from "child_process";
import dns from "dns/promises";
import os from "os";
import { promisify } from "util";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";

const execFileAsync = promisify(execFile);

export interface IcmpProbeResult {
  ip: string;
  alive: boolean;
  latencyMs?: number;
  hostname?: string;
  fallbackUsed?: boolean;
}

export async function checkPingCapability(): Promise<{
  available: boolean;
  requiresElevation: boolean;
  details: string;
}> {
  const plat = os.platform();
  if (plat === "win32") {
    return {
      available: true,
      requiresElevation: false,
      details: "Windows System32 ping.exe ready (unprivileged)",
    };
  }
  try {
    await execFileAsync("ping", ["-c", "1", "-W", "1", "127.0.0.1"], {
      timeout: 2000,
    });
    return {
      available: true,
      requiresElevation: false,
      details: "OS ping binary working cleanly",
    };
  } catch (err: any) {
    const msg = String(err?.stderr || err?.message || "").toLowerCase();
    const needsPriv = msg.includes("operation not permitted") || msg.includes("socket");
    return {
      available: false,
      requiresElevation: needsPriv,
      details: needsPriv
        ? "Raw ICMP socket blocked without CAP_NET_RAW/root; automatically falls back to TCP-connect probes."
        : "OS ping binary unavailable; falling back to TCP-connect probes.",
    };
  }
}

export async function reverseLookupIp(ip: string): Promise<string | undefined> {
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<string[]>((_, reject) =>
        setTimeout(() => reject(new Error("DNS timeout")), 800)
      ),
    ]);
    return names[0] ? sanitizeNetworkText(names[0], 128) : undefined;
  } catch {
    return undefined;
  }
}

export async function pingHost(ip: string, timeoutSec = 1): Promise<IcmpProbeResult> {
  const plat = os.platform();
  const timeoutMs = timeoutSec * 1000;
  let args: string[];

  if (plat === "win32") {
    args = ["-n", "1", "-w", String(timeoutMs), ip];
  } else if (plat === "darwin") {
    args = ["-c", "1", "-t", String(timeoutSec), ip];
  } else {
    args = ["-c", "1", "-W", String(timeoutSec), ip];
  }

  try {
    const { stdout } = await execFileAsync("ping", args, {
      timeout: timeoutMs + 1500,
    });
    const timeMatch = stdout.match(/time[=<]\s*([\d.]+)\s*ms/i);
    const latencyMs = timeMatch ? parseFloat(timeMatch[1]) : undefined;
    const hostname = await reverseLookupIp(ip);
    return { ip, alive: true, latencyMs, hostname };
  } catch {
    return { ip, alive: false };
  }
}
