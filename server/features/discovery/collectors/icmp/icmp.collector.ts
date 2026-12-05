import { execFile } from "child_process";
import dns from "dns/promises";
import os from "os";
import { promisify } from "util";
import { isValidIPv4 } from "../../../../core/net/ipRange.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";

const execFileAsync = promisify(execFile);

const MAX_CONCURRENT_PINGS = 24;
let activePings = 0;
const pingWaitQueue: Array<() => void> = [];

async function acquirePingSlot(signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return false;
  if (activePings < MAX_CONCURRENT_PINGS) {
    activePings++;
    return true;
  }
  return new Promise<boolean>((resolve) => {
    const onAbort = () => {
      const idx = pingWaitQueue.indexOf(grant);
      if (idx !== -1) pingWaitQueue.splice(idx, 1);
      resolve(false);
    };
    const grant = () => {
      signal?.removeEventListener("abort", onAbort);
      if (signal?.aborted) {
        releasePingSlot();
        resolve(false);
        return;
      }
      resolve(true);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    pingWaitQueue.push(grant);
  });
}

function releasePingSlot(): void {
  const next = pingWaitQueue.shift();
  if (next) {
    next();
  } else if (activePings > 0) {
    activePings--;
  }
}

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
      details: "Windows System32 ping.exe ready (unprivileged, capped at 24 concurrent procs)",
    };
  }
  try {
    await execFileAsync("ping", ["-c", "1", "-W", "1", "127.0.0.1"], {
      timeout: 2000,
    });
    return {
      available: true,
      requiresElevation: false,
      details: "OS ping binary working cleanly (capped at 24 concurrent procs)",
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
  if (!isValidIPv4(ip)) return undefined;
  let timer: NodeJS.Timeout | undefined;
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<string[]>((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS timeout")), 800);
      }),
    ]);
    return names[0] ? sanitizeNetworkText(names[0], 128) : undefined;
  } catch {
    return undefined;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function pingHost(
  ip: string,
  timeoutSec = 1,
  signal?: AbortSignal
): Promise<IcmpProbeResult> {
  if (!isValidIPv4(ip) || signal?.aborted) {
    return { ip, alive: false };
  }
  const acquired = await acquirePingSlot(signal);
  if (!acquired) return { ip, alive: false };

  const plat = os.platform();
  const clampedSec = Math.max(1, Math.min(10, Math.round(timeoutSec)));
  const timeoutMs = clampedSec * 1000;
  let args: string[];

  if (plat === "win32") {
    args = ["-n", "1", "-w", String(timeoutMs), ip];
  } else if (plat === "darwin") {
    args = ["-c", "1", "-t", String(clampedSec), ip];
  } else {
    args = ["-c", "1", "-W", String(clampedSec), ip];
  }

  try {
    const { stdout } = await execFileAsync("ping", args, {
      timeout: timeoutMs + 1500,
      signal,
    });
    const timeMatch = stdout.match(/time[=<]\s*([\d.]+)\s*ms/i);
    const latencyMs = timeMatch ? parseFloat(timeMatch[1]) : undefined;
    const hostname = signal?.aborted ? undefined : await reverseLookupIp(ip);
    return { ip, alive: true, latencyMs, hostname };
  } catch {
    return { ip, alive: false };
  } finally {
    releasePingSlot();
  }
}
