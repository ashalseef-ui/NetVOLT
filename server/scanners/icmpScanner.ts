import { execFile } from "child_process";
import dns from "dns/promises";
import os from "os";
import { promisify } from "util";

const execFileAsync = promisify(execFile);

export interface IcmpProbeResult {
  ip: string;
  alive: boolean;
  latencyMs?: number;
  hostname?: string;
}

export async function checkPingAvailable(): Promise<boolean> {
  if (os.platform() === "win32") {
    return true; // Windows always ships ping.exe in System32
  }
  try {
    await execFileAsync("which", ["ping"]);
    return true;
  } catch {
    return false;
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
    return names[0];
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
    return {
      ip,
      alive: true,
      latencyMs,
      hostname,
    };
  } catch {
    return {
      ip,
      alive: false,
    };
  }
}
