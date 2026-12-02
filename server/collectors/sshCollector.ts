import { Client } from "ssh2";
import {
  CredentialProfileSecret,
  HardwareComponent,
  SoftwareItem,
} from "../types/domain.js";
import { sanitizeNetworkText } from "../security/inputSanitizer.js";

export interface EndpointAuditResult {
  success: boolean;
  error?: string;
  sshHostKey?: string;
  osFamily?: string;
  osVersion?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  hardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">>;
  software: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">>;
}

const LINUX_AUDIT_CMD = [
  "echo '===HOSTNAME==='; hostname 2>/dev/null || true",
  "echo '===OS==='; cat /etc/os-release 2>/dev/null | grep -E '^(NAME|PRETTY_NAME|VERSION_ID)=' || uname -a",
  "echo '===DMI==='; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/product_serial /sys/class/dmi/id/bios_version 2>/dev/null || true",
  "echo '===CPU==='; grep -m1 'model name' /proc/cpuinfo 2>/dev/null || sysctl -n machdep.cpu.brand_string 2>/dev/null || true; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || true",
  "echo '===MEM==='; free -b 2>/dev/null | awk '/^Mem:/{print $2}' || sysctl -n hw.memsize 2>/dev/null || true",
  "echo '===DISK==='; df -B1 -P -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2 || true",
  "echo '===PKG==='; (dpkg-query -W -f='${Package}\\t${Version}\\t${Maintainer}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n' 2>/dev/null || apk info -v 2>/dev/null || true) | head -n 400",
  "echo '===SVC==='; systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}' | head -n 100 || true",
].join("; ");

export function parseSshAuditOutput(raw: string, hostKey?: string): EndpointAuditResult {
  const sections: Record<string, string> = {};
  const markers = ["HOSTNAME", "OS", "DMI", "CPU", "MEM", "DISK", "PKG", "SVC"];
  for (let i = 0; i < markers.length; i++) {
    const cur = `===${markers[i]}===`;
    const start = raw.indexOf(cur);
    if (start === -1) continue;
    let end = raw.length;
    for (let j = i + 1; j < markers.length; j++) {
      const nxt = raw.indexOf(`===${markers[j]}===`, start);
      if (nxt !== -1) {
        end = nxt;
        break;
      }
    }
    sections[markers[i]] = raw.slice(start + cur.length, end).trim();
  }

  const hostname = sections.HOSTNAME
    ? sanitizeNetworkText(sections.HOSTNAME.split(/\r?\n/)[0], 128)
    : undefined;

  let osVersion = "";
  let osFamily = "Linux";
  if (sections.OS) {
    const pretty = sections.OS.match(/PRETTY_NAME="([^"]+)"/);
    if (pretty) {
      osVersion = sanitizeNetworkText(pretty[1], 128);
    } else {
      osVersion = sanitizeNetworkText(sections.OS.split(/\r?\n/)[0], 128);
    }
    if (osVersion.toLowerCase().includes("darwin")) osFamily = "macOS";
    else if (osVersion.toLowerCase().includes("freebsd")) osFamily = "FreeBSD";
  }

  const dmiLines = (sections.DMI || "").split(/\r?\n/).map((l) => l.trim());
  const manufacturer = dmiLines[0] ? sanitizeNetworkText(dmiLines[0], 128) : undefined;
  const model = dmiLines[1] ? sanitizeNetworkText(dmiLines[1], 128) : undefined;
  const serialNumber = dmiLines[2] ? sanitizeNetworkText(dmiLines[2], 128) : undefined;
  const biosVersion = dmiLines[3] ? sanitizeNetworkText(dmiLines[3], 128) : undefined;

  const hardware: EndpointAuditResult["hardware"] = [];

  if (biosVersion) {
    hardware.push({
      component_type: "bios",
      name: `System BIOS ${biosVersion}`,
      manufacturer: manufacturer || "",
      model: model || "",
      serial_number: serialNumber || "",
      capacity_bytes: null,
      details: { version: biosVersion },
    });
  }

  if (sections.CPU) {
    const lines = sections.CPU.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const cpuModelLine = lines[0]?.replace(/^model name\s*:\s*/i, "") || "Processor";
    const cores = Number(lines[1]) || null;
    hardware.push({
      component_type: "cpu",
      name: sanitizeNetworkText(cpuModelLine, 128),
      manufacturer: "",
      model: sanitizeNetworkText(cpuModelLine, 128),
      serial_number: "",
      capacity_bytes: null,
      details: { cores },
    });
  }

  const memBytes = Number((sections.MEM || "").trim());
  if (Number.isFinite(memBytes) && memBytes > 0) {
    hardware.push({
      component_type: "memory",
      name: `System RAM (${(memBytes / 1024 ** 3).toFixed(1)} GB)`,
      manufacturer: "",
      model: "Physical Memory",
      serial_number: "",
      capacity_bytes: memBytes,
      details: {},
    });
  }

  if (sections.DISK) {
    for (const line of sections.DISK.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 6) {
        const sizeBytes = Number(parts[1]);
        const usedBytes = Number(parts[2]);
        const mount = parts[5];
        if (Number.isFinite(sizeBytes) && sizeBytes > 0) {
          hardware.push({
            component_type: "disk",
            name: `${parts[0]} (${mount})`,
            manufacturer: "",
            model: mount,
            serial_number: "",
            capacity_bytes: sizeBytes,
            details: {
              mount,
              used_bytes: Number.isFinite(usedBytes) ? usedBytes : null,
            },
          });
        }
      }
    }
  }

  const software: EndpointAuditResult["software"] = [];
  if (sections.PKG) {
    for (const line of sections.PKG.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const cols = trimmed.split("\t");
      if (cols.length >= 2) {
        software.push({
          name: sanitizeNetworkText(cols[0], 180),
          version: sanitizeNetworkText(cols[1], 128),
          publisher: sanitizeNetworkText(cols[2] || "", 128),
          install_date: "",
          source_type: "package",
        });
      } else {
        // apk single-column format (pkg-ver)
        software.push({
          name: sanitizeNetworkText(trimmed, 180),
          version: "",
          publisher: "",
          install_date: "",
          source_type: "package",
        });
      }
    }
  }

  if (sections.SVC) {
    for (const line of sections.SVC.split(/\r?\n/)) {
      const svc = sanitizeNetworkText(line, 128);
      if (svc) {
        software.push({
          name: svc,
          version: "running",
          publisher: "systemd",
          install_date: "",
          source_type: "service",
        });
      }
    }
  }

  return {
    success: true,
    sshHostKey: hostKey,
    osFamily,
    osVersion,
    hostname,
    manufacturer,
    model,
    serialNumber,
    hardware,
    software,
  };
}

export async function collectSshAudit(
  ip: string,
  secret: CredentialProfileSecret,
  expectedHostKey?: string | null,
  port = 22
): Promise<EndpointAuditResult> {
  if (!secret.username) {
    return {
      success: false,
      error: "SSH credential profile requires a username",
      hardware: [],
      software: [],
    };
  }

  return new Promise((resolve) => {
    const conn = new Client();
    let recordedHostKey: string | undefined;
    let settled = false;

    const finish = (res: EndpointAuditResult) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        success: false,
        error: `SSH audit timeout connecting to ${ip}:${port}`,
        hardware: [],
        software: [],
      });
    }, 12000);

    conn.on("ready", () => {
      conn.exec(LINUX_AUDIT_CMD, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return finish({
            success: false,
            error: err.message,
            sshHostKey: recordedHostKey,
            hardware: [],
            software: [],
          });
        }
        let stdout = "";
        let stderr = "";
        stream.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });
        stream.stderr.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        stream.on("close", () => {
          clearTimeout(timer);
          if (!stdout.trim() && stderr.trim()) {
            return finish({
              success: false,
              error: sanitizeNetworkText(stderr, 256),
              sshHostKey: recordedHostKey,
              hardware: [],
              software: [],
            });
          }
          finish(parseSshAuditOutput(stdout, recordedHostKey));
        });
      });
    });

    conn.on("error", (err) => {
      clearTimeout(timer);
      finish({
        success: false,
        error: err.message,
        sshHostKey: recordedHostKey,
        hardware: [],
        software: [],
      });
    });

    conn.connect({
      host: ip,
      port,
      username: secret.username,
      password: secret.password,
      privateKey: secret.privateKey,
      passphrase: secret.passphrase,
      readyTimeout: 8000,
      hostHash: "sha256",
      hostVerifier: (hash: string) => {
        recordedHostKey = `sha256:${hash}`;
        if (expectedHostKey && expectedHostKey !== recordedHostKey) {
          return false; // Reject changed SSH host key
        }
        return true; // TOFU accept on first seen or verified match
      },
    });
  });
}
