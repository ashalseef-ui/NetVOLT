import { execFile } from "child_process";
import crypto from "crypto";
import https from "https";
import os from "os";
import { promisify } from "util";
import { CredentialProfileSecret } from "../types/domain.js";
import { EndpointAuditResult } from "./sshCollector.js";
import { escapeXml, sanitizeNetworkText } from "../security/inputSanitizer.js";

const execFileAsync = promisify(execFile);

export interface WindowsSupportMatrix {
  hostOs: string;
  localPowerShellCimAvailable: boolean;
  remoteWinRmAvailable: boolean;
  supportedModes: string[];
  notes: string;
}

export function getWinRmSupportMatrix(): WindowsSupportMatrix {
  const isWin = os.platform() === "win32";
  return {
    hostOs: os.platform(),
    localPowerShellCimAvailable: isWin,
    remoteWinRmAvailable: true,
    supportedModes: isWin
      ? [
          "Windows local host -> Windows remote via PowerShell CIM / WinRM (Negotiate/NTLM)",
          "Windows host -> Any target via WinRM HTTP/HTTPS (ports 5985/5986)",
        ]
      : [
          "Linux host -> Windows target via WinRM HTTPS Basic SOAP (port 5986)",
          "Note: HTTP Basic (port 5985) is disabled; Kerberos/NTLM DCOM requires running NetVOLT on Windows",
        ],
    notes: isWin
      ? "Uses powershell.exe -NoProfile -NonInteractive -EncodedCommand with credentials passed via process environment."
      : "Pure-Node WinRM HTTPS WS-Management transport active. Enable WinRM HTTPS on target Windows hosts.",
  };
}

export function parseWindowsAuditJson(rawJson: string): EndpointAuditResult {
  try {
    const data = JSON.parse(rawJson) as {
      hostname?: string;
      domain?: string;
      osCaption?: string;
      osVersion?: string;
      osBuild?: string;
      osArchitecture?: string;
      uptime?: string;
      manufacturer?: string;
      model?: string;
      serialNumber?: string;
      biosVersion?: string;
      baseboard?: { manufacturer?: string; product?: string; serialNumber?: string };
      cpus?: Array<{ name?: string; cores?: number; clockMhz?: number }>;
      memoryBytes?: number;
      disks?: Array<{ name?: string; sizeBytes?: number; freeBytes?: number; model?: string }>;
      nics?: Array<{ name?: string; mac?: string; speedMbps?: number | null }>;
      software?: Array<{ name?: string; version?: string; publisher?: string; installDate?: string }>;
      hotfixes?: Array<{ id?: string; installedOn?: string; description?: string }>;
      services?: Array<{ name?: string; displayName?: string; state?: string }>;
      sockets?: Array<{
        protocol?: string;
        state?: string;
        localAddr?: string;
        localPort?: number;
        remoteAddr?: string;
        remotePort?: number | null;
        pid?: number | null;
        processName?: string;
        processPath?: string;
      }>;
      scheduledTasks?: Array<{
        name?: string;
        path?: string;
        state?: string;
        execute?: string;
        trigger?: string;
      }>;
      ghostRuntimes?: Array<{
        name?: string;
        version?: string;
        path?: string;
        kind?: "runtime" | "portable_binary" | "startup_script";
        publisher?: string;
        pid?: number | null;
      }>;
    };

    const hardware: EndpointAuditResult["hardware"] = [];
    if (data.biosVersion) {
      hardware.push({
        component_type: "bios",
        name: `BIOS ${sanitizeNetworkText(data.biosVersion, 64)}`,
        manufacturer: sanitizeNetworkText(data.manufacturer || "", 128),
        model: sanitizeNetworkText(data.model || "", 128),
        serial_number: sanitizeNetworkText(data.serialNumber || "", 128),
        capacity_bytes: null,
        details: { version: data.biosVersion },
      });
    }

    if (data.baseboard && (data.baseboard.product || data.baseboard.manufacturer)) {
      hardware.push({
        component_type: "chassis",
        name: sanitizeNetworkText(data.baseboard.product || "Baseboard", 128),
        manufacturer: sanitizeNetworkText(data.baseboard.manufacturer || "", 128),
        model: sanitizeNetworkText(data.baseboard.product || "", 128),
        serial_number: sanitizeNetworkText(data.baseboard.serialNumber || "", 128),
        capacity_bytes: null,
        details: {},
      });
    }

    for (const cpu of data.cpus || []) {
      hardware.push({
        component_type: "cpu",
        name: sanitizeNetworkText(cpu.name || "CPU", 128),
        manufacturer: "",
        model: sanitizeNetworkText(cpu.name || "", 128),
        serial_number: "",
        capacity_bytes: null,
        details: { cores: cpu.cores ?? null, clock_mhz: cpu.clockMhz ?? null },
      });
    }

    if (data.memoryBytes && data.memoryBytes > 0) {
      hardware.push({
        component_type: "memory",
        name: `Physical RAM (${(data.memoryBytes / 1024 ** 3).toFixed(1)} GB)`,
        manufacturer: "",
        model: "System Memory",
        serial_number: "",
        capacity_bytes: data.memoryBytes,
        details: {},
      });
    }

    for (const d of data.disks || []) {
      hardware.push({
        component_type: "disk",
        name: sanitizeNetworkText(d.name || d.model || "Disk", 128),
        manufacturer: "",
        model: sanitizeNetworkText(d.model || "", 128),
        serial_number: "",
        capacity_bytes: d.sizeBytes ?? null,
        details: { free_bytes: d.freeBytes ?? null },
      });
    }

    for (const nic of data.nics || []) {
      if (!nic.name) continue;
      hardware.push({
        component_type: "nic",
        name: sanitizeNetworkText(nic.name, 128),
        manufacturer: "",
        model: "Network Adapter",
        serial_number: sanitizeNetworkText(nic.mac || "", 32),
        capacity_bytes: null,
        details: { mac: nic.mac || null, speed_mbps: nic.speedMbps ?? null },
      });
    }

    const software: EndpointAuditResult["software"] = [];
    for (const s of data.software || []) {
      if (!s.name) continue;
      software.push({
        name: sanitizeNetworkText(s.name, 180),
        version: sanitizeNetworkText(s.version || "", 128),
        publisher: sanitizeNetworkText(s.publisher || "", 128),
        install_date: sanitizeNetworkText(s.installDate || "", 64),
        source_type: "registry",
      });
    }
    for (const hf of data.hotfixes || []) {
      if (!hf.id) continue;
      software.push({
        name: sanitizeNetworkText(hf.id, 64),
        version: sanitizeNetworkText(hf.description || "Hotfix", 64),
        publisher: "Microsoft Windows Update",
        install_date: sanitizeNetworkText(hf.installedOn || "", 64),
        source_type: "hotfix",
      });
    }
    for (const svc of data.services || []) {
      if (!svc.name) continue;
      software.push({
        name: sanitizeNetworkText(svc.displayName || svc.name, 128),
        version: sanitizeNetworkText(svc.state || "Running", 32),
        publisher: "Windows Service",
        install_date: "",
        source_type: "service",
      });
    }

    const connections: NonNullable<EndpointAuditResult["connections"]> = [];
    for (const s of data.sockets || []) {
      if (!s.localPort && !s.remotePort) continue;
      connections.push({
        protocol: s.protocol === "udp" ? "udp" : "tcp",
        state: sanitizeNetworkText(String(s.state || "ESTABLISHED").toUpperCase(), 32),
        local_ip: sanitizeNetworkText(s.localAddr || "", 64),
        local_port: Number(s.localPort || 0),
        remote_ip: sanitizeNetworkText(
          s.remoteAddr === "0.0.0.0" || s.remoteAddr === "::" ? "" : s.remoteAddr || "",
          64
        ),
        remote_port: s.remotePort !== undefined && s.remotePort !== null ? Number(s.remotePort) : null,
        pid: s.pid !== undefined && s.pid !== null ? Number(s.pid) : null,
        process_name: sanitizeNetworkText(s.processName || "", 128),
        process_path: sanitizeNetworkText(s.processPath || "", 260),
      });
    }

    const registryNames = software.map((s) => s.name.toLowerCase());
    const artifacts: NonNullable<EndpointAuditResult["artifacts"]> = [];
    for (const t of data.scheduledTasks || []) {
      if (!t.name) continue;
      artifacts.push({
        artifact_kind: "scheduled_task",
        name: sanitizeNetworkText(t.name, 180),
        version: sanitizeNetworkText(t.state || "Ready", 64),
        path: sanitizeNetworkText(t.execute || t.path || "", 320),
        publisher: "Task Scheduler",
        trigger_schedule: sanitizeNetworkText(t.trigger || t.path || "", 180),
        is_unmanaged: Boolean(
          t.execute &&
            !/^C:\\Windows/i.test(t.execute) &&
            !/^C:\\Program Files/i.test(t.execute)
        ),
        details: { task_path: t.path || null },
      });
    }

    for (const g of data.ghostRuntimes || []) {
      if (!g.name) continue;
      const matchedRegistry = registryNames.some((n) => n.includes(g.name!.toLowerCase()));
      const nonStdWinPath = Boolean(
        g.path &&
          !/^C:\\Windows/i.test(g.path) &&
          !/^C:\\Program Files/i.test(g.path)
      );
      artifacts.push({
        artifact_kind: g.kind || "portable_binary",
        name: sanitizeNetworkText(g.name, 180),
        version: sanitizeNetworkText(g.version || "", 128),
        path: sanitizeNetworkText(g.path || "", 320),
        publisher: sanitizeNetworkText(g.publisher || "Portable / Non-Installer", 128),
        trigger_schedule: g.pid ? `PID ${g.pid}` : "",
        is_unmanaged: nonStdWinPath || !matchedRegistry,
        details: { pid: g.pid ?? null },
      });
    }

    const osLabel = [data.osCaption || "Windows", data.osVersion ? `(${data.osVersion})` : ""]
      .filter(Boolean)
      .join(" ");

    return {
      success: true,
      osFamily: "Windows",
      osVersion: sanitizeNetworkText(osLabel, 128),
      kernelVersion: data.osBuild
        ? sanitizeNetworkText(`Build ${data.osBuild}`, 64)
        : data.osVersion
        ? sanitizeNetworkText(data.osVersion, 64)
        : undefined,
      architecture: data.osArchitecture ? sanitizeNetworkText(data.osArchitecture, 64) : undefined,
      firmwareVersion: data.biosVersion ? sanitizeNetworkText(data.biosVersion, 128) : undefined,
      domainWorkgroup: data.domain ? sanitizeNetworkText(data.domain, 128) : undefined,
      uptime: data.uptime ? sanitizeNetworkText(data.uptime, 128) : undefined,
      hostname: data.hostname ? sanitizeNetworkText(data.hostname, 128) : undefined,
      manufacturer: data.manufacturer ? sanitizeNetworkText(data.manufacturer, 128) : undefined,
      model: data.model ? sanitizeNetworkText(data.model, 128) : undefined,
      serialNumber: data.serialNumber ? sanitizeNetworkText(data.serialNumber, 128) : undefined,
      hardware,
      software,
      connections,
      artifacts,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err?.message || "Failed to parse Windows audit payload",
      hardware: [],
      software: [],
    };
  }
}

function encodePowerShellUtf16(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

export function buildWindowsInventoryScript(targetIp: string): string {
  if (!/^[a-zA-Z0-9.:-]+$/.test(targetIp)) {
    throw new Error("Invalid Windows target host/IP");
  }
  const isLocal =
    targetIp === "127.0.0.1" || targetIp.toLowerCase() === os.hostname().toLowerCase();
  const cimSessionBlock = isLocal
    ? `$sess = $null`
    : `$secPass = ConvertTo-SecureString $env:NETVOLT_WINRM_PASS -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ($env:NETVOLT_WINRM_USER, $secPass)
$sess = New-CimSession -ComputerName $env:NETVOLT_WINRM_TARGET -Credential $cred -ErrorAction Stop`;

  const cimArg = isLocal ? "" : "-CimSession $sess";
  return `
$ErrorActionPreference = 'SilentlyContinue'
${cimSessionBlock}
$cs = Get-CimInstance Win32_ComputerSystem ${cimArg} | Select-Object -First 1
$os = Get-CimInstance Win32_OperatingSystem ${cimArg} | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS ${cimArg} | Select-Object -First 1
$bb = Get-CimInstance Win32_BaseBoard ${cimArg} | Select-Object -First 1
$cpus = @(Get-CimInstance Win32_Processor ${cimArg} | ForEach-Object { @{ name=$_.Name; cores=$_.NumberOfCores; clockMhz=$_.MaxClockSpeed } })
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" ${cimArg} | ForEach-Object { @{ name=$_.DeviceID; sizeBytes=[int64]$_.Size; freeBytes=[int64]$_.FreeSpace; model=$_.VolumeName } })
$nics = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" ${cimArg} | ForEach-Object { @{ name=$_.Name; mac=$_.MACAddress; speedMbps=$(if($_.Speed){[math]::Round($_.Speed/1000000)}else{$null}) } })
$sw = @(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*","HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Where-Object { $_.DisplayName } | Select-Object -First 350 | ForEach-Object { @{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher; installDate=$_.InstallDate } })
$hf = @(Get-HotFix | Select-Object -First 60 | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installedOn="$($_.InstalledOn)" } })
$svcs = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 100 | ForEach-Object { @{ name=$_.Name; displayName=$_.DisplayName; state="$($_.Status)" } })
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_ }
$socks = @(Get-NetTCPConnection | Where-Object { $_.State -in 'Listen','Established' } | Select-Object -First 150 | ForEach-Object { $p=$procs[$_.OwningProcess]; @{ protocol='tcp'; state="$($_.State)"; localAddr=$_.LocalAddress; localPort=[int]$_.LocalPort; remoteAddr=$_.RemoteAddress; remotePort=[int]$_.RemotePort; pid=[int]$_.OwningProcess; processName=$(if($p){$p.ProcessName}else{''}); processPath=$(if($p){$p.Path}else{''}) } })
$tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | Select-Object -First 60 | ForEach-Object { $act=$_.Actions | Select-Object -First 1; @{ name=$_.TaskName; path=$_.TaskPath; state="$($_.State)"; execute=$(if($act){$act.Execute}else{''}); trigger="Scheduled" } })
$ghosts = @(Get-Process | Where-Object { $_.Path -and $_.Path -notlike 'C:\\Windows\\*' -and $_.Path -notlike 'C:\\Program Files*' } | Select-Object -First 60 | ForEach-Object { @{ name=$_.ProcessName; version=$(if($_.FileVersionInfo){$_.FileVersionInfo.FileVersion}else{''}); path=$_.Path; kind='portable_binary'; publisher=$(if($_.Company){$_.Company}else{'Portable Process'}); pid=[int]$_.Id } })
$upStr = ""
if ($os.LastBootUpTime) { $span = (Get-Date) - $os.LastBootUpTime; $upStr = "$($span.Days)d $($span.Hours)h $($span.Minutes)m" }
@{
  hostname = $cs.Name
  domain = $cs.Domain
  osCaption = $os.Caption
  osVersion = $os.Version
  osBuild = $os.BuildNumber
  osArchitecture = $os.OSArchitecture
  uptime = $upStr
  manufacturer = $cs.Manufacturer
  model = $cs.Model
  serialNumber = $bios.SerialNumber
  biosVersion = $bios.SMBIOSBIOSVersion
  baseboard = $(if($bb){@{ manufacturer=$bb.Manufacturer; product=$bb.Product; serialNumber=$bb.SerialNumber }}else{$null})
  memoryBytes = [int64]$cs.TotalPhysicalMemory
  cpus = $cpus
  disks = $disks
  nics = $nics
  software = $sw
  hotfixes = $hf
  services = $svcs
  sockets = $socks
  scheduledTasks = $tasks
  ghostRuntimes = $ghosts
} | ConvertTo-Json -Depth 5 -Compress
`.trim();
}

/**
 * Pure-Node WinRM WS-Management SOAP Enumerate probe over HTTP/HTTPS (5985/5986) for cross-platform Linux -> Windows reachability + CIM query.
 */
async function probeWinRmSoap(
  ip: string,
  secret: CredentialProfileSecret
): Promise<EndpointAuditResult> {
  if (!/^[a-zA-Z0-9.:-]+$/.test(ip)) {
    return { success: false, error: "Invalid WinRM target host/IP", hardware: [], software: [] };
  }
  if (!secret.useHttps) {
    return {
      success: false,
      error: "Refusing Basic authentication over unencrypted HTTP (port 5985). Enable WinRM HTTPS (port 5986) or run NetVOLT on Windows for Negotiate/NTLM.",
      hardware: [],
      software: [],
    };
  }
  const port = 5986;
  const username = secret.domain ? `${secret.domain}\\${secret.username || ""}` : secret.username || "";
  const basicAuth = Buffer.from(`${username}:${secret.password || ""}`, "utf8").toString("base64");
  const msgId = `uuid:${crypto.randomUUID()}`;

  const soapEnvelope = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_OperatingSystem</wsman:ResourceURI>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</wsa:Action>
    <wsa:MessageID>${msgId}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><wsen:Enumerate/></s:Body>
</s:Envelope>`;

  return new Promise((resolve) => {
    const req = https.request(
      {
        hostname: ip,
        port,
        path: "/wsman",
        method: "POST",
        timeout: 6000,
        rejectUnauthorized: secret.allowSelfSigned === true ? false : true,
        headers: {
          "Content-Type": "application/soap+xml;charset=UTF-8",
          "Content-Length": Buffer.byteLength(soapEnvelope),
          Authorization: `Basic ${basicAuth}`,
        },
      },
      (res) => {
        let body = "";
        res.on("data", (c) => (body += c.toString("utf8")));
        res.on("end", () => {
          if (res.statusCode === 401) {
            const authHeader = String(res.headers["www-authenticate"] || "");
            return resolve({
              success: false,
              error: `WinRM endpoint reachable (${port}) but rejected credentials or requires Negotiate/Kerberos (${authHeader}).`,
              hardware: [],
              software: [],
            });
          }
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            const caption = body.match(/<p:Caption>([^<]+)<\/p:Caption>/)?.[1];
            const csName = body.match(/<p:CSName>([^<]+)<\/p:CSName>/)?.[1];
            const version = body.match(/<p:Version>([^<]+)<\/p:Version>/)?.[1];
            const arch = body.match(/<p:OSArchitecture>([^<]+)<\/p:OSArchitecture>/)?.[1];
            const build = body.match(/<p:BuildNumber>([^<]+)<\/p:BuildNumber>/)?.[1];
            return resolve({
              success: true,
              osFamily: "Windows",
              osVersion: sanitizeNetworkText(caption || version || "Windows (WinRM)", 128),
              kernelVersion: build ? sanitizeNetworkText(`Build ${build}`, 64) : undefined,
              architecture: arch ? sanitizeNetworkText(arch, 64) : undefined,
              hostname: csName ? sanitizeNetworkText(csName, 128) : undefined,
              hardware: [],
              software: [],
            });
          }
          resolve({
            success: false,
            error: `WinRM HTTP ${res.statusCode || "error"}`,
            hardware: [],
            software: [],
          });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy();
      resolve({ success: false, error: `WinRM connection timeout on ${ip}:${port}`, hardware: [], software: [] });
    });
    req.on("error", (err) => {
      resolve({ success: false, error: err.message, hardware: [], software: [] });
    });
    req.write(soapEnvelope);
    req.end();
  });
}

export async function collectWindowsAudit(
  ip: string,
  secret: CredentialProfileSecret
): Promise<EndpointAuditResult> {
  if (os.platform() === "win32") {
    try {
      const psScript = buildWindowsInventoryScript(ip);
      const encoded = encodePowerShellUtf16(psScript);
      const fullUsername = (secret.domain ? `${secret.domain}\\` : "") + (secret.username || "Administrator");
      const { stdout, stderr } = await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        {
          timeout: 15000,
          maxBuffer: 5 * 1024 * 1024,
          env: {
            ...process.env,
            NETVOLT_WINRM_USER: fullUsername,
            NETVOLT_WINRM_PASS: secret.password || "",
            NETVOLT_WINRM_TARGET: ip,
          },
        }
      );
      if (stdout.trim()) {
        return parseWindowsAuditJson(stdout.trim());
      }
      if (stderr && stderr.trim()) {
        throw new Error(stderr.trim());
      }
    } catch (err: any) {
      const rawErr = err?.stderr || err?.stdout || err?.message || "Windows CIM execution failed";
      const cleanErr = String(rawErr)
        .replace(/^Command failed:.*?\r?\n?/i, "")
        .split(/\r?\n/)[0]
        .trim();

      // Fall back to WinRM HTTP/HTTPS probe below
      const winrmFallback = await probeWinRmSoap(ip, secret);
      if (winrmFallback.success) return winrmFallback;
      return {
        success: false,
        error: cleanErr || winrmFallback.error || "Windows CIM/WinRM audit failed",
        hardware: [],
        software: [],
      };
    }
  }

  return probeWinRmSoap(ip, secret);
}
