import { execFile } from "child_process";
import crypto from "crypto";
import http from "http";
import https from "https";
import os from "os";
import { promisify } from "util";
import { CredentialProfileSecret } from "../types/domain.js";
import { EndpointAuditResult } from "./sshCollector.js";
import { sanitizeNetworkText } from "../security/inputSanitizer.js";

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
          "Linux host -> Windows target via WinRM HTTP/HTTPS Basic/Digest/NTLM SOAP (ports 5985/5986)",
          "Note: Kerberos & DCOM/WMI require running NetVOLT directly on a Windows host",
        ],
    notes: isWin
      ? "Uses powershell.exe -NoProfile -NonInteractive -EncodedCommand (zero shell interpolation)."
      : "Pure-Node WinRM WS-Management transport active. Enable WinRM on target Windows hosts (`winrm quickconfig`).",
  };
}

export function parseWindowsAuditJson(rawJson: string): EndpointAuditResult {
  try {
    const data = JSON.parse(rawJson) as {
      hostname?: string;
      osCaption?: string;
      osVersion?: string;
      manufacturer?: string;
      model?: string;
      serialNumber?: string;
      biosVersion?: string;
      cpus?: Array<{ name?: string; cores?: number; clockMhz?: number }>;
      memoryBytes?: number;
      disks?: Array<{ name?: string; sizeBytes?: number; freeBytes?: number; model?: string }>;
      software?: Array<{ name?: string; version?: string; publisher?: string; installDate?: string }>;
      hotfixes?: Array<{ id?: string; installedOn?: string; description?: string }>;
      services?: Array<{ name?: string; displayName?: string; state?: string }>;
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

    return {
      success: true,
      osFamily: "Windows",
      osVersion: sanitizeNetworkText(data.osCaption || data.osVersion || "Windows", 128),
      hostname: data.hostname ? sanitizeNetworkText(data.hostname, 128) : undefined,
      manufacturer: data.manufacturer ? sanitizeNetworkText(data.manufacturer, 128) : undefined,
      model: data.model ? sanitizeNetworkText(data.model, 128) : undefined,
      serialNumber: data.serialNumber ? sanitizeNetworkText(data.serialNumber, 128) : undefined,
      hardware,
      software,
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

function buildWindowsInventoryScript(targetIp: string, secret?: CredentialProfileSecret): string {
  // Pass credentials strictly via environment/variables inside script only if targeting remote non-local host
  const isLocal =
    targetIp === "127.0.0.1" || targetIp.toLowerCase() === os.hostname().toLowerCase();
  const cimSessionBlock = isLocal
    ? `$sess = $null`
    : `$secPass = ConvertTo-SecureString '${(secret?.password || "").replace(/'/g, "''")}' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ('${(secret?.domain ? `${secret.domain}\\` : "") + (secret?.username || "Administrator")}', $secPass)
$sess = New-CimSession -ComputerName '${targetIp}' -Credential $cred -ErrorAction Stop`;

  const cimArg = isLocal ? "" : "-CimSession $sess";
  return `
$ErrorActionPreference = 'SilentlyContinue'
${cimSessionBlock}
$cs = Get-CimInstance Win32_ComputerSystem ${cimArg} | Select-Object -First 1
$os = Get-CimInstance Win32_OperatingSystem ${cimArg} | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS ${cimArg} | Select-Object -First 1
$cpus = @(Get-CimInstance Win32_Processor ${cimArg} | ForEach-Object { @{ name=$_.Name; cores=$_.NumberOfCores; clockMhz=$_.MaxClockSpeed } })
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" ${cimArg} | ForEach-Object { @{ name=$_.DeviceID; sizeBytes=[int64]$_.Size; freeBytes=[int64]$_.FreeSpace; model=$_.VolumeName } })
$sw = @(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Where-Object { $_.DisplayName } | Select-Object -First 250 | ForEach-Object { @{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher; installDate=$_.InstallDate } })
$hf = @(Get-HotFix | Select-Object -First 50 | ForEach-Object { @{ id=$_.HotFixID; description=$_.Description; installedOn="$($_.InstalledOn)" } })
$svcs = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 80 | ForEach-Object { @{ name=$_.Name; displayName=$_.DisplayName; state="$($_.Status)" } })
@{
  hostname = $cs.Name
  osCaption = $os.Caption
  osVersion = $os.Version
  manufacturer = $cs.Manufacturer
  model = $cs.Model
  serialNumber = $bios.SerialNumber
  biosVersion = $bios.SMBIOSBIOSVersion
  memoryBytes = [int64]$cs.TotalPhysicalMemory
  cpus = $cpus
  disks = $disks
  software = $sw
  hotfixes = $hf
  services = $svcs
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
  const port = secret.useHttps ? 5986 : 5985;
  const proto = secret.useHttps ? https : http;
  const username = secret.domain ? `${secret.domain}\\${secret.username || ""}` : secret.username || "";
  const basicAuth = Buffer.from(`${username}:${secret.password || ""}`, "utf8").toString("base64");
  const msgId = `uuid:${crypto.randomUUID()}`;

  const soapEnvelope = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <wsa:To>http://${ip}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_OperatingSystem</wsman:ResourceURI>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</wsa:Action>
    <wsa:MessageID>${msgId}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><wsen:Enumerate/></s:Body>
</s:Envelope>`;

  return new Promise((resolve) => {
    const req = proto.request(
      {
        hostname: ip,
        port,
        path: "/wsman",
        method: "POST",
        timeout: 6000,
        rejectUnauthorized: false,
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
            return resolve({
              success: true,
              osFamily: "Windows",
              osVersion: sanitizeNetworkText(caption || version || "Windows (WinRM)", 128),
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
      const psScript = buildWindowsInventoryScript(ip, secret);
      const encoded = encodePowerShellUtf16(psScript);
      const { stdout } = await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        { timeout: 15000, maxBuffer: 5 * 1024 * 1024 }
      );
      if (stdout.trim()) {
        return parseWindowsAuditJson(stdout.trim());
      }
    } catch (err: any) {
      // Fall back to WinRM HTTP/HTTPS probe below
      const winrmFallback = await probeWinRmSoap(ip, secret);
      if (winrmFallback.success) return winrmFallback;
      return {
        success: false,
        error: err?.message || winrmFallback.error || "Windows CIM/WinRM audit failed",
        hardware: [],
        software: [],
      };
    }
  }

  return probeWinRmSoap(ip, secret);
}
