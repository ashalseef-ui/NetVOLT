import { execFile } from "child_process";
import crypto from "crypto";
import https from "https";
import os from "os";
import { promisify } from "util";
import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { escapeXml } from "../../../auth/input.sanitizer.js";
import { EndpointAuditResult } from "../ssh/ssh.scripts.js";
import { normalizeWindowsAuditData, parseWindowsAuditJson, RawWindowsAuditPayload } from "./winrm.parser.js";
import {
  WindowsSupportMatrix,
  buildWindowsInventoryBody,
  buildWindowsInventoryScript,
  encodePowerShellUtf16,
  getWinRmSupportMatrix,
} from "./winrm.script.js";

export type { WindowsSupportMatrix };
export { buildWindowsInventoryScript, getWinRmSupportMatrix, parseWindowsAuditJson };

const execFileAsync = promisify(execFile);

function decodeXmlEntities(str: string): string {
  return str
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"');
}

export function parseWsmanXmlItems(xml: string, classTag?: string): Array<Record<string, string>> {
  const items: Array<Record<string, string>> = [];
  const blockRegex = classTag
    ? new RegExp(`<p:${classTag}[^>]*>([\\s\\S]*?)<\\/p:${classTag}>`, "g")
    : /<p:[A-Za-z0-9_]+[^>]*>([\s\S]*?)<\/p:[A-Za-z0-9_]+>/g;

  const parseInnerFields = (inner: string): Record<string, string> => {
    const obj: Record<string, string> = {};
    const fieldRe = /<p:([A-Za-z0-9_]+)(?:\s+[^>]*)?>([^<]*)<\/p:\1>/g;
    let fm: RegExpExecArray | null;
    while ((fm = fieldRe.exec(inner)) !== null) {
      const k = fm[1];
      const v = decodeXmlEntities(fm[2].trim());
      if (v) {
        obj[k] = obj[k] ? `${obj[k]}, ${v}` : v;
      }
    }
    return obj;
  };

  let match: RegExpExecArray | null;
  while ((match = blockRegex.exec(xml)) !== null) {
    const rec = parseInnerFields(match[1]);
    if (Object.keys(rec).length > 0) items.push(rec);
  }

  // Fallback for flat <wsen:Items> responses when outer p:Class tag differs
  if (items.length === 0) {
    const flat = parseInnerFields(xml);
    if (Object.keys(flat).length > 0) items.push(flat);
  }
  return items;
}

function parseWmiTimestampUptime(lastBoot?: string): string {
  if (!lastBoot) return "";
  const m = lastBoot.match(/^(\d{4})-?(\d{2})-?(\d{2})T?(\d{2}):?(\d{2}):?(\d{2})/);
  if (!m) return "";
  const dt = new Date(
    Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]))
  );
  if (Number.isNaN(dt.getTime())) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
  const d = Math.floor(diffSec / 86400);
  const h = Math.floor((diffSec % 86400) / 3600);
  const min = Math.floor((diffSec % 3600) / 60);
  return `${d}d ${h}h ${min}m`;
}

export function buildAuditFromWsmanMap(
  classes: Record<string, Array<Record<string, string>>>
): EndpointAuditResult {
  const osRow = classes.Win32_OperatingSystem?.[0] || {};
  const csRow = classes.Win32_ComputerSystem?.[0] || {};
  const cspRow = classes.Win32_ComputerSystemProduct?.[0] || {};
  const tzRow = classes.Win32_TimeZone?.[0] || {};
  const biosRow = classes.Win32_BIOS?.[0] || {};
  const bbRow = classes.Win32_BaseBoard?.[0] || {};

  const memTotal = Number(csRow.TotalPhysicalMemory || 0);
  const memFree = osRow.FreePhysicalMemory ? Number(osRow.FreePhysicalMemory) * 1024 : null;
  const memUsed = memFree !== null && memTotal > 0 ? Math.max(0, memTotal - memFree) : null;

  const nicCfgByIdx = new Map<string, Record<string, string>>();
  for (const cfg of classes.Win32_NetworkAdapterConfiguration || []) {
    if (cfg.InterfaceIndex) nicCfgByIdx.set(cfg.InterfaceIndex, cfg);
  }

  const payload: RawWindowsAuditPayload = {
    hostname: csRow.Name || osRow.CSName,
    domain: csRow.Domain,
    loggedOnUser: csRow.UserName,
    timezone: tzRow.Caption,
    uuid: cspRow.UUID,
    osCaption: osRow.Caption,
    osVersion: osRow.Version,
    osBuild: osRow.BuildNumber,
    osArchitecture: osRow.OSArchitecture,
    osInstallDate: osRow.InstallDate,
    uptime: parseWmiTimestampUptime(osRow.LastBootUpTime),
    manufacturer: csRow.Manufacturer,
    model: csRow.Model,
    serialNumber: biosRow.SerialNumber,
    biosVersion: biosRow.SMBIOSBIOSVersion,
    baseboard: bbRow.Product || bbRow.Manufacturer
      ? { manufacturer: bbRow.Manufacturer, product: bbRow.Product, serialNumber: bbRow.SerialNumber }
      : undefined,
    memoryBytes: memTotal > 0 ? memTotal : undefined,
    memoryUsedBytes: memUsed,
    memoryFreeBytes: memFree,
    memoryModules: (classes.Win32_PhysicalMemory || [])
      .filter((m) => Number(m.Capacity || 0) > 0)
      .map((m) => ({
        slot: m.DeviceLocator || m.BankLabel || "DIMM",
        capacityBytes: Number(m.Capacity),
        speedMhz: m.Speed ? Number(m.Speed) : null,
        manufacturer: m.Manufacturer,
        partNumber: m.PartNumber,
        serialNumber: m.SerialNumber,
        memoryType: m.SMBIOSMemoryType ? Number(m.SMBIOSMemoryType) : null,
      })),
    cpus: (classes.Win32_Processor || []).map((c) => ({
      name: c.Name,
      manufacturer: c.Manufacturer,
      cores: c.NumberOfCores ? Number(c.NumberOfCores) : undefined,
      threads: c.NumberOfLogicalProcessors ? Number(c.NumberOfLogicalProcessors) : undefined,
      clockMhz: c.MaxClockSpeed ? Number(c.MaxClockSpeed) : undefined,
      socket: c.SocketDesignation,
      l3CacheKb: c.L3CacheSize ? Number(c.L3CacheSize) : undefined,
    })),
    disks: (classes.Win32_LogicalDisk || [])
      .filter((d) => !d.DriveType || d.DriveType === "3")
      .map((d) => ({
        name: d.DeviceID,
        sizeBytes: d.Size ? Number(d.Size) : 0,
        freeBytes: d.FreeSpace ? Number(d.FreeSpace) : 0,
        model: d.VolumeName,
        fileSystem: d.FileSystem,
      })),
    physicalDisks: (classes.Win32_DiskDrive || []).map((pd) => ({
      name: pd.Model,
      model: pd.Model,
      serialNumber: pd.SerialNumber,
      interfaceType: pd.InterfaceType,
      mediaType: pd.MediaType,
      sizeBytes: pd.Size ? Number(pd.Size) : 0,
      deviceId: pd.DeviceID,
    })),
    gpus: (classes.Win32_VideoController || []).map((g) => ({
      name: g.Name,
      adapterRam: g.AdapterRAM ? Number(g.AdapterRAM) : null,
      driverVersion: g.DriverVersion,
      videoProcessor: g.VideoProcessor,
    })),
    nics: (classes.Win32_NetworkAdapter || [])
      .filter((n) => n.PhysicalAdapter === "true" || n.PhysicalAdapter === "True" || Boolean(n.MACAddress))
      .map((n) => {
        const cfg = n.InterfaceIndex ? nicCfgByIdx.get(n.InterfaceIndex) : undefined;
        const firstIp = cfg?.IPAddress?.split(",")[0]?.trim() || "";
        return {
          name: n.Name,
          mac: n.MACAddress,
          speedMbps: n.Speed ? Math.round(Number(n.Speed) / 1_000_000) : null,
          ifIndex: n.InterfaceIndex ? Number(n.InterfaceIndex) : null,
          operStatus: n.NetConnectionStatus === "2" ? "up" : "unknown",
          ipAddress: firstIp,
          gateway: cfg?.DefaultIPGateway?.split(",")[0]?.trim() || "",
          dnsServers: cfg?.DNSServerSearchOrder
            ? cfg.DNSServerSearchOrder.split(",").map((s) => s.trim()).filter(Boolean)
            : [],
        };
      }),
    services: (classes.Win32_Service || []).map((s) => ({
      name: s.Name,
      displayName: s.DisplayName,
      state: s.State,
      startMode: s.StartMode,
      startName: s.StartName,
      pathName: s.PathName,
    })),
    hotfixes: (classes.Win32_QuickFixEngineering || []).map((h) => ({
      id: h.HotFixID,
      description: h.Description,
      installedOn: h.InstalledOn,
    })),
    shares: (classes.Win32_Share || []).map((sh) => ({
      name: sh.Name,
      path: sh.Path,
      description: sh.Description,
      shareType: sh.Type,
    })),
    startups: (classes.Win32_StartupCommand || []).map((st) => ({
      name: st.Name,
      command: st.Command,
      location: st.Location,
      user: st.User,
    })),
    sockets: (classes.MSFT_NetTCPConnection || [])
      .filter((s) => s.State === "2" || s.State === "5")
      .slice(0, 200)
      .map((s) => ({
        protocol: "tcp",
        state: s.State === "2" ? "LISTEN" : "ESTABLISHED",
        localAddr: s.LocalAddress,
        localPort: s.LocalPort ? Number(s.LocalPort) : 0,
        remoteAddr: s.RemoteAddress,
        remotePort: s.RemotePort ? Number(s.RemotePort) : null,
        pid: s.OwningProcess ? Number(s.OwningProcess) : null,
      })),
  };

  return normalizeWindowsAuditData(payload);
}

interface HttpSoapResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

const MAX_WINRM_BODY_BYTES = 12 * 1024 * 1024;

function postWsmanSoap(
  ip: string,
  port: number,
  basicAuth: string,
  envelope: string,
  rejectUnauthorized: boolean,
  timeoutMs = 8000,
  signal?: AbortSignal
): Promise<HttpSoapResponse> {
  if (signal?.aborted) {
    return Promise.reject(new Error("WinRM request cancelled"));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      req.destroy(new Error("WinRM request cancelled"));
    };
    const cleanup = () => {
      signal?.removeEventListener("abort", onAbort);
    };

    const req = https.request(
      {
        hostname: ip,
        port,
        path: "/wsman",
        method: "POST",
        timeout: timeoutMs,
        rejectUnauthorized,
        headers: {
          "Content-Type": "application/soap+xml;charset=UTF-8",
          "Content-Length": Buffer.byteLength(envelope),
          Authorization: `Basic ${basicAuth}`,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on("data", (c: Buffer) => {
          if (settled) return;
          totalBytes += c.length;
          if (totalBytes > MAX_WINRM_BODY_BYTES) {
            settled = true;
            cleanup();
            req.destroy();
            reject(new Error(`WinRM SOAP response exceeded ${MAX_WINRM_BODY_BYTES} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    signal?.addEventListener("abort", onAbort, { once: true });
    req.on("timeout", () => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy();
      reject(new Error(`WinRM connection timeout on ${ip}:${port}`));
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });
    req.write(envelope);
    req.end();
  });
}

async function wsmanEnumerateClass(
  ip: string,
  port: number,
  basicAuth: string,
  resourceUri: string,
  classTag: string,
  rejectUnauthorized: boolean,
  signal?: AbortSignal
): Promise<{ statusCode: number; authHeader?: string; items: Array<Record<string, string>> }> {
  const enumEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${escapeXml(resourceUri)}</wsman:ResourceURI>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><wsen:Enumerate><wsman:OptimizeEnumeration/><wsman:MaxElements>100</wsman:MaxElements></wsen:Enumerate></s:Body>
</s:Envelope>`;

  const first = await postWsmanSoap(ip, port, basicAuth, enumEnv, rejectUnauthorized, 7000, signal);
  if (first.statusCode === 401) {
    return { statusCode: 401, authHeader: String(first.headers["www-authenticate"] || ""), items: [] };
  }
  if (first.statusCode < 200 || first.statusCode >= 300) {
    return { statusCode: first.statusCode, items: [] };
  }

  const allItems = parseWsmanXmlItems(first.body, classTag);
  let ctxMatch = first.body.match(/<wsen:EnumerationContext>([^<]+)<\/wsen:EnumerationContext>/);
  let hasEndOfSequence = first.body.includes("EndOfSequence");
  let pages = 0;
  while (ctxMatch && !hasEndOfSequence && !signal?.aborted && pages < 12) {
    pages++;
    const pullEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${escapeXml(resourceUri)}</wsman:ResourceURI>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><wsen:Pull><wsen:EnumerationContext>${escapeXml(ctxMatch[1])}</wsen:EnumerationContext><wsen:MaxElements>120</wsen:MaxElements></wsen:Pull></s:Body>
</s:Envelope>`;
    const pullRes = await postWsmanSoap(ip, port, basicAuth, pullEnv, rejectUnauthorized, 7000, signal);
    if (pullRes.statusCode < 200 || pullRes.statusCode >= 300) break;
    allItems.push(...parseWsmanXmlItems(pullRes.body, classTag));
    hasEndOfSequence = pullRes.body.includes("EndOfSequence");
    ctxMatch = hasEndOfSequence
      ? null
      : pullRes.body.match(/<wsen:EnumerationContext>([^<]+)<\/wsen:EnumerationContext>/);
  }
  return { statusCode: 200, items: allItems };
}

async function runWsmanRemotePowerShell(
  ip: string,
  port: number,
  basicAuth: string,
  rejectUnauthorized: boolean,
  signal?: AbortSignal
): Promise<EndpointAuditResult | null> {
  if (signal?.aborted) return null;
  const shellUri = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";
  const createEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${shellUri}</wsman:ResourceURI>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell></s:Body>
</s:Envelope>`;

  const createRes = await postWsmanSoap(ip, port, basicAuth, createEnv, rejectUnauthorized, 8000, signal);
  if (createRes.statusCode < 200 || createRes.statusCode >= 300) return null;
  const shellId = createRes.body.match(/<rsp:ShellId>([^<]+)<\/rsp:ShellId>/)?.[1];
  if (!shellId) return null;

  const deleteShell = async () => {
    const delEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${shellUri}</wsman:ResourceURI>
    <wsman:SelectorSet><wsman:Selector Name="ShellId">${escapeXml(shellId)}</wsman:Selector></wsman:SelectorSet>
    <wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body/>
</s:Envelope>`;
    await postWsmanSoap(ip, port, basicAuth, delEnv, rejectUnauthorized, 4000).catch(() => undefined);
  };

  try {
    const encoded = encodePowerShellUtf16(buildWindowsInventoryBody());
    const cmdEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${shellUri}</wsman:ResourceURI>
    <wsman:SelectorSet><wsman:Selector Name="ShellId">${escapeXml(shellId)}</wsman:Selector></wsman:SelectorSet>
    <wsa:Action s:mustUnderstand="true">${shellUri}/Command</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>-NoProfile -NonInteractive -EncodedCommand ${encoded}</rsp:Arguments></rsp:CommandLine></s:Body>
</s:Envelope>`;

    const cmdRes = await postWsmanSoap(ip, port, basicAuth, cmdEnv, rejectUnauthorized, 10000, signal);
    if (cmdRes.statusCode < 200 || cmdRes.statusCode >= 300) return null;
    const commandId = cmdRes.body.match(/<rsp:CommandId>([^<]+)<\/rsp:CommandId>/)?.[1];
    if (!commandId) return null;

    const stdoutChunks: string[] = [];
    let stdoutBytes = 0;
    for (let i = 0; i < 40 && !signal?.aborted; i++) {
      const recEnv = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <wsa:To>https://${escapeXml(ip)}:${port}/wsman</wsa:To>
    <wsman:ResourceURI s:mustUnderstand="true">${shellUri}</wsman:ResourceURI>
    <wsman:SelectorSet><wsman:Selector Name="ShellId">${escapeXml(shellId)}</wsman:Selector></wsman:SelectorSet>
    <wsa:Action s:mustUnderstand="true">${shellUri}/Receive</wsa:Action>
    <wsa:MessageID>uuid:${crypto.randomUUID()}</wsa:MessageID>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  </s:Header>
  <s:Body><rsp:Receive><rsp:DesiredStream CommandId="${escapeXml(commandId)}">stdout stderr</rsp:DesiredStream></rsp:Receive></s:Body>
</s:Envelope>`;
      const recRes = await postWsmanSoap(ip, port, basicAuth, recEnv, rejectUnauthorized, 15000, signal);
      if (recRes.statusCode < 200 || recRes.statusCode >= 300) break;
      const chunkRe = /<rsp:Stream[^>]*Name="stdout"[^>]*>([^<]+)<\/rsp:Stream>/g;
      let cm: RegExpExecArray | null;
      while ((cm = chunkRe.exec(recRes.body)) !== null) {
        const decoded = Buffer.from(cm[1].trim(), "base64").toString("utf8");
        stdoutBytes += Buffer.byteLength(decoded);
        if (stdoutBytes > MAX_WINRM_BODY_BYTES) break;
        stdoutChunks.push(decoded);
      }
      if (stdoutBytes > MAX_WINRM_BODY_BYTES || recRes.body.includes("CommandState/Done")) break;
    }

    if (signal?.aborted) return null;
    const trimmed = stdoutChunks.join("").trim();
    if (!trimmed.startsWith("{")) return null;
    const parsed = parseWindowsAuditJson(trimmed);
    return parsed.success ? parsed : null;
  } catch {
    return null;
  } finally {
    await deleteShell();
  }
}

async function probeWinRmSoap(
  ip: string,
  secret: CredentialProfileSecret,
  signal?: AbortSignal
): Promise<EndpointAuditResult> {
  if (signal?.aborted) {
    return { success: false, error: "WinRM audit cancelled", hardware: [], software: [] };
  }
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
  const rejectUnauthorized = secret.allowSelfSigned === true ? false : true;

  try {
    const osCheck = await wsmanEnumerateClass(
      ip,
      port,
      basicAuth,
      "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_OperatingSystem",
      "Win32_OperatingSystem",
      rejectUnauthorized,
      signal
    );
    if (osCheck.statusCode === 401) {
      return {
        success: false,
        error: `WinRM endpoint reachable (${port}) but rejected credentials or requires Negotiate/Kerberos (${osCheck.authHeader || ""}).`,
        hardware: [],
        software: [],
      };
    }
    if (osCheck.statusCode < 200 || osCheck.statusCode >= 300) {
      return {
        success: false,
        error: `WinRM HTTP ${osCheck.statusCode || "error"}`,
        hardware: [],
        software: [],
      };
    }

    // Try full Remote Shell PowerShell first for complete HKLM/HKCU + AppX + Defender + Sockets
    const shellAudit = await runWsmanRemotePowerShell(ip, port, basicAuth, rejectUnauthorized, signal);
    if (shellAudit && shellAudit.success) {
      return shellAudit;
    }
    if (signal?.aborted) {
      return { success: false, error: "WinRM audit cancelled", hardware: [], software: [] };
    }

    // Fall back to rich multi-class WS-Man WMI enumeration
    const classDefs: Array<[string, string]> = [
      ["Win32_ComputerSystem", "root/cimv2"],
      ["Win32_ComputerSystemProduct", "root/cimv2"],
      ["Win32_TimeZone", "root/cimv2"],
      ["Win32_BIOS", "root/cimv2"],
      ["Win32_BaseBoard", "root/cimv2"],
      ["Win32_Processor", "root/cimv2"],
      ["Win32_PhysicalMemory", "root/cimv2"],
      ["Win32_DiskDrive", "root/cimv2"],
      ["Win32_LogicalDisk", "root/cimv2"],
      ["Win32_VideoController", "root/cimv2"],
      ["Win32_NetworkAdapter", "root/cimv2"],
      ["Win32_NetworkAdapterConfiguration", "root/cimv2"],
      ["Win32_Service", "root/cimv2"],
      ["Win32_QuickFixEngineering", "root/cimv2"],
      ["Win32_Share", "root/cimv2"],
      ["Win32_StartupCommand", "root/cimv2"],
      ["MSFT_NetTCPConnection", "root/StandardCimv2"],
    ];

    const classes: Record<string, Array<Record<string, string>>> = {
      Win32_OperatingSystem: osCheck.items,
    };

    for (let i = 0; i < classDefs.length && !signal?.aborted; i += 4) {
      const batch = classDefs.slice(i, i + 4);
      const settled = await Promise.allSettled(
        batch.map(([cls, ns]) =>
          wsmanEnumerateClass(
            ip,
            port,
            basicAuth,
            `http://schemas.microsoft.com/wbem/wsman/1/wmi/${ns}/${cls}`,
            cls,
            rejectUnauthorized,
            signal
          ).then((r) => ({ cls, items: r.items }))
        )
      );
      for (const s of settled) {
        if (s.status === "fulfilled" && s.value.items.length > 0) {
          classes[s.value.cls] = s.value.items;
        }
      }
    }

    if (signal?.aborted) {
      return { success: false, error: "WinRM audit cancelled", hardware: [], software: [] };
    }

    return buildAuditFromWsmanMap(classes);
  } catch (err: any) {
    return {
      success: false,
      error: err?.message || `WinRM probe failed on ${ip}:${port}`,
      hardware: [],
      software: [],
    };
  }
}

export async function collectWindowsAudit(
  ip: string,
  secret: CredentialProfileSecret,
  signal?: AbortSignal
): Promise<EndpointAuditResult> {
  if (signal?.aborted) {
    return { success: false, error: "WinRM audit cancelled", hardware: [], software: [] };
  }

  if (os.platform() === "win32") {
    try {
      const psScript = buildWindowsInventoryScript(ip);
      const encoded = encodePowerShellUtf16(psScript);
      const fullUsername = (secret.domain ? `${secret.domain}\\` : "") + (secret.username || "Administrator");
      const { stdout, stderr } = await execFileAsync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        {
          timeout: 45000,
          maxBuffer: 15 * 1024 * 1024,
          signal,
          env: {
            ...process.env,
            NETVOLT_WINRM_USER: fullUsername,
            NETVOLT_WINRM_PASS: secret.password || "",
            NETVOLT_WINRM_TARGET: ip,
            NETVOLT_WINRM_HTTPS: secret.useHttps ? "1" : "0",
            NETVOLT_WINRM_SKIP_CERT: secret.allowSelfSigned === true ? "1" : "0",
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
      if (signal?.aborted || err?.name === "AbortError") {
        return { success: false, error: "WinRM audit cancelled", hardware: [], software: [] };
      }
      const rawErr = err?.stderr || err?.stdout || err?.message || "Windows CIM execution failed";
      const cleanErr = String(rawErr)
        .replace(/^Command failed:.*?\r?\n?/i, "")
        .split(/\r?\n/)[0]
        .trim();

      const winrmFallback = await probeWinRmSoap(ip, secret, signal);
      if (winrmFallback.success) return winrmFallback;
      return {
        success: false,
        error: cleanErr || winrmFallback.error || "Windows CIM/WinRM audit failed",
        hardware: [],
        software: [],
      };
    }
  }

  return probeWinRmSoap(ip, secret, signal);
}
