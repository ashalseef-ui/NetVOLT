import { execFile } from "child_process";
import crypto from "crypto";
import https from "https";
import os from "os";
import { promisify } from "util";
import { CredentialProfileSecret } from "../../../../core/types/domain.js";
import { escapeXml, sanitizeNetworkText } from "../../../auth/input.sanitizer.js";
import { EndpointAuditResult } from "../ssh/ssh.scripts.js";
import { parseWindowsAuditJson } from "./winrm.parser.js";
import {
  WindowsSupportMatrix,
  buildWindowsInventoryScript,
  encodePowerShellUtf16,
  getWinRmSupportMatrix,
} from "./winrm.script.js";

export type { WindowsSupportMatrix };
export { buildWindowsInventoryScript, getWinRmSupportMatrix, parseWindowsAuditJson };

const execFileAsync = promisify(execFile);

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
              osVersion: caption || version ? sanitizeNetworkText(caption || version || "", 128) : undefined,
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
