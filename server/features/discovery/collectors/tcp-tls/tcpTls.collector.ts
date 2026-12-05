import net from "net";
import tls from "tls";
import { OpenPort } from "../../../../core/types/domain.js";
import { sanitizeNetworkText } from "../../../auth/input.sanitizer.js";

export const WELL_KNOWN_SERVICES: Record<number, string> = {
  21: "ftp",
  22: "ssh",
  23: "telnet",
  25: "smtp",
  53: "dns",
  80: "http",
  102: "s7comm",
  110: "pop3",
  111: "rpcbind",
  135: "msrpc",
  139: "netbios-ssn",
  143: "imap",
  161: "snmp",
  389: "ldap",
  443: "https",
  445: "microsoft-ds",
  465: "smtps",
  502: "modbus-tcp",
  514: "syslog",
  554: "rtsp",
  587: "submission",
  623: "asf-rmcp",
  636: "ldaps",
  993: "imaps",
  995: "pop3s",
  1433: "mssql",
  1521: "oracle",
  1883: "mqtt",
  2049: "nfs",
  2222: "ethernetip-io",
  3000: "http-alt",
  3306: "mysql",
  3389: "rdp",
  4840: "opc-ua",
  5000: "upnp",
  5432: "postgresql",
  5555: "adb",
  5900: "vnc",
  5985: "winrm-http",
  5986: "winrm-https",
  6379: "redis",
  7000: "airplay",
  8000: "http-alt",
  8008: "googlecast-http",
  8009: "googlecast-tls",
  8080: "http-proxy",
  8443: "https-alt",
  8883: "mqtt-tls",
  9000: "cslistener",
  9100: "jetdirect",
  20000: "dnp3",
  27017: "mongodb",
  44818: "ethernetip-cip",
  47808: "bacnet-ip",
  49152: "upnp-igd",
  62078: "iphone-sync",
};

const HTTP_PORTS = new Set([80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000]);
const TLS_PORTS = new Set([443, 465, 636, 993, 995, 5986, 8009, 8443, 8883, 62078]);

async function inspectTlsCertificate(
  ip: string,
  port: number,
  timeoutMs = 1100
): Promise<{ subject?: string; issuer?: string; validTo?: string } | null> {
  return new Promise((resolve) => {
    let settled = false;
    const sock = tls.connect(
      {
        host: ip,
        port,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        if (settled) return;
        settled = true;
        try {
          const cert = sock.getPeerCertificate();
          sock.destroy();
          if (!cert || Object.keys(cert).length === 0) {
            resolve(null);
            return;
          }
          const subject = sanitizeNetworkText(cert.subject?.CN || "", 128);
          const issuer = sanitizeNetworkText(cert.issuer?.CN || cert.issuer?.O || "", 128);
          const validTo = sanitizeNetworkText(cert.valid_to || "", 64);
          resolve({ subject, issuer, validTo });
        } catch {
          sock.destroy();
          resolve(null);
        }
      }
    );

    sock.setTimeout(timeoutMs, () => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve(null);
      }
    });

    sock.on("error", () => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve(null);
      }
    });
  });
}

function probeSingleTcpPort(
  ip: string,
  port: number,
  timeoutMs = 950,
  signal?: AbortSignal
): Promise<OpenPort | null> {
  if (signal?.aborted) return Promise.resolve(null);
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let isOpen = false;
    let receivedData = "";
    let bannerTimer: NodeJS.Timeout | undefined;

    const onAbort = () => {
      void finish(false);
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    const finish = async (open: boolean) => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();

      if (!open || signal?.aborted) {
        resolve(null);
        return;
      }

      const serviceName = WELL_KNOWN_SERVICES[port] || `tcp-${port}`;
      let product: string | undefined;
      const trimmedBanner = sanitizeNetworkText(receivedData, 240);

      if (port === 8008 && receivedData.includes("{")) {
        try {
          const jsonStart = receivedData.indexOf("{");
          const parsed = JSON.parse(receivedData.slice(jsonStart)) as {
            name?: string;
            device_info?: { manufacturer?: string; model_name?: string };
            build_info?: { cast_build_revision?: string };
          };
          const parts = [
            parsed.name,
            parsed.device_info?.manufacturer,
            parsed.device_info?.model_name,
            parsed.build_info?.cast_build_revision,
          ].filter(Boolean);
          if (parts.length > 0) {
            product = sanitizeNetworkText(parts.join(" · "), 96);
          }
        } catch {
          // ignore non-JSON HTTP response
        }
      }

      if (!product && trimmedBanner) {
        if (trimmedBanner.startsWith("SSH-")) {
          product = trimmedBanner.split(/\r?\n/)[0].slice(0, 64);
        } else if (trimmedBanner.startsWith("HTTP/") || trimmedBanner.startsWith("RTSP/")) {
          const serverMatch = trimmedBanner.match(/Server:\s*([^\r\n]+)/i);
          product = serverMatch
            ? sanitizeNetworkText(serverMatch[1], 64)
            : trimmedBanner.split(/\r?\n/)[0].slice(0, 48);
        } else {
          product = trimmedBanner.split(/\r?\n/)[0].slice(0, 64);
        }
      }

      let tlsInfo: { subject?: string; issuer?: string; validTo?: string } | null = null;
      if (TLS_PORTS.has(port) && !signal?.aborted) {
        tlsInfo = await inspectTlsCertificate(ip, port, timeoutMs);
      }

      resolve({
        port,
        protocol: "tcp",
        name: serviceName,
        product,
        banner: trimmedBanner || undefined,
        tlsSubject: tlsInfo?.subject || undefined,
        tlsIssuer: tlsInfo?.issuer || undefined,
        tlsExpiresAt: tlsInfo?.validTo || undefined,
      });
    };

    socket.setTimeout(timeoutMs);

    socket.on("connect", () => {
      isOpen = true;
      if (port === 8008) {
        socket.write(
          `GET /setup/eureka_info?params=device_info,name,build_info HTTP/1.0\r\nHost: ${ip}\r\nConnection: close\r\n\r\n`
        );
      } else if (HTTP_PORTS.has(port)) {
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${ip}\r\nConnection: close\r\n\r\n`);
      } else if (port === 554) {
        socket.write(`OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n`);
      }
      bannerTimer = setTimeout(() => void finish(true), port === 8008 ? 350 : 220);
    });

    socket.on("data", (chunk) => {
      receivedData += chunk.toString("utf8");
      const maxBuf = port === 8008 ? 2048 : 256;
      if (receivedData.length >= maxBuf) {
        void finish(true);
      }
    });

    socket.on("timeout", () => void finish(isOpen));
    socket.on("error", () => void finish(false));
    socket.connect(port, ip);
  });
}

export async function scanTcpPorts(
  ip: string,
  ports: number[],
  concurrency = 64,
  timeoutMs = 950,
  signal?: AbortSignal
): Promise<OpenPort[]> {
  if (signal?.aborted || ports.length === 0) return [];
  const openPorts: OpenPort[] = [];
  let idx = 0;

  async function worker() {
    while (idx < ports.length && !signal?.aborted) {
      const currentIdx = idx++;
      const port = ports[currentIdx];
      const result = await probeSingleTcpPort(ip, port, timeoutMs, signal);
      if (result) openPorts.push(result);
    }
  }

  const workers = Array.from(
    { length: Math.min(Math.max(1, concurrency), ports.length) },
    () => worker()
  );
  await Promise.all(workers);

  return openPorts.sort((a, b) => a.port - b.port);
}
