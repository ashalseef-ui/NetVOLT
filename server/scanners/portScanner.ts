import net from "net";
import { OpenPort } from "../types.js";

const WELL_KNOWN_SERVICES: Record<number, string> = {
  21: "ftp",
  22: "ssh",
  23: "telnet",
  25: "smtp",
  53: "dns",
  80: "http",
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
  514: "syslog",
  587: "submission",
  636: "ldaps",
  993: "imaps",
  995: "pop3s",
  1433: "mssql",
  1521: "oracle",
  2049: "nfs",
  3000: "http-alt",
  3306: "mysql",
  3389: "rdp",
  5000: "upnp",
  5432: "postgresql",
  5900: "vnc",
  6379: "redis",
  8000: "http-alt",
  8080: "http-proxy",
  8443: "https-alt",
  9000: "cslistener",
  9100: "jetdirect",
  27017: "mongodb",
};

const HTTP_LIKE_PORTS = new Set([80, 3000, 5000, 8000, 8080, 8081, 8888, 9000]);

function probeSingleTcpPort(
  ip: string,
  port: number,
  timeoutMs = 1000
): Promise<OpenPort | null> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let isOpen = false;
    let receivedData = "";

    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();

      if (!open) {
        resolve(null);
        return;
      }

      const serviceName = WELL_KNOWN_SERVICES[port] || `tcp-${port}`;
      let product: string | undefined;
      const trimmedBanner = receivedData.trim();

      if (trimmedBanner) {
        if (trimmedBanner.startsWith("SSH-")) {
          product = trimmedBanner.split(/\r?\n/)[0].slice(0, 64);
        } else if (trimmedBanner.startsWith("HTTP/")) {
          const serverMatch = trimmedBanner.match(/^Server:\s*(.+)$/im);
          if (serverMatch) {
            product = serverMatch[1].trim().slice(0, 64);
          } else {
            product = trimmedBanner.split(/\r?\n/)[0].slice(0, 48);
          }
        } else {
          product = trimmedBanner.split(/\r?\n/)[0].slice(0, 64);
        }
      }

      resolve({
        port,
        protocol: "tcp",
        name: serviceName,
        product,
        banner: trimmedBanner ? trimmedBanner.slice(0, 200) : undefined,
      });
    };

    socket.setTimeout(timeoutMs);

    socket.on("connect", () => {
      isOpen = true;
      if (HTTP_LIKE_PORTS.has(port)) {
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${ip}\r\nConnection: close\r\n\r\n`);
      }
      // Wait briefly for banner before closing
      setTimeout(() => finish(true), 250);
    });

    socket.on("data", (chunk) => {
      receivedData += chunk.toString("utf8");
      if (receivedData.length >= 256) {
        finish(true);
      }
    });

    socket.on("timeout", () => {
      finish(isOpen);
    });

    socket.on("error", () => {
      finish(false);
    });

    socket.connect(port, ip);
  });
}

export async function scanTcpPorts(
  ip: string,
  ports: number[],
  concurrency = 25,
  timeoutMs = 900
): Promise<OpenPort[]> {
  const openPorts: OpenPort[] = [];
  let idx = 0;

  async function worker() {
    while (idx < ports.length) {
      const currentIdx = idx++;
      const port = ports[currentIdx];
      const result = await probeSingleTcpPort(ip, port, timeoutMs);
      if (result) {
        openPorts.push(result);
      }
    }
  }

  const workers = Array.from(
    { length: Math.min(concurrency, ports.length) },
    () => worker()
  );
  await Promise.all(workers);

  return openPorts.sort((a, b) => a.port - b.port);
}
