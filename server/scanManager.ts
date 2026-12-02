import {
  Device,
  OpenPort,
  ScanLogEntry,
  ScanMethod,
  ScanTask,
  ScannerCapability,
  SnmpInfo,
} from "./types.js";
import { isPrivateRfc1918, parsePortList, resolveTargetsToIps } from "./ipRange.js";
import { lookupMacVendor } from "./oui.js";
import { checkPingAvailable, pingHost, reverseLookupIp } from "./scanners/icmpScanner.js";
import { scanTcpPorts } from "./scanners/portScanner.js";
import { querySnmpHost } from "./scanners/snmpScanner.js";
import {
  checkScapyAvailable,
  getLocalInterfaces,
  readKernelArpTable,
  runScapyArpScan,
} from "./scanners/arpScanner.js";
import { checkNmapAvailable, runNmapScan } from "./scanners/nmapScanner.js";
import { store } from "./store.js";

const cancelledScans = new Set<string>();

export async function getScannerCapabilities(): Promise<ScannerCapability[]> {
  const [pingOk, nmapInfo, scapyInfo] = await Promise.all([
    checkPingAvailable(),
    checkNmapAvailable(),
    checkScapyAvailable(),
  ]);

  return [
    {
      id: "icmp",
      name: "ICMP Ping + DNS",
      available: pingOk,
      details: pingOk
        ? "OS ICMP echo probe & reverse PTR lookup active"
        : "ping utility unavailable in container",
    },
    {
      id: "ports",
      name: "TCP Port Scanner",
      available: true,
      details: "Native concurrent TCP connect() + banner grabber ready",
    },
    {
      id: "snmp",
      name: "SNMP v1/v2c UDP",
      available: true,
      details: "Native UDP port 161 ASN.1/BER OID MIB-II prober ready",
    },
    {
      id: "scapy",
      name: "ARP / L2 Discovery",
      available: true,
      requiresElevation: !scapyInfo.available,
      details: scapyInfo.available
        ? scapyInfo.reason
        : `${scapyInfo.reason}`,
    },
    {
      id: "nmap",
      name: "Nmap Engine",
      available: nmapInfo.available,
      details: nmapInfo.reason,
    },
  ];
}

function appendLog(
  scan: ScanTask,
  level: ScanLogEntry["level"],
  message: string
) {
  scan.logs.push({
    timestamp: new Date().toISOString(),
    level,
    message,
  });
}

export function mergeDeviceRecord(
  ip: string,
  patch: {
    hostname?: string;
    mac?: string;
    vendor?: string;
    latency_ms?: number;
    open_ports?: OpenPort[];
    snmp?: SnmpInfo;
    sourceMethod: string;
  }
): Device {
  const existing = store.devices.get(ip);
  const now = new Date().toISOString();

  const existingPorts = existing?.open_ports || [];
  const mergedPortsMap = new Map<number, OpenPort>();
  for (const p of existingPorts) mergedPortsMap.set(p.port, p);
  for (const p of patch.open_ports || []) mergedPortsMap.set(p.port, p);
  const open_ports = Array.from(mergedPortsMap.values()).sort(
    (a, b) => a.port - b.port
  );

  const mac =
    patch.mac && patch.mac !== "Unknown"
      ? patch.mac
      : existing?.mac || "Unknown";

  let vendor = existing?.vendor || "Unknown";
  if (patch.vendor && patch.vendor !== "Unknown" && patch.vendor !== "Unknown Vendor") {
    vendor = patch.vendor;
  } else if (mac !== "Unknown" && (vendor === "Unknown" || vendor === "Unknown Vendor")) {
    vendor = lookupMacVendor(mac);
  }

  const sources = new Set<string>(
    existing?.source ? existing.source.split("+").filter(Boolean) : []
  );
  sources.add(patch.sourceMethod);

  const device: Device = {
    ip,
    hostname: patch.hostname || existing?.hostname || ip,
    mac,
    vendor,
    state: "up",
    latency_ms: patch.latency_ms ?? existing?.latency_ms,
    open_ports,
    snmp: patch.snmp || existing?.snmp,
    source: Array.from(sources).join("+"),
    last_seen: now,
    tags: existing?.tags || [],
    notes: existing?.notes || "",
  };

  store.devices.set(ip, device);
  return device;
}

export async function startRealScan(params: {
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  snmp_community: string;
}): Promise<ScanTask> {
  const ips = await resolveTargetsToIps(params.targets);
  if (ips.length === 0) {
    throw new Error("No valid IP targets resolved.");
  }

  const methods: ScanMethod[] =
    params.methods.length > 0 ? params.methods : ["icmp", "ports"];

  let parsedPorts: number[] = [];
  if (methods.includes("ports") || methods.includes("nmap")) {
    parsedPorts = parsePortList(params.ports || "22,80,443,161,3389,8080");
  }

  const scan: ScanTask = {
    id: `scan-${Date.now().toString(36)}`,
    targets: params.targets,
    resolved_host_count: ips.length,
    methods,
    ports: params.ports || "22,80,443,161,3389,8080",
    snmp_community: params.snmp_community || "public",
    status: "running",
    progress: 2,
    stage: `Resolved ${ips.length} host(s); starting probes...`,
    devices_found: 0,
    hosts_scanned: 0,
    logs: [],
    created_at: new Date().toISOString(),
  };

  appendLog(
    scan,
    "info",
    `Queued ${ips.length} target IP(s) across methods: ${methods.join(", ")}`
  );

  const serverAddrs = new Set(getLocalInterfaces().map((i) => i.address));
  const hasPrivateTargets = ips.some(
    (ip) => isPrivateRfc1918(ip) && !serverAddrs.has(ip)
  );
  const serverHasLanNic = getLocalInterfaces().some(
    (i) => !i.internal && !i.address.startsWith("169.254.")
  );
  if (hasPrivateTargets && !serverHasLanNic) {
    appendLog(
      scan,
      "warn",
      "Target includes private RFC1918 LAN IP(s), but NetVOLT server is running inside an isolated cloud container without a route to your local network. Use the Local Agent mode to scan your LAN directly."
    );
  }

  store.scans.unshift(scan);
  store.save();

  // Execute asynchronously in background
  executeScanPipeline(scan, ips, parsedPorts).catch((err) => {
    scan.status = "failed";
    scan.stage = err?.message || "Unexpected scan error";
    scan.completed_at = new Date().toISOString();
    appendLog(scan, "error", scan.stage);
    store.save();
  });

  return scan;
}

export function cancelScan(scanId: string): boolean {
  const scan = store.scans.find((s) => s.id === scanId);
  if (!scan || scan.status !== "running") return false;
  cancelledScans.add(scanId);
  scan.status = "cancelled";
  scan.stage = "Cancelled by operator";
  scan.completed_at = new Date().toISOString();
  appendLog(scan, "warn", "Scan cancelled by operator.");
  store.save();
  return true;
}

async function executeScanPipeline(
  scan: ScanTask,
  ips: string[],
  ports: number[]
) {
  const discoveredInThisScan = new Set<string>();
  const arpCache = await readKernelArpTable();

  // Step 1: Optional Nmap execution
  if (scan.methods.includes("nmap") && !cancelledScans.has(scan.id)) {
    const nmapCheck = await checkNmapAvailable();
    if (!nmapCheck.available) {
      appendLog(scan, "warn", `Nmap skipped: ${nmapCheck.reason}`);
    } else {
      scan.stage = `Running nmap across ${scan.targets.length} target(s)...`;
      appendLog(scan, "info", `Executing ${nmapCheck.version}`);
      const nmapResult = await runNmapScan(
        scan.targets,
        ports.length > 0 ? ports.join(",") : undefined
      );
      if (nmapResult.error) {
        appendLog(scan, "error", `Nmap error: ${nmapResult.error}`);
      } else {
        for (const h of nmapResult.hosts) {
          discoveredInThisScan.add(h.ip);
          mergeDeviceRecord(h.ip, {
            hostname: h.hostname,
            mac: h.mac || arpCache.get(h.ip)?.mac,
            vendor: h.vendor,
            open_ports: h.open_ports,
            sourceMethod: "nmap",
          });
        }
        appendLog(
          scan,
          "info",
          `Nmap discovered ${nmapResult.hosts.length} live host(s).`
        );
      }
    }
  }

  // Step 2: Optional Scapy / ARP table discovery
  if (scan.methods.includes("scapy") && !cancelledScans.has(scan.id)) {
    const scapyCheck = await checkScapyAvailable();
    if (scapyCheck.available) {
      scan.stage = "Running Layer-2 Scapy ARP broadcast discovery...";
      const res = await runScapyArpScan(scan.targets);
      if (res.error) {
        appendLog(scan, "warn", `Scapy L2 ARP warning: ${res.error}`);
      } else {
        for (const entry of res.entries) {
          arpCache.set(entry.ip, entry);
          if (ips.includes(entry.ip)) {
            discoveredInThisScan.add(entry.ip);
            mergeDeviceRecord(entry.ip, {
              mac: entry.mac,
              sourceMethod: "scapy-arp",
            });
          }
        }
        appendLog(
          scan,
          "info",
          `Scapy ARP received ${res.entries.length} Layer-2 response(s).`
        );
      }
    } else {
      appendLog(scan, "warn", scapyCheck.reason);
      // Still match any kernel ARP entries that are within our target IP list
      let matched = 0;
      for (const ip of ips) {
        const arpEntry = arpCache.get(ip);
        if (arpEntry) {
          matched++;
          discoveredInThisScan.add(ip);
          mergeDeviceRecord(ip, {
            mac: arpEntry.mac,
            sourceMethod: "arp-cache",
          });
        }
      }
      appendLog(
        scan,
        "info",
        `Kernel ARP neighbor table matched ${matched} target IP(s).`
      );
    }
  }

  // Step 3: Concurrent host-by-host active probing (ICMP + TCP Ports + SNMP)
  const needsPerHostProbe =
    scan.methods.includes("icmp") ||
    scan.methods.includes("ports") ||
    scan.methods.includes("snmp");

  if (needsPerHostProbe) {
    const hostConcurrency = Math.min(16, ips.length);
    let idx = 0;

    const probeHost = async (ip: string) => {
      if (cancelledScans.has(scan.id)) return;

      let isAlive = discoveredInThisScan.has(ip);
      let latencyMs: number | undefined;
      let hostname: string | undefined;
      let openPorts: OpenPort[] = [];
      let snmpInfo: SnmpInfo | undefined;
      const usedSources: string[] = [];

      // 3a. ICMP Ping
      if (scan.methods.includes("icmp")) {
        const pingRes = await pingHost(ip, 1);
        if (pingRes.alive) {
          isAlive = true;
          latencyMs = pingRes.latencyMs;
          hostname = pingRes.hostname;
          usedSources.push("icmp");
        }
      }

      // 3b. TCP Port Scan
      if (scan.methods.includes("ports") && !cancelledScans.has(scan.id)) {
        openPorts = await scanTcpPorts(ip, ports, 20, 850);
        if (openPorts.length > 0) {
          isAlive = true;
          usedSources.push("tcp-ports");
          if (!hostname) {
            hostname = await reverseLookupIp(ip);
          }
        }
      }

      // 3c. SNMP v1/v2c UDP query
      if (scan.methods.includes("snmp") && !cancelledScans.has(scan.id)) {
        const snmpRes = await querySnmpHost(ip, scan.snmp_community, 1000);
        if (snmpRes) {
          isAlive = true;
          snmpInfo = snmpRes;
          usedSources.push("snmp");
          if (!hostname && snmpRes.sysName) {
            hostname = snmpRes.sysName;
          }
        }
      }

      if (isAlive && !cancelledScans.has(scan.id)) {
        discoveredInThisScan.add(ip);
        // Refresh kernel ARP cache after probing (ICMP/TCP traffic may populate kernel ARP)
        const arpEntry = arpCache.get(ip);
        mergeDeviceRecord(ip, {
          hostname,
          mac: arpEntry?.mac,
          latency_ms: latencyMs,
          open_ports: openPorts,
          snmp: snmpInfo,
          sourceMethod: usedSources.join("+") || "probe",
        });
      }

      scan.hosts_scanned++;
      scan.devices_found = discoveredInThisScan.size;
      scan.progress = Math.min(
        98,
        Math.max(5, Math.round((scan.hosts_scanned / ips.length) * 95))
      );
      scan.stage = `Probing ${ip} (${scan.hosts_scanned}/${ips.length} hosts checked, ${discoveredInThisScan.size} responsive)`;
    };

    const workers = Array.from({ length: hostConcurrency }, async () => {
      while (idx < ips.length && !cancelledScans.has(scan.id)) {
        const currentIp = ips[idx++];
        await probeHost(currentIp);
      }
    });

    await Promise.all(workers);

    // Re-read kernel ARP table once after probes finish to catch newly resolved MACs
    if (!cancelledScans.has(scan.id) && discoveredInThisScan.size > 0) {
      const updatedArp = await readKernelArpTable();
      for (const ip of discoveredInThisScan) {
        const entry = updatedArp.get(ip);
        const existing = store.devices.get(ip);
        if (entry && existing && existing.mac === "Unknown") {
          existing.mac = entry.mac;
          existing.vendor = lookupMacVendor(entry.mac);
          store.devices.set(ip, existing);
        }
      }
    }
  }

  if (cancelledScans.has(scan.id)) {
    cancelledScans.delete(scan.id);
    return;
  }

  scan.progress = 100;
  scan.status = "completed";
  scan.devices_found = discoveredInThisScan.size;
  scan.completed_at = new Date().toISOString();
  scan.stage = `Completed: ${discoveredInThisScan.size} active device(s) discovered out of ${ips.length} target(s).`;
  appendLog(scan, "info", scan.stage);
  store.save();
}
