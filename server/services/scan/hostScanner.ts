import { pingHost, reverseLookupIp } from "../../collectors/icmpCollector.js";
import { scanTcpPorts } from "../../collectors/tcpTlsCollector.js";
import {
  fetchUpnpDeviceDescription,
  runUdpDiscoveryProbes,
  UdpDiscoveryInfo,
} from "../../collectors/udpDiscoveryCollector.js";
import { walkSnmpDevice, SnmpWalkResult } from "../../collectors/snmpCollector.js";
import { collectSshAudit, EndpointAuditResult } from "../../collectors/sshCollector.js";
import { collectWindowsAudit } from "../../collectors/winrmCollector.js";
import { probeIndustrialUdp, runIndustrialTcpProbes } from "../../collectors/industrialCollector.js";
import { AssetsRepo } from "../../db/repositories/assetsRepo.js";
import { AuditRepo } from "../../db/repositories/auditRepo.js";
import { NetworkRepo } from "../../db/repositories/networkRepo.js";
import { DiffEngine } from "../../engines/diffEngine.js";
import { lookupMacVendor } from "../../oui.js";
import { normalizeMacAddress } from "../../security/inputSanitizer.js";
import {
  Asset,
  CredentialProfileSecret,
  DeviceRole,
  HardwareComponent,
  IndustrialProtocolRecord,
  OpenPort,
  ScanLogEntry,
  ScanTask,
  SoftwareItem,
} from "../../types/domain.js";

export interface HostScanContext {
  scan: ScanTask;
  useTcpFallbackForIcmp: boolean;
  ports: number[];
  rawSnmpCommunity: string;
  credKind: string | null;
  credSecret: CredentialProfileSecret | null;
  nmapMap: Map<string, { hostname?: string; mac?: string; vendor?: string; ports: OpenPort[] }>;
  kernelArp: Map<string, { ip: string; mac: string; interfaceName?: string }>;
  lanUdpHints?: Map<string, UdpDiscoveryInfo>;
  staleAfterScans: number;
  snapshotRetention: number;
  assetsRepo: AssetsRepo;
  networkRepo: NetworkRepo;
  auditRepo: AuditRepo;
  diffEngine: DiffEngine;
  onLog: (level: ScanLogEntry["level"], message: string) => void;
}

export interface HostScanOutcome {
  alive: boolean;
  snmpResult?: { asset: Asset; walk: SnmpWalkResult };
}

const DEFAULT_FALLBACK_PORTS = [22, 80, 443, 445, 3389, 5555, 5985, 8008, 8080, 62078];

export async function probeAndAuditHost(
  ip: string,
  ctx: HostScanContext
): Promise<HostScanOutcome> {
  const { scan } = ctx;
  let alive = false;
  let latencyMs: number | null = null;
  let hostname: string | undefined;
  let mac: string | undefined;
  let vendor: string | undefined;
  let role: DeviceRole | undefined;
  let osFamily: string | undefined;
  let osVersion: string | undefined;
  let manufacturer: string | undefined;
  let model: string | undefined;
  let serialNumber: string | undefined;
  let firmwareVersion: string | undefined;
  let domainWorkgroup: string | undefined;
  let uptime: string | undefined;
  let openPorts: OpenPort[] = [];
  const industrialRecords: IndustrialProtocolRecord[] = [];
  const extraHardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">> = [];
  const sources: string[] = [];

  const effectivePorts =
    ctx.ports.length > 0
      ? ctx.ports
      : ctx.useTcpFallbackForIcmp
      ? DEFAULT_FALLBACK_PORTS
      : [];

  const runIcmp = scan.methods.includes("icmp") && !ctx.useTcpFallbackForIcmp;
  const runTcp =
    (scan.methods.includes("ports") || ctx.useTcpFallbackForIcmp) && effectivePorts.length > 0;
  const runUdp = scan.methods.includes("udp_discovery");

  const [pRes, tcpRes, udpPair] = await Promise.all([
    runIcmp ? pingHost(ip, 1) : Promise.resolve(null),
    runTcp
      ? scanTcpPorts(ip, effectivePorts, Math.min(effectivePorts.length, 10), 850)
      : Promise.resolve([]),
    runUdp
      ? Promise.all([runUdpDiscoveryProbes(ip), probeIndustrialUdp(ip)])
      : Promise.resolve(null),
  ]);

  if (pRes?.alive) {
    alive = true;
    latencyMs = pRes.latencyMs ?? null;
    hostname = pRes.hostname;
    sources.push("icmp");
  }

  if (tcpRes.length > 0) {
    alive = true;
    openPorts = tcpRes;
    sources.push(ctx.useTcpFallbackForIcmp && !scan.methods.includes("ports") ? "tcp-fallback" : "tcp");
  }

  const nmapHit = ctx.nmapMap.get(ip);
  if (nmapHit) {
    alive = true;
    hostname = hostname || nmapHit.hostname;
    mac = mac || nmapHit.mac;
    vendor = vendor || nmapHit.vendor;
    if (nmapHit.ports.length > 0) {
      const mergedPorts = new Map<string, OpenPort>();
      for (const p of openPorts) {
        mergedPorts.set(`${p.protocol}:${p.port}`, p);
      }
      for (const np of nmapHit.ports) {
        const key = `${np.protocol}:${np.port}`;
        const prev = mergedPorts.get(key);
        mergedPorts.set(key, {
          ...prev,
          ...np,
          product: np.product || prev?.product,
          banner: prev?.banner || np.banner,
          tlsSubject: prev?.tlsSubject || np.tlsSubject,
          tlsIssuer: prev?.tlsIssuer || np.tlsIssuer,
          tlsExpiresAt: prev?.tlsExpiresAt || np.tlsExpiresAt,
        });
      }
      openPorts = Array.from(mergedPorts.values()).sort((a, b) => a.port - b.port);
    }
    sources.push("nmap");
  }

  const arpHit = ctx.kernelArp.get(ip);
  if (arpHit) {
    mac = mac || normalizeMacAddress(arpHit.mac);
    if (scan.methods.includes("arp")) {
      alive = true;
      sources.push("arp");
    }
  }

  const lanHint = ctx.lanUdpHints?.get(ip);
  if (lanHint) {
    alive = true;
    hostname = hostname || lanHint.mdnsHostname || lanHint.netbiosName;
    manufacturer = manufacturer || lanHint.manufacturer;
    model = model || lanHint.model;
    serialNumber = serialNumber || lanHint.serialNumber;
    osFamily = osFamily || lanHint.osFamily;
    osVersion = osVersion || lanHint.osVersion;
    role = role || lanHint.roleHint;
    if (!sources.includes("udp-discovery")) sources.push("mdns-ssdp");
  }

  if (udpPair) {
    const [udpInfo, udpIndRecords] = udpPair;
    if (
      udpInfo.netbiosName ||
      udpInfo.mdnsHostname ||
      udpInfo.ssdpServer ||
      udpInfo.mac ||
      udpInfo.manufacturer ||
      udpInfo.model
    ) {
      alive = true;
      hostname = hostname || udpInfo.mdnsHostname || udpInfo.netbiosName;
      domainWorkgroup = domainWorkgroup || udpInfo.netbiosWorkgroup;
      mac = mac || udpInfo.mac;
      manufacturer = manufacturer || udpInfo.manufacturer;
      model = model || udpInfo.model;
      serialNumber = serialNumber || udpInfo.serialNumber;
      osFamily = osFamily || udpInfo.osFamily;
      osVersion = osVersion || udpInfo.osVersion;
      role = role || udpInfo.roleHint;
      if (!sources.includes("udp-discovery")) sources.push("udp-discovery");
    }
    if (udpIndRecords.length > 0) {
      alive = true;
      industrialRecords.push(...udpIndRecords);
      for (const rec of udpIndRecords) {
        manufacturer = manufacturer || rec.vendor;
        model = model || rec.productName;
        serialNumber = serialNumber || rec.serialNumber;
        firmwareVersion = firmwareVersion || rec.firmwareVersion || rec.revision;
        if (!role) {
          role = rec.protocol === "ethernetip" ? "plc" : rec.protocol === "ipmi" ? "bmc" : "iot";
        }
      }
      sources.push("ot-udp");
    }
  }

  // Enrich UPnP device XML if multicast SSDP returned a location URL and unicast didn't already parse it
  const ssdpLocation = lanHint?.ssdpLocation;
  if (ssdpLocation && (!manufacturer || !model)) {
    const upnpMeta = await fetchUpnpDeviceDescription(ssdpLocation, ip);
    if (upnpMeta) {
      hostname = hostname || upnpMeta.mdnsHostname;
      manufacturer = manufacturer || upnpMeta.manufacturer;
      model = model || upnpMeta.model;
      serialNumber = serialNumber || upnpMeta.serialNumber;
      role = role || upnpMeta.roleHint;
    }
  }

  if (openPorts.length > 0) {
    const indTcp = await runIndustrialTcpProbes(ip, openPorts);
    if (indTcp.records.length > 0) {
      industrialRecords.push(...indTcp.records);
      manufacturer = manufacturer || indTcp.manufacturer;
      model = model || indTcp.model;
      serialNumber = serialNumber || indTcp.serialNumber;
      firmwareVersion = firmwareVersion || indTcp.firmwareVersion;
      if (indTcp.inferredRole && (!role || role === "unknown")) {
        role = indTcp.inferredRole;
      }
      extraHardware.push(...indTcp.hardware);
      sources.push("ot-probe");
    }

    // Mobile & Cast passive banner hints
    if (openPorts.some((p) => p.port === 62078)) {
      manufacturer = manufacturer || "Apple, Inc.";
      osFamily = osFamily || "iOS / iPadOS";
      if (!role || role === "unknown") role = "mobile";
    }
    if (openPorts.some((p) => p.port === 5555)) {
      osFamily = osFamily || "Android";
      if (!role || role === "unknown") role = "mobile";
    }
    const castPort = openPorts.find((p) => p.port === 8008 && p.product);
    if (castPort?.product) {
      const castParts = castPort.product.split(" · ").map((s) => s.trim());
      if (castParts[0] && !hostname) hostname = castParts[0];
      if (castParts[1] && !manufacturer) manufacturer = castParts[1];
      if (castParts[2] && !model) model = castParts[2];
    }
  }

  let snmpWalk: SnmpWalkResult | null = null;
  if (scan.methods.includes("snmp")) {
    const useV3 = ctx.credKind === "snmp_v3" && ctx.credSecret;
    const community =
      ctx.credKind === "snmp_v1v2" && ctx.credSecret?.community
        ? ctx.credSecret.community
        : ctx.rawSnmpCommunity || "public";
    snmpWalk = await walkSnmpDevice(ip, {
      version: useV3 ? "3" : "2c",
      community,
      v3: useV3 ? ctx.credSecret! : undefined,
      deepWalk: true,
    });
    if (snmpWalk.reachable) {
      alive = true;
      hostname = hostname || snmpWalk.system.sysName;
      manufacturer = snmpWalk.manufacturer || manufacturer;
      model = snmpWalk.model || model;
      serialNumber = snmpWalk.serialNumber || serialNumber;
      firmwareVersion = snmpWalk.firmwareVersion || firmwareVersion;
      uptime = snmpWalk.system.sysUpTime || uptime;
      osFamily = snmpWalk.osFamily || osFamily;
      osVersion = snmpWalk.osVersion || osVersion;
      if (snmpWalk.industrialRecords.length > 0) {
        industrialRecords.push(...snmpWalk.industrialRecords);
      }
      role = snmpWalk.inferredRole !== "unknown" ? snmpWalk.inferredRole : role;
      sources.push(useV3 ? "snmpv3" : "snmp");
    }
  }

  if (!alive) {
    return { alive: false };
  }

  if (!hostname) hostname = await reverseLookupIp(ip);
  if (hostname && hostname.trim() === ip) hostname = undefined;
  if (mac && (!vendor || vendor === "Unknown" || vendor === "Unknown Vendor" || vendor === "N/A")) {
    vendor = lookupMacVendor(mac);
  }
  if (!role || role === "unknown") {
    role = inferRoleFromPorts(openPorts, hostname, vendor || manufacturer, osFamily);
  }

  const dedupedIndustrial = Array.from(
    new Map(industrialRecords.map((rec) => [`${rec.protocol}:${rec.port}`, rec])).values()
  );

  let asset = ctx.assetsRepo.mergeDiscoveredAsset(ip, {
    hostname: hostname || "",
    mac,
    vendor,
    role,
    os_family: osFamily,
    os_version: osVersion,
    firmware_version: firmwareVersion,
    domain_workgroup: domainWorkgroup,
    uptime,
    manufacturer,
    model,
    serial_number: serialNumber,
    state: "up",
    latency_ms: latencyMs,
    open_ports: openPorts,
    industrial_info: dedupedIndustrial,
    snmp: snmpWalk?.reachable ? snmpWalk.system : undefined,
    sourceMethod: sources.join("+") || "probe",
  });

  const collectedHardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">> = [
    ...extraHardware,
  ];
  const collectedSoftware: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">> = [];
  let snmpResult: HostScanOutcome["snmpResult"];

  if (snmpWalk?.reachable) {
    if (snmpWalk.interfaces.length > 0) {
      ctx.networkRepo.upsertInterfaces(asset.id, snmpWalk.interfaces);
    }
    if (snmpWalk.fdbTable.length > 0) {
      ctx.networkRepo.upsertFdbEntries(asset.id, snmpWalk.fdbTable, ctx.staleAfterScans);
    }
    if (snmpWalk.arpTable.length > 0) {
      ctx.networkRepo.upsertArpEntries(asset.id, snmpWalk.arpTable, ctx.staleAfterScans);
    }
    if (snmpWalk.vlans.length > 0) {
      ctx.networkRepo.upsertVlans(asset.id, snmpWalk.vlans);
    }
    if (snmpWalk.stpBridge) {
      ctx.networkRepo.upsertStpBridge(asset.id, snmpWalk.stpBridge);
    }
    if (snmpWalk.ipRoutes.length > 0) {
      ctx.networkRepo.upsertIpRoutes(asset.id, snmpWalk.ipRoutes, ctx.staleAfterScans);
    }
    if (snmpWalk.routingPeers.length > 0) {
      ctx.networkRepo.upsertRoutingPeers(asset.id, snmpWalk.routingPeers);
    }
    for (const sw of snmpWalk.installedSoftware) {
      collectedSoftware.push({
        name: sw.name,
        version: sw.version || "",
        publisher: "",
        install_date: sw.install_date,
        source_type: "package",
      });
    }
    collectedHardware.push(...snmpWalk.entityComponents);
    if (snmpWalk.hostResources.memoryTotalBytes) {
      collectedHardware.push({
        component_type: "memory",
        name: `RAM (${(snmpWalk.hostResources.memoryTotalBytes / 1024 ** 3).toFixed(1)} GB)`,
        manufacturer: "",
        model: "SNMP Host Memory",
        serial_number: "",
        capacity_bytes: snmpWalk.hostResources.memoryTotalBytes,
        details: { used_bytes: snmpWalk.hostResources.memoryUsedBytes ?? null },
      });
    }
    for (const d of snmpWalk.hostResources.disks) {
      collectedHardware.push({
        component_type: "disk",
        name: d.name,
        manufacturer: "",
        model: "SNMP Storage",
        serial_number: "",
        capacity_bytes: d.totalBytes,
        details: { used_bytes: d.usedBytes },
      });
    }
    snmpResult = { asset, walk: snmpWalk };
  }

  const hasPort22 = openPorts.some((p) => p.port === 22);
  const hasWinPort = openPorts.some(
    (p) => p.port === 5985 || p.port === 5986 || p.port === 445 || p.port === 135
  );
  let auditRes: EndpointAuditResult | null = null;

  if (
    scan.methods.includes("ssh") &&
    ctx.credKind === "ssh" &&
    ctx.credSecret &&
    (hasPort22 || openPorts.length === 0)
  ) {
    auditRes = await collectSshAudit(ip, ctx.credSecret, asset.ssh_host_key);
    if (auditRes.sshHostKeyStatus === "first_seen" && auditRes.sshHostKey) {
      ctx.onLog(
        "warn",
        `SSH TOFU warning for ${ip}: trusted first-seen host key (${auditRes.sshHostKey}); fingerprint will be pinned for future scans.`
      );
    } else if (auditRes.sshHostKeyStatus === "mismatch") {
      ctx.onLog(
        "error",
        `SSH host key mismatch for ${ip}: host key changed since last scan (received ${auditRes.sshHostKey || "unknown"}).`
      );
    }
    if (auditRes.success) {
      sources.push("ssh-audit");
    } else if (auditRes.error) {
      ctx.onLog("warn", `SSH audit ${ip}: ${auditRes.error}`);
    }
  } else if (
    scan.methods.includes("winrm") &&
    ctx.credKind === "winrm" &&
    ctx.credSecret &&
    (hasWinPort || ip === "127.0.0.1")
  ) {
    auditRes = await collectWindowsAudit(ip, ctx.credSecret);
    if (auditRes.success) {
      sources.push("winrm-audit");
    } else if (auditRes.error) {
      ctx.onLog("warn", `WinRM audit ${ip}: ${auditRes.error}`);
    }
  }

  if (auditRes?.success) {
    asset = ctx.assetsRepo.mergeDiscoveredAsset(ip, {
      hostname: auditRes.hostname,
      os_family: auditRes.osFamily,
      os_version: auditRes.osVersion,
      kernel_version: auditRes.kernelVersion,
      architecture: auditRes.architecture,
      firmware_version: auditRes.firmwareVersion,
      domain_workgroup: auditRes.domainWorkgroup,
      uptime: auditRes.uptime,
      manufacturer: auditRes.manufacturer,
      model: auditRes.model,
      serial_number: auditRes.serialNumber,
      ssh_host_key: auditRes.sshHostKey,
      sourceMethod: sources.join("+"),
    });
    collectedHardware.push(...auditRes.hardware);
    collectedSoftware.push(...auditRes.software);
    if (auditRes.connections) {
      ctx.auditRepo.replaceConnectionsForAsset(asset.id, auditRes.connections);
    }
    if (auditRes.artifacts) {
      ctx.auditRepo.replaceArtifactsForAsset(asset.id, auditRes.artifacts);
    }
    if (auditRes.interfaces && auditRes.interfaces.length > 0) {
      ctx.networkRepo.upsertInterfaces(asset.id, auditRes.interfaces);
    }
    if (auditRes.vlans && auditRes.vlans.length > 0 && !(snmpWalk?.vlans?.length)) {
      ctx.networkRepo.upsertVlans(asset.id, auditRes.vlans);
    }
    if (auditRes.ipRoutes && auditRes.ipRoutes.length > 0 && !(snmpWalk?.ipRoutes?.length)) {
      ctx.networkRepo.upsertIpRoutes(asset.id, auditRes.ipRoutes, ctx.staleAfterScans);
    }
    if (auditRes.arpTable && auditRes.arpTable.length > 0 && !(snmpWalk?.arpTable?.length)) {
      ctx.networkRepo.upsertArpEntries(asset.id, auditRes.arpTable, ctx.staleAfterScans);
    }
  }

  if (collectedHardware.length > 0) {
    ctx.auditRepo.replaceHardwareForAsset(asset.id, collectedHardware);
  }
  if (collectedSoftware.length > 0) {
    ctx.auditRepo.replaceSoftwareForAsset(asset.id, collectedSoftware);
  }

  ctx.diffEngine.captureAndDiff(
    asset,
    collectedHardware,
    collectedSoftware,
    asset.open_ports,
    scan.id,
    ctx.snapshotRetention
  );

  return { alive: true, snmpResult };
}

export function inferRoleFromPorts(
  ports: OpenPort[],
  hostname?: string,
  vendor?: string,
  osFamily?: string
): DeviceRole {
  const portNums = new Set(ports.map((p) => p.port));
  const h = (hostname || "").toLowerCase();
  const v = (vendor || "").toLowerCase();
  const os = (osFamily || "").toLowerCase();

  if (h.includes("plc-") || h.includes("-plc") || portNums.has(502) || portNums.has(102) || portNums.has(44818)) return "plc";
  if (h.includes("scada") || h.includes("hmi") || portNums.has(4840) || portNums.has(20000)) return "scada";
  if (h.includes("idrac") || h.includes("ilo") || h.includes("ipmi") || portNums.has(623)) return "bmc";
  if (h.includes("ups-") || h.includes("apc")) return "ups";
  if (h.includes("cam") || h.includes("nvr") || portNums.has(554)) return "camera";
  if (portNums.has(47808) || portNums.has(1883) || portNums.has(8883)) return "iot";
  if (h.includes("sw-") || h.includes("switch")) return "switch";
  if (h.includes("fw-") || h.includes("pfsense") || h.includes("opnsense")) return "firewall";
  if (h.includes("rt-") || h.includes("gw") || h.includes("router")) return "router";
  if (portNums.has(9100)) return "printer";

  if (
    portNums.has(62078) ||
    portNums.has(5555) ||
    os === "ios" ||
    os === "ipados" ||
    os === "ios / ipados" ||
    os === "android" ||
    /\b(iphone|ipad|ipod|android|galaxy|pixel|oneplus|xiaomi|redmi|huawei|motorola|xperia)\b/i.test(h)
  ) {
    return "mobile";
  }

  const hasServerOrDesktopPorts =
    portNums.has(22) ||
    portNums.has(135) ||
    portNums.has(139) ||
    portNums.has(445) ||
    portNums.has(3389) ||
    portNums.has(5985) ||
    portNums.has(5986) ||
    portNums.has(5432) ||
    portNums.has(3306);

  if (
    !hasServerOrDesktopPorts &&
    /(oneplus|oppo|realme|xiaomi|motorola mobility|sony mobile)/i.test(v)
  ) {
    return "mobile";
  }

  if (portNums.has(3389) || portNums.has(5985) || portNums.has(5986)) return "workstation";
  if (
    portNums.has(22) ||
    portNums.has(1433) ||
    portNums.has(1521) ||
    portNums.has(3306) ||
    portNums.has(5432) ||
    portNums.has(6379) ||
    portNums.has(27017)
  ) {
    return "server";
  }
  return "unknown";
}
