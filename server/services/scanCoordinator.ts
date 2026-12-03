import crypto from "crypto";
import { EventEmitter } from "events";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { checkPingCapability, pingHost, reverseLookupIp } from "../collectors/icmpCollector.js";
import { checkArpCapability, readKernelArpTable } from "../collectors/arpCollector.js";
import { scanTcpPorts } from "../collectors/tcpTlsCollector.js";
import { runUdpDiscoveryProbes } from "../collectors/udpDiscoveryCollector.js";
import { walkSnmpDevice, SnmpWalkResult } from "../collectors/snmpCollector.js";
import { collectSshAudit, EndpointAuditResult } from "../collectors/sshCollector.js";
import { collectWindowsAudit, getWinRmSupportMatrix } from "../collectors/winrmCollector.js";
import { checkNmapAvailable, runNmapScan } from "../collectors/nmapCollector.js";
import { probeIndustrialUdp, runIndustrialTcpProbes } from "../collectors/industrialCollector.js";
import { TopologyStitcher } from "../engines/topologyStitcher.js";
import { DiffEngine } from "../engines/diffEngine.js";
import { isPrivateRfc1918, parsePortList, resolveTargetsToIps } from "../ipRange.js";
import { lookupMacVendor } from "../oui.js";
import { RuntimeConfig } from "../config/runtime.js";
import {
  Asset,
  CredentialProfileSecret,
  DeviceRole,
  HardwareComponent,
  IndustrialProtocolRecord,
  OpenPort,
  ScanLogEntry,
  ScanMethod,
  ScanTask,
  ScannerCapability,
  SoftwareItem,
} from "../types/domain.js";
import { normalizeMacAddress } from "../security/inputSanitizer.js";

export interface StartScanInput {
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  credential_profile_id?: string | null;
  snmp_community?: string;
  confirm_large_scan?: boolean;
}

export class ScanCoordinator {
  public events = new EventEmitter();
  private cancelledIds = new Set<string>();
  private topologyStitcher: TopologyStitcher;
  private diffEngine: DiffEngine;

  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private auditRepo: AuditRepo,
    private opsRepo: OpsRepo,
    private config: RuntimeConfig
  ) {
    this.topologyStitcher = new TopologyStitcher(assetsRepo, networkRepo);
    this.diffEngine = new DiffEngine(auditRepo);
  }

  async getCapabilities(): Promise<ScannerCapability[]> {
    const [icmp, arp, nmap] = await Promise.all([
      checkPingCapability(),
      checkArpCapability(),
      checkNmapAvailable(),
    ]);
    const winMatrix = getWinRmSupportMatrix();

    return [
      {
        id: "icmp",
        name: "ICMP Ping + PTR DNS",
        available: icmp.available,
        requiresElevation: icmp.requiresElevation,
        details: icmp.details,
      },
      {
        id: "ports",
        name: "TCP Ports + OT / BMC / TLS",
        available: true,
        details: "TCP sockets, HTTP/SSH/RTSP banners, TLS X.509, Modbus/TCP (502), EtherNet/IP (44818), S7 (102), OPC-UA (4840), Redfish BMC",
      },
      {
        id: "arp",
        name: "OS ARP / NDP Neighbor Table",
        available: arp.available,
        requiresElevation: arp.requiresElevation,
        details: arp.details,
      },
      {
        id: "udp_discovery",
        name: "UDP Host & Industrial Probes",
        available: true,
        details: "NetBIOS (137), mDNS (5353), SSDP (1900), EtherNet/IP CIP (44818), BACnet/IP (47808), IPMI RMCP (623)",
      },
      {
        id: "snmp",
        name: "SNMP v1/v2c/v3 Walk",
        available: true,
        details: "MIB-II, IF-MIB, BRIDGE/Q-BRIDGE FDB, LLDP, CDP, ENTITY hardware/firmware, UPS-MIB & HOST-RESOURCES",
      },
      {
        id: "ssh",
        name: "Linux / Network SSHv2",
        available: true,
        details: "Agentless ssh2 hardware, package, service & socket audit with TOFU SHA-256 host-key checks",
      },
      {
        id: "winrm",
        name: "Windows WinRM / CIM",
        available: winMatrix.remoteWinRmAvailable || winMatrix.localPowerShellCimAvailable,
        details: winMatrix.supportedModes[0],
      },
      {
        id: "nmap",
        name: "Nmap XML Integration",
        available: nmap.available,
        details: nmap.reason,
      },
    ];
  }

  private emitScanUpdate(scan: ScanTask) {
    this.events.emit("scan", scan);
  }

  private logScan(scan: ScanTask, level: ScanLogEntry["level"], message: string) {
    const entry: ScanLogEntry = {
      timestamp: new Date().toISOString(),
      level,
      message,
    };
    scan.logs.push(entry);
    this.opsRepo.appendScanLog(scan.id, entry);
    this.emitScanUpdate(scan);
  }

  async startScan(input: StartScanInput): Promise<ScanTask> {
    const settings = this.opsRepo.getAppSettings({
      aiModel: this.config.aiModel,
      bindHost: this.config.bindHost,
    });
    const ips = await resolveTargetsToIps(input.targets, settings.max_cidr_hosts);
    if (ips.length === 0) {
      throw new Error("No valid IPv4 host addresses resolved from targets.");
    }
    if (ips.length > 4096 && !input.confirm_large_scan) {
      throw new Error(
        `LARGE_SCAN_CONFIRM_REQUIRED:${ips.length}`
      );
    }

    const ports =
      input.methods.includes("ports") || input.methods.includes("nmap")
        ? parsePortList(input.ports || "22,80,443,161,3389,5985,8080")
        : [];

    const scan: ScanTask = {
      id: `scn-${crypto.randomBytes(5).toString("hex")}`,
      targets: input.targets,
      resolved_host_count: ips.length,
      methods: input.methods,
      ports: input.ports,
      credential_profile_id: input.credential_profile_id ?? null,
      snmp_community: input.snmp_community || "public",
      status: "running",
      progress: 1,
      stage: `Queued ${ips.length} host(s)...`,
      devices_found: 0,
      hosts_scanned: 0,
      logs: [],
      created_at: new Date().toISOString(),
    };

    this.opsRepo.upsertScan(scan);
    this.logScan(
      scan,
      "info",
      `Started scan across ${ips.length} IP(s) using [${input.methods.join(", ")}]`
    );

    if (this.config.isHostedPreview && ips.some(isPrivateRfc1918)) {
      this.logScan(
        scan,
        "warn",
        "Private RFC1918 targets detected from hosted preview container. To reach your private LAN directly, download & run NetVOLT locally or connect the Local LAN Agent."
      );
    }

    void this.executeScan(scan, ips, ports, settings.scan_concurrency, settings.stale_after_scans, settings.snapshot_retention);
    return scan;
  }

  cancelScan(scanId: string): boolean {
    const scan = this.opsRepo.getScan(scanId);
    if (!scan || scan.status !== "running") return false;
    this.cancelledIds.add(scanId);
    scan.status = "cancelled";
    scan.stage = "Cancelled by operator";
    scan.completed_at = new Date().toISOString();
    this.opsRepo.upsertScan(scan);
    this.logScan(scan, "warn", "Scan cancelled by operator.");
    return true;
  }

  private async executeScan(
    scan: ScanTask,
    ips: string[],
    ports: number[],
    concurrency: number,
    staleAfterScans: number,
    snapshotRetention: number
  ) {
    try {
      const icmpCap = await checkPingCapability();
      const useTcpFallbackForIcmp = scan.methods.includes("icmp") && !icmpCap.available;
      if (useTcpFallbackForIcmp) {
        this.logScan(
          scan,
          "warn",
          "ICMP ping unavailable in current environment; automatically using TCP connect fallback."
        );
      }

      // Resolve optional decrypted credential profile strictly inside worker memory (never logged)
      let credKind: string | null = null;
      let credSecret: CredentialProfileSecret | null = null;
      if (scan.credential_profile_id) {
        try {
          const decrypted = this.opsRepo.getDecryptedCredential(scan.credential_profile_id);
          if (decrypted) {
            credKind = decrypted.kind;
            credSecret = decrypted.secret;
          }
        } catch (err: any) {
          this.logScan(scan, "warn", `Credential decrypt warning: ${err?.message || "Vault locked"}`);
        }
      }

      // Optional Nmap pass
      const nmapMap = new Map<string, { hostname?: string; mac?: string; vendor?: string; ports: OpenPort[] }>();
      if (scan.methods.includes("nmap")) {
        const nmapCheck = await checkNmapAvailable();
        if (nmapCheck.available) {
          scan.stage = "Running optional Nmap discovery...";
          this.opsRepo.upsertScan(scan);
          const nmapRes = await runNmapScan(scan.targets, ports.length ? ports.join(",") : undefined);
          if (nmapRes.error) {
            this.logScan(scan, "warn", `Nmap warning: ${nmapRes.error}`);
          } else {
            for (const h of nmapRes.hosts) {
              nmapMap.set(h.ip, {
                hostname: h.hostname,
                mac: h.mac,
                vendor: h.vendor,
                ports: h.open_ports,
              });
            }
            this.logScan(scan, "info", `Nmap reported ${nmapRes.hosts.length} responsive host(s).`);
          }
        }
      }

      const kernelArp = await readKernelArpTable();
      const discoveredIps = new Set<string>();
      const snmpWalkResults: Array<{ asset: Asset; walk: SnmpWalkResult }> = [];
      let completedCount = 0;
      let idx = 0;

      const worker = async () => {
        while (idx < ips.length) {
          if (this.cancelledIds.has(scan.id)) return;
          const ip = ips[idx++];

          let alive = false;
          let latencyMs: number | null = null;
          let hostname: string | undefined;
          let mac: string | undefined;
          let vendor: string | undefined;
          let role: DeviceRole | undefined;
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
            ports.length > 0
              ? ports
              : useTcpFallbackForIcmp
              ? [22, 80, 443, 445, 3389, 5985, 8080]
              : [];

          // 1-3. Run ICMP, unthrottled parallel TCP port scan, and UDP/OT discovery concurrently per host
          const runIcmp = scan.methods.includes("icmp") && !useTcpFallbackForIcmp;
          const runTcp = (scan.methods.includes("ports") || useTcpFallbackForIcmp) && effectivePorts.length > 0;
          const runUdp = scan.methods.includes("udp_discovery");

          const [pRes, tcpRes, udpPair] = await Promise.all([
            runIcmp ? pingHost(ip, 1) : Promise.resolve(null),
            runTcp
              ? scanTcpPorts(ip, effectivePorts, Math.max(effectivePorts.length, 64), 850)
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
            sources.push(useTcpFallbackForIcmp && !scan.methods.includes("ports") ? "tcp-fallback" : "tcp");
          }

          // Nmap merge
          const nmapHit = nmapMap.get(ip);
          if (nmapHit) {
            alive = true;
            hostname = hostname || nmapHit.hostname;
            mac = mac || nmapHit.mac;
            vendor = vendor || nmapHit.vendor;
            if (nmapHit.ports.length > 0) openPorts = nmapHit.ports;
            sources.push("nmap");
          }

          // Kernel ARP check
          const arpHit = kernelArp.get(ip);
          if (arpHit) {
            mac = mac || normalizeMacAddress(arpHit.mac);
            if (scan.methods.includes("arp")) {
              alive = true;
              sources.push("arp");
            }
          }

          // Apply UDP / Industrial UDP results
          if (udpPair) {
            const [udpInfo, udpIndRecords] = udpPair;
            if (udpInfo.netbiosName || udpInfo.mdnsHostname || udpInfo.ssdpServer || udpInfo.mac) {
              alive = true;
              hostname = hostname || udpInfo.mdnsHostname || udpInfo.netbiosName;
              domainWorkgroup = domainWorkgroup || udpInfo.netbiosWorkgroup;
              mac = mac || udpInfo.mac;
              role = role || udpInfo.roleHint;
              sources.push("udp-discovery");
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

          // 3b. Read-only Industrial / OT / Redfish BMC TCP probes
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
          }

          // 4. SNMP v1/v2c/v3 Walk
          let snmpWalk: SnmpWalkResult | null = null;
          if (scan.methods.includes("snmp")) {
            const useV3 = credKind === "snmp_v3" && credSecret;
            const community =
              credKind === "snmp_v1v2" && credSecret?.community
                ? credSecret.community
                : scan.snmp_community || "public";
            snmpWalk = await walkSnmpDevice(ip, {
              version: useV3 ? "3" : "2c",
              community,
              v3: useV3 ? credSecret! : undefined,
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
              if (snmpWalk.industrialRecords.length > 0) {
                industrialRecords.push(...snmpWalk.industrialRecords);
              }
              role = snmpWalk.inferredRole !== "unknown" ? snmpWalk.inferredRole : role;
              sources.push(useV3 ? "snmpv3" : "snmp");
            }
          }

          if (alive) {
            if (!hostname) hostname = await reverseLookupIp(ip);
            if (mac && (!vendor || vendor === "Unknown")) {
              vendor = lookupMacVendor(mac);
            }

            // Infer role from open ports if still unknown
            if (!role || role === "unknown") {
              role = inferRoleFromPorts(openPorts, hostname);
            }

            let asset = this.assetsRepo.mergeDiscoveredAsset(ip, {
              hostname: hostname || ip,
              mac,
              vendor,
              role,
              os_family: snmpWalk?.osFamily,
              os_version: snmpWalk?.osVersion,
              firmware_version: firmwareVersion,
              domain_workgroup: domainWorkgroup,
              uptime,
              manufacturer,
              model,
              serial_number: serialNumber,
              state: "up",
              latency_ms: latencyMs,
              open_ports: openPorts,
              industrial_info: industrialRecords,
              snmp: snmpWalk?.reachable ? snmpWalk.system : undefined,
              sourceMethod: sources.join("+") || "probe",
            });

            discoveredIps.add(ip);

            // Persist SNMP network tables & hardware/software
            const collectedHardware: Array<Omit<HardwareComponent, "id" | "asset_id" | "last_seen">> = [...extraHardware];
            const collectedSoftware: Array<Omit<SoftwareItem, "id" | "asset_id" | "last_seen">> = [];

            if (snmpWalk?.reachable) {
              if (snmpWalk.interfaces.length > 0) {
                this.networkRepo.upsertInterfaces(asset.id, snmpWalk.interfaces);
              }
              if (snmpWalk.fdbTable.length > 0) {
                this.networkRepo.upsertFdbEntries(asset.id, snmpWalk.fdbTable, staleAfterScans);
              }
              if (snmpWalk.arpTable.length > 0) {
                this.networkRepo.upsertArpEntries(asset.id, snmpWalk.arpTable, staleAfterScans);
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
              snmpWalkResults.push({ asset, walk: snmpWalk });
            }

            // 5. Endpoint Deep Audit (SSH or WinRM)
            const hasPort22 = openPorts.some((p) => p.port === 22);
            const hasWinPort = openPorts.some((p) => p.port === 5985 || p.port === 5986 || p.port === 445 || p.port === 135);
            let auditRes: EndpointAuditResult | null = null;

            if (scan.methods.includes("ssh") && credKind === "ssh" && credSecret && (hasPort22 || openPorts.length === 0)) {
              auditRes = await collectSshAudit(ip, credSecret, asset.ssh_host_key);
              if (auditRes.success) {
                sources.push("ssh-audit");
              } else if (auditRes.error) {
                this.logScan(scan, "warn", `SSH audit ${ip}: ${auditRes.error}`);
              }
            } else if (scan.methods.includes("winrm") && credKind === "winrm" && credSecret && (hasWinPort || ip === "127.0.0.1")) {
              auditRes = await collectWindowsAudit(ip, credSecret);
              if (auditRes.success) {
                sources.push("winrm-audit");
              } else if (auditRes.error) {
                this.logScan(scan, "warn", `WinRM audit ${ip}: ${auditRes.error}`);
              }
            }

            if (auditRes?.success) {
              asset = this.assetsRepo.mergeDiscoveredAsset(ip, {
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
                this.auditRepo.replaceConnectionsForAsset(asset.id, auditRes.connections);
              }
              if (auditRes.artifacts) {
                this.auditRepo.replaceArtifactsForAsset(asset.id, auditRes.artifacts);
              }
            }

            if (collectedHardware.length > 0) {
              this.auditRepo.replaceHardwareForAsset(asset.id, collectedHardware);
            }
            if (collectedSoftware.length > 0) {
              this.auditRepo.replaceSoftwareForAsset(asset.id, collectedSoftware);
            }

            // Snapshot diff engine
            this.diffEngine.captureAndDiff(
              asset,
              collectedHardware,
              collectedSoftware,
              asset.open_ports,
              scan.id,
              snapshotRetention
            );
          }

          completedCount++;
          scan.hosts_scanned = completedCount;
          scan.devices_found = discoveredIps.size;
          scan.progress = Math.min(92, Math.max(5, Math.round((completedCount / ips.length) * 90)));
          scan.stage = `Probed ${completedCount}/${ips.length} hosts (${discoveredIps.size} active)`;
          if (completedCount % 5 === 0 || completedCount === ips.length) {
            this.opsRepo.upsertScan(scan);
            this.emitScanUpdate(scan);
          }
        }
      };

      const poolSize = Math.min(Math.max(1, concurrency), 64, ips.length);
      await Promise.all(Array.from({ length: poolSize }, () => worker()));

      if (this.cancelledIds.has(scan.id)) {
        this.cancelledIds.delete(scan.id);
        return;
      }

      // Post-scan correlation: Topology Stitcher & Missed-Scan Staleness
      scan.stage = "Correlating L2/L3 topology and switchports...";
      scan.progress = 96;
      this.opsRepo.upsertScan(scan);
      this.emitScanUpdate(scan);

      let stitchedLinks = 0;
      for (const item of snmpWalkResults) {
        stitchedLinks += this.topologyStitcher.correlateSnmpDevice(item.asset, item.walk).linksCreated;
      }
      stitchedLinks += this.topologyStitcher.correlateL3Gateways().linksCreated;

      this.assetsRepo.markMissedInScope(ips, discoveredIps, staleAfterScans);

      scan.status = "completed";
      scan.progress = 100;
      scan.completed_at = new Date().toISOString();
      scan.stage = `Completed: ${discoveredIps.size} active device(s), ${stitchedLinks} topology link(s) correlated.`;
      this.opsRepo.upsertScan(scan);
      this.logScan(scan, "info", scan.stage);
    } catch (err: any) {
      scan.status = "failed";
      scan.completed_at = new Date().toISOString();
      scan.stage = err?.message || "Scan failed unexpectedly";
      this.opsRepo.upsertScan(scan);
      this.logScan(scan, "error", scan.stage);
    }
  }
}

function inferRoleFromPorts(ports: OpenPort[], hostname?: string): DeviceRole {
  const portNums = new Set(ports.map((p) => p.port));
  const h = (hostname || "").toLowerCase();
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
  if (portNums.has(3389) || portNums.has(5985) || portNums.has(5986)) return "workstation";
  if (portNums.has(22) || portNums.has(80) || portNums.has(443) || portNums.has(5432) || portNums.has(3306)) return "server";
  return "unknown";
}
