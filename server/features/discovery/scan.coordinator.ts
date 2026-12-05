import crypto from "crypto";
import { EventEmitter } from "events";
import { ServerContext } from "../../core/types/context.js";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { isPrivateRfc1918, parsePortList, resolveTargetsToIps } from "../../core/net/ipRange.js";
import { lookupMacVendor } from "../../core/net/oui.js";
import {
  Asset,
  CredentialProfileSecret,
  OpenPort,
  ScanLogEntry,
  ScanMethod,
  ScanTask,
  ScannerCapability,
} from "../../core/types/domain.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { AuditRepo } from "../assets/audit.repo.js";
import { DiffEngine } from "../assets/diff.engine.js";
import { maskSnmpCommunity, normalizeMacAddress } from "../auth/input.sanitizer.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { TopologyStitcher } from "../topology/topology.stitcher.js";
import { getScannerCapabilities } from "./capabilities.js";
import { readKernelArpTable } from "./collectors/arp/arp.collector.js";
import { checkPingCapability, reverseLookupIp } from "./collectors/icmp/icmp.collector.js";
import { checkNmapAvailable, runNmapScan } from "./collectors/nmap/nmap.collector.js";
import { SnmpWalkResult } from "./collectors/snmp/snmp.collector.js";
import {
  fetchUpnpDeviceDescription,
  runLanMdnsBrowse,
  runLanSsdpBrowse,
} from "./collectors/udp/udp.collector.js";
import { UdpDiscoveryInfo } from "./collectors/udp/udp.types.js";
import { DiscoveryRepo } from "./discovery.repo.js";
import { inferRoleFromPorts, probeAndAuditHost, ResolvedVaultCredential } from "./host.scanner.js";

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
  private activeScanIds = new Set<string>();
  private cancelledIds = new Set<string>();
  private pausedIds = new Set<string>();
  private pauseWaiters = new Map<string, Array<() => void>>();
  private topologyStitcher: TopologyStitcher;
  private diffEngine: DiffEngine;

  private get assetsRepo() { return this._ctx.assetsRepo; }
  private get networkRepo() { return this._ctx.networkRepo; }
  private get auditRepo() { return this._ctx.auditRepo; }
  private get discoveryRepo() { return this._ctx.discoveryRepo; }
  private get credentialsRepo() { return this._ctx.credentialsRepo; }
  private get settingsRepo() { return this._ctx.settingsRepo; }
  private get config() { return this._ctx.config; }

  private _ctx!: ServerContext;

  constructor(ctx: ServerContext);
  constructor(
    assetsRepo: AssetsRepo,
    networkRepo: NetworkRepo,
    auditRepo: AuditRepo,
    discoveryRepo: DiscoveryRepo,
    credentialsRepo: CredentialsRepo,
    settingsRepo: SettingsRepo,
    config: RuntimeConfig
  );
  constructor(
    ctxOrAssets: ServerContext | AssetsRepo,
    networkRepo?: NetworkRepo,
    auditRepo?: AuditRepo,
    discoveryRepo?: DiscoveryRepo,
    credentialsRepo?: CredentialsRepo,
    settingsRepo?: SettingsRepo,
    config?: RuntimeConfig
  ) {
    if (ctxOrAssets && typeof ctxOrAssets === "object" && "db" in ctxOrAssets && "config" in ctxOrAssets && "assetsRepo" in ctxOrAssets) {
      this._ctx = ctxOrAssets as ServerContext;
    } else {
      this._ctx = {
        db: (ctxOrAssets as any)?.db,
        config: config!,
        assetsRepo: ctxOrAssets as AssetsRepo,
        networkRepo: networkRepo!,
        auditRepo: auditRepo!,
        discoveryRepo: discoveryRepo!,
        credentialsRepo: credentialsRepo!,
        settingsRepo: settingsRepo!,
        authRepo: (config as any)?.authRepo,
      };
    }
    this.topologyStitcher = new TopologyStitcher(this._ctx.assetsRepo, this._ctx.networkRepo);
    this.diffEngine = new DiffEngine(this._ctx.auditRepo);
    this._ctx.discoveryRepo.failStaleRunningScans("Interrupted by server restart");
  }

  async getCapabilities(): Promise<ScannerCapability[]> {
    return getScannerCapabilities();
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
    this.discoveryRepo.appendScanLog(scan.id, entry);
    this.emitScanUpdate(scan);
  }

  async startScan(input: StartScanInput): Promise<ScanTask> {
    const settings = this.settingsRepo.getAppSettings({
      aiModel: this.config.aiModel,
      bindHost: this.config.bindHost,
    });
    const ips = await resolveTargetsToIps(input.targets, settings.max_cidr_hosts);
    if (ips.length === 0) {
      throw new Error("No valid IPv4 host addresses resolved from targets.");
    }
    if (ips.length > 4096 && !input.confirm_large_scan) {
      throw new Error(`LARGE_SCAN_CONFIRM_REQUIRED:${ips.length}`);
    }

    const ports =
      input.methods.includes("ports") || input.methods.includes("nmap")
        ? parsePortList(input.ports || "22,80,443,161,3389,5555,5985,8008,8080,62078")
        : [];

    const rawSnmpCommunity = input.snmp_community?.trim() || "public";

    const scan: ScanTask = {
      id: `scn-${crypto.randomBytes(5).toString("hex")}`,
      targets: input.targets,
      resolved_host_count: ips.length,
      methods: input.methods,
      ports: input.ports,
      credential_profile_id: input.credential_profile_id ?? null,
      snmp_community: maskSnmpCommunity(rawSnmpCommunity),
      status: "running",
      progress: 1,
      stage: `Queued ${ips.length} host(s)...`,
      devices_found: 0,
      hosts_scanned: 0,
      logs: [],
      created_at: new Date().toISOString(),
    };

    this.discoveryRepo.upsertScan(scan);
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

    void this.executeScan(
      scan,
      ips,
      ports,
      rawSnmpCommunity,
      settings.scan_concurrency,
      settings.stale_after_scans,
      settings.snapshot_retention
    );
    return scan;
  }

  pauseScan(scanId: string): boolean {
    const scan = this.discoveryRepo.getScan(scanId);
    if (!scan || scan.status !== "running") return false;
    this.pausedIds.add(scanId);
    scan.status = "paused";
    scan.stage = `Paused (${scan.hosts_scanned}/${scan.resolved_host_count} hosts)`;
    this.discoveryRepo.upsertScan(scan);
    this.logScan(scan, "info", "Scan paused by operator.");
    return true;
  }

  resumeScan(scanId: string): boolean {
    const scan = this.discoveryRepo.getScan(scanId);
    if (!scan || scan.status !== "paused") return false;
    this.pausedIds.delete(scanId);
    scan.status = "running";
    scan.stage = `Resumed (${scan.hosts_scanned}/${scan.resolved_host_count} hosts)`;
    this.discoveryRepo.upsertScan(scan);
    this.logScan(scan, "info", "Scan resumed by operator.");
    const waiters = this.pauseWaiters.get(scanId) || [];
    this.pauseWaiters.delete(scanId);
    for (const resolve of waiters) resolve();
    return true;
  }

  private async waitIfPaused(scanId: string): Promise<void> {
    while (this.pausedIds.has(scanId) && !this.cancelledIds.has(scanId)) {
      await new Promise<void>((resolve) => {
        const list = this.pauseWaiters.get(scanId) || [];
        list.push(resolve);
        this.pauseWaiters.set(scanId, list);
      });
    }
  }

  cancelScan(scanId: string): boolean {
    const scan = this.discoveryRepo.getScan(scanId);
    if (!scan || (scan.status !== "running" && scan.status !== "paused")) return false;
    this.cancelledIds.add(scanId);
    this.pausedIds.delete(scanId);
    const waiters = this.pauseWaiters.get(scanId) || [];
    this.pauseWaiters.delete(scanId);
    for (const resolve of waiters) resolve();
    scan.status = "cancelled";
    scan.stage = "Cancelled by operator";
    scan.completed_at = new Date().toISOString();
    this.discoveryRepo.upsertScan(scan);
    this.logScan(scan, "warn", "Scan cancelled by operator.");
    return true;
  }

  cancelAllActiveScans(reason = "Cancelled for Master Cleanup"): number {
    const active = this.discoveryRepo
      .listScans(50)
      .filter((s) => s.status === "running" || s.status === "paused");
    let count = 0;
    for (const scan of active) {
      if (this.activeScanIds.has(scan.id)) {
        this.cancelledIds.add(scan.id);
      }
      this.pausedIds.delete(scan.id);
      const waiters = this.pauseWaiters.get(scan.id) || [];
      this.pauseWaiters.delete(scan.id);
      for (const resolve of waiters) resolve();
      scan.status = "cancelled";
      scan.stage = reason;
      scan.completed_at = new Date().toISOString();
      this.discoveryRepo.upsertScan(scan);
      count++;
    }
    return count;
  }

  private async executeScan(
    scan: ScanTask,
    ips: string[],
    ports: number[],
    rawSnmpCommunity: string,
    concurrency: number,
    staleAfterScans: number,
    snapshotRetention: number
  ) {
    this.activeScanIds.add(scan.id);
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

      let credKind: string | null = null;
      let credSecret: CredentialProfileSecret | null = null;
      const candidateCredentials: ResolvedVaultCredential[] = [];
      const rawCredSelection = scan.credential_profile_id?.trim() || "";

      if (rawCredSelection !== "__none__") {
        const summaries = this.credentialsRepo.listCredentialSummaries();
        const tryDecryptSummary = (id: string, nameHint?: string) => {
          try {
            const decrypted = this.credentialsRepo.getDecryptedCredential(id);
            if (decrypted && (decrypted.kind === "ssh" || decrypted.kind === "winrm" || decrypted.kind === "snmp_v1v2" || decrypted.kind === "snmp_v3")) {
              candidateCredentials.push({
                id,
                name: nameHint || id,
                kind: decrypted.kind,
                secret: decrypted.secret,
              });
              return decrypted;
            }
          } catch (err: any) {
            throw err;
          }
          return null;
        };

        try {
          if (rawCredSelection && rawCredSelection !== "__auto__") {
            const summaryMeta = summaries.find((s) => s.id === rawCredSelection);
            const primary = tryDecryptSummary(rawCredSelection, summaryMeta?.name);
            if (primary) {
              credKind = primary.kind;
              credSecret = primary.secret;
            }
            if (scan.methods.includes("snmp")) {
              for (const s of summaries) {
                if (s.id === rawCredSelection) continue;
                if (s.kind === "snmp_v1v2" || s.kind === "snmp_v3") {
                  tryDecryptSummary(s.id, s.name);
                }
              }
            }
          } else {
            for (const s of summaries) {
              tryDecryptSummary(s.id, s.name);
            }
            if (candidateCredentials.length > 0) {
              credKind = candidateCredentials[0].kind;
              credSecret = candidateCredentials[0].secret;
            }
          }
        } catch (err: any) {
          this.logScan(scan, "warn", `Credential decrypt warning: ${err?.message || "Vault locked"}`);
        }

        if (candidateCredentials.length > 0) {
          this.logScan(
            scan,
            "info",
            `Loaded ${candidateCredentials.length} encrypted Vault profile(s) for multi-protocol endpoint collection.`
          );
        }
      }

      const isLoopbackOnly = ips.every((ip) => ip === "127.0.0.1");
      const lanUdpHints = new Map<string, UdpDiscoveryInfo>();

      const lanBrowsePromise =
        scan.methods.includes("udp_discovery") && !isLoopbackOnly
          ? Promise.all([runLanMdnsBrowse(1200), runLanSsdpBrowse(1000)]).then(([mdnsMap, ssdpMap]) => {
              for (const [ip, info] of mdnsMap.entries()) {
                lanUdpHints.set(ip, info);
              }
              for (const [ip, info] of ssdpMap.entries()) {
                const prev = lanUdpHints.get(ip) || {};
                lanUdpHints.set(ip, {
                  ...prev,
                  ssdpServer: prev.ssdpServer || info.ssdpServer,
                  ssdpLocation: prev.ssdpLocation || info.ssdpLocation,
                  roleHint: prev.roleHint || info.roleHint,
                });
              }
            })
          : Promise.resolve();

      const nmapMap = new Map<
        string,
        { hostname?: string; mac?: string; vendor?: string; ports: OpenPort[] }
      >();
      if (scan.methods.includes("nmap")) {
        const nmapCheck = await checkNmapAvailable();
        if (nmapCheck.available) {
          scan.stage = "Running optional Nmap discovery...";
          this.discoveryRepo.upsertScan(scan);
          const nmapRes = await runNmapScan(ips, ports.length ? ports.join(",") : undefined);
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

      const [kernelArp] = await Promise.all([readKernelArpTable(), lanBrowsePromise]);
      if (lanUdpHints.size > 0) {
        this.logScan(
          scan,
          "info",
          `Multicast mDNS/SSDP browse identified ${lanUdpHints.size} LAN responder(s).`
        );
      }

      const discoveredIps = new Set<string>();
      const snmpWalkResults: Array<{ asset: Asset; walk: SnmpWalkResult }> = [];
      let completedCount = 0;
      let idx = 0;

      const worker = async () => {
        while (idx < ips.length) {
          await this.waitIfPaused(scan.id);
          if (this.cancelledIds.has(scan.id)) return;
          const ip = ips[idx++];

          const outcome = await probeAndAuditHost(ip, {
            scan,
            useTcpFallbackForIcmp,
            ports,
            rawSnmpCommunity,
            credKind,
            credSecret,
            candidateCredentials,
            nmapMap,
            kernelArp,
            lanUdpHints,
            staleAfterScans,
            snapshotRetention,
            assetsRepo: this.assetsRepo,
            networkRepo: this.networkRepo,
            auditRepo: this.auditRepo,
            diffEngine: this.diffEngine,
            onLog: (level, message) => this.logScan(scan, level, message),
          });

          if (outcome.alive) {
            discoveredIps.add(ip);
          }
          if (outcome.snmpResult) {
            snmpWalkResults.push(outcome.snmpResult);
          }

          completedCount++;
          scan.hosts_scanned = completedCount;
          scan.devices_found = discoveredIps.size;
          scan.progress = Math.min(92, Math.max(5, Math.round((completedCount / ips.length) * 90)));
          scan.stage = `Probed ${completedCount}/${ips.length} hosts (${discoveredIps.size} active)`;
          if (completedCount % 5 === 0 || completedCount === ips.length) {
            this.discoveryRepo.upsertScan(scan);
            this.emitScanUpdate(scan);
          }
        }
      };

      const poolSize = Math.min(Math.max(1, concurrency), 512, ips.length);
      await Promise.all(Array.from({ length: poolSize }, () => worker()));

      if (this.cancelledIds.has(scan.id)) {
        this.cancelledIds.delete(scan.id);
        return;
      }

      const postProbeArp = await readKernelArpTable();
      const targetSet = new Set(ips);
      for (const ip of targetSet) {
        const arpEntry = postProbeArp.get(ip);
        const lanHint = lanUdpHints.get(ip);

        if (discoveredIps.has(ip)) {
          const existing = this.assetsRepo.getByIp(ip);
          if (existing && (!existing.mac || existing.mac === "Unknown" || existing.mac === "N/A") && arpEntry) {
            const normMac = normalizeMacAddress(arpEntry.mac);
            const vendor = lookupMacVendor(normMac);
            const nextRole =
              existing.role === "unknown"
                ? inferRoleFromPorts(existing.open_ports, existing.hostname, vendor, existing.os_family)
                : existing.role;
            this.assetsRepo.mergeDiscoveredAsset(ip, {
              mac: normMac,
              vendor,
              role: nextRole,
              sourceMethod: "arp-post",
            });
          }
        } else if (
          (scan.methods.includes("arp") || scan.methods.includes("udp_discovery")) &&
          (arpEntry || lanHint)
        ) {
          const normMac = arpEntry ? normalizeMacAddress(arpEntry.mac) : undefined;
          const vendor = normMac ? lookupMacVendor(normMac) : undefined;
          let upnpMeta: Partial<UdpDiscoveryInfo> | null = null;
          if (lanHint?.ssdpLocation && (!lanHint.manufacturer || !lanHint.model)) {
            upnpMeta = await fetchUpnpDeviceDescription(lanHint.ssdpLocation, ip);
          }
          const resolvedHost =
            lanHint?.mdnsHostname ||
            upnpMeta?.mdnsHostname ||
            lanHint?.netbiosName ||
            (await reverseLookupIp(ip)) ||
            "";
          const osFamily = lanHint?.osFamily;
          const inferredRole =
            lanHint?.roleHint ||
            upnpMeta?.roleHint ||
            inferRoleFromPorts([], resolvedHost, vendor || lanHint?.manufacturer || upnpMeta?.manufacturer, osFamily);

          const merged = this.assetsRepo.mergeDiscoveredAsset(ip, {
            hostname: resolvedHost,
            mac: normMac,
            vendor,
            role: inferredRole,
            os_family: osFamily,
            os_version: lanHint?.osVersion,
            manufacturer: lanHint?.manufacturer || upnpMeta?.manufacturer,
            model: lanHint?.model || upnpMeta?.model,
            serial_number: lanHint?.serialNumber || upnpMeta?.serialNumber,
            state: "up",
            sourceMethod: arpEntry && lanHint ? "arp+mdns-ssdp" : arpEntry ? "arp-post" : "mdns-ssdp",
          });
          this.diffEngine.captureAndDiff(merged, [], [], merged.open_ports, scan.id, snapshotRetention);
          discoveredIps.add(ip);
        }
      }

      scan.devices_found = discoveredIps.size;
      scan.stage = "Correlating L2/L3 topology and switchports...";
      scan.progress = 96;
      this.discoveryRepo.upsertScan(scan);
      this.emitScanUpdate(scan);

      let stitchedLinks = 0;
      for (const item of snmpWalkResults) {
        stitchedLinks += this.topologyStitcher.correlateSnmpDevice(item.asset, item.walk).linksCreated;
      }
      stitchedLinks += this.topologyStitcher.correlateL3Gateways().linksCreated;

      this.assetsRepo.markMissedInScope(ips, discoveredIps, staleAfterScans);
      this.assetsRepo.deduplicateInventory();

      scan.status = "completed";
      scan.progress = 100;
      scan.completed_at = new Date().toISOString();
      scan.stage = `Completed: ${discoveredIps.size} active device(s), ${stitchedLinks} topology link(s) correlated.`;
      this.discoveryRepo.upsertScan(scan);
      this.logScan(scan, "info", scan.stage);
    } catch (err: any) {
      scan.status = "failed";
      scan.completed_at = new Date().toISOString();
      scan.stage = err?.message || "Scan failed unexpectedly";
      this.discoveryRepo.upsertScan(scan);
      this.logScan(scan, "error", scan.stage);
    } finally {
      this.activeScanIds.delete(scan.id);
      this.cancelledIds.delete(scan.id);
      this.pausedIds.delete(scan.id);
      const leftoverWaiters = this.pauseWaiters.get(scan.id) || [];
      this.pauseWaiters.delete(scan.id);
      for (const resolve of leftoverWaiters) resolve();
    }
  }
}
