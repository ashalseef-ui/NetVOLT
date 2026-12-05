import crypto from "crypto";
import { EventEmitter } from "events";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { isPrivateRfc1918, parsePortList, resolveTargetsToIps } from "../../core/net/ipRange.js";
import { ServerContext } from "../../core/types/context.js";
import {
  Asset,
  OpenPort,
  ScanLogEntry,
  ScanMethod,
  ScanTask,
  ScannerCapability,
} from "../../core/types/domain.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { AuditRepo } from "../assets/audit.repo.js";
import { DiffEngine } from "../assets/diff.engine.js";
import { maskSnmpCommunity } from "../auth/input.sanitizer.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { TopologyStitcher } from "../topology/topology.stitcher.js";
import { getScannerCapabilities } from "./capabilities.js";
import { readKernelArpTable } from "./collectors/arp/arp.collector.js";
import { checkPingCapability } from "./collectors/icmp/icmp.collector.js";
import { checkNmapAvailable, runNmapScan } from "./collectors/nmap/nmap.collector.js";
import { SnmpWalkResult } from "./collectors/snmp/snmp.collector.js";
import { runLanMdnsBrowse, runLanSsdpBrowse } from "./collectors/udp/udp.collector.js";
import { UdpDiscoveryInfo } from "./collectors/udp/udp.types.js";
import { DiscoveryRepo } from "./discovery.repo.js";
import { probeAndAuditHost } from "./host.scanner.js";
import { loadCandidateCredentialsForScan, reconcilePostProbeLanAssets } from "./scan.helpers.js";

export interface StartScanInput {
  targets: string[];
  methods: ScanMethod[];
  ports: string;
  credential_profile_id?: string | null;
  snmp_community?: string;
  confirm_large_scan?: boolean;
}

const MAX_IN_MEMORY_LOGS = 500;

export class ScanCoordinator {
  public events = new EventEmitter();
  private activeScanIds = new Set<string>();
  private cancelledIds = new Set<string>();
  private pausedIds = new Set<string>();
  private pauseWaiters = new Map<string, Array<() => void>>();
  private scanAborters = new Map<string, AbortController>();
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
    if (
      ctxOrAssets &&
      typeof ctxOrAssets === "object" &&
      "db" in ctxOrAssets &&
      "config" in ctxOrAssets &&
      "assetsRepo" in ctxOrAssets
    ) {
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
    if (scan.logs.length > MAX_IN_MEMORY_LOGS) {
      scan.logs.shift();
    }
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
    if (!this.activeScanIds.has(scanId)) return false;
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
    if (!this.activeScanIds.has(scanId)) return false;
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
    this.scanAborters.get(scanId)?.abort();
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
        this.scanAborters.get(scan.id)?.abort();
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
    const controller = new AbortController();
    this.scanAborters.set(scan.id, controller);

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

      const { credKind, credSecret, candidateCredentials } = loadCandidateCredentialsForScan(
        this.credentialsRepo,
        scan,
        (level, msg) => this.logScan(scan, level, msg)
      );

      const isLoopbackOnly = ips.every((ip) => ip === "127.0.0.1");
      const lanUdpHints = new Map<string, UdpDiscoveryInfo>();

      const lanBrowsePromise =
        scan.methods.includes("udp_discovery") && !isLoopbackOnly && !controller.signal.aborted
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
      if (scan.methods.includes("nmap") && !controller.signal.aborted) {
        const nmapCheck = await checkNmapAvailable();
        if (nmapCheck.available && !controller.signal.aborted) {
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
      let failedHostCount = 0;
      let idx = 0;
      const portScanConcurrency = ips.length > 256 ? 4 : 10;

      const worker = async () => {
        while (idx < ips.length) {
          await this.waitIfPaused(scan.id);
          if (this.cancelledIds.has(scan.id) || controller.signal.aborted) return;
          const ip = ips[idx++];

          try {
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
              signal: controller.signal,
              waitIfPaused: () => this.waitIfPaused(scan.id),
              portScanConcurrency,
            });

            if (this.cancelledIds.has(scan.id) || controller.signal.aborted) return;
            if (outcome.alive) {
              discoveredIps.add(ip);
            }
            if (outcome.snmpResult) {
              snmpWalkResults.push(outcome.snmpResult);
            }
          } catch (hostErr: any) {
            failedHostCount++;
            if (failedHostCount <= 10) {
              this.logScan(scan, "warn", `Host ${ip} error: ${hostErr?.message || "Probe failed"}`);
            }
          } finally {
            if (!this.cancelledIds.has(scan.id) && !controller.signal.aborted) {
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
          }
        }
      };

      const poolSize = Math.min(Math.max(1, concurrency), ips.length > 256 ? 64 : 128, ips.length);
      await Promise.all(Array.from({ length: poolSize }, () => worker()));

      if (this.cancelledIds.has(scan.id) || controller.signal.aborted) {
        return;
      }

      if (failedHostCount > 10) {
        this.logScan(scan, "warn", `${failedHostCount} host(s) encountered isolated probe errors and were skipped.`);
      }

      await reconcilePostProbeLanAssets({
        ips,
        scan,
        discoveredIps,
        lanUdpHints,
        snapshotRetention,
        assetsRepo: this.assetsRepo,
        diffEngine: this.diffEngine,
        signal: controller.signal,
      });

      if (this.cancelledIds.has(scan.id) || controller.signal.aborted) {
        return;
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
      scan.stage =
        failedHostCount > 0
          ? `Completed: ${discoveredIps.size} active device(s), ${stitchedLinks} link(s), ${failedHostCount} host warning(s).`
          : `Completed: ${discoveredIps.size} active device(s), ${stitchedLinks} topology link(s) correlated.`;
      this.discoveryRepo.upsertScan(scan);
      this.logScan(scan, "info", scan.stage);
    } catch (err: any) {
      if (this.cancelledIds.has(scan.id) || controller.signal.aborted) {
        return;
      }
      scan.status = "failed";
      scan.completed_at = new Date().toISOString();
      scan.stage = err?.message || "Scan failed unexpectedly";
      this.discoveryRepo.upsertScan(scan);
      this.logScan(scan, "error", scan.stage);
    } finally {
      this.activeScanIds.delete(scan.id);
      this.cancelledIds.delete(scan.id);
      this.pausedIds.delete(scan.id);
      this.scanAborters.delete(scan.id);
      const leftoverWaiters = this.pauseWaiters.get(scan.id) || [];
      this.pauseWaiters.delete(scan.id);
      for (const resolve of leftoverWaiters) resolve();
    }
  }
}
