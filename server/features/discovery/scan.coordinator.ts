import crypto from "crypto";
import { EventEmitter } from "events";
import { RuntimeConfig } from "../../core/config/runtime.js";
import {
  isPrivateRfc1918,
  MAX_TOTAL_TARGETS,
  parsePortList,
  resolveTargetsToIps,
} from "../../core/net/ipRange.js";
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
  owner_user_id?: string | null;
}

export const MAX_ACTIVE_SCANS = 2;
export const MAX_QUEUED_SCANS = 4;
export const MAX_SCAN_DURATION_MS = 30 * 60 * 1000;
const MAX_IN_MEMORY_LOGS = 500;
const DB_PROGRESS_PERSIST_INTERVAL_MS = 1000;

interface QueuedScanJob {
  scan: ScanTask;
  ips: string[];
  ports: number[];
  rawSnmpCommunity: string;
  concurrency: number;
  staleAfterScans: number;
  snapshotRetention: number;
}

export class ScanCoordinator {
  public events = new EventEmitter();
  private activeScanIds = new Set<string>();
  private queuedJobs: QueuedScanJob[] = [];
  private activeSignatures = new Map<string, string>(); // scanId -> signature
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
    this.events.emit("scan", {
      ...scan,
      targets: [...scan.targets],
      methods: [...scan.methods],
      logs: scan.logs.map((l) => ({ ...l })),
    });
  }

  private buildSignature(input: {
    targets: string[];
    methods: ScanMethod[];
    ports?: string;
    credential_profile_id?: string | null;
  }): string {
    const targets = [...input.targets].map((t) => t.trim().toLowerCase()).filter(Boolean).sort();
    const methods = [...input.methods].sort();
    const ports = (input.ports || "").trim();
    const cred = input.credential_profile_id ?? "";
    return JSON.stringify({ targets, methods, ports, cred });
  }

  hasEquivalentScan(input: {
    targets: string[];
    methods: ScanMethod[];
    ports?: string;
    credential_profile_id?: string | null;
  }): boolean {
    const sig = this.buildSignature(input);
    for (const existingSig of this.activeSignatures.values()) {
      if (existingSig === sig) return true;
    }
    return false;
  }

  getMetrics() {
    return {
      activeScans: this.activeScanIds.size,
      queuedScans: this.queuedJobs.length,
      maxActiveScans: MAX_ACTIVE_SCANS,
      maxQueuedScans: MAX_QUEUED_SCANS,
      maxTotalTargets: MAX_TOTAL_TARGETS,
    };
  }

  getQueueSnapshot(viewer?: { id?: string; role?: string } | null) {
    const canSeeScan = (scan: ScanTask) =>
      !viewer ||
      viewer.role === "admin" ||
      !scan.owner_user_id ||
      scan.owner_user_id === viewer.id;

    const active = Array.from(this.activeScanIds)
      .map((id) => this.discoveryRepo.getScan(id))
      .filter((s): s is ScanTask => Boolean(s) && canSeeScan(s!));

    const queued = this.queuedJobs
      .map((job, idx) => ({
        ...job.scan,
        logs: [...job.scan.logs],
        queue_position: idx + 1,
      }))
      .filter((s) => canSeeScan(s));

    return {
      active,
      queued,
      metrics: this.getMetrics(),
    };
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
    const signature = this.buildSignature(input);
    for (const existingSig of this.activeSignatures.values()) {
      if (existingSig === signature) {
        throw new Error("SCAN_DUPLICATE:An identical scan is already active or queued.");
      }
    }

    if (
      this.activeScanIds.size >= MAX_ACTIVE_SCANS &&
      this.queuedJobs.length >= MAX_QUEUED_SCANS
    ) {
      throw new Error(
        `SCAN_QUEUE_FULL:Scan capacity reached (${MAX_ACTIVE_SCANS} active, ${MAX_QUEUED_SCANS} queued). Wait for running scans to finish.`
      );
    }

    const settings = this.settingsRepo.getAppSettings({
      aiModel: this.config.aiModel,
      bindHost: this.config.bindHost,
    });
    const hostCap = Math.min(Math.max(1, settings.max_cidr_hosts), MAX_TOTAL_TARGETS);
    const ips = await resolveTargetsToIps(input.targets, hostCap);
    if (ips.length === 0) {
      throw new Error("No valid IPv4 host addresses resolved from targets.");
    }
    if (ips.length > MAX_TOTAL_TARGETS) {
      throw new Error(`Target resolves to ${ips.length} hosts, exceeding hard cap (${MAX_TOTAL_TARGETS}).`);
    }

    const ports =
      input.methods.includes("ports") || input.methods.includes("nmap")
        ? parsePortList(input.ports || "22,80,443,161,3389,5555,5985,8008,8080,62078")
        : [];

    const rawSnmpCommunity = input.snmp_community?.trim() || "public";
    const willQueue = this.activeScanIds.size >= MAX_ACTIVE_SCANS;

    const scan: ScanTask = {
      id: `scn-${crypto.randomBytes(5).toString("hex")}`,
      targets: input.targets,
      resolved_host_count: ips.length,
      methods: input.methods,
      ports: input.ports,
      credential_profile_id: input.credential_profile_id ?? null,
      snmp_community: maskSnmpCommunity(rawSnmpCommunity),
      owner_user_id: input.owner_user_id ?? null,
      status: willQueue ? "queued" : "running",
      progress: willQueue ? 0 : 1,
      stage: willQueue
        ? `Queued (#${this.queuedJobs.length + 1} in queue, ${ips.length} host(s))...`
        : `Queued ${ips.length} host(s)...`,
      devices_found: 0,
      hosts_scanned: 0,
      logs: [],
      created_at: new Date().toISOString(),
    };

    this.activeSignatures.set(scan.id, signature);
    this.discoveryRepo.upsertScan(scan);
    this.logScan(
      scan,
      "info",
      `${willQueue ? "Queued" : "Started"} scan across ${ips.length} IP(s) using [${input.methods.join(", ")}]`
    );

    if (this.config.isHostedPreview && ips.some(isPrivateRfc1918)) {
      this.logScan(
        scan,
        "warn",
        "Private RFC1918 targets detected from hosted preview container. To reach your private LAN directly, download & run NetVOLT locally or connect the Local LAN Agent."
      );
    }

    const job: QueuedScanJob = {
      scan,
      ips,
      ports,
      rawSnmpCommunity,
      concurrency: settings.scan_concurrency,
      staleAfterScans: settings.stale_after_scans,
      snapshotRetention: settings.snapshot_retention,
    };

    if (willQueue) {
      this.queuedJobs.push(job);
      return { ...scan, logs: [...scan.logs] };
    }

    this.activeScanIds.add(scan.id);
    void this.executeScan(
      job.scan,
      job.ips,
      job.ports,
      job.rawSnmpCommunity,
      job.concurrency,
      job.staleAfterScans,
      job.snapshotRetention
    );
    return { ...scan, logs: [...scan.logs] };
  }

  private drainQueue() {
    while (this.activeScanIds.size < MAX_ACTIVE_SCANS && this.queuedJobs.length > 0) {
      const nextJob = this.queuedJobs.shift()!;
      if (this.cancelledIds.has(nextJob.scan.id)) {
        this.activeSignatures.delete(nextJob.scan.id);
        this.cancelledIds.delete(nextJob.scan.id);
        continue;
      }
      nextJob.scan.status = "running";
      nextJob.scan.progress = 1;
      nextJob.scan.stage = `Starting ${nextJob.ips.length} host(s)...`;
      this.discoveryRepo.upsertScan(nextJob.scan);
      this.logScan(nextJob.scan, "info", "Dequeued scan and started execution.");
      this.activeScanIds.add(nextJob.scan.id);
      void this.executeScan(
        nextJob.scan,
        nextJob.ips,
        nextJob.ports,
        nextJob.rawSnmpCommunity,
        nextJob.concurrency,
        nextJob.staleAfterScans,
        nextJob.snapshotRetention
      );
    }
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
    if (!scan || (scan.status !== "running" && scan.status !== "paused" && scan.status !== "queued")) {
      return false;
    }
    this.cancelledIds.add(scanId);
    this.pausedIds.delete(scanId);
    this.activeSignatures.delete(scanId);
    this.queuedJobs = this.queuedJobs.filter((j) => j.scan.id !== scanId);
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
      .filter((s) => s.status === "running" || s.status === "paused" || s.status === "queued");
    let count = 0;
    this.queuedJobs = [];
    this.activeSignatures.clear();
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
    let timedOut = false;
    const durationTimer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, MAX_SCAN_DURATION_MS);
    durationTimer.unref?.();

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

      let lastPersistAt = Date.now();
      let lastPersistedProgress = scan.progress;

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
              const nowMs = Date.now();
              if (
                completedCount === ips.length ||
                nowMs - lastPersistAt >= DB_PROGRESS_PERSIST_INTERVAL_MS ||
                scan.progress - lastPersistedProgress >= 10
              ) {
                lastPersistAt = nowMs;
                lastPersistedProgress = scan.progress;
                this.discoveryRepo.upsertScan(scan);
                this.emitScanUpdate(scan);
              }
            }
          }
        }
      };

      const poolSize = Math.min(Math.max(1, concurrency), ips.length > 256 ? 32 : 64, ips.length);
      await Promise.all(Array.from({ length: poolSize }, () => worker()));

      if (timedOut) {
        scan.status = "failed";
        scan.completed_at = new Date().toISOString();
        scan.stage = `Scan exceeded max duration limit (${Math.round(MAX_SCAN_DURATION_MS / 60000)}m) and was stopped.`;
        this.discoveryRepo.upsertScan(scan);
        this.logScan(scan, "error", scan.stage);
        return;
      }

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
        if (timedOut) {
          scan.status = "failed";
          scan.completed_at = new Date().toISOString();
          scan.stage = `Scan exceeded max duration limit (${Math.round(MAX_SCAN_DURATION_MS / 60000)}m).`;
          this.discoveryRepo.upsertScan(scan);
          this.logScan(scan, "error", scan.stage);
        }
        return;
      }
      scan.status = "failed";
      scan.completed_at = new Date().toISOString();
      scan.stage = err?.message || "Scan failed unexpectedly";
      this.discoveryRepo.upsertScan(scan);
      this.logScan(scan, "error", scan.stage);
    } finally {
      clearTimeout(durationTimer);
      this.activeScanIds.delete(scan.id);
      this.activeSignatures.delete(scan.id);
      this.cancelledIds.delete(scan.id);
      this.pausedIds.delete(scan.id);
      this.scanAborters.delete(scan.id);
      const leftoverWaiters = this.pauseWaiters.get(scan.id) || [];
      this.pauseWaiters.delete(scan.id);
      for (const resolve of leftoverWaiters) resolve();
      this.drainQueue();
    }
  }
}
