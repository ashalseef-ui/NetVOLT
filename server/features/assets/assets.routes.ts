import express from "express";
import { isValidIPv4 } from "../../core/net/ipRange.js";
import { Asset, DeviceRole, LifecycleState, ScanMethod, ScanTask } from "../../core/types/domain.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { maskSnmpCommunity, normalizeMacAddress } from "../auth/input.sanitizer.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { DiscoveryRepo } from "../discovery/discovery.repo.js";
import { ScanCoordinator } from "../discovery/scan.coordinator.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { AssetsRepo } from "./assets.repo.js";
import { AuditRepo } from "./audit.repo.js";
import { DiffEngine } from "./diff.engine.js";

const VALID_ROLES = new Set<DeviceRole>([
  "router",
  "switch",
  "firewall",
  "server",
  "workstation",
  "mobile",
  "printer",
  "ap",
  "storage",
  "plc",
  "scada",
  "bmc",
  "ups",
  "camera",
  "iot",
  "unknown",
]);

const VALID_LIFECYCLES = new Set<LifecycleState>([
  "active",
  "stale",
  "decommissioned",
  "planned",
]);

const VALID_SCAN_METHODS = new Set<ScanMethod>([
  "icmp",
  "ports",
  "arp",
  "udp_discovery",
  "snmp",
  "ssh",
  "winrm",
  "nmap",
]);

export function createAssetsRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo,
  discoveryRepo: DiscoveryRepo,
  credentialsRepo: CredentialsRepo,
  scanCoordinator?: ScanCoordinator
) {
  const router = express.Router();
  const diffEngine = new DiffEngine(auditRepo);

  router.get("/devices", (_req, res) => {
    res.json(assetsRepo.listAll());
  });

  router.get("/devices/:ip", (req, res) => {
    const asset = assetsRepo.getByIp(req.params.ip) || assetsRepo.getById(req.params.ip);
    if (!asset) return res.status(404).json({ error: "Asset not found" });
    res.json(asset);
  });

  router.get("/assets/:id/dossier", (req, res) => {
    const asset = assetsRepo.getById(req.params.id) || assetsRepo.getByIp(req.params.id);
    if (!asset) return res.status(404).json({ error: "Asset not found" });
    res.json({
      asset,
      interfaces: networkRepo.listInterfaces(asset.id),
      hardware: auditRepo.listHardware(asset.id),
      software: auditRepo.listSoftware(asset.id),
      connections: auditRepo.listConnections(asset.id),
      artifacts: auditRepo.listArtifacts(asset.id),
      snapshots: auditRepo.listSnapshots(asset.id),
      changes: auditRepo.listChangeEvents(asset.id, 100),
      fdb: networkRepo.listFdbEntries(asset.id),
      vlans: networkRepo.listVlans(asset.id),
      stpBridge: networkRepo.listStpBridges(asset.id)[0] || null,
      routes: networkRepo.listIpRoutes(asset.id),
      routingPeers: networkRepo.listRoutingPeers(asset.id),
      arp: networkRepo.listArpEntries().filter((a) => a.router_asset_id === asset.id),
    });
  });

  router.post("/devices/:idOrIp/audit", requireAdmin, async (req, res) => {
    if (!scanCoordinator) {
      return res.status(503).json({ error: "Scan coordinator unavailable" });
    }
    const asset = assetsRepo.getById(req.params.idOrIp) || assetsRepo.getByIp(req.params.idOrIp);
    if (!asset) return res.status(404).json({ error: "Asset not found" });

    const { credential_profile_id, methods, snmp_community, ports } = req.body || {};
    const profiles = credentialsRepo.listCredentialSummaries();
    let chosenCredId: string | null =
      credential_profile_id ? String(credential_profile_id) : null;

    if (!chosenCredId && profiles.length > 0) {
      const osLow = `${asset.os_family} ${asset.os_version}`.toLowerCase();
      const hasSshPort = asset.open_ports.some((p) => p.port === 22);
      const hasWinPort = asset.open_ports.some((p) =>
        [135, 445, 5985, 5986].includes(p.port)
      );
      if (osLow.includes("windows") || hasWinPort) {
        chosenCredId = profiles.find((p) => p.kind === "winrm")?.id ?? null;
      }
      if (!chosenCredId && (osLow.includes("linux") || hasSshPort)) {
        chosenCredId = profiles.find((p) => p.kind === "ssh")?.id ?? null;
      }
      if (!chosenCredId) {
        chosenCredId =
          profiles.find((p) => p.kind === "ssh" || p.kind === "winrm" || p.kind === "snmp_v3")
            ?.id ?? profiles[0].id;
      }
    }

    const chosenProfile = chosenCredId ? profiles.find((p) => p.id === chosenCredId) : null;
    const defaultMethods: ScanMethod[] = ["icmp", "ports", "udp_discovery", "snmp"];
    if (chosenProfile?.kind === "ssh") defaultMethods.push("ssh");
    if (chosenProfile?.kind === "winrm") defaultMethods.push("winrm");

    const requestedMethods: ScanMethod[] = Array.isArray(methods)
      ? methods.filter((m: any): m is ScanMethod => VALID_SCAN_METHODS.has(m))
      : defaultMethods;

    try {
      const scan = await scanCoordinator.startScan({
        targets: [asset.ip],
        methods: requestedMethods.length > 0 ? requestedMethods : defaultMethods,
        ports:
          ports && String(ports).trim()
            ? String(ports)
            : "21,22,80,102,135,139,161,443,445,502,554,623,1433,1883,3306,3389,4840,5432,5985,5986,8080,44818,47808",
        credential_profile_id: chosenCredId,
        snmp_community: snmp_community ? String(snmp_community) : "public",
      });
      res.status(202).json({ scan, credential_profile_name: chosenProfile?.name || null });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to launch single-host audit" });
    }
  });

  router.put("/devices/:ip", requireAdmin, (req, res) => {
    const body = req.body || {};
    if (body.role !== undefined && !VALID_ROLES.has(body.role)) {
      return res.status(400).json({ error: "Invalid device role" });
    }
    if (body.lifecycle_state !== undefined && !VALID_LIFECYCLES.has(body.lifecycle_state)) {
      return res.status(400).json({ error: "Invalid lifecycle state" });
    }
    const sanitizedUpdates = {
      hostname: body.hostname !== undefined ? String(body.hostname) : undefined,
      role: body.role !== undefined ? (body.role as DeviceRole) : undefined,
      asset_tag: body.asset_tag !== undefined ? String(body.asset_tag) : undefined,
      lifecycle_state:
        body.lifecycle_state !== undefined ? (body.lifecycle_state as LifecycleState) : undefined,
      tags: Array.isArray(body.tags) ? body.tags.map(String) : undefined,
      notes: body.notes !== undefined ? String(body.notes) : undefined,
    };

    const updated = assetsRepo.updateUserFields(req.params.ip, sanitizedUpdates);
    if (!updated) return res.status(404).json({ error: "Asset not found" });
    res.json(updated);
  });

  router.post("/devices/:ip/tags", requireAdmin, (req, res) => {
    const { tags, notes, hostname, role, asset_tag, lifecycle_state } = req.body || {};
    if (role !== undefined && !VALID_ROLES.has(role)) {
      return res.status(400).json({ error: "Invalid device role" });
    }
    if (lifecycle_state !== undefined && !VALID_LIFECYCLES.has(lifecycle_state)) {
      return res.status(400).json({ error: "Invalid lifecycle state" });
    }
    const updated = assetsRepo.updateUserFields(req.params.ip, {
      tags: Array.isArray(tags) ? tags.map(String) : undefined,
      notes: notes !== undefined ? String(notes) : undefined,
      hostname: hostname !== undefined ? String(hostname) : undefined,
      role: role !== undefined ? (role as DeviceRole) : undefined,
      asset_tag: asset_tag !== undefined ? String(asset_tag) : undefined,
      lifecycle_state:
        lifecycle_state !== undefined ? (lifecycle_state as LifecycleState) : undefined,
    });
    if (!updated) return res.status(404).json({ error: "Asset not found" });
    res.json(updated);
  });

  router.delete("/devices/:ip", requireAdmin, (req, res) => {
    if (!assetsRepo.deleteByIp(req.params.ip)) {
      return res.status(404).json({ error: "Asset not found" });
    }
    res.json({ success: true });
  });

  router.delete("/devices", requireAdmin, (_req, res) => {
    assetsRepo.clearAll();
    res.json({ success: true });
  });

  router.post("/devices/import", requireAdmin, (req, res) => {
    const { devices: incoming, scan } = req.body || {};
    if (!Array.isArray(incoming)) {
      return res.status(400).json({ error: "Expected devices array" });
    }

    const imported: Asset[] = [];
    for (const item of incoming) {
      if (!item || typeof item.ip !== "string" || !isValidIPv4(item.ip.trim())) continue;
      const merged = assetsRepo.mergeDiscoveredAsset(item.ip.trim(), {
        hostname: item.hostname ? String(item.hostname) : undefined,
        mac: item.mac ? normalizeMacAddress(String(item.mac)) : undefined,
        vendor: item.vendor ? String(item.vendor) : undefined,
        latency_ms: typeof item.latency_ms === "number" ? item.latency_ms : undefined,
        open_ports: Array.isArray(item.open_ports) ? item.open_ports : [],
        snmp: item.snmp || undefined,
        sourceMethod: item.source ? String(item.source) : "local-agent",
        provenanceType: "import",
      });
      diffEngine.captureAndDiff(merged, [], [], merged.open_ports, scan?.id || null, 10);
      imported.push(merged);
    }

    if (scan && scan.id) {
      const normalizedScan: ScanTask = {
        id: String(scan.id),
        targets: Array.isArray(scan.targets) ? scan.targets.map(String) : [],
        resolved_host_count: Number(scan.resolved_host_count || imported.length),
        methods: Array.isArray(scan.methods) ? scan.methods : ["icmp", "ports"],
        ports: String(scan.ports || ""),
        credential_profile_id: null,
        snmp_community: maskSnmpCommunity(scan.snmp_community),
        status: scan.status || "completed",
        progress: Number(scan.progress ?? 100),
        stage: String(scan.stage || "Imported from Local Agent"),
        devices_found: imported.length,
        hosts_scanned: Number(scan.hosts_scanned || imported.length),
        logs: Array.isArray(scan.logs) ? scan.logs : [],
        created_at: scan.created_at || new Date().toISOString(),
        completed_at: scan.completed_at || new Date().toISOString(),
      };
      discoveryRepo.upsertScan(normalizedScan);
    }

    res.json({ importedCount: imported.length, devices: imported });
  });

  router.get("/changes", (req, res) => {
    const assetId = typeof req.query.assetId === "string" ? req.query.assetId : undefined;
    res.json(auditRepo.listChangeEvents(assetId, 250));
  });

  router.get("/analytics/traffic", (req, res) => {
    const hoursRaw = Number(req.query.hours || 24);
    const hours = Number.isFinite(hoursRaw) && hoursRaw > 0 ? Math.min(720, hoursRaw) : 24;
    const snmpPoints = networkRepo.listSnmpTrafficSeries(hours);
    if (snmpPoints.length >= 2) {
      return res.json({ mode: "snmp_octets", points: snmpPoints });
    }

    const scans = discoveryRepo.listScans(40).slice().reverse();
    const changes = auditRepo.listChangeEvents(undefined, 120);
    const cutoffMs = Date.now() - hours * 3600 * 1000;
    const filteredScans = scans.filter((s) => new Date(s.created_at).getTime() >= cutoffMs);
    const baseScans = filteredScans.length > 0 ? filteredScans : scans.slice(-12);

    const points = baseScans.map((s) => {
      const scanMs = new Date(s.created_at).getTime();
      const nearbyChanges = changes.filter(
        (c) => Math.abs(new Date(c.created_at).getTime() - scanMs) < 3600 * 1000
      ).length;
      return {
        timestamp: s.created_at,
        label: new Date(s.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        in_mbps: Number((s.devices_found || 0).toFixed(2)),
        out_mbps: Number((s.hosts_scanned || 0).toFixed(2)),
        source: "scan_activity" as const,
        devices_seen: s.devices_found || 0,
        events_count: nearbyChanges,
      };
    });

    res.json({ mode: "scan_activity", points });
  });

  router.get("/history/snapshots", (_req, res) => {
    const snapshots = auditRepo.listRecentSnapshots(120);
    res.json({ snapshots });
  });

  return router;
}
