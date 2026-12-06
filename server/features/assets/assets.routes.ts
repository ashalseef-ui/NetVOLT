import express from "express";
import { isValidIPv4 } from "../../core/net/ipRange.js";
import { Asset, ScanMethod, ScanTask } from "../../core/types/domain.js";
import {
  RequestValidationError,
  validateDeviceAuditPayload,
  validateDevicesImportPayload,
  validateDeviceUpdatePayload,
} from "../../core/validation/schemas.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { maskSnmpCommunity, normalizeMacAddress } from "../auth/input.sanitizer.js";
import { CredentialsRepo } from "../credentials/credentials.repo.js";
import { DiscoveryRepo } from "../discovery/discovery.repo.js";
import { ScanCoordinator } from "../discovery/scan.coordinator.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { AssetsRepo } from "./assets.repo.js";
import { AuditRepo } from "./audit.repo.js";
import { DiffEngine } from "./diff.engine.js";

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

    try {
      const validated = validateDeviceAuditPayload(req.body);
      const profiles = credentialsRepo.listCredentialSummaries();
      const rawCred = validated.credential_profile_id || "";
      const explicitNone = rawCred === "__none__";
      const explicitProfile =
        rawCred && rawCred !== "__none__" && rawCred !== "__auto__"
          ? profiles.find((p) => p.id === rawCred) || null
          : null;

      // null tells ScanCoordinator to auto-match and try all saved Vault profiles across SNMP, SSH, WinRM
      const chosenCredId: string | null = explicitNone
        ? "__none__"
        : explicitProfile
        ? explicitProfile.id
        : rawCred && rawCred !== "__auto__"
        ? rawCred
        : null;

      const defaultMethods: ScanMethod[] = [
        "icmp",
        "ports",
        "arp",
        "udp_discovery",
        "snmp",
        "ssh",
        "winrm",
      ];

      const requestedMethods: ScanMethod[] =
        validated.methods && validated.methods.length > 0 ? validated.methods : defaultMethods;

      const credLabel = explicitProfile
        ? explicitProfile.name
        : explicitNone
        ? "Unauthenticated only"
        : profiles.length > 0
        ? `Auto-match (${profiles.length} saved)`
        : null;

      const scan = await scanCoordinator.startScan({
        targets: [asset.ip],
        methods: requestedMethods,
        ports: validated.ports,
        credential_profile_id: chosenCredId,
        snmp_community: validated.snmp_community,
      });
      res.status(202).json({ scan, credential_profile_name: credLabel });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to launch single-host audit" });
    }
  });

  router.put("/devices/:ip", requireAdmin, (req, res) => {
    try {
      const sanitizedUpdates = validateDeviceUpdatePayload(req.body);
      const updated = assetsRepo.updateUserFields(req.params.ip, sanitizedUpdates);
      if (!updated) return res.status(404).json({ error: "Asset not found" });
      res.json(updated);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid device update" });
    }
  });

  router.post("/devices/:ip/tags", requireAdmin, (req, res) => {
    try {
      const sanitizedUpdates = validateDeviceUpdatePayload(req.body);
      const updated = assetsRepo.updateUserFields(req.params.ip, sanitizedUpdates);
      if (!updated) return res.status(404).json({ error: "Asset not found" });
      res.json(updated);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid device tags payload" });
    }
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
    try {
      const { devices: incoming, scan } = validateDevicesImportPayload(req.body);

      const imported: Asset[] = [];
      for (const item of incoming) {
        if (!item || typeof item.ip !== "string" || !isValidIPv4(item.ip.trim())) continue;
        const merged = assetsRepo.mergeDiscoveredAsset(item.ip.trim(), {
          hostname: item.hostname ? String(item.hostname).slice(0, 255) : undefined,
          mac: item.mac ? normalizeMacAddress(String(item.mac)) : undefined,
          vendor: item.vendor ? String(item.vendor).slice(0, 128) : undefined,
          latency_ms: typeof item.latency_ms === "number" && Number.isFinite(item.latency_ms) ? item.latency_ms : undefined,
          open_ports: Array.isArray(item.open_ports) ? item.open_ports : [],
          snmp: item.snmp || undefined,
          sourceMethod: item.source ? String(item.source).slice(0, 64) : "local-agent",
          provenanceType: "import",
        });
        diffEngine.captureAndDiff(merged, [], [], merged.open_ports, (scan?.id as string) || null, 10);
        imported.push(merged);
      }

      if (scan && scan.id) {
        const normalizedScan: ScanTask = {
          id: String(scan.id).slice(0, 64),
          targets: Array.isArray(scan.targets) ? scan.targets.map(String).slice(0, 64) : [],
          resolved_host_count: Number(scan.resolved_host_count || imported.length),
          methods: Array.isArray(scan.methods) ? (scan.methods as ScanMethod[]) : ["icmp", "ports"],
          ports: String(scan.ports || "").slice(0, 512),
          credential_profile_id: null,
          snmp_community: maskSnmpCommunity(typeof scan.snmp_community === "string" ? scan.snmp_community : undefined),
          status: (typeof scan.status === "string" ? scan.status : "completed") as ScanTask["status"],
          progress: Number(scan.progress ?? 100),
          stage: String(scan.stage || "Imported from Local Agent").slice(0, 256),
          devices_found: imported.length,
          hosts_scanned: Number(scan.hosts_scanned || imported.length),
          logs: Array.isArray(scan.logs) ? (scan.logs as any[]).slice(0, 200) : [],
          created_at: typeof scan.created_at === "string" ? scan.created_at : new Date().toISOString(),
          completed_at: typeof scan.completed_at === "string" ? scan.completed_at : new Date().toISOString(),
        };
        discoveryRepo.upsertScan(normalizedScan);
      }

      res.json({ importedCount: imported.length, devices: imported });
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid device import payload" });
    }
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
      return res.json({ mode: "snmp_octets", points: snmpPoints, series: snmpPoints });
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

    res.json({ mode: "scan_activity", points, series: points });
  });

  router.get("/history/snapshots", (_req, res) => {
    const snapshots = auditRepo.listRecentSnapshots(120);
    res.json({ snapshots });
  });

  return router;
}
