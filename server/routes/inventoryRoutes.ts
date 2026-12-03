import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { DiffEngine } from "../engines/diffEngine.js";
import { ScanCoordinator } from "../services/scanCoordinator.js";
import { isValidIPv4 } from "../ipRange.js";
import { requireAdmin } from "../security/middleware.js";
import { maskSnmpCommunity, normalizeMacAddress } from "../security/inputSanitizer.js";
import { Asset, DeviceRole, LifecycleState, ScanMethod, ScanTask } from "../types/domain.js";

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

export function createInventoryRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo,
  opsRepo: OpsRepo,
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
    });
  });

  router.post("/devices/:idOrIp/audit", requireAdmin, async (req, res) => {
    if (!scanCoordinator) {
      return res.status(503).json({ error: "Scan coordinator unavailable" });
    }
    const asset = assetsRepo.getById(req.params.idOrIp) || assetsRepo.getByIp(req.params.idOrIp);
    if (!asset) return res.status(404).json({ error: "Asset not found" });

    const { credential_profile_id, methods, snmp_community, ports } = req.body || {};
    const profiles = opsRepo.listCredentialSummaries();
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
      rack_id: body.rack_id !== undefined ? (body.rack_id ? String(body.rack_id) : null) : undefined,
      rack_u_start:
        body.rack_u_start !== undefined
          ? body.rack_u_start === null
            ? null
            : Number(body.rack_u_start)
          : undefined,
      rack_u_height:
        body.rack_u_height !== undefined
          ? body.rack_u_height === null
            ? null
            : Number(body.rack_u_height)
          : undefined,
      location_id:
        body.location_id !== undefined
          ? body.location_id
            ? String(body.location_id)
            : null
          : undefined,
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
      opsRepo.upsertScan(normalizedScan);
    }

    res.json({ importedCount: imported.length, devices: imported });
  });

  // Software & License Compliance
  router.get("/software", (_req, res) => {
    const items = auditRepo.listSoftware();
    const assets = assetsRepo.listAll();
    const assetMap = new Map(assets.map((a) => [a.id, a]));
    const pools = auditRepo.listLicensePools();

    const agg = new Map<
      string,
      {
        name: string;
        version: string;
        publisher: string;
        source_type: string;
        install_count: number;
        hosts: Array<{ id: string; ip: string; hostname: string }>;
      }
    >();

    for (const s of items) {
      const key = `${s.source_type}|${s.name}|${s.version}`;
      if (!agg.has(key)) {
        agg.set(key, {
          name: s.name,
          version: s.version,
          publisher: s.publisher,
          source_type: s.source_type,
          install_count: 0,
          hosts: [],
        });
      }
      const bucket = agg.get(key)!;
      bucket.install_count++;
      const a = assetMap.get(s.asset_id);
      if (a && !bucket.hosts.some((h) => h.id === a.id)) {
        bucket.hosts.push({ id: a.id, ip: a.ip, hostname: a.hostname });
      }
    }

    const licenseCompliance = pools.map((pool) => {
      const rx = pool.software_pattern.toLowerCase();
      const matchedAssets = new Set(
        items
          .filter((s) => s.name.toLowerCase().includes(rx))
          .map((s) => s.asset_id)
      );
      const installedSeats = matchedAssets.size;
      const status =
        installedSeats > pool.purchased_seats
          ? "Shortage"
          : installedSeats >= Math.max(1, Math.floor(pool.purchased_seats * 0.9))
          ? "Warning"
          : "Compliant";
      return {
        ...pool,
        installed_seats: installedSeats,
        status,
      };
    });

    res.json({
      catalog: Array.from(agg.values()).sort((a, b) => b.install_count - a.install_count),
      licenses: licenseCompliance,
      total_software_rows: items.length,
    });
  });

  router.post("/licenses", requireAdmin, (req, res) => {
    const { id, software_pattern, vendor, purchased_seats, license_key_masked, notes } =
      req.body || {};
    if (!software_pattern || !String(software_pattern).trim()) {
      return res.status(400).json({ error: "Software name/pattern is required" });
    }
    const saved = auditRepo.upsertLicensePool({
      id: id ? String(id) : undefined,
      software_pattern: String(software_pattern),
      vendor: String(vendor || ""),
      purchased_seats: Number(purchased_seats ?? 1),
      license_key_masked: String(license_key_masked || ""),
      notes: String(notes || ""),
    });
    res.status(201).json(saved);
  });

  router.delete("/licenses/:id", requireAdmin, (req, res) => {
    if (!auditRepo.deleteLicensePool(req.params.id)) {
      return res.status(404).json({ error: "License pool not found" });
    }
    res.json({ success: true });
  });

  router.get("/changes", (req, res) => {
    const assetId = typeof req.query.assetId === "string" ? req.query.assetId : undefined;
    res.json(auditRepo.listChangeEvents(assetId, 250));
  });

  return router;
}
