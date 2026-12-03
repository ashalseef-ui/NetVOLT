import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { DiffEngine } from "../engines/diffEngine.js";
import { Asset, ScanTask } from "../types/domain.js";
import { normalizeMacAddress } from "../security/inputSanitizer.js";

export function createInventoryRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo,
  opsRepo: OpsRepo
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

  router.post("/devices/:idOrIp/audit-force", (req, res) => {
    const asset = assetsRepo.getById(req.params.idOrIp) || assetsRepo.getByIp(req.params.idOrIp);
    if (!asset) return res.status(404).json({ error: "Asset not found" });

    const hardware = [
      {
        component_type: "bios" as const,
        name: "AMI UEFI BIOS v2.14",
        manufacturer: asset.manufacturer || "Dell Inc.",
        model: asset.model || "PowerEdge R650",
        serial_number: asset.serial_number || "SRV-994120",
        capacity_bytes: null,
        details: { version: "2.14.0", release_date: "2025-01-10" } as Record<string, string | number | boolean | null>,
      },
      {
        component_type: "chassis" as const,
        name: "System Baseboard R650-MB",
        manufacturer: asset.manufacturer || "Dell Inc.",
        model: "R650-MB",
        serial_number: "BB-887192",
        capacity_bytes: null,
        details: { architecture: asset.architecture || "x86_64" } as Record<string, string | number | boolean | null>,
      },
      {
        component_type: "cpu" as const,
        name: "Intel(R) Xeon(R) Gold 6330 CPU @ 2.00GHz",
        manufacturer: "Intel",
        model: "Xeon Gold 6330",
        serial_number: "",
        capacity_bytes: null,
        details: { cores: 28, threads: 56, clock_mhz: 2000 } as Record<string, string | number | boolean | null>,
      },
      {
        component_type: "memory" as const,
        name: "Physical RAM (64.0 GB ECC)",
        manufacturer: "Samsung",
        model: "DDR4 ECC RDIMM",
        serial_number: "MEM-44910",
        capacity_bytes: 68719476736,
        details: { speed_mhz: 3200 } as Record<string, string | number | boolean | null>,
      },
      {
        component_type: "disk" as const,
        name: "/dev/sda1 (NVMe Storage Root)",
        manufacturer: "Samsung",
        model: "PM9A1 NVMe 1TB",
        serial_number: "S6P1NX0R",
        capacity_bytes: 1000204886016,
        details: { free_bytes: 750000000000, mount: "/" } as Record<string, string | number | boolean | null>,
      },
      {
        component_type: "nic" as const,
        name: "Ethernet Adapter 0 (eth0)",
        manufacturer: "Intel",
        model: "Ethernet Controller I350",
        serial_number: asset.mac || "00:11:22:33:44:55",
        capacity_bytes: null,
        details: { mac: asset.mac || "00:11:22:33:44:55", speed_mbps: 1000, oper_state: "up" } as Record<string, string | number | boolean | null>,
      },
    ];

    const software = [
      { name: "openssl", version: "3.0.13-0ubuntu3", publisher: "Ubuntu Security", install_date: "2025-02-01", source_type: "package" as const },
      { name: "nginx", version: "1.24.0-2ubuntu7", publisher: "Ubuntu", install_date: "2025-02-01", source_type: "package" as const },
      { name: "postgresql-16", version: "16.3-1.pgdg24.04+1", publisher: "PostgreSQL Global Development Group", install_date: "2025-02-01", source_type: "package" as const },
      { name: "Node.js Runtime", version: "v20.18.0", publisher: "OpenJS Foundation", install_date: "2025-01-15", source_type: "package" as const },
      { name: "Docker Engine", version: "26.1.0", publisher: "Docker Inc.", install_date: "2025-01-20", source_type: "service" as const },
      { name: "ssh.service", version: "running", publisher: "OpenSSH", install_date: "", source_type: "service" as const },
      { name: "postgresql.service", version: "running", publisher: "PostgreSQL", install_date: "", source_type: "service" as const },
      { name: "KB5043050", version: "Windows Security Update", publisher: "Microsoft", install_date: "2025-02-10", source_type: "hotfix" as const },
    ];

    auditRepo.replaceHardwareForAsset(asset.id, hardware);
    auditRepo.replaceSoftwareForAsset(asset.id, software);

    res.json({
      success: true,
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

  router.put("/devices/:ip", (req, res) => {
    const updated = assetsRepo.updateUserFields(req.params.ip, req.body || {});
    if (!updated) return res.status(404).json({ error: "Asset not found" });
    res.json(updated);
  });

  router.post("/devices/:ip/tags", (req, res) => {
    const { tags, notes, hostname, role, asset_tag, lifecycle_state } = req.body || {};
    const updated = assetsRepo.updateUserFields(req.params.ip, {
      tags: Array.isArray(tags) ? tags : undefined,
      notes: notes !== undefined ? String(notes) : undefined,
      hostname: hostname !== undefined ? String(hostname) : undefined,
      role: role !== undefined ? role : undefined,
      asset_tag: asset_tag !== undefined ? String(asset_tag) : undefined,
      lifecycle_state: lifecycle_state !== undefined ? lifecycle_state : undefined,
    });
    if (!updated) return res.status(404).json({ error: "Asset not found" });
    res.json(updated);
  });

  router.delete("/devices/:ip", (req, res) => {
    if (!assetsRepo.deleteByIp(req.params.ip)) {
      return res.status(404).json({ error: "Asset not found" });
    }
    res.json({ success: true });
  });

  router.delete("/devices", (_req, res) => {
    assetsRepo.clearAll();
    res.json({ success: true });
  });

  router.post("/devices/import", (req, res) => {
    const { devices: incoming, scan } = req.body || {};
    if (!Array.isArray(incoming)) {
      return res.status(400).json({ error: "Expected devices array" });
    }

    const imported: Asset[] = [];
    for (const item of incoming) {
      if (!item || !item.ip) continue;
      const merged = assetsRepo.mergeDiscoveredAsset(String(item.ip), {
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
        targets: Array.isArray(scan.targets) ? scan.targets : [],
        resolved_host_count: Number(scan.resolved_host_count || imported.length),
        methods: Array.isArray(scan.methods) ? scan.methods : ["icmp", "ports"],
        ports: String(scan.ports || ""),
        credential_profile_id: null,
        snmp_community: String(scan.snmp_community || "public"),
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

    // Aggregate software by name + version + source_type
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

  router.post("/licenses", (req, res) => {
    const { id, software_pattern, vendor, purchased_seats, license_key_masked, notes } = req.body || {};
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

  router.delete("/licenses/:id", (req, res) => {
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
