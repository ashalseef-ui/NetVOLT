import express from "express";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../../shared/agentScript.js";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { runMigrations } from "../../core/db/migrations/index.js";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { ScanCoordinator } from "../discovery/scan.coordinator.js";
import { buildLocalAppZip } from "./bundle.service.js";
import { ExportService } from "./export.service.js";
import { executeMasterCleanup } from "./masterCleanup.service.js";
import { SettingsRepo } from "./settings.repo.js";

export function createOpsRouter(
  settingsRepo: SettingsRepo,
  db: SqliteDriver,
  exportService: ExportService,
  config: RuntimeConfig,
  scanCoordinator?: ScanCoordinator,
  assetsRepo?: AssetsRepo
) {
  const router = express.Router();

  router.get("/settings", requireAdmin, (_req, res) => {
    res.json({
      settings: settingsRepo.getAppSettings({
        aiModel: config.aiModel,
        bindHost: config.bindHost,
      }),
      runtime: {
        engine: db.engine,
        nodeVersion: config.nodeVersion,
        dataDir: config.dataDir,
        dbPath: config.dbPath,
        isStandaloneLocal: config.isStandaloneLocal,
      },
    });
  });

  router.put("/settings", requireAdmin, (req, res) => {
    const body = req.body || {};
    const keys = [
      "stale_after_scans",
      "purge_after_days",
      "snapshot_retention",
      "max_cidr_hosts",
      "scan_concurrency",
      "ai_model",
    ];
    for (const k of keys) {
      if (body[k] !== undefined && body[k] !== null) {
        settingsRepo.setSetting(k, String(body[k]));
      }
    }
    res.json(
      settingsRepo.getAppSettings({
        aiModel: config.aiModel,
        bindHost: config.bindHost,
      })
    );
  });

  router.get("/backup/export", requireAdmin, (_req, res) => {
    try {
      const buf = db.exportSnapshot();
      res.setHeader("Content-Disposition", "attachment; filename=netvolt-backup.db");
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Content-Length", String(buf.length));
      res.send(buf);
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Failed to export database backup" });
    }
  });

  router.post("/backup/import", requireAdmin, async (req, res) => {
    try {
      const base64 = req.body?.dataBase64;
      if (!base64 || typeof base64 !== "string") {
        return res.status(400).json({ error: "Missing base64 SQLite database payload" });
      }
      const buffer = Buffer.from(base64, "base64");
      if (buffer.subarray(0, 15).toString("ascii") !== "SQLite format 3") {
        return res.status(400).json({ error: "Invalid file header: expected a SQLite 3 database." });
      }
      await db.replaceDatabase(buffer);
      runMigrations(db);
      res.json({ success: true, size_bytes: buffer.length });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Database restore failed" });
    }
  });

  router.get("/export/json", (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.json");
    res.setHeader("Content-Type", "application/json");
    res.send(exportService.buildInventoryJson());
  });

  router.get("/export/csv", (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.csv");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.send(exportService.buildInventoryCsv());
  });

  router.get("/export/graphml", (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-topology.graphml");
    res.setHeader("Content-Type", "application/xml; charset=utf-8");
    res.send(exportService.buildGraphMl());
  });

  router.get("/export/report", (req, res) => {
    const type = req.query.type === "changes" ? "changes" : "inventory";
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(exportService.buildPrintableHtmlReport(type));
  });

  router.get("/agent/script.py", (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt_agent.py");
    res.setHeader("Content-Type", "text/x-python; charset=utf-8");
    res.send(PYTHON_LOCAL_AGENT_SCRIPT);
  });

  router.get("/download-app", requireAdmin, (_req, res) => {
    try {
      const zipBuffer = buildLocalAppZip();
      res.setHeader("Content-Disposition", "attachment; filename=netvolt-local.zip");
      res.setHeader("Content-Type", "application/zip");
      res.setHeader("Content-Length", String(zipBuffer.length));
      res.send(zipBuffer);
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Failed to build local ZIP bundle" });
    }
  });

  router.post("/ops/master-cleanup", requireAdmin, (req, res) => {
    try {
      const scopeRaw = String(req.body?.scope || "telemetry");
      const confirm = String(req.body?.confirm || "");
      if (scopeRaw !== "telemetry" && scopeRaw !== "factory") {
        return res.status(400).json({ error: "Invalid cleanup scope; expected 'telemetry' or 'factory'." });
      }
      if (confirm !== "CLEANUP") {
        return res.status(400).json({ error: "Confirmation token 'CLEANUP' is required." });
      }

      const activeScansCancelled = scanCoordinator ? scanCoordinator.cancelAllActiveScans() : 0;
      const result = executeMasterCleanup(db, scopeRaw, activeScansCancelled);
      res.json(result);
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Master Cleanup failed" });
    }
  });

  router.post("/ops/deduplicate", requireAdmin, (_req, res) => {
    try {
      const repo = assetsRepo || new AssetsRepo(db);
      const summary = repo.deduplicateInventory();
      res.json({ success: true, ...summary });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Deduplication failed" });
    }
  });

  return router;
}
