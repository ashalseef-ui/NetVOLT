import express from "express";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../../shared/agentScript.js";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { runMigrations } from "../../core/db/migrations/index.js";
import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import {
  RequestValidationError,
  validateBackupImportPayload,
  validateMasterCleanupPayload,
  validateSettingsUpdate,
} from "../../core/validation/schemas.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { AuthRepo } from "../auth/auth.repo.js";
import { clearSessionCookie } from "../auth/auth.routes.js";
import { ScanCoordinator } from "../discovery/scan.coordinator.js";
import { SchedulerService } from "../discovery/scheduler.service.js";
import { buildLocalAppZip } from "./bundle.service.js";
import { ExportService } from "./export.service.js";
import { executeMasterCleanup } from "./masterCleanup.service.js";
import { SecurityAuditRepo } from "./securityAudit.repo.js";
import { SettingsRepo } from "./settings.repo.js";

export interface OpsRouterOptions {
  scheduler?: SchedulerService;
  authRepo?: AuthRepo;
  securityAuditRepo?: SecurityAuditRepo;
}

export function createOpsRouter(
  settingsRepo: SettingsRepo,
  db: SqliteDriver,
  exportService: ExportService,
  config: RuntimeConfig,
  scanCoordinator?: ScanCoordinator,
  assetsRepo?: AssetsRepo,
  options: OpsRouterOptions = {}
) {
  const router = express.Router();
  const { scheduler, authRepo, securityAuditRepo } = options;

  const clientIpOf = (req: express.Request) =>
    req.ip || req.socket.remoteAddress || "127.0.0.1";

  router.get("/ops/metrics", requireAdmin, (_req, res) => {
    const mem = process.memoryUsage();
    const assetCountRow = db.prepare("SELECT COUNT(*) as cnt FROM assets").get<{ cnt: number }>();
    const userCountRow = db.prepare("SELECT COUNT(*) as cnt FROM users").get<{ cnt: number }>();
    res.json({
      status: "ok",
      uptime_seconds: Math.round(process.uptime()),
      db_engine: db.engine,
      memory: {
        rss_mb: Number((mem.rss / 1048576).toFixed(1)),
        heap_used_mb: Number((mem.heapUsed / 1048576).toFixed(1)),
      },
      scans: scanCoordinator ? scanCoordinator.getMetrics() : null,
      asset_count: assetCountRow ? Number(assetCountRow.cnt) : 0,
      user_count: userCountRow ? Number(userCountRow.cnt) : 0,
      timestamp: new Date().toISOString(),
    });
  });

  router.get("/ops/audit-logs", requireAdmin, (req, res) => {
    const limit = Number(req.query.limit || 100);
    const logs = securityAuditRepo ? securityAuditRepo.list(limit) : [];
    res.json({ logs });
  });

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
    try {
      const updates = validateSettingsUpdate(req.body);
      for (const [k, v] of Object.entries(updates)) {
        settingsRepo.setSetting(k, v);
      }
      securityAuditRepo?.record({
        event_type: "settings_updated",
        actor: (req as any).user || null,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: Object.keys(updates).join(",") || "none",
        details: updates,
      });
      res.json(
        settingsRepo.getAppSettings({
          aiModel: config.aiModel,
          bindHost: config.bindHost,
        })
      );
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid settings update" });
    }
  });

  router.get("/backup/export", requireAdmin, (req, res) => {
    try {
      const buf = db.exportSnapshot();
      securityAuditRepo?.record({
        event_type: "backup_exported",
        actor: (req as any).user || null,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: "netvolt-backup.db",
        details: { size_bytes: buf.length },
      });
      res.setHeader("Content-Disposition", "attachment; filename=netvolt-backup.db");
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Content-Length", String(buf.length));
      res.send(buf);
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Failed to export database backup" });
    }
  });

  router.post("/backup/import", requireAdmin, async (req, res) => {
    const actor = (req as any).user || null;
    scheduler?.stop();
    try {
      const buffer = validateBackupImportPayload(req.body);
      const stoppedScans = scanCoordinator
        ? scanCoordinator.cancelAllActiveScans("Stopped for database restore")
        : 0;
      await db.replaceDatabase(buffer);
      runMigrations(db);
      const integrityRow = db.prepare("PRAGMA integrity_check;").get<Record<string, unknown>>();
      const integrityOk = integrityRow && Object.values(integrityRow)[0] === "ok";
      if (!integrityOk) {
        throw new Error("Restored database failed post-migration integrity check");
      }
      const sessionsRevoked = authRepo ? authRepo.deleteAllSessions() : 0;
      clearSessionCookie(req, res);
      securityAuditRepo?.record({
        event_type: "backup_restored",
        actor,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: "sqlite_database",
        details: {
          size_bytes: buffer.length,
          stopped_scans: stoppedScans,
          sessions_revoked: sessionsRevoked,
        },
      });
      res.json({
        success: true,
        size_bytes: buffer.length,
        active_scans_stopped: stoppedScans,
        sessions_revoked: sessionsRevoked,
      });
    } catch (err: any) {
      securityAuditRepo?.record({
        event_type: "backup_restored",
        actor,
        client_ip: clientIpOf(req),
        outcome: "failure",
        target: "sqlite_database",
        details: { reason: err?.message || "Restore failed" },
      });
      res.status(400).json({ error: err?.message || "Database restore failed" });
    } finally {
      scheduler?.start();
    }
  });

  router.get("/export/json", requireAdmin, (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.json");
    res.setHeader("Content-Type", "application/json");
    res.send(exportService.buildInventoryJson());
  });

  router.get("/export/csv", requireAdmin, (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-inventory.csv");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.send(exportService.buildInventoryCsv());
  });

  router.get("/export/graphml", requireAdmin, (_req, res) => {
    res.setHeader("Content-Disposition", "attachment; filename=netvolt-topology.graphml");
    res.setHeader("Content-Type", "application/xml; charset=utf-8");
    res.send(exportService.buildGraphMl());
  });

  router.get("/export/report", requireAdmin, (req, res) => {
    const type = req.query.type === "changes" ? "changes" : "inventory";
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(exportService.buildPrintableHtmlReport(type));
  });

  router.get("/agent/script.py", requireAdmin, (_req, res) => {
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
      const { scope } = validateMasterCleanupPayload(req.body);
      const activeScansCancelled = scanCoordinator ? scanCoordinator.cancelAllActiveScans() : 0;
      const result = executeMasterCleanup(db, scope, activeScansCancelled);
      securityAuditRepo?.record({
        event_type: "master_cleanup",
        actor: (req as any).user || null,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: scope,
        details: { activeScansCancelled },
      });
      res.json(result);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Master Cleanup failed" });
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
