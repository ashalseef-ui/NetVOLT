import express from "express";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { SqliteDriver } from "../db/sqliteDriver.js";
import { ExportService } from "../services/exportService.js";
import { AiAdvisorService } from "../services/aiAdvisorService.js";
import { buildLocalAppZip } from "../services/bundleService.js";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../shared/agentScript.js";
import { RuntimeConfig } from "../config/runtime.js";
import { CredentialKind, ScanMethod } from "../types/domain.js";
import { runMigrations } from "../db/migrations/index.js";
import { requireAdmin } from "../security/middleware.js";

export function createOpsRouter(
  opsRepo: OpsRepo,
  db: SqliteDriver,
  exportService: ExportService,
  aiAdvisor: AiAdvisorService,
  config: RuntimeConfig
) {
  const router = express.Router();

  // Credentials Vault (strictly masked summaries in GET; raw secrets NEVER leave server)
  router.get("/credentials", requireAdmin, (_req, res) => {
    res.json({ profiles: opsRepo.listCredentialSummaries() });
  });

  router.post("/credentials", requireAdmin, (req, res) => {
    const { id, name, kind, secret } = req.body || {};
    if (!name || !kind || !secret || typeof secret !== "object") {
      return res.status(400).json({ error: "Name, kind, and secret object are required" });
    }
    const allowedKinds: CredentialKind[] = ["snmp_v1v2", "snmp_v3", "ssh", "winrm"];
    if (!allowedKinds.includes(kind)) {
      return res.status(400).json({ error: "Invalid credential kind" });
    }
    const summary = opsRepo.saveCredentialProfile({
      id: id ? String(id) : undefined,
      name: String(name),
      kind,
      secret,
    });
    res.status(201).json(summary);
  });

  router.delete("/credentials/:id", requireAdmin, (req, res) => {
    if (!opsRepo.deleteCredentialProfile(req.params.id)) {
      return res.status(404).json({ error: "Credential profile not found" });
    }
    res.json({ success: true });
  });

  // Schedules
  router.get("/schedules", (_req, res) => {
    res.json(opsRepo.listSchedules());
  });

  router.post("/schedules", requireAdmin, (req, res) => {
    const { id, name, targets, methods, ports, credential_profile_id, interval_minutes, enabled } =
      req.body || {};
    if (!name || !Array.isArray(targets) || targets.length === 0) {
      return res.status(400).json({ error: "Schedule name and targets are required" });
    }
    const saved = opsRepo.upsertSchedule({
      id: id ? String(id) : undefined,
      name: String(name),
      targets: targets.map(String),
      methods: (Array.isArray(methods) ? methods : ["icmp", "ports", "snmp"]) as ScanMethod[],
      ports: ports ? String(ports) : "22,80,443,161,3389,5985,8080",
      credential_profile_id: credential_profile_id ? String(credential_profile_id) : null,
      interval_minutes: Number(interval_minutes || 60),
      enabled: enabled !== false,
    });
    res.status(201).json(saved);
  });

  router.delete("/schedules/:id", requireAdmin, (req, res) => {
    if (!opsRepo.deleteSchedule(req.params.id)) {
      return res.status(404).json({ error: "Schedule not found" });
    }
    res.json({ success: true });
  });

  // App Settings
  router.get("/settings", requireAdmin, (_req, res) => {
    res.json({
      settings: opsRepo.getAppSettings({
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
        opsRepo.setSetting(k, String(body[k]));
      }
    }
    res.json(
      opsRepo.getAppSettings({
        aiModel: config.aiModel,
        bindHost: config.bindHost,
      })
    );
  });

  // Database Backup Export & Import (base64 SQLite file payload)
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

  // Exports & Reports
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

  // Offline NL + Optional Gemini Advisor
  router.get("/ai/status", (_req, res) => {
    res.json(aiAdvisor.isConfigured());
  });

  router.get("/ai/insights", (_req, res) => {
    res.json({ insights: aiAdvisor.getNetworkInsights() });
  });

  router.post("/ai/query", async (req, res) => {
    try {
      const { question, selectedAssetId, activeTab } = req.body || {};
      if (!question || typeof question !== "string") {
        return res.status(400).json({ error: "Question string is required" });
      }
      const result = await aiAdvisor.answerQuery(question, {
        selectedAssetId: typeof selectedAssetId === "string" ? selectedAssetId : undefined,
        activeTab: typeof activeTab === "string" ? activeTab : undefined,
      });
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "AI query failed" });
    }
  });

  router.post("/ai/analyze", requireAdmin, async (_req, res) => {
    try {
      const analysis = await aiAdvisor.analyzeInfrastructure();
      res.json({ analysis });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "AI analysis failed" });
    }
  });

  // Agent & Self-Hosted ZIP Download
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

  return router;
}
