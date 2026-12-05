import express from "express";
import fs from "fs";
import path from "path";
import { createServer as createViteServer } from "vite";
import { ServerContext } from "./core/types/context.js";
import { RuntimeConfig } from "./core/config/runtime.js";
import { runMigrations } from "./core/db/migrations/index.js";
import { openSqliteDatabase } from "./core/db/sqliteDriver.js";
import { AiAdvisorService } from "./features/ai-advisor/ai.service.js";
import { createAiRouter } from "./features/ai-advisor/ai.routes.js";
import { AssetsRepo } from "./features/assets/assets.repo.js";
import { createAssetsRouter } from "./features/assets/assets.routes.js";
import { AuditRepo } from "./features/assets/audit.repo.js";
import { AuthRepo } from "./features/auth/auth.repo.js";
import { createAuthRouter, extractBearerToken } from "./features/auth/auth.routes.js";
import { AuthService } from "./features/auth/auth.service.js";
import { initVaultCipher, setMasterPassphrase } from "./features/auth/vault.crypto.js";
import { CredentialsRepo } from "./features/credentials/credentials.repo.js";
import { createCredentialsRouter } from "./features/credentials/credentials.routes.js";
import { createDiscoveryRouter } from "./features/discovery/discovery.routes.js";
import { DiscoveryRepo } from "./features/discovery/discovery.repo.js";
import { ScanCoordinator } from "./features/discovery/scan.coordinator.js";
import { SchedulerService } from "./features/discovery/scheduler.service.js";
import { createEndpointIntelRouter } from "./features/endpoint-intel/endpointIntel.routes.js";
import { ExportService } from "./features/ops/export.service.js";
import { createOpsRouter } from "./features/ops/ops.routes.js";
import { SettingsRepo } from "./features/ops/settings.repo.js";
import { NetworkRepo } from "./features/topology/network.repo.js";
import { createTopologyRouter } from "./features/topology/topology.routes.js";

export async function createNetVoltApp(config: RuntimeConfig) {
  initVaultCipher(config.dataDir);
  if (config.vaultMasterPassphrase) {
    setMasterPassphrase(config.vaultMasterPassphrase);
  }

  const db = await openSqliteDatabase(config.dbPath, config.supportsNodeSqlite);
  runMigrations(db);

  // Repositories
  const assetsRepo = new AssetsRepo(db);
  const networkRepo = new NetworkRepo(db);
  const auditRepo = new AuditRepo(db);
  const discoveryRepo = new DiscoveryRepo(db);
  const credentialsRepo = new CredentialsRepo(db);
  const settingsRepo = new SettingsRepo(db);
  const authRepo = new AuthRepo(db);

  credentialsRepo.upgradeLegacyObfuscatedCredentials();

  // Unified Server Context Container
  const ctx: ServerContext = {
    db,
    config,
    assetsRepo,
    networkRepo,
    auditRepo,
    discoveryRepo,
    credentialsRepo,
    settingsRepo,
    authRepo,
  };

  // Services & Coordinators
  const authService = new AuthService(authRepo, settingsRepo, config);
  authService.ensureDefaultAdmin();

  const scanCoordinator = new ScanCoordinator(ctx);
  const scheduler = new SchedulerService(discoveryRepo, scanCoordinator);
  const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);
  const aiAdvisor = new AiAdvisorService(ctx);

  const app = express();
  app.disable("x-powered-by");
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
    if (config.isStandaloneLocal) {
      res.setHeader("X-Frame-Options", "SAMEORIGIN");
    }
    const frameAncestors = config.isStandaloneLocal
      ? "'self'"
      : "'self' https://aistudio.google.com https://*.aistudio.google.com https://*.googleusercontent.com";
    res.setHeader(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'self' http://127.0.0.1:8765 http://localhost:8765",
        `frame-ancestors ${frameAncestors}`,
        "base-uri 'self'",
      ].join("; ")
    );
    next();
  });
  app.use(express.json({ limit: "1mb" }));
  app.use("/api/backup/import", express.json({ limit: "25mb" }));

  // Public auth & health routes
  app.use("/api/auth", createAuthRouter(authService, settingsRepo, credentialsRepo));

  // Auth enforcement guard for all remaining /api/* endpoints when remote bind or require_auth is active
  app.use("/api", (req, res, next) => {
    if (req.path.startsWith("/auth")) return next();
    if (req.path === "/scans/stream" && req.query.ticket) {
      const user = authService.verifyAndBurnSseTicket(String(req.query.ticket));
      if (user) {
        (req as any).user = user;
        return next();
      }
    }
    if (!authService.isAuthRequired()) return next();
    const token = extractBearerToken(req);
    const user = token ? authService.verifySession(token) : null;
    if (!user) {
      return res.status(401).json({ error: "Authentication required" });
    }
    (req as any).user = user;
    next();
  });

  // Feature Routers
  app.use("/api", createDiscoveryRouter(discoveryRepo, scanCoordinator, config));
  app.use(
    "/api",
    createAssetsRouter(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      scanCoordinator
    )
  );
  app.use("/api", createTopologyRouter(assetsRepo, networkRepo, settingsRepo, config));
  app.use("/api", createEndpointIntelRouter(assetsRepo, networkRepo, auditRepo));
  app.use("/api", createCredentialsRouter(credentialsRepo));
  app.use("/api", createAiRouter(aiAdvisor));
  app.use(
    "/api",
    createOpsRouter(settingsRepo, db, exportService, config, scanCoordinator, assetsRepo)
  );
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get("*", (_req, res) => {
        res.sendFile(path.join(distDir, "index.html"));
      });
    }
  }

  return { app, db, scheduler };
}
