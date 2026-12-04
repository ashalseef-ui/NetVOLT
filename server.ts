import express from "express";
import { createServer as createViteServer } from "vite";
import fs from "fs";
import path from "path";
import dotenv from "dotenv";
import { loadRuntimeConfig } from "./server/config/runtime.js";
import { openSqliteDatabase } from "./server/db/sqliteDriver.js";
import { runMigrations } from "./server/db/migrations/index.js";
import { AssetsRepo } from "./server/db/repositories/assetsRepo.js";
import { NetworkRepo } from "./server/db/repositories/networkRepo.js";
import { AuditRepo } from "./server/db/repositories/auditRepo.js";
import { CmdbRepo } from "./server/db/repositories/cmdbRepo.js";
import { OpsRepo } from "./server/db/repositories/opsRepo.js";
import { AuthService } from "./server/security/authService.js";
import { initVaultCipher, setMasterPassphrase } from "./server/security/vaultCrypto.js";
import { ScanCoordinator } from "./server/services/scanCoordinator.js";
import { SchedulerService } from "./server/services/schedulerService.js";
import { ExportService } from "./server/services/exportService.js";
import { AiAdvisorService } from "./server/services/aiAdvisorService.js";
import { createAuthRouter, extractBearerToken } from "./server/routes/authRoutes.js";
import { createDiscoveryRouter } from "./server/routes/discoveryRoutes.js";
import { createInventoryRouter } from "./server/routes/inventoryRoutes.js";
import { createTopologyRouter } from "./server/routes/topologyRoutes.js";
import { createCmdbRouter } from "./server/routes/cmdbRoutes.js";
import { createEndpointIntelRouter } from "./server/routes/endpointIntelRoutes.js";
import { createOpsRouter } from "./server/routes/opsRoutes.js";

dotenv.config();

async function bootstrap() {
  const config = loadRuntimeConfig();

  if (config.nodeMajor < 18) {
    console.error(
      `[NetVOLT] Node.js ${config.nodeVersion} is unsupported. Please install Node.js 20 LTS or 22 LTS.`
    );
    process.exit(1);
  }

  initVaultCipher(config.dataDir);
  if (config.vaultMasterPassphrase) {
    setMasterPassphrase(config.vaultMasterPassphrase);
  }

  const db = await openSqliteDatabase(config.dbPath, config.supportsNodeSqlite);
  runMigrations(db);

  const assetsRepo = new AssetsRepo(db);
  const networkRepo = new NetworkRepo(db);
  const auditRepo = new AuditRepo(db);
  const cmdbRepo = new CmdbRepo(db);
  const opsRepo = new OpsRepo(db);

  opsRepo.upgradeLegacyObfuscatedCredentials();

  const authService = new AuthService(opsRepo, config);
  authService.ensureDefaultAdmin();
  const scanCoordinator = new ScanCoordinator(
    assetsRepo,
    networkRepo,
    auditRepo,
    opsRepo,
    config
  );
  const scheduler = new SchedulerService(opsRepo, scanCoordinator);
  const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);
  const aiAdvisor = new AiAdvisorService(
    assetsRepo,
    networkRepo,
    auditRepo,
    opsRepo,
    config
  );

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
  app.use("/api/auth", createAuthRouter(authService, opsRepo));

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

  app.use("/api", createDiscoveryRouter(opsRepo, scanCoordinator, config));
  app.use("/api", createInventoryRouter(assetsRepo, networkRepo, auditRepo, opsRepo, scanCoordinator));
  app.use("/api", createTopologyRouter(assetsRepo, networkRepo, opsRepo, config));
  app.use("/api/cmdb", createCmdbRouter(assetsRepo, networkRepo, cmdbRepo));
  app.use("/api", createEndpointIntelRouter(assetsRepo, networkRepo, auditRepo, cmdbRepo));
  app.use("/api", createOpsRouter(opsRepo, db, exportService, aiAdvisor, config));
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

  scheduler.start();

  app.listen(config.port, config.bindHost, () => {
    console.log(
      `NetVOLT listening on http://${config.bindHost}:${config.port} (SQLite: ${db.engine} @ ${config.dbPath})`
    );
  });
}

bootstrap().catch((err) => {
  console.error("[NetVOLT] Fatal startup error:", err);
  process.exit(1);
});
