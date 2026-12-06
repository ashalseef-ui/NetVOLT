import express from "express";
import fs from "fs";
import path from "path";
import { ServerContext } from "./core/types/context.js";
import { RuntimeConfig } from "./core/config/runtime.js";
import { runMigrations } from "./core/db/migrations/index.js";
import { openSqliteDatabase } from "./core/db/sqliteDriver.js";
import { RequestValidationError } from "./core/validation/schemas.js";
import { AiAdvisorService } from "./features/ai-advisor/ai.service.js";
import { createAiRouter } from "./features/ai-advisor/ai.routes.js";
import { AssetsRepo } from "./features/assets/assets.repo.js";
import { createAssetsRouter } from "./features/assets/assets.routes.js";
import { AuditRepo } from "./features/assets/audit.repo.js";
import { AuthRepo } from "./features/auth/auth.repo.js";
import {
  createAuthRouter,
  extractSessionToken,
  verifyCookieCsrf,
} from "./features/auth/auth.routes.js";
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
import { SecurityAuditRepo } from "./features/ops/securityAudit.repo.js";
import { SettingsRepo } from "./features/ops/settings.repo.js";
import { NetworkRepo } from "./features/topology/network.repo.js";
import { createTopologyRouter } from "./features/topology/topology.routes.js";

export async function createNetVoltApp(config: RuntimeConfig) {
  initVaultCipher(config.dataDir);
  if (config.vaultMasterPassphrase) {
    setMasterPassphrase(config.vaultMasterPassphrase);
  }

  const db = await openSqliteDatabase(config.dbPath, config.supportsNodeSqlite);
  try {
    runMigrations(db);

    // Repositories
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);
    const securityAuditRepo = new SecurityAuditRepo(db);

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
      securityAuditRepo,
    };

    // Services & Coordinators
    const authService = new AuthService(authRepo, settingsRepo, config, securityAuditRepo);
    authService.ensureDefaultAdmin();
    authService.assertSafeRemoteStartup();

    const scanCoordinator = new ScanCoordinator(ctx);
    const scheduler = new SchedulerService(discoveryRepo, scanCoordinator);
    const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);
    const aiAdvisor = new AiAdvisorService(ctx);

    const isCompiledServer = import.meta.url.endsWith(".js");
    const isProduction =
      process.env.NODE_ENV === "production" ||
      (isCompiledServer && process.env.NODE_ENV !== "development");

    const app = express();
    app.disable("x-powered-by");
    app.use((req, res, next) => {
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
      res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
      res.setHeader(
        "Cross-Origin-Opener-Policy",
        config.isStandaloneLocal ? "same-origin" : "same-origin-allow-popups"
      );
      res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      if (req.secure || req.headers["x-forwarded-proto"] === "https") {
        res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
      }
      if (config.isStandaloneLocal) {
        res.setHeader("X-Frame-Options", "SAMEORIGIN");
      }
      const frameAncestors = config.isStandaloneLocal
        ? "'self'"
        : "'self' https://aistudio.google.com https://*.aistudio.google.com https://*.googleusercontent.com";
      const scriptSrc = isProduction ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'";
      res.setHeader(
        "Content-Security-Policy",
        [
          "default-src 'self'",
          scriptSrc,
          "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
          "img-src 'self' data: blob:",
          "font-src 'self' data: https://fonts.gstatic.com",
          "connect-src 'self' http://127.0.0.1:8765 http://localhost:8765",
          `frame-ancestors ${frameAncestors}`,
          "base-uri 'self'",
          "object-src 'none'",
        ].join("; ")
      );
      if (req.path.startsWith("/api/") && req.path !== "/api/scans/stream") {
        res.setHeader("Cache-Control", "no-store");
      }
      next();
    });
    app.use(express.json({ limit: "1mb" }));
    app.use("/api/backup/import", express.json({ limit: "25mb" }));

  // Public health check and auth routes
  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      uptime_seconds: Math.round(process.uptime()),
      db_engine: db.engine,
      timestamp: new Date().toISOString(),
    });
  });

  app.use("/api/auth", createAuthRouter(authService, settingsRepo, credentialsRepo, securityAuditRepo));

  // Auth + CSRF enforcement guard for all remaining /api/* endpoints
  app.use("/api", (req, res, next) => {
    if (req.path.startsWith("/auth") || req.path === "/health") return next();
    if (!verifyCookieCsrf(req)) {
      return res.status(403).json({ error: "CSRF validation failed" });
    }
    if (req.path === "/scans/stream" && req.query.ticket) {
      const user = authService.verifyAndBurnSseTicket(String(req.query.ticket));
      if (user) {
        (req as any).user = user;
        return next();
      }
    }
    const token = extractSessionToken(req);
    const user = token ? authService.verifySession(token) : null;
    if (user) {
      (req as any).user = user;
      return next();
    }
    if (!authService.isAuthRequired()) return next();
    return res.status(401).json({ error: "Authentication required" });
  });

  // Feature Routers
  app.use("/api", createDiscoveryRouter(discoveryRepo, scanCoordinator, config, securityAuditRepo));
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
    createOpsRouter(settingsRepo, db, exportService, config, scanCoordinator, assetsRepo, {
      scheduler,
      authRepo,
      securityAuditRepo,
    })
  );
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found" });
  });

    let viteServer: { close: () => Promise<void> } | null = null;
    if (!isProduction) {
      const { createServer: createViteServer } = await import("vite");
      const vite = await createViteServer({
        server: { middlewareMode: true, hmr: false },
        appType: "spa",
      });
      viteServer = vite;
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

    app.use((err: any, _req: express.Request, res: express.Response, next: express.NextFunction) => {
      if (res.headersSent) return next(err);
      if (err instanceof RequestValidationError) {
        return res.status(400).json({ error: err.message });
      }
      if (err?.type === "entity.parse.failed" || err instanceof SyntaxError) {
        return res.status(400).json({ error: "Invalid JSON request body" });
      }
      if (err?.type === "entity.too.large" || err?.status === 413) {
        return res.status(413).json({ error: "Request body exceeds maximum allowed size" });
      }
      console.error("[NetVOLT] Unhandled request error:", err);
      return res.status(500).json({ error: "Internal server error" });
    });

    return {
      app,
      db,
      scheduler,
      close: async () => {
        scheduler.stop();
        if (viteServer) {
          try {
            await viteServer.close();
          } catch {
            // ignore vite close errors
          }
        }
        try {
          db.close();
        } catch {
          // ignore close errors
        }
      },
    };
  } catch (err) {
    try {
      db.close();
    } catch {
      // ignore close errors
    }
    throw err;
  }
}
