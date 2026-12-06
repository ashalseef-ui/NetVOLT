import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import express from "express";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { createAssetsRouter } from "../../server/features/assets/assets.routes.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
import { extractBearerToken } from "../../server/features/auth/auth.routes.js";
import { AuthService, hashPassword } from "../../server/features/auth/auth.service.js";
import { maskSnmpCommunity } from "../../server/features/auth/input.sanitizer.js";
import {
  initVaultCipher,
  isVaultMasterProtected,
  setMasterPassphrase,
  tryUnlockAndReencrypt,
} from "../../server/features/auth/vault.crypto.js";
import { CredentialsRepo } from "../../server/features/credentials/credentials.repo.js";
import { createCredentialsRouter } from "../../server/features/credentials/credentials.routes.js";
import { runNmapScan } from "../../server/features/discovery/collectors/nmap/nmap.collector.js";
import {
  buildWindowsInventoryScript,
  collectWindowsAudit,
} from "../../server/features/discovery/collectors/winrm/winrm.collector.js";
import { DiscoveryRepo } from "../../server/features/discovery/discovery.repo.js";
import { ScanCoordinator } from "../../server/features/discovery/scan.coordinator.js";
import { ExportService } from "../../server/features/ops/export.service.js";
import { createOpsRouter } from "../../server/features/ops/ops.routes.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../shared/agentScript.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

test("Hardening: SNMP community masking in DiscoveryRepo & ScanCoordinator, Nmap input rejection, and RBAC / mass-assignment enforcement", async () => {
  const { dir, dbPath } = makeTempDbPath("hardening");
  let httpServer: http.Server | null = null;
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);

    assert.equal(maskSnmpCommunity("public"), "public");
    assert.equal(maskSnmpCommunity("private-rw-secret"), "••••");

    // 1. DiscoveryRepo masks raw SNMP community strings in stored and hydrated scan records
    discoveryRepo.upsertScan({
      id: "scn-mask-1",
      targets: ["127.0.0.1"],
      resolved_host_count: 1,
      methods: ["icmp"],
      ports: "22",
      credential_profile_id: null,
      snmp_community: "super-secret-community",
      status: "completed",
      progress: 100,
      stage: "Done",
      devices_found: 0,
      hosts_scanned: 1,
      logs: [],
      created_at: new Date().toISOString(),
    });
    const hydrated = discoveryRepo.getScan("scn-mask-1");
    assert.ok(hydrated);
    assert.equal(hydrated.snmp_community, "••••");

    // 2. Collector hardening: runNmapScan rejects flag injection targets & invalid port expressions
    const injectedTargetRes = await runNmapScan(["-iL", "--script=vuln"], "22,80");
    assert.equal(injectedTargetRes.hosts.length, 0);
    assert.match(injectedTargetRes.error || "", /No valid Nmap target/i);

    const badPortRes = await runNmapScan(["127.0.0.1"], "22;whoami");
    assert.equal(badPortRes.hosts.length, 0);
    assert.match(badPortRes.error || "", /Invalid Nmap port/i);

    // 3. Express assets router RBAC + allowlist + removed mock audit-force
    const testConfig = makeTestConfig(dir, dbPath);
    const authService = new AuthService(authRepo, settingsRepo, testConfig);
    authService.ensureDefaultAdmin();
    const adminLogin = authService.login("admin", "admin");

    authRepo.createUser({
      id: "usr-viewer-1",
      username: "viewer1",
      password_hash: hashPassword("viewerpass"),
      role: "viewer",
      created_at: new Date().toISOString(),
    });
    const viewerLogin = authService.login("viewer1", "viewerpass");

    const seededAsset = assetsRepo.mergeDiscoveredAsset("127.0.0.9", {
      hostname: "rbac-target",
      role: "server",
      sourceMethod: "TCP",
    });

    const coordinator = new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );
    const app = express();
    app.use(express.json());
    app.use("/api", (req: any, res, next) => {
      const hdr = req.headers.authorization || "";
      const token = hdr.startsWith("Bearer ") ? hdr.slice(7).trim() : null;
      const status = authService.getStatus(token);
      if (!status.authenticated) {
        return res.status(401).json({ error: "Authentication required" });
      }
      req.user = status.user;
      next();
    });
    app.use(
      "/api",
      createAssetsRouter(
        assetsRepo,
        networkRepo,
        auditRepo,
        discoveryRepo,
        credentialsRepo,
        coordinator
      )
    );

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Mock /audit-force must no longer exist
    const mockAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit-force`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminLogin.token}` },
    });
    assert.equal(mockAuditRes.status, 404);

    // Viewer cannot mutate inventory or trigger live audit
    const viewerPutRes = await fetch(`${baseUrl}/api/devices/${seededAsset.ip}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerLogin.token}`,
      },
      body: JSON.stringify({ role: "switch" }),
    });
    assert.equal(viewerPutRes.status, 403);

    const viewerAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerLogin.token}`,
      },
      body: JSON.stringify({}),
    });
    assert.equal(viewerAuditRes.status, 403);

    // Invalid enum value rejected with 400
    const badRoleRes = await fetch(`${baseUrl}/api/devices/${seededAsset.ip}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`,
      },
      body: JSON.stringify({ role: "not_a_real_role" }),
    });
    assert.equal(badRoleRes.status, 400);

    // Real single-host audit starts cleanly and masks non-public SNMP community string
    const realAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`,
      },
      body: JSON.stringify({ methods: ["ports"], ports: "65530", snmp_community: "private-audit-secret" }),
    });
    assert.equal(realAuditRes.status, 202);
    const auditPayload = (await realAuditRes.json()) as { scan: { id: string; snmp_community: string } };
    assert.equal(auditPayload.scan.snmp_community, "••••");

    // Wait briefly for ephemeral 1-port scan to finish cleanly before closing SQLite db
    for (let i = 0; i < 30; i++) {
      const check = discoveryRepo.getScan(auditPayload.scan.id);
      if (check && check.status !== "running") break;
      await new Promise((r) => setTimeout(r, 100));
    }

    db.close();
  } finally {
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Security Hardening Round 2: Agent auth/CORS, WinRM env-secrets & HTTPS, bearer header only, vault atomicity, ops RBAC, backup validation, and session revocation", async () => {
  const { dir, dbPath } = makeTempDbPath("sec-round2");
  let httpServer: http.Server | null = null;
  try {
    // 1. Local Python agent drops wildcard CORS and enforces token + Origin/Host validation
    assert.equal(PYTHON_LOCAL_AGENT_SCRIPT.includes("Access-Control-Allow-Origin: *"), false);
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("X-NetVOLT-Token"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("hmac.compare_digest"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("_is_valid_host"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("_validated_origin"));

    // 2. WinRM script passes credentials via env and refuses Basic over plain HTTP
    const psScript = buildWindowsInventoryScript("10.0.0.55");
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_USER"));
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_PASS"));
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_TARGET"));
    assert.ok(!psScript.includes("10.0.0.55"));

    const httpWinrmRes = await collectWindowsAudit("10.0.0.55", {
      username: "Administrator",
      password: "Password123!",
      useHttps: false,
    });
    assert.equal(httpWinrmRes.success, false);
    assert.match(httpWinrmRes.error || "", /Refusing Basic authentication over unencrypted HTTP/i);

    // 3. extractBearerToken rejects ?token= query params
    assert.equal(
      extractBearerToken({ headers: {}, query: { token: "leaked-token" } } as any),
      null
    );
    assert.equal(
      extractBearerToken({ headers: { authorization: "Bearer valid-tok" }, query: {} } as any),
      "valid-tok"
    );

    // 4. Corrupted .vault.key fails loudly
    const badVaultDir = path.join(dir, "bad-vault");
    fs.mkdirSync(badVaultDir, { recursive: true });
    fs.writeFileSync(path.join(badVaultDir, ".vault.key"), "not-valid-hex", "utf8");
    assert.throws(() => initVaultCipher(badVaultDir), /Invalid hex format in vault key file/i);

    // 5. Vault atomic unlock rollback + DB integrity & schema checks
    initVaultCipher(dir);
    setMasterPassphrase("");
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);

    const cred = credentialsRepo.saveCredentialProfile({
      name: "Vault Atomic Test",
      kind: "ssh",
      secret: { username: "ops", password: "InitialSecretValue!" },
    });
    // Lock with master key
    tryUnlockAndReencrypt("MasterPassOne!", () => credentialsRepo.reencryptAllCredentials());
    assert.equal(isVaultMasterProtected(), true);

    // Attempt change with WRONG previous passphrase must throw and preserve MasterPassOne! + DB payload
    assert.throws(
      () =>
        tryUnlockAndReencrypt("MasterPassTwo!", () =>
          credentialsRepo.reencryptAllCredentials("WrongPreviousPass!")
        ),
      /Unsupported state or unable to authenticate data/i
    );
    assert.equal(
      credentialsRepo.getDecryptedCredential(cred.id)?.secret.password,
      "InitialSecretValue!"
    );
    // Restore device_cipher cleanly for subsequent tests
    tryUnlockAndReencrypt("", () => credentialsRepo.reencryptAllCredentials("MasterPassOne!"));
    assert.equal(isVaultMasterProtected(), false);

    // 6. Auth: per-account lockout across different IPs + changePassword invalidates other sessions
    const testConfig = makeTestConfig(dir, dbPath);
    const authService = new AuthService(authRepo, settingsRepo, testConfig);
    authService.ensureDefaultAdmin();
    authRepo.createUser({
      id: "usr-viewer-2",
      username: "viewer2",
      password_hash: hashPassword("viewerpass2"),
      role: "viewer",
      created_at: new Date().toISOString(),
    });

    for (let i = 0; i < 5; i++) {
      assert.throws(
        () => authService.login("viewer2", "wrong-pass", `192.0.2.${i + 10}`),
        /Invalid username or password/
      );
    }
    assert.throws(
      () => authService.login("viewer2", "viewerpass2", "192.0.2.99"),
      /Too many failed login attempts/
    );
    authService.clearRateLimit("192.0.2.99", "viewer2");

    const s1 = authService.login("admin", "admin", "127.0.0.1");
    const s2 = authService.login("admin", "admin", "127.0.0.2");
    authService.changePassword(s1.user.id, "admin", "RotatedStrongPass#1", s1.token);
    assert.ok(authService.verifySession(s1.token));
    assert.equal(authService.verifySession(s2.token), null);

    // 7. ScanCoordinator startup cleans up leftover running scans
    discoveryRepo.upsertScan({
      id: "scn-stale-boot",
      targets: ["127.0.0.1"],
      resolved_host_count: 1,
      methods: ["icmp"],
      ports: "22",
      credential_profile_id: null,
      snmp_community: "public",
      status: "running",
      progress: 40,
      stage: "Running",
      devices_found: 0,
      hosts_scanned: 0,
      logs: [],
      created_at: new Date().toISOString(),
    });
    new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );
    const cleanedScan = discoveryRepo.getScan("scn-stale-boot");
    assert.equal(cleanedScan?.status, "failed");

    // 8. Backup replaceDatabase rejects forged SQLite DB lacking NetVOLT tables while keeping active DB open
    const bogusPath = path.join(dir, "bogus.db");
    const bogusDb = await openSqliteDatabase(bogusPath, true);
    bogusDb.exec("CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT); INSERT INTO users VALUES ('1', 'viewer');");
    const bogusBuf = bogusDb.exportSnapshot();
    bogusDb.close();
    await assert.rejects(() => db.replaceDatabase(bogusBuf), /Invalid NetVOLT backup/i);
    assert.ok(authRepo.countUsers() >= 2);

    // 9. OpsRouter & CredentialsRouter enforce admin role on credentials, settings, backup/export, and download-app
    const viewerSession = authService.login("viewer2", "viewerpass2", "127.0.0.1");
    const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);
    const app = express();
    app.use(express.json());
    app.use("/api", (req: any, res, next) => {
      const token = extractBearerToken(req);
      const user = token ? authService.verifySession(token) : null;
      if (!user) return res.status(401).json({ error: "Authentication required" });
      req.user = user;
      next();
    });
    app.use("/api", createCredentialsRouter(credentialsRepo));
    app.use("/api", createOpsRouter(settingsRepo, db, exportService, testConfig));

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("SCAN_RETENTION_SECONDS"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("MAX_RETAINED_SCANS"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("mask_community"));

    for (const protectedPath of [
      "/api/credentials",
      "/api/settings",
      "/api/backup/export",
      "/api/download-app",
      "/api/export/json",
      "/api/export/csv",
      "/api/export/graphml",
      "/api/export/report",
      "/api/agent/script.py",
    ]) {
      const res = await fetch(`${baseUrl}${protectedPath}`, {
        headers: { Authorization: `Bearer ${viewerSession.token}` },
      });
      assert.equal(res.status, 403, `Expected 403 for viewer on ${protectedPath}`);
    }

    const adminCredRes = await fetch(`${baseUrl}/api/credentials`, {
      headers: { Authorization: `Bearer ${s1.token}` },
    });
    assert.equal(adminCredRes.status, 200);

    db.close();
  } finally {
    setMasterPassphrase("");
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
