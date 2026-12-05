import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import express from "express";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AiAdvisorService } from "../../server/features/ai-advisor/ai.service.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { createAssetsRouter } from "../../server/features/assets/assets.routes.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
import { extractBearerToken } from "../../server/features/auth/auth.routes.js";
import { AuthService, hashPassword } from "../../server/features/auth/auth.service.js";
import { initVaultCipher, setMasterPassphrase } from "../../server/features/auth/vault.crypto.js";
import { CredentialsRepo } from "../../server/features/credentials/credentials.repo.js";
import { parseSshAuditOutput } from "../../server/features/discovery/collectors/ssh/ssh.collector.js";
import { DiscoveryRepo } from "../../server/features/discovery/discovery.repo.js";
import { generateHeuristicHardwareAndSoftware } from "../../server/features/discovery/heuristic.profiler.js";
import { ScanCoordinator } from "../../server/features/discovery/scan.coordinator.js";
import { ExportService } from "../../server/features/ops/export.service.js";
import { createOpsRouter } from "../../server/features/ops/ops.routes.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../shared/agentScript.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

test("Stage 6: SNMP octet counter deltas, AI local NL queries, and proactive insights", async () => {
  const { dir, dbPath } = makeTempDbPath("stage6");
  const prevGeminiKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = "";
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const settingsRepo = new SettingsRepo(db);

    const sw = assetsRepo.mergeDiscoveredAsset("10.50.0.2", {
      hostname: "core-sw-02",
      role: "switch",
      state: "down",
      vendor: "Cisco",
      sourceMethod: "snmp",
    });
    const unk = assetsRepo.mergeDiscoveredAsset("10.50.0.99", {
      hostname: "10.50.0.99",
      role: "unknown",
      vendor: "Unknown",
      state: "up",
      sourceMethod: "ports",
      open_ports: [{ port: 23, protocol: "tcp", name: "telnet" }],
    });
    assert.ok(sw.id && unk.id);

    // First interface sample, backdated by 15 seconds to simulate polling interval
    networkRepo.upsertInterfaces(sw.id, [
      {
        name: "Gi1/0/1",
        if_index: 1,
        mac: "",
        ip_address: "",
        description: "",
        admin_status: "up",
        duplex: "full",
        is_uplink: false,
        speed_mbps: 1000,
        oper_status: "up",
        vlan_id: 1,
        in_octets: 1_000_000,
        out_octets: 500_000,
      },
    ]);
    const fifteenSecAgo = new Date(Date.now() - 15_000).toISOString();
    db.prepare("UPDATE interfaces SET last_seen = ? WHERE asset_id = ?").run(fifteenSecAgo, sw.id);

    // Second interface sample (+2.5MB in, +1.2MB out)
    networkRepo.upsertInterfaces(sw.id, [
      {
        name: "Gi1/0/1",
        if_index: 1,
        mac: "",
        ip_address: "",
        description: "",
        admin_status: "up",
        duplex: "full",
        is_uplink: false,
        speed_mbps: 1000,
        oper_status: "up",
        vlan_id: 1,
        in_octets: 3_500_000,
        out_octets: 1_700_000,
      },
    ]);

    const series = networkRepo.listSnmpTrafficSeries(24);
    assert.ok(series.length >= 1, "Expected SNMP traffic delta series entry");
    assert.equal(series[0].source, "snmp_octets");

    const ai = new AiAdvisorService(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      settingsRepo,
      makeTestConfig(dir, dbPath)
    );

    const insights = ai.getNetworkInsights();
    assert.ok(insights.length >= 2, "Expected proactive unknown-device and offline-switch insights");

    const unknownAnswer = await ai.answerQuery("Show me all unknown devices");
    assert.equal(unknownAnswer.engine, "local");
    assert.ok(unknownAnswer.highlight_asset_ids.includes(unk.id));

    const offlineSwitchAnswer = await ai.answerQuery("Show all offline switches");
    assert.ok(offlineSwitchAnswer.highlight_asset_ids.includes(sw.id));

    db.close();
  } finally {
    if (prevGeminiKey !== undefined) {
      process.env.GEMINI_API_KEY = prevGeminiKey;
    } else {
      delete process.env.GEMINI_API_KEY;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 9: Master Cleanup (telemetry & factory), inventory deduplication, N/A normalization, and zero-footprint collectors", async () => {
  const { dir, dbPath } = makeTempDbPath("stage9-cleanup");
  let httpServer: http.Server | null = null;
  try {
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

    const testConfig = makeTestConfig(dir, dbPath);

    // 1. N/A normalization & zero CPU hallucination on empty SSH section
    const unkAsset = assetsRepo.mergeDiscoveredAsset("10.77.0.5", {
      hostname: "10.77.0.5",
      vendor: "Unknown Vendor",
      mac: "Unknown",
      sourceMethod: "TCP",
    });
    assert.equal(unkAsset.vendor, "N/A");
    assert.equal(unkAsset.mac, "N/A");

    const emptyCpuSsh = parseSshAuditOutput("===HOSTNAME===\nedge-01\n===CPU===\n4\n");
    assert.equal(emptyCpuSsh.hardware.some((h) => h.component_type === "cpu"), false);

    // 2. Python local agent removes artificial sleep throttle
    assert.equal(PYTHON_LOCAL_AGENT_SCRIPT.includes("time.sleep(0.015)"), false);

    // 3. Duplicate non-randomized MAC merge + duplicate subnet cleanup
    const oldDhcp = assetsRepo.mergeDiscoveredAsset("10.77.1.10", {
      hostname: "sensor-node-01",
      mac: "00:25:90:AA:BB:01",
      vendor: "Super Micro Computer",
      state: "down",
      open_ports: [{ port: 22, protocol: "tcp", name: "SSH" }],
      sourceMethod: "ICMP",
    });
    const newDhcp = assetsRepo.mergeDiscoveredAsset("10.77.1.25", {
      hostname: "sensor-node-01",
      mac: "00:25:90:AA:BB:01",
      vendor: "Super Micro Computer",
      state: "up",
      open_ports: [{ port: 443, protocol: "tcp", name: "HTTPS" }],
      sourceMethod: "TCP",
    });
    assert.ok(oldDhcp.id && newDhcp.id);
    discoveryRepo.createSubnet({ name: "LAN A", cidr: "10.77.1.0/24", description: "" });
    discoveryRepo.createSubnet({ name: "LAN A Copy", cidr: "10.77.1.0/24", description: "" });

    const authService = new AuthService(authRepo, settingsRepo, testConfig);
    authService.ensureDefaultAdmin();
    const adminLogin = authService.login("admin", "admin", "127.0.0.1");
    authRepo.createUser({
      id: "usr-viewer-9",
      username: "viewer9",
      password_hash: hashPassword("viewerpass9"),
      role: "viewer",
      created_at: new Date().toISOString(),
    });
    const viewerLogin = authService.login("viewer9", "viewerpass9", "127.0.0.1");

    const coordinator = new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );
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
    app.use("/api", createOpsRouter(settingsRepo, db, exportService, testConfig, coordinator, assetsRepo));
    app.use(
      "/api",
      createAssetsRouter(assetsRepo, networkRepo, auditRepo, discoveryRepo, credentialsRepo, coordinator)
    );

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Remote heuristic telemetry must never invent CPU/RAM/disk/software
    const remoteTelemetry = generateHeuristicHardwareAndSoftware(
      "10.77.1.25",
      [{ port: 22, protocol: "tcp", name: "ssh" }],
      "Linux",
      "Dell",
      "PowerEdge"
    );
    assert.equal(remoteTelemetry.hardware.length, 0);
    assert.equal(remoteTelemetry.software.length, 0);

    const localTelemetry = generateHeuristicHardwareAndSoftware("127.0.0.1", []);
    assert.ok(localTelemetry.hardware.some((h) => h.component_type === "cpu"));
    assert.equal(localTelemetry.hardware.some((h) => h.serial_number === "HOST-DISK-01"), false);

    // Deduplicate route
    const dedupRes = await fetch(`${baseUrl}/api/ops/deduplicate`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminLogin.token}` },
    });
    assert.equal(dedupRes.status, 200);
    const dedupJson = (await dedupRes.json()) as any;
    assert.equal(dedupJson.mergedAssets, 1);
    assert.equal(dedupJson.removedDuplicateSubnets, 1);
    const mergedTarget = assetsRepo.getByIp("10.77.1.25")!;
    assert.equal(mergedTarget.open_ports.length, 2);

    // Seed vault credential + custom setting + scan to test telemetry vs factory cleanup
    credentialsRepo.saveCredentialProfile({
      name: "Lab SSH",
      kind: "ssh",
      secret: { username: "ops", password: "SecretLabPass!" },
    });
    settingsRepo.setSetting("scan_concurrency", "128");
    discoveryRepo.upsertScan({
      id: "scn-cleanup-test",
      targets: ["10.77.1.0/24"],
      resolved_host_count: 254,
      methods: ["icmp"],
      ports: "22",
      credential_profile_id: null,
      snmp_community: "public",
      status: "completed",
      progress: 100,
      stage: "Done",
      devices_found: 1,
      hosts_scanned: 254,
      logs: [],
      created_at: new Date().toISOString(),
    });

    // Analytics traffic endpoint returns both points and series arrays
    const trafficRes = await fetch(`${baseUrl}/api/analytics/traffic?hours=24`, {
      headers: { Authorization: `Bearer ${adminLogin.token}` },
    });
    assert.equal(trafficRes.status, 200);
    const trafficJson = (await trafficRes.json()) as any;
    assert.equal(trafficJson.mode, "scan_activity");
    assert.ok(Array.isArray(trafficJson.points) && trafficJson.points.length >= 1);
    assert.ok(Array.isArray(trafficJson.series) && trafficJson.series.length === trafficJson.points.length);

    // Viewer blocked + wrong confirm token rejected
    const viewerCleanup = await fetch(`${baseUrl}/api/ops/master-cleanup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${viewerLogin.token}` },
      body: JSON.stringify({ scope: "telemetry", confirm: "CLEANUP" }),
    });
    assert.equal(viewerCleanup.status, 403);

    const badConfirm = await fetch(`${baseUrl}/api/ops/master-cleanup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminLogin.token}` },
      body: JSON.stringify({ scope: "telemetry", confirm: "NOPE" }),
    });
    assert.equal(badConfirm.status, 400);

    // Telemetry cleanup wipes assets/scans/subnets, preserves vault credentials & custom settings
    const telCleanup = await fetch(`${baseUrl}/api/ops/master-cleanup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminLogin.token}` },
      body: JSON.stringify({ scope: "telemetry", confirm: "CLEANUP" }),
    });
    assert.equal(telCleanup.status, 200);
    const telJson = (await telCleanup.json()) as any;
    assert.equal(telJson.success, true);
    assert.equal(telJson.deleted.assets, 2);
    assert.equal(telJson.deleted.credentials, 0);
    assert.equal(assetsRepo.listAll().length, 0);
    assert.equal(credentialsRepo.listCredentialSummaries().length, 1);

    // Factory cleanup wipes credentials + resets custom scan_concurrency while keeping active admin session
    const facCleanup = await fetch(`${baseUrl}/api/ops/master-cleanup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminLogin.token}` },
      body: JSON.stringify({ scope: "factory", confirm: "CLEANUP" }),
    });
    assert.equal(facCleanup.status, 200);
    const facJson = (await facCleanup.json()) as any;
    assert.equal(facJson.deleted.credentials, 1);
    assert.equal(credentialsRepo.listCredentialSummaries().length, 0);
    assert.equal(settingsRepo.getAppSettings({ aiModel: "gemini-4-hydrogen", bindHost: "127.0.0.1" }).scan_concurrency, 256);
    assert.ok(authService.verifySession(adminLogin.token));

    db.close();
  } finally {
    setMasterPassphrase("");
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
