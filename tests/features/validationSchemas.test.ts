import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import express from "express";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { initVaultCipher } from "../../server/features/auth/vault.crypto.js";
import { CredentialsRepo } from "../../server/features/credentials/credentials.repo.js";
import { createCredentialsRouter } from "../../server/features/credentials/credentials.routes.js";
import { DiscoveryRepo } from "../../server/features/discovery/discovery.repo.js";
import { createDiscoveryRouter } from "../../server/features/discovery/discovery.routes.js";
import { ScanCoordinator } from "../../server/features/discovery/scan.coordinator.js";
import { createAssetsRouter } from "../../server/features/assets/assets.routes.js";
import { ExportService } from "../../server/features/ops/export.service.js";
import { createOpsRouter } from "../../server/features/ops/ops.routes.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { createTopologyRouter } from "../../server/features/topology/topology.routes.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
import { makeTestConfig } from "../helpers/testEnv.js";

test("API schema validation, bounded settings, and explicit IPv6 rejection across routes", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "netvolt-validation-"));
  const dbPath = path.join(dir, "netvolt.db");
  const config = makeTestConfig(dir, dbPath);
  initVaultCipher(dir);
  const db = await openSqliteDatabase(dbPath, true);
  let server: http.Server | null = null;

  try {
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);

    const coordinator = new ScanCoordinator({
      db,
      config,
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      authRepo,
    });
    const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);

    const app = express();
    app.use(express.json({ limit: "2mb" }));
    app.use("/api", (req: any, _res, next) => {
      req.user = { id: "u1", username: "admin", role: "admin" };
      next();
    });
    app.use("/api", createOpsRouter(settingsRepo, db, exportService, config, coordinator, assetsRepo));
    app.use("/api", createCredentialsRouter(credentialsRepo));
    app.use("/api", createDiscoveryRouter(discoveryRepo, coordinator, config));
    app.use("/api", createTopologyRouter(assetsRepo, networkRepo, settingsRepo, config));
    app.use("/api", createAssetsRouter(assetsRepo, networkRepo, auditRepo, discoveryRepo, credentialsRepo, coordinator));

    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    // 1. Bounded settings validation
    const badSettings = await fetch(`${base}/api/settings`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_concurrency: -5 }),
    });
    assert.equal(badSettings.status, 400);

    const unknownSetting = await fetch(`${base}/api/settings`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rogue_flag: 1 }),
    });
    assert.equal(unknownSetting.status, 400);

    // Out-of-bounds raw DB setting still gets bounded on read
    settingsRepo.setSetting("stale_after_scans", "-10");
    const settingsGet = await fetch(`${base}/api/settings`);
    const settingsJson = (await settingsGet.json()) as any;
    assert.equal(settingsJson.settings.stale_after_scans, 3);

    // 2. Credential schema validation & unknown id rejection
    const badCred = await fetch(`${base}/api/credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: "crd-custom-id",
        name: "Test Cred",
        kind: "snmp_v1v2",
        secret: { community: "public" },
      }),
    });
    assert.equal(badCred.status, 400);

    const badSshPem = await fetch(`${base}/api/credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Bad SSH",
        kind: "ssh",
        secret: { username: "root", privateKey: "not-a-pem-key" },
      }),
    });
    assert.equal(badSshPem.status, 400);

    const goodWinrm = await fetch(`${base}/api/credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "WinRM Profile",
        kind: "winrm",
        secret: {
          username: "Administrator",
          password: "secret-password",
          domain: "",
          useHttps: true,
          allowSelfSigned: true,
        },
      }),
    });
    assert.equal(goodWinrm.status, 201);

    // 3. Discovery schedules & subnets validation + IPv6 rejection
    const badSchedule = await fetch(`${base}/api/schedules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Bad Schedule",
        targets: ["192.168.1.0/24"],
        interval_minutes: 0,
      }),
    });
    assert.equal(badSchedule.status, 400);

    const ipv6Subnet = await fetch(`${base}/api/subnets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "IPv6", cidr: "fe80::/64", vlan_id: 5000 }),
    });
    assert.equal(ipv6Subnet.status, 400);

    const ipv6Scan = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targets: ["2001:db8::1"], methods: ["icmp"] }),
    });
    assert.equal(ipv6Scan.status, 400);

    // 4. Topology positions & links reject out-of-bounds or missing assets
    const badPos = await fetch(`${base}/api/topology/positions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ positions: [{ id: "non-existent-id", x: 100, y: 200 }] }),
    });
    assert.equal(badPos.status, 400);

    const badL3 = await fetch(`${base}/api/tracer/l3-path`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ destination_ip: "2001:db8::1" }),
    });
    assert.equal(badL3.status, 400);

    // 5. Device import rejects IPv6
    const badImport = await fetch(`${base}/api/devices/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ devices: [{ ip: "::1" }] }),
    });
    assert.equal(badImport.status, 400);

    db.close();
  } finally {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
