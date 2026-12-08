import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { createNetVoltApp } from "../../server/app.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        return reject(new Error("Failed to acquire ephemeral port"));
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

test("Production startup CI smoke test: compiled dist-server/server.js boots, refuses unconfigured remote defaults, and serves auth/UI", async () => {
  const root = process.cwd();
  const distServerEntry = path.join(root, "dist-server", "server.js");
  if (!fs.existsSync(distServerEntry)) {
    const tscRes = spawnSync("npx", ["tsc", "-p", "tsconfig.server.json"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(tscRes.status, 0, `tsc -p tsconfig.server.json failed: ${tscRes.stderr || tscRes.stdout}`);
  }
  assert.ok(fs.existsSync(distServerEntry), "Expected dist-server/server.js to exist");

  const { dir } = makeTempDbPath("prod-startup");
  const port = await getFreePort();
  try {
    // 1. Remote bind without NETVOLT_INITIAL_ADMIN_PASSWORD must refuse startup
    const refused = spawnSync(process.execPath, [distServerEntry], {
      cwd: root,
      env: {
        ...process.env,
        PORT: String(port),
        NETVOLT_LOCAL: "",
        NETVOLT_BIND: "0.0.0.0",
        NETVOLT_DATA_DIR: dir,
        NETVOLT_INITIAL_ADMIN_PASSWORD: "",
        NODE_ENV: "production",
      },
      encoding: "utf8",
      timeout: 15000,
    });
    assert.notEqual(refused.status, 0, "Expected remote startup with default credentials to fail");
    assert.match(refused.stderr || refused.stdout, /Refusing remote startup/);

    // 2. Compiled production server with NETVOLT_INITIAL_ADMIN_PASSWORD starts cleanly and serves API + SPA
    const child = spawn(process.execPath, [distServerEntry], {
      cwd: root,
      env: {
        ...process.env,
        PORT: String(port),
        NETVOLT_LOCAL: "",
        NETVOLT_BIND: "127.0.0.1",
        NETVOLT_DATA_DIR: dir,
        NETVOLT_INITIAL_ADMIN_PASSWORD: "ProdSmokeAdminPass!2026",
        NODE_ENV: "production",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });

    try {
      let authStatus: { status: number; body: any } | null = null;
      for (let i = 0; i < 40; i++) {
        await new Promise((r) => setTimeout(r, 200));
        try {
          const res = await fetch(`http://127.0.0.1:${port}/api/auth/status`);
          if (res.ok) {
            authStatus = { status: res.status, body: await res.json() };
            break;
          }
        } catch {
          // wait for server readiness
        }
      }
      assert.ok(authStatus, `Production server failed to answer on /api/auth/status. stderr=${stderr}`);
      assert.equal(authStatus.status, 200);
      assert.equal(authStatus.body.requires_auth, true);
      assert.equal(authStatus.body.using_default_password, false);

      // Unauthenticated protected route must return 401
      const unauthAssets = await fetch(`http://127.0.0.1:${port}/api/assets`);
      assert.equal(unauthAssets.status, 401);

      if (fs.existsSync(path.join(root, "dist", "index.html"))) {
        const htmlRes = await fetch(`http://127.0.0.1:${port}/`);
        assert.equal(htmlRes.status, 200);
        const html = await htmlRes.text();
        assert.match(html, /<!doctype html>/i);
      }
    } finally {
      child.kill("SIGTERM");
    }

    // 3. Port-in-use (EADDRINUSE) must exit non-zero with a clear diagnostic message
    const occupiedServer = http.createServer();
    await new Promise<void>((resolve) => occupiedServer.listen(0, "127.0.0.1", resolve));
    const occupiedPort = (occupiedServer.address() as { port: number }).port;
    try {
      const collision = spawnSync(process.execPath, [distServerEntry], {
        cwd: root,
        env: {
          ...process.env,
          PORT: String(occupiedPort),
          NETVOLT_LOCAL: "",
          NETVOLT_BIND: "127.0.0.1",
          NETVOLT_DATA_DIR: dir,
          NETVOLT_INITIAL_ADMIN_PASSWORD: "ProdSmokeAdminPass!2026",
          NODE_ENV: "production",
        },
        encoding: "utf8",
        timeout: 15000,
      });
      assert.notEqual(collision.status, 0, "Expected server startup to fail when port is already in use");
      assert.match(collision.stderr || collision.stdout, /is already in use/i);
    } finally {
      await new Promise<void>((resolve) => occupiedServer.close(() => resolve()));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Hosted-auth integration test: 0.0.0.0 hosted mode enforces login, blocks disabling require-auth, and protects exports", async () => {
  const { dir, dbPath } = makeTempDbPath("hosted-auth-int");
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  const config = {
    ...makeTestConfig(dir, dbPath),
    isHostedPreview: true,
    isDevPreviewSandbox: false,
    isStandaloneLocal: false,
    bindHost: "0.0.0.0",
    initialAdminPassword: "HostedIntStrongPass!2026",
  };

  const { app, close } = await createNetVoltApp(config);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const statusRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const statusBody = (await statusRes.json()) as any;
    assert.equal(statusBody.requires_auth, true);
    assert.equal(statusBody.remote_bind_active, true);
    assert.equal(statusBody.authenticated, false);

    // Every protected route & export must return 401 before authentication
    for (const p of [
      "/api/assets",
      "/api/settings",
      "/api/export/json",
      "/api/export/csv",
      "/api/export/graphml",
      "/api/export/report",
      "/api/agent/script.py",
    ]) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 401, `Expected 401 for unauthenticated ${p}`);
    }

    // Login succeeds with strong initial password
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "HostedIntStrongPass!2026" }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = (await loginRes.json()) as { token: string };
    assert.ok(token);

    // Attempting to disable authentication in hosted 0.0.0.0 mode must return 400
    const disableRes = await fetch(`${baseUrl}/api/auth/require-auth`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(disableRes.status, 400);
    const disableBody = (await disableRes.json()) as { error?: string };
    assert.match(disableBody.error || "", /non-loopback/i);

    // Export succeeds with valid admin token
    const exportRes = await fetch(`${baseUrl}/api/export/json`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(exportRes.status, 200);

    // Logout revokes token
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${baseUrl}/api/assets`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(afterLogout.status, 401);
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
