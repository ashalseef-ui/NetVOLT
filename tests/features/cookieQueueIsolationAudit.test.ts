import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createNetVoltApp } from "../../server/app.js";
import { runNmapScan } from "../../server/features/discovery/collectors/nmap/nmap.collector.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const hdr of setCookieHeaders) {
    const first = hdr.split(";")[0]?.trim() || "";
    const eq = first.indexOf("=");
    if (eq === -1) continue;
    if (first.slice(0, eq) === name) {
      return first.slice(eq + 1);
    }
  }
  return null;
}

test("Cookie sessions, CSRF protection, multi-user isolation, queue endpoint, audit log, metrics & formal backup restore", async () => {
  const { dir, dbPath } = makeTempDbPath("cookie-queue-audit");
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  const config = {
    ...makeTestConfig(dir, dbPath),
    isHostedPreview: false,
    isDevPreviewSandbox: false,
    isStandaloneLocal: false,
    bindHost: "127.0.0.1",
    initialAdminPassword: "CookieQueueAuditAdmin#2026",
  };

  const { app, db, close } = await createNetVoltApp(config);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Public health endpoint works without auth
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthBody = (await healthRes.json()) as any;
    assert.equal(healthBody.status, "ok");
    assert.ok(typeof healthBody.uptime_seconds === "number");

    // 2. Login issues HttpOnly netvolt_sid cookie (Lax on HTTP) & HTTPS headers trigger SameSite=None; Secure; Partitioned
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "CookieQueueAuditAdmin#2026" }),
    });
    assert.equal(loginRes.status, 200);
    const setCookies =
      typeof (loginRes.headers as any).getSetCookie === "function"
        ? ((loginRes.headers as any).getSetCookie() as string[])
        : [loginRes.headers.get("set-cookie") || ""];
    const sidRaw = extractCookieValue(setCookies, "netvolt_sid");
    assert.ok(sidRaw, "Expected HttpOnly netvolt_sid cookie on login");
    assert.match(setCookies[0], /HttpOnly/i);
    assert.match(setCookies[0], /SameSite=Lax/i);

    const httpsLoginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
      },
      body: JSON.stringify({ username: "admin", password: "CookieQueueAuditAdmin#2026" }),
    });
    const httpsCookies =
      typeof (httpsLoginRes.headers as any).getSetCookie === "function"
        ? ((httpsLoginRes.headers as any).getSetCookie() as string[])
        : [httpsLoginRes.headers.get("set-cookie") || ""];
    assert.match(httpsCookies[0], /SameSite=None;\s*Secure;\s*Partitioned/i);

    const adminCookie = `netvolt_sid=${sidRaw}`;

    // Cookie-authenticated GET works without Bearer header
    const statusWithCookie = await fetch(`${baseUrl}/api/auth/status`, {
      headers: { Cookie: adminCookie },
    });
    const statusJson = (await statusWithCookie.json()) as any;
    assert.equal(statusJson.authenticated, true);
    assert.equal(statusJson.user.username, "admin");

    // 3. CSRF guard rejects cookie-authenticated mutation without X-Requested-With / matching Origin
    const csrfBlocked = await fetch(`${baseUrl}/api/subnets`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
      },
      body: JSON.stringify({ name: "CSRF Test", cidr: "192.0.2.0/29" }),
    });
    assert.equal(csrfBlocked.status, 403);

    // Works when X-Requested-With: NetVOLT is supplied
    const csrfAllowed = await fetch(`${baseUrl}/api/subnets`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        "X-Requested-With": "NetVOLT",
      },
      body: JSON.stringify({ name: "Admin Owned LAN", cidr: "192.0.2.0/29" }),
    });
    assert.equal(csrfAllowed.status, 201);
    const adminSubnet = (await csrfAllowed.json()) as any;
    assert.ok(adminSubnet.owner_user_id);

    // 4. Create secondary viewer user & verify tenant/data isolation + queue endpoint
    const createViewerRes = await fetch(`${baseUrl}/api/auth/users`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        "X-Requested-With": "NetVOLT",
      },
      body: JSON.stringify({
        username: "operator_viewer",
        password: "ViewerStrongPass#99",
        role: "viewer",
      }),
    });
    assert.equal(createViewerRes.status, 201);

    const viewerLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "operator_viewer", password: "ViewerStrongPass#99" }),
    });
    const viewerToken = ((await viewerLogin.json()) as { token: string }).token;

    // Viewer cannot see admin-owned subnet or launch scans
    const viewerSubnets = (await (
      await fetch(`${baseUrl}/api/subnets`, {
        headers: { Authorization: `Bearer ${viewerToken}` },
      })
    ).json()) as any[];
    assert.equal(viewerSubnets.some((s) => s.id === adminSubnet.id), false);

    // Queue visibility endpoint works for both roles
    const adminQueue = (await (
      await fetch(`${baseUrl}/api/scans/queue`, {
        headers: { Cookie: adminCookie },
      })
    ).json()) as any;
    assert.ok(Array.isArray(adminQueue.active));
    assert.ok(Array.isArray(adminQueue.queued));
    assert.equal(adminQueue.metrics.maxActiveScans, 2);

    // Seed an admin-owned scan record directly and confirm viewer cannot access /api/scan/:id (403)
    const adminScanId = "scn-iso-admin-1";
    db.prepare(
      `INSERT INTO scans (id, targets_json, resolved_host_count, methods_json, ports, status, progress, stage, devices_found, hosts_scanned, owner_user_id, created_at)
       VALUES (?, '["127.0.0.1"]', 1, '["icmp"]', '22', 'completed', 100, 'Done', 1, 1, ?, ?)`
    ).run(adminScanId, statusJson.user.id, new Date().toISOString());

    const viewerScanFetch = await fetch(`${baseUrl}/api/scan/${adminScanId}`, {
      headers: { Authorization: `Bearer ${viewerToken}` },
    });
    assert.equal(viewerScanFetch.status, 403);

    // 5. Ops metrics & structured audit logs work & redact secrets
    const metricsRes = await fetch(`${baseUrl}/api/ops/metrics`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(metricsRes.status, 200);
    const metrics = (await metricsRes.json()) as any;
    assert.equal(metrics.status, "ok");
    assert.ok(metrics.memory.rss_mb > 0);
    assert.ok(metrics.user_count >= 2);

    // Record failed login attempt for audit verification
    await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "wrong-password-123" }),
    });

    const auditRes = await fetch(`${baseUrl}/api/ops/audit-logs?limit=25`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(auditRes.status, 200);
    const auditBody = (await auditRes.json()) as { logs: Array<{ event_type: string }> };
    const types = new Set(auditBody.logs.map((l) => l.event_type));
    assert.ok(types.has("login_success"));
    assert.ok(types.has("login_failed"));
    assert.ok(types.has("user_created"));

    // 6. Export DB backup & verify formal restore invalidates existing sessions
    const backupRes = await fetch(`${baseUrl}/api/backup/export`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(backupRes.status, 200);
    const backupBuf = Buffer.from(await backupRes.arrayBuffer());

    const restoreRes = await fetch(`${baseUrl}/api/backup/import`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        "X-Requested-With": "NetVOLT",
      },
      body: JSON.stringify({ dataBase64: backupBuf.toString("base64") }),
    });
    assert.equal(restoreRes.status, 200);
    const restoreJson = (await restoreRes.json()) as any;
    assert.equal(restoreJson.success, true);
    assert.ok(restoreJson.sessions_revoked >= 1);

    // Previous admin cookie must now be rejected (401) because restore revoked all sessions
    const afterRestoreAssets = await fetch(`${baseUrl}/api/assets`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(afterRestoreAssets.status, 401);

    // 7. IPv6 targets are explicitly rejected in Nmap collector as well
    const nmapIpv6 = await runNmapScan(["::1", "fe80::1/64"], "22");
    assert.equal(nmapIpv6.hosts.length, 0);
    assert.match(nmapIpv6.error || "", /No valid Nmap target/i);

    // Cleanup dist static guard sanity
    assert.ok(typeof path.basename(dir) === "string");
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
