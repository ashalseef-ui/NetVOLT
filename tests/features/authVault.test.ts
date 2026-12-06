import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import express from "express";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
import { createAuthRouter } from "../../server/features/auth/auth.routes.js";
import { AuthService } from "../../server/features/auth/auth.service.js";
import { escapeCsvCell, escapeHtml } from "../../server/features/auth/input.sanitizer.js";
import {
  buildCredentialPreview,
  decryptCredentialPayload,
  encryptCredentialPayload,
  initVaultCipher,
  setMasterPassphrase,
} from "../../server/features/auth/vault.crypto.js";
import { CredentialsRepo } from "../../server/features/credentials/credentials.repo.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

test("Security: AES-256-GCM vault encryption, masked preview, and CSV/HTML escaping", () => {
  setMasterPassphrase("Sup3rS3cur3VaultPassphrase!");
  const encrypted = encryptCredentialPayload({
    username: "netadmin",
    password: "SecretPassword#99",
    community: "priv-comm-01",
  });
  assert.equal(encrypted.protection_mode, "master_key");
  assert.ok(!encrypted.encrypted_payload.includes("SecretPassword#99"));

  const preview = buildCredentialPreview("ssh", {
    username: "netadmin",
    password: "SecretPassword#99",
  });
  assert.ok(!preview.includes("SecretPassword#99"));

  const decrypted = decryptCredentialPayload(encrypted.encrypted_payload);
  assert.equal(decrypted.password, "SecretPassword#99");

  // Reset global passphrase state
  setMasterPassphrase("");

  // CSV formula neutralization & HTML XSS neutralization
  assert.equal(escapeCsvCell("=CMD|'/C calc'!A0"), `"'=CMD|'/C calc'!A0"`);
  assert.equal(escapeHtml(`<script>alert("xss")</script>`), "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
});

test("Vault device_cipher AES-256-GCM, default admin/admin login, password change, and unthrottled concurrency defaults", async () => {
  const { dir, dbPath } = makeTempDbPath("auth-vault");
  try {
    setMasterPassphrase("");
    initVaultCipher(dir);

    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);

    // 1. Credentials saved without manual master passphrase still use 256-bit sealed AES-256-GCM cipher
    const savedCred = credentialsRepo.saveCredentialProfile({
      name: "Core Switch SSH",
      kind: "ssh",
      secret: { username: "netops", password: "TopSecretDevicePassword!" },
    });
    assert.equal(savedCred.protection_mode, "device_cipher");
    const rawRow = db
      .prepare("SELECT encrypted_payload FROM credential_profiles WHERE id = ?")
      .get<{ encrypted_payload: string }>(savedCred.id)!;
    assert.ok(!rawRow.encrypted_payload.includes("TopSecretDevicePassword!"));
    const parsedPayload = JSON.parse(rawRow.encrypted_payload);
    assert.equal(parsedPayload.cipher, "aes-256-gcm");
    assert.equal(parsedPayload.mode, "device_cipher");
    assert.equal(credentialsRepo.getDecryptedCredential(savedCred.id)?.secret.password, "TopSecretDevicePassword!");

    // 2. Unthrottled concurrency defaults
    const settings = settingsRepo.getAppSettings({ aiModel: "gemini-4-hydrogen", bindHost: "127.0.0.1" });
    assert.equal(settings.scan_concurrency, 256);
    assert.equal(settings.max_cidr_hosts, 65536);

    // 3. Default admin/admin login + password rotation
    const authService = new AuthService(authRepo, settingsRepo, makeTestConfig(dir, dbPath));

    authService.ensureDefaultAdmin();
    assert.equal(authService.isAuthRequired(), true);
    assert.equal(authService.getStatus(null).authenticated, false);
    assert.equal(authService.getStatus(null).using_default_password, true);

    const loginRes = authService.login("admin", "admin");
    assert.ok(loginRes.token);
    assert.equal(authService.getStatus(loginRes.token).authenticated, true);

    authService.changePassword(loginRes.user.id, "admin", "NewStrongAdminPass!99");
    assert.equal(authService.getStatus(loginRes.token).using_default_password, false);
    assert.throws(() => authService.login("admin", "admin"), /Invalid username or password/);
    assert.ok(authService.login("admin", "NewStrongAdminPass!99").token);

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AuthService.isRemoteBindActive enforces authentication on non-loopback binds including hosted 0.0.0.0", async () => {
  const { dir, dbPath } = makeTempDbPath("remote-bind-auth");
  try {
    setMasterPassphrase("");
    initVaultCipher(dir);
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);

    const authRepo = new AuthRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const credentialsRepo = new CredentialsRepo(db);

    // Hosted mode (isStandaloneLocal: false) bound to 0.0.0.0 MUST report remote bind active
    const hostedCfg = {
      ...makeTestConfig(dir, dbPath),
      isHostedPreview: true,
      isStandaloneLocal: false,
      bindHost: "0.0.0.0",
      initialAdminPassword: "HostedStrongPass!2026",
    };
    const hostedAuth = new AuthService(authRepo, settingsRepo, hostedCfg);
    hostedAuth.ensureDefaultAdmin();
    hostedAuth.assertSafeRemoteStartup();
    assert.equal(hostedAuth.isRemoteBindActive(), true);
    assert.equal(hostedAuth.isAuthRequired(), true);

    // Even if require_auth DB setting is toggled false, remote bind still mandates auth
    settingsRepo.setSetting("require_auth", "false");
    assert.equal(hostedAuth.isAuthRequired(), true);
    settingsRepo.setSetting("require_auth", "true");

    // HTTP POST /api/auth/require-auth { enabled: false } must be rejected on hosted 0.0.0.0
    const app = express();
    app.use(express.json());
    app.use("/api/auth", createAuthRouter(hostedAuth, settingsRepo, credentialsRepo));
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;

    try {
      const login = hostedAuth.login("admin", "HostedStrongPass!2026");
      const res = await fetch(`http://127.0.0.1:${port}/api/auth/require-auth`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${login.token}`,
        },
        body: JSON.stringify({ enabled: false }),
      });
      assert.equal(res.status, 400);
      const body = (await res.json()) as { error?: string };
      assert.match(body.error || "", /non-loopback/i);
      assert.equal(hostedAuth.isAuthRequired(), true);
    } finally {
      server.close();
    }

    // Loopback hosts must return false regardless of isStandaloneLocal
    for (const loopback of ["127.0.0.1", "localhost", " LOCALHOST ", "::1", "[::1]", "127.0.1.1", "::ffff:127.0.0.1"]) {
      const svc = new AuthService(authRepo, settingsRepo, {
        ...makeTestConfig(dir, dbPath),
        isStandaloneLocal: false,
        bindHost: loopback,
      });
      assert.equal(svc.isRemoteBindActive(), false, `Expected loopback host ${loopback} to return false`);
    }

    // Non-loopback hosts must return true
    for (const nonLoopback of ["0.0.0.0", "::", "192.168.1.50", ""]) {
      const svc = new AuthService(authRepo, settingsRepo, {
        ...makeTestConfig(dir, dbPath),
        isStandaloneLocal: true,
        bindHost: nonLoopback,
      });
      assert.equal(svc.isRemoteBindActive(), true, `Expected non-loopback host ${nonLoopback} to return true`);
    }

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Refuse remote startup while default admin/admin credentials are active unless rotated or supplied via env", async () => {
  const { dir, dbPath } = makeTempDbPath("remote-default-refusal");
  try {
    setMasterPassphrase("");
    initVaultCipher(dir);
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const authRepo = new AuthRepo(db);
    const settingsRepo = new SettingsRepo(db);

    // 1. Fresh DB on remote bind without NETVOLT_INITIAL_ADMIN_PASSWORD must refuse and not seed admin/admin
    const remoteNoEnv = new AuthService(authRepo, settingsRepo, {
      ...makeTestConfig(dir, dbPath),
      isStandaloneLocal: false,
      bindHost: "0.0.0.0",
    });
    assert.throws(() => remoteNoEnv.ensureDefaultAdmin(), /Refusing remote startup/);
    assert.equal(authRepo.countUsers(), 0);

    // 2. Weak NETVOLT_INITIAL_ADMIN_PASSWORD must be rejected
    const remoteWeakEnv = new AuthService(authRepo, settingsRepo, {
      ...makeTestConfig(dir, dbPath),
      bindHost: "0.0.0.0",
      initialAdminPassword: "short",
    });
    assert.throws(() => remoteWeakEnv.ensureDefaultAdmin(), /at least 12 characters/);

    // 3. Local loopback DB initialized with default admin/admin MUST refuse later remote startup until rotated
    const localAuth = new AuthService(authRepo, settingsRepo, {
      ...makeTestConfig(dir, dbPath),
      isStandaloneLocal: true,
      bindHost: "127.0.0.1",
    });
    localAuth.ensureDefaultAdmin();
    localAuth.assertSafeRemoteStartup();
    assert.equal(authRepo.countUsers(), 1);

    assert.throws(() => remoteNoEnv.assertSafeRemoteStartup(), /Refusing remote startup/);

    // Even if using_default_admin_password flag was cleared without changing hash, still refuse
    settingsRepo.setSetting("using_default_admin_password", "false");
    assert.throws(() => remoteNoEnv.assertSafeRemoteStartup(), /Refusing remote startup/);
    settingsRepo.setSetting("using_default_admin_password", "true");

    // 4. Supplying NETVOLT_INITIAL_ADMIN_PASSWORD rotates unrotated default admin and permits remote startup
    const remoteWithEnv = new AuthService(authRepo, settingsRepo, {
      ...makeTestConfig(dir, dbPath),
      isStandaloneLocal: false,
      bindHost: "0.0.0.0",
      initialAdminPassword: "StrongRemoteAdmin!2026",
    });
    remoteWithEnv.ensureDefaultAdmin();
    remoteWithEnv.assertSafeRemoteStartup();
    assert.equal(settingsRepo.getSetting("using_default_admin_password"), "false");
    assert.throws(() => remoteWithEnv.login("admin", "admin"), /Invalid username or password/);
    assert.ok(remoteWithEnv.login("admin", "StrongRemoteAdmin!2026").token);

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});


