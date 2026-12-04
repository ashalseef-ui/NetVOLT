import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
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
