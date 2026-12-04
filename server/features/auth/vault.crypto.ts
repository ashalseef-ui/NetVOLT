import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { CredentialKind, CredentialProfileSecret } from "../../core/types/domain.js";

const LEGACY_FALLBACK_SALT = "netvolt-local-obfuscation-salt-v1";
const KEY_LEN = 32;

export type VaultProtectionMode = "master_key" | "device_cipher" | "obfuscated";

let activeMasterKey: Buffer | null = null;
let deviceCipherKey: Buffer | null = null;

function getLegacyObfuscationKey(): Buffer {
  const seed = `${os.hostname()}:${os.userInfo().username}:netvolt-obfuscate`;
  return crypto.scryptSync(seed, LEGACY_FALLBACK_SALT, KEY_LEN);
}

/**
 * Initializes a 256-bit cryptographically random vault key stored outside SQLite
 * with 0600 permissions so stored credentials are genuinely AES-256-GCM ciphered
 * at rest even before a user sets an explicit memory-only master passphrase.
 */
export function initVaultCipher(dataDir: string): void {
  const keyPath = path.join(path.resolve(dataDir), ".vault.key");
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, "utf8").trim();
    if (!/^[0-9a-fA-F]+$/.test(raw)) {
      throw new Error(`Invalid hex format in vault key file at ${keyPath}. Refusing to overwrite existing key.`);
    }
    const buf = Buffer.from(raw, "hex");
    if (buf.length !== KEY_LEN) {
      throw new Error(`Invalid key length (${buf.length} bytes) in vault key file at ${keyPath}. Expected ${KEY_LEN} bytes.`);
    }
    deviceCipherKey = buf;
    return;
  }
  const generated = crypto.randomBytes(KEY_LEN);
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  fs.writeFileSync(keyPath, generated.toString("hex"), { mode: 0o600, encoding: "utf8" });
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // Windows NTFS ignores POSIX chmod
  }
  deviceCipherKey = generated;
}

export function setMasterPassphrase(passphrase: string): void {
  const trimmed = passphrase.trim();
  if (!trimmed) {
    activeMasterKey = null;
    return;
  }
  activeMasterKey = crypto.scryptSync(trimmed, "netvolt-vault-master-v1", KEY_LEN);
}

export function verifyMasterPassphrase(passphrase: string): boolean {
  if (!activeMasterKey) return true;
  const trimmed = passphrase.trim();
  if (!trimmed) return false;
  const derived = crypto.scryptSync(trimmed, "netvolt-vault-master-v1", KEY_LEN);
  return crypto.timingSafeEqual(derived, activeMasterKey);
}

export function tryUnlockAndReencrypt(
  passphrase: string,
  reencryptFn: () => number
): number {
  const trimmed = passphrase.trim();
  const candidateKey = trimmed ? crypto.scryptSync(trimmed, "netvolt-vault-master-v1", KEY_LEN) : null;
  if (!candidateKey && !deviceCipherKey) {
    throw new Error("Vault cipher is not initialized. Cannot store credentials without an active key.");
  }
  const prevKey = activeMasterKey;
  activeMasterKey = candidateKey;
  try {
    const count = reencryptFn();
    return count;
  } catch (err) {
    activeMasterKey = prevKey;
    throw err;
  }
}

export function isVaultMasterProtected(): boolean {
  return activeMasterKey !== null;
}

export function getVaultStatus(): {
  protection_mode: VaultProtectionMode;
  master_unlocked: boolean;
  message: string;
} {
  if (activeMasterKey) {
    return {
      protection_mode: "master_key",
      master_unlocked: true,
      message: "Credentials are encrypted with AES-256-GCM using your active master passphrase.",
    };
  }
  if (deviceCipherKey) {
    return {
      protection_mode: "device_cipher",
      master_unlocked: true,
      message:
        "Credentials are encrypted at rest with AES-256-GCM using a 256-bit sealed machine key stored outside the SQLite database. Optionally set a Master Passphrase for RAM-only key protection.",
    };
  }
  return {
    protection_mode: "obfuscated",
    master_unlocked: false,
    message: "Vault cipher is not initialized yet.",
  };
}

export function encryptCredentialPayload(
  secret: CredentialProfileSecret
): {
  encrypted_payload: string;
  protection_mode: VaultProtectionMode;
} {
  const protection_mode: VaultProtectionMode = activeMasterKey ? "master_key" : "device_cipher";
  if (!activeMasterKey && !deviceCipherKey) {
    throw new Error("Vault cipher is not initialized. Initialize vault key or unlock with a master passphrase before saving credentials.");
  }
  const key = activeMasterKey || deviceCipherKey!;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = JSON.stringify(secret);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    encrypted_payload: JSON.stringify({
      v: 2,
      cipher: "aes-256-gcm",
      mode: protection_mode,
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      data: ciphertext.toString("base64"),
    }),
    protection_mode,
  };
}

export function decryptCredentialPayload(
  encryptedPayload: string,
  overridePassphrase?: string
): CredentialProfileSecret {
  const parsed = JSON.parse(encryptedPayload) as {
    v: number;
    mode: VaultProtectionMode;
    iv: string;
    tag: string;
    data: string;
  };

  let key: Buffer;
  if (parsed.mode === "master_key") {
    if (overridePassphrase) {
      key = crypto.scryptSync(overridePassphrase.trim(), "netvolt-vault-master-v1", KEY_LEN);
    } else if (activeMasterKey) {
      key = activeMasterKey;
    } else {
      throw new Error("Vault is locked. Unlock with your master passphrase to decrypt credentials.");
    }
  } else if (parsed.mode === "device_cipher") {
    if (!deviceCipherKey) {
      throw new Error("Vault device key is unavailable. Re-save or unlock credential profile.");
    }
    key = deviceCipherKey;
  } else {
    key = getLegacyObfuscationKey();
  }

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(parsed.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(parsed.tag, "base64"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(parsed.data, "base64")),
    decipher.final(),
  ]);
  return JSON.parse(plain.toString("utf8")) as CredentialProfileSecret;
}

export function buildCredentialPreview(
  kind: CredentialKind,
  secret: CredentialProfileSecret
): string {
  const mask = (val?: string) => {
    if (!val) return "(none)";
    if (val.length <= 2) return "**";
    return `${val.slice(0, 2)}${"*".repeat(Math.min(6, val.length - 2))}`;
  };

  switch (kind) {
    case "snmp_v1v2":
      return `Community: ${mask(secret.community || "public")}`;
    case "snmp_v3":
      return `User: ${secret.username || "unknown"} · Auth: ${secret.authProtocol || "none"} · Priv: ${secret.privProtocol || "none"}`;
    case "ssh":
      return `User: ${secret.username || "root"} · ${secret.privateKey ? "Private key + passphrase" : "Password auth"}`;
    case "winrm":
      return `User: ${secret.domain ? `${secret.domain}\\` : ""}${secret.username || "Administrator"} · ${secret.useHttps ? "HTTPS/NTLM" : "HTTP/NTLM"}`;
    default:
      return "Configured profile";
  }
}
