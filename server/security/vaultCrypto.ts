import crypto from "crypto";
import os from "os";
import { CredentialKind, CredentialProfileSecret } from "../types/domain.js";

const FALLBACK_SALT = "netvolt-local-obfuscation-salt-v1";
const KEY_LEN = 32;

let activeMasterKey: Buffer | null = null;

function getFallbackObfuscationKey(): Buffer {
  const seed = `${os.hostname()}:${os.userInfo().username}:netvolt-obfuscate`;
  return crypto.scryptSync(seed, FALLBACK_SALT, KEY_LEN);
}

export function setMasterPassphrase(passphrase: string): void {
  const trimmed = passphrase.trim();
  if (!trimmed) {
    activeMasterKey = null;
    return;
  }
  activeMasterKey = crypto.scryptSync(trimmed, "netvolt-vault-master-v1", KEY_LEN);
}

export function isVaultMasterProtected(): boolean {
  return activeMasterKey !== null;
}

export function getVaultStatus(): {
  protection_mode: "master_key" | "obfuscated";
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
  return {
    protection_mode: "obfuscated",
    master_unlocked: false,
    message:
      "Vault is only obfuscated with a local machine key because no master passphrase is active. Set or unlock a master passphrase to enforce real encryption at rest.",
  };
}

export function encryptCredentialPayload(
  secret: CredentialProfileSecret
): {
  encrypted_payload: string;
  protection_mode: "master_key" | "obfuscated";
} {
  const protection_mode: "master_key" | "obfuscated" = activeMasterKey
    ? "master_key"
    : "obfuscated";
  const key = activeMasterKey || getFallbackObfuscationKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = JSON.stringify(secret);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    encrypted_payload: JSON.stringify({
      v: 1,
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
    mode: "master_key" | "obfuscated";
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
  } else {
    key = getFallbackObfuscationKey();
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
