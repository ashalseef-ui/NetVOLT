import fs from "fs";
import os from "os";
import path from "path";

export interface RuntimeConfig {
  isHostedPreview: boolean;
  isDevPreviewSandbox?: boolean;
  isStandaloneLocal: boolean;
  nodeVersion: string;
  nodeMajor: number;
  nodeMinor: number;
  supportsNodeSqlite: boolean;
  bindHost: string;
  port: number;
  dataDir: string;
  dbPath: string;
  logsDir: string;
  vaultMasterPassphrase: string;
  initialAdminPassword?: string;
  aiModel: string;
}

function parseNodeVersion(): { raw: string; major: number; minor: number } {
  const raw = process.versions.node || "0.0.0";
  const [majorStr, minorStr] = raw.split(".");
  return {
    raw,
    major: Number(majorStr) || 0,
    minor: Number(minorStr) || 0,
  };
}

function resolveUserDataDir(isStandaloneLocal: boolean): string {
  if (process.env.NETVOLT_DATA_DIR && process.env.NETVOLT_DATA_DIR.trim()) {
    return path.resolve(process.env.NETVOLT_DATA_DIR.trim());
  }

  if (isStandaloneLocal) {
    // Store SQLite & logs outside the unzipped app directory so upgrades never overwrite user data
    if (os.platform() === "win32" && process.env.LOCALAPPDATA) {
      return path.join(process.env.LOCALAPPDATA, "NetVOLT", "data");
    }
    return path.join(os.homedir(), ".netvolt", "data");
  }

  // Hosted preview / container fallback
  return path.resolve(process.cwd(), "data");
}

export function loadRuntimeConfig(): RuntimeConfig {
  const { raw, major, minor } = parseNodeVersion();
  const supportsNodeSqlite = major > 22 || (major === 22 && minor >= 5);

  const isStandaloneLocal = process.env.NETVOLT_LOCAL === "1";
  const isHostedPreview = !isStandaloneLocal && Boolean(process.env.APP_URL || process.env.K_SERVICE || process.env.PORT);
  const explicitBind = Boolean(process.env.NETVOLT_BIND?.trim());
  const isDevPreviewSandbox =
    !isStandaloneLocal &&
    !explicitBind &&
    process.env.NODE_ENV !== "production" &&
    import.meta.url.endsWith(".ts") &&
    Boolean(
      process.env.K_SERVICE?.startsWith("ais-dev-") ||
        process.env.APP_URL?.includes("ais-dev-")
    );

  // Bind 127.0.0.1 by default in standalone local mode unless explicitly overridden;
  // hosted container environments bind 0.0.0.0 on port 3000.
  const bindHost =
    process.env.NETVOLT_BIND?.trim() ||
    (isStandaloneLocal ? "127.0.0.1" : "0.0.0.0");

  const port = Number(process.env.PORT || 3000) || 3000;
  const dataDir = resolveUserDataDir(isStandaloneLocal);
  const logsDir = path.join(dataDir, "logs");

  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(logsDir, { recursive: true });

  return {
    isHostedPreview,
    isDevPreviewSandbox,
    isStandaloneLocal,
    nodeVersion: raw,
    nodeMajor: major,
    nodeMinor: minor,
    supportsNodeSqlite,
    bindHost,
    port,
    dataDir,
    dbPath: path.join(dataDir, "netvolt.db"),
    logsDir,
    vaultMasterPassphrase: process.env.NETVOLT_VAULT_PASSPHRASE || "",
    initialAdminPassword: process.env.NETVOLT_INITIAL_ADMIN_PASSWORD || "",
    aiModel: process.env.NETVOLT_AI_MODEL || "gemini-4-hydrogen",
  };
}
