import fs from "fs";
import os from "os";
import path from "path";
import type { RuntimeConfig } from "../../server/core/config/runtime.js";

export function makeTempDbPath(name: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `netvolt-test-${name}-`));
  return { dir, dbPath: path.join(dir, "netvolt.db") };
}

export function makeTestConfig(dir: string, dbPath: string): RuntimeConfig {
  return {
    isHostedPreview: false,
    isDevPreviewSandbox: false,
    isStandaloneLocal: true,
    nodeVersion: process.versions.node,
    nodeMajor: 22,
    nodeMinor: 5,
    supportsNodeSqlite: true,
    bindHost: "127.0.0.1",
    port: 0,
    dataDir: dir,
    dbPath,
    logsDir: path.join(dir, "logs"),
    vaultMasterPassphrase: "",
    initialAdminPassword: "",
    aiModel: "gemini-4-hydrogen",
  };
}
