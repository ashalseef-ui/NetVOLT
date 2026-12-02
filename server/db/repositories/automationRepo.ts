import crypto from "crypto";
import { SqliteDriver } from "../sqliteDriver.js";
import { sanitizeNetworkText } from "../../security/inputSanitizer.js";

export interface ConfigBackup {
  id: string;
  asset_id: string;
  asset_ip: string;
  hostname: string;
  config_text: string;
  config_hash: string;
  created_at: string;
}

export interface AutomationJob {
  id: string;
  name: string;
  job_type: string;
  target_asset_ids: string[];
  commands: string[];
  status: "completed" | "failed" | "running";
  result: any;
  created_at: string;
}

export class AutomationRepo {
  constructor(private db: SqliteDriver) {}

  listBackups(assetId?: string): ConfigBackup[] {
    const sql = assetId
      ? "SELECT * FROM config_backups WHERE asset_id = ? ORDER BY created_at DESC"
      : "SELECT * FROM config_backups ORDER BY created_at DESC LIMIT 100";
    return assetId ? this.db.prepare(sql).all<ConfigBackup>(assetId) : this.db.prepare(sql).all<ConfigBackup>();
  }

  saveBackup(input: { asset_id: string; asset_ip: string; hostname: string; config_text: string }): ConfigBackup {
    const id = `bak-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();
    const config_text = sanitizeNetworkText(input.config_text, 1024 * 1024);
    const config_hash = crypto.createHash("sha256").update(config_text).digest("hex").slice(0, 16);

    this.db
      .prepare(
        `INSERT INTO config_backups (id, asset_id, asset_ip, hostname, config_text, config_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, input.asset_id, input.asset_ip, sanitizeNetworkText(input.hostname, 128), config_text, config_hash, created_at);

    return {
      id,
      asset_id: input.asset_id,
      asset_ip: input.asset_ip,
      hostname: input.hostname,
      config_text,
      config_hash,
      created_at,
    };
  }

  listJobs(): AutomationJob[] {
    const rows = this.db.prepare("SELECT * FROM automation_jobs ORDER BY created_at DESC LIMIT 50").all<any>();
    return rows.map((r) => ({
      ...r,
      target_asset_ids: safeJson(r.target_asset_ids, []),
      commands: safeJson(r.commands_json, []),
      result: safeJson(r.result_json, {}),
    }));
  }

  saveJob(input: {
    name: string;
    job_type: string;
    target_asset_ids: string[];
    commands: string[];
    status: "completed" | "failed" | "running";
    result: any;
  }): AutomationJob {
    const id = `job-${crypto.randomBytes(6).toString("hex")}`;
    const created_at = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO automation_jobs (id, name, job_type, target_asset_ids, commands_json, status, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        sanitizeNetworkText(input.name, 128),
        input.job_type,
        JSON.stringify(input.target_asset_ids),
        JSON.stringify(input.commands),
        input.status,
        JSON.stringify(input.result),
        created_at
      );

    return {
      id,
      name: input.name,
      job_type: input.job_type,
      target_asset_ids: input.target_asset_ids,
      commands: input.commands,
      status: input.status,
      result: input.result,
      created_at,
    };
  }
}

function safeJson(str: string, fallback: any): any {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}
