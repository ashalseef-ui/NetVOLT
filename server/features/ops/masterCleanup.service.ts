import { SqliteDriver } from "../../core/db/sqliteDriver.js";

export type MasterCleanupScope = "telemetry" | "factory";

export interface MasterCleanupResult {
  success: true;
  scope: MasterCleanupScope;
  activeScansCancelled: number;
  deleted: {
    assets: number;
    topologyLinks: number;
    scans: number;
    credentials: number;
    totalDeleted: number;
  };
}

const TELEMETRY_TABLES = [
  "snmp_traffic_history",
  "vlans",
  "stp_bridges",
  "ip_routes",
  "routing_peers",
  "endpoint_connections",
  "endpoint_artifacts",
  "golden_baselines",
  "topology_links",
  "interfaces",
  "fdb_entries",
  "arp_entries",
  "hardware_components",
  "software_items",
  "asset_snapshots",
  "change_events",
  "scan_logs",
  "assets",
  "scans",
  "scan_schedules",
  "subnets",
];

const FACTORY_PREF_KEYS = [
  "stale_after_scans",
  "purge_after_days",
  "snapshot_retention",
  "max_cidr_hosts",
  "scan_concurrency",
  "ai_model",
];

export function executeMasterCleanup(
  db: SqliteDriver,
  scope: MasterCleanupScope,
  activeScansCancelled: number
): MasterCleanupResult {
  const countTable = (table: string): number => {
    const row = db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get<{ c: number }>();
    return row?.c ?? 0;
  };

  let assetCount = 0;
  let linkCount = 0;
  let scanCount = 0;
  let credCount = 0;
  let totalDeleted = 0;

  db.transaction(() => {
    assetCount = countTable("assets");
    linkCount = countTable("topology_links");
    scanCount = countTable("scans");
    credCount = scope === "factory" ? countTable("credential_profiles") : 0;

    for (const table of TELEMETRY_TABLES) {
      totalDeleted += countTable(table);
      db.exec(`DELETE FROM ${table};`);
    }

    if (scope === "factory") {
      totalDeleted += credCount;
      db.exec("DELETE FROM credential_profiles;");
      const prefStmt = db.prepare("DELETE FROM app_settings WHERE key = ?");
      for (const key of FACTORY_PREF_KEYS) {
        const info = prefStmt.run(key);
        totalDeleted += info.changes;
      }
    }
  });

  db.exec("VACUUM;");

  return {
    success: true,
    scope,
    activeScansCancelled,
    deleted: {
      assets: assetCount,
      topologyLinks: linkCount,
      scans: scanCount,
      credentials: credCount,
      totalDeleted,
    },
  };
}
