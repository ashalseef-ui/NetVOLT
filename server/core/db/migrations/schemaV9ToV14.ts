import { SqlMigration } from "./schemaV1ToV8.js";

export const MIGRATIONS_V9_TO_V14: SqlMigration[] = [
  {
    version: 9,
    name: "os_firmware_industrial_metadata",
    sql: `
      ALTER TABLE assets ADD COLUMN kernel_version TEXT NOT NULL DEFAULT '';
      ALTER TABLE assets ADD COLUMN architecture TEXT NOT NULL DEFAULT '';
      ALTER TABLE assets ADD COLUMN firmware_version TEXT NOT NULL DEFAULT '';
      ALTER TABLE assets ADD COLUMN domain_workgroup TEXT NOT NULL DEFAULT '';
      ALTER TABLE assets ADD COLUMN uptime TEXT NOT NULL DEFAULT '';
      ALTER TABLE assets ADD COLUMN industrial_json TEXT NOT NULL DEFAULT '[]';
    `,
  },
  {
    version: 10,
    name: "endpoint_intelligence_sockets_ghost_artifacts_golden_twins",
    sql: `
      CREATE TABLE IF NOT EXISTS endpoint_connections (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        protocol TEXT NOT NULL DEFAULT 'tcp',
        state TEXT NOT NULL DEFAULT 'ESTABLISHED',
        local_ip TEXT NOT NULL DEFAULT '',
        local_port INTEGER NOT NULL DEFAULT 0,
        remote_ip TEXT NOT NULL DEFAULT '',
        remote_port INTEGER,
        pid INTEGER,
        process_name TEXT NOT NULL DEFAULT '',
        process_path TEXT NOT NULL DEFAULT '',
        last_seen TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS endpoint_artifacts (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        artifact_kind TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '',
        path TEXT NOT NULL DEFAULT '',
        publisher TEXT NOT NULL DEFAULT '',
        trigger_schedule TEXT NOT NULL DEFAULT '',
        is_unmanaged INTEGER NOT NULL DEFAULT 1,
        details_json TEXT NOT NULL DEFAULT '{}',
        last_seen TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS golden_baselines (
        cohort_key TEXT PRIMARY KEY,
        golden_asset_id TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        FOREIGN KEY (golden_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_ep_conn_asset ON endpoint_connections(asset_id);
      CREATE INDEX IF NOT EXISTS idx_ep_conn_remote ON endpoint_connections(remote_ip);
      CREATE INDEX IF NOT EXISTS idx_ep_art_asset ON endpoint_artifacts(asset_id);
    `,
  },
  {
    version: 11,
    name: "drop_unused_legacy_tables",
    sql: `
      DROP TABLE IF EXISTS config_backups;
      DROP TABLE IF EXISTS automation_jobs;
      DROP TABLE IF EXISTS ipam_allocations;
      DROP TABLE IF EXISTS routing_adjacencies;
      DROP TABLE IF EXISTS syslog_events;
      DROP TABLE IF EXISTS interface_traffic_samples;
      DROP TABLE IF EXISTS compliance_audit_results;
    `,
  },
  {
    version: 12,
    name: "drop_cmdb_and_license_pools",
    sql: `
      DROP TABLE IF EXISTS cmdb_connections;
      DROP TABLE IF EXISTS cmdb_racks;
      DROP TABLE IF EXISTS cmdb_locations;
      DROP TABLE IF EXISTS license_pools;
    `,
  },
  {
    version: 13,
    name: "l1_l2_l3_network_capabilities",
    sql: `
      ALTER TABLE interfaces ADD COLUMN if_type TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN mtu INTEGER;
      ALTER TABLE interfaces ADD COLUMN subnet_mask TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN cidr TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN in_errors INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN out_errors INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN in_discards INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN out_discards INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN in_octets INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN out_octets INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE interfaces ADD COLUMN stp_state TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN stp_role TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN lag_group TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN poe_status TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN poe_power_mw INTEGER;
      ALTER TABLE interfaces ADD COLUMN media_type TEXT NOT NULL DEFAULT '';
      ALTER TABLE interfaces ADD COLUMN optical_rx_dbm REAL;
      ALTER TABLE interfaces ADD COLUMN optical_tx_dbm REAL;
      ALTER TABLE interfaces ADD COLUMN optical_temp_c REAL;
      ALTER TABLE interfaces ADD COLUMN tagged_vlans_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE interfaces ADD COLUMN last_change TEXT NOT NULL DEFAULT '';

      CREATE TABLE IF NOT EXISTS vlans (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        vlan_id INTEGER NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active',
        tagged_ports_json TEXT NOT NULL DEFAULT '[]',
        untagged_ports_json TEXT NOT NULL DEFAULT '[]',
        last_seen TEXT NOT NULL,
        UNIQUE (asset_id, vlan_id),
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS stp_bridges (
        asset_id TEXT PRIMARY KEY,
        bridge_id TEXT NOT NULL DEFAULT '',
        root_bridge_id TEXT NOT NULL DEFAULT '',
        root_cost INTEGER NOT NULL DEFAULT 0,
        root_port INTEGER,
        priority INTEGER,
        is_root INTEGER NOT NULL DEFAULT 0,
        protocol_spec TEXT NOT NULL DEFAULT 'stp',
        last_seen TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ip_routes (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        destination TEXT NOT NULL,
        prefix_len INTEGER NOT NULL,
        cidr TEXT NOT NULL,
        next_hop TEXT NOT NULL DEFAULT '',
        interface_name TEXT NOT NULL DEFAULT '',
        protocol TEXT NOT NULL DEFAULT 'static',
        metric INTEGER NOT NULL DEFAULT 0,
        stale INTEGER NOT NULL DEFAULT 0,
        last_seen TEXT NOT NULL,
        UNIQUE (asset_id, cidr, next_hop, interface_name),
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS routing_peers (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        protocol TEXT NOT NULL,
        neighbor_ip TEXT NOT NULL,
        neighbor_id TEXT NOT NULL DEFAULT '',
        local_as INTEGER,
        remote_as INTEGER,
        area_id TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'unknown',
        interface_name TEXT NOT NULL DEFAULT '',
        vrid INTEGER,
        priority INTEGER,
        stale INTEGER NOT NULL DEFAULT 0,
        last_seen TEXT NOT NULL,
        UNIQUE (asset_id, protocol, neighbor_ip, interface_name),
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_vlans_vid ON vlans(vlan_id);
      CREATE INDEX IF NOT EXISTS idx_routes_asset ON ip_routes(asset_id);
      CREATE INDEX IF NOT EXISTS idx_routes_cidr ON ip_routes(cidr);
      CREATE INDEX IF NOT EXISTS idx_rpeers_asset ON routing_peers(asset_id);
    `,
  },
  {
    version: 14,
    name: "snmp_traffic_history_deltas",
    sql: `
      CREATE TABLE IF NOT EXISTS snmp_traffic_history (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        interface_name TEXT NOT NULL,
        in_mbps REAL NOT NULL DEFAULT 0,
        out_mbps REAL NOT NULL DEFAULT 0,
        interval_sec REAL NOT NULL DEFAULT 0,
        recorded_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_snmp_traffic_ts ON snmp_traffic_history(recorded_at DESC);
    `,
  },
];
