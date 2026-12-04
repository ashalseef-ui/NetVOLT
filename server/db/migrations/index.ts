import { SqliteDriver } from "../sqliteDriver.js";

export interface SqlMigration {
  version: number;
  name: string;
  sql: string;
}

export const MIGRATIONS: SqlMigration[] = [
  {
    version: 1,
    name: "foundation_assets_subnets_scans_vault_auth",
    sql: `
      CREATE TABLE IF NOT EXISTS subnets (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        cidr TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        vlan_id INTEGER,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS assets (
        id TEXT PRIMARY KEY,
        ip TEXT NOT NULL UNIQUE,
        hostname TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT 'Unknown',
        vendor TEXT NOT NULL DEFAULT 'Unknown',
        role TEXT NOT NULL DEFAULT 'unknown',
        os_family TEXT NOT NULL DEFAULT '',
        os_version TEXT NOT NULL DEFAULT '',
        manufacturer TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        serial_number TEXT NOT NULL DEFAULT '',
        asset_tag TEXT NOT NULL DEFAULT '',
        lifecycle_state TEXT NOT NULL DEFAULT 'active',
        state TEXT NOT NULL DEFAULT 'up',
        latency_ms REAL,
        open_ports_json TEXT NOT NULL DEFAULT '[]',
        snmp_json TEXT,
        ssh_host_key TEXT,
        source TEXT NOT NULL DEFAULT '',
        provenance_json TEXT NOT NULL DEFAULT '{}',
        tags_json TEXT NOT NULL DEFAULT '[]',
        notes TEXT NOT NULL DEFAULT '',
        rack_id TEXT,
        rack_u_start INTEGER,
        rack_u_height INTEGER,
        location_id TEXT,
        pos_x REAL,
        pos_y REAL,
        missed_scans INTEGER NOT NULL DEFAULT 0,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        targets_json TEXT NOT NULL,
        resolved_host_count INTEGER NOT NULL DEFAULT 0,
        methods_json TEXT NOT NULL,
        ports TEXT NOT NULL DEFAULT '',
        credential_profile_id TEXT,
        snmp_community TEXT NOT NULL DEFAULT 'public',
        status TEXT NOT NULL,
        progress INTEGER NOT NULL DEFAULT 0,
        stage TEXT NOT NULL DEFAULT '',
        devices_found INTEGER NOT NULL DEFAULT 0,
        hosts_scanned INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS scan_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        level TEXT NOT NULL,
        message TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS credential_profiles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        encrypted_payload TEXT NOT NULL,
        preview TEXT NOT NULL DEFAULT '',
        protection_mode TEXT NOT NULL DEFAULT 'obfuscated',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `,
  },
  {
    version: 2,
    name: "snmp_interfaces_fdb_arp",
    sql: `
      CREATE TABLE IF NOT EXISTS interfaces (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        if_index INTEGER NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        speed_mbps INTEGER,
        admin_status TEXT NOT NULL DEFAULT 'unknown',
        oper_status TEXT NOT NULL DEFAULT 'unknown',
        vlan_id INTEGER,
        duplex TEXT NOT NULL DEFAULT '',
        ip_address TEXT NOT NULL DEFAULT '',
        is_uplink INTEGER NOT NULL DEFAULT 0,
        last_seen TEXT NOT NULL,
        UNIQUE (asset_id, if_index),
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS fdb_entries (
        id TEXT PRIMARY KEY,
        switch_asset_id TEXT NOT NULL,
        interface_id TEXT,
        if_index INTEGER,
        port_name TEXT NOT NULL DEFAULT '',
        mac_address TEXT NOT NULL,
        vlan_id INTEGER,
        missed_scans INTEGER NOT NULL DEFAULT 0,
        stale INTEGER NOT NULL DEFAULT 0,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE (switch_asset_id, mac_address, vlan_id),
        FOREIGN KEY (switch_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS arp_entries (
        id TEXT PRIMARY KEY,
        router_asset_id TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        mac_address TEXT NOT NULL,
        interface_name TEXT NOT NULL DEFAULT '',
        missed_scans INTEGER NOT NULL DEFAULT 0,
        stale INTEGER NOT NULL DEFAULT 0,
        last_seen TEXT NOT NULL,
        UNIQUE (router_asset_id, ip_address, mac_address),
        FOREIGN KEY (router_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_fdb_mac ON fdb_entries(mac_address);
      CREATE INDEX IF NOT EXISTS idx_arp_ip ON arp_entries(ip_address);
      CREATE INDEX IF NOT EXISTS idx_arp_mac ON arp_entries(mac_address);
    `,
  },
  {
    version: 3,
    name: "topology_links",
    sql: `
      CREATE TABLE IF NOT EXISTS topology_links (
        id TEXT PRIMARY KEY,
        source_asset_id TEXT NOT NULL,
        source_interface_id TEXT,
        source_port_name TEXT NOT NULL DEFAULT '',
        target_asset_id TEXT NOT NULL,
        target_interface_id TEXT,
        target_port_name TEXT NOT NULL DEFAULT '',
        protocol TEXT NOT NULL,
        link_type TEXT NOT NULL,
        confidence INTEGER NOT NULL DEFAULT 80,
        missed_scans INTEGER NOT NULL DEFAULT 0,
        stale INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        last_seen TEXT NOT NULL,
        UNIQUE (source_asset_id, source_port_name, target_asset_id, target_port_name, protocol),
        FOREIGN KEY (source_asset_id) REFERENCES assets(id) ON DELETE CASCADE,
        FOREIGN KEY (target_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );
    `,
  },
  {
    version: 4,
    name: "endpoint_audit_software_licenses_snapshots",
    sql: `
      CREATE TABLE IF NOT EXISTS hardware_components (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        component_type TEXT NOT NULL,
        name TEXT NOT NULL,
        manufacturer TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        serial_number TEXT NOT NULL DEFAULT '',
        capacity_bytes INTEGER,
        details_json TEXT NOT NULL DEFAULT '{}',
        last_seen TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS software_items (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '',
        publisher TEXT NOT NULL DEFAULT '',
        install_date TEXT NOT NULL DEFAULT '',
        source_type TEXT NOT NULL DEFAULT 'package',
        last_seen TEXT NOT NULL,
        UNIQUE (asset_id, name, version, source_type),
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS license_pools (
        id TEXT PRIMARY KEY,
        software_pattern TEXT NOT NULL,
        vendor TEXT NOT NULL DEFAULT '',
        purchased_seats INTEGER NOT NULL DEFAULT 1,
        license_key_masked TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS asset_snapshots (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        scan_id TEXT,
        hardware_hash TEXT NOT NULL,
        software_hash TEXT NOT NULL,
        ports_hash TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS change_events (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        asset_ip TEXT NOT NULL,
        asset_hostname TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'info',
        summary TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_sw_asset ON software_items(asset_id);
      CREATE INDEX IF NOT EXISTS idx_changes_created ON change_events(created_at DESC);
    `,
  },
  {
    version: 5,
    name: "cmdb_locations_racks_connections",
    sql: `
      CREATE TABLE IF NOT EXISTS cmdb_locations (
        id TEXT PRIMARY KEY,
        parent_id TEXT,
        name TEXT NOT NULL,
        location_type TEXT NOT NULL,
        address TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (parent_id) REFERENCES cmdb_locations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS cmdb_racks (
        id TEXT PRIMARY KEY,
        location_id TEXT NOT NULL,
        name TEXT NOT NULL,
        total_u INTEGER NOT NULL DEFAULT 42,
        power_capacity_w INTEGER NOT NULL DEFAULT 5000,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (location_id) REFERENCES cmdb_locations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS cmdb_connections (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        connection_type TEXT NOT NULL,
        source_asset_id TEXT NOT NULL,
        source_port TEXT NOT NULL DEFAULT '',
        target_asset_id TEXT NOT NULL,
        target_port TEXT NOT NULL DEFAULT '',
        vlan_id INTEGER,
        bandwidth_mbps INTEGER,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (source_asset_id) REFERENCES assets(id) ON DELETE CASCADE,
        FOREIGN KEY (target_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );
    `,
  },
  {
    version: 6,
    name: "scan_schedules",
    sql: `
      CREATE TABLE IF NOT EXISTS scan_schedules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        targets_json TEXT NOT NULL,
        methods_json TEXT NOT NULL,
        ports TEXT NOT NULL DEFAULT '22,80,443,161,3389,8080',
        credential_profile_id TEXT,
        interval_minutes INTEGER NOT NULL DEFAULT 60,
        enabled INTEGER NOT NULL DEFAULT 1,
        last_run_at TEXT,
        next_run_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 7,
    name: "network_automation_config_backups",
    sql: `
      CREATE TABLE IF NOT EXISTS config_backups (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        asset_ip TEXT NOT NULL,
        hostname TEXT NOT NULL DEFAULT '',
        config_text TEXT NOT NULL,
        config_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS automation_jobs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        job_type TEXT NOT NULL,
        target_asset_ids TEXT NOT NULL,
        commands_json TEXT NOT NULL,
        status TEXT NOT NULL,
        result_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_config_backups_asset ON config_backups(asset_id, created_at DESC);
    `,
  },
  {
    version: 8,
    name: "enterprise_nms_ipam_routing_syslog_compliance",
    sql: `
      CREATE TABLE IF NOT EXISTS ipam_allocations (
        id TEXT PRIMARY KEY,
        subnet_id TEXT NOT NULL,
        ip_address TEXT NOT NULL UNIQUE,
        hostname TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active',
        assigned_to TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS routing_adjacencies (
        id TEXT PRIMARY KEY,
        router_asset_id TEXT NOT NULL,
        protocol TEXT NOT NULL,
        neighbor_ip TEXT NOT NULL,
        neighbor_id TEXT NOT NULL DEFAULT '',
        remote_as INTEGER,
        state TEXT NOT NULL,
        interface_name TEXT NOT NULL DEFAULT '',
        last_seen TEXT NOT NULL,
        FOREIGN KEY (router_asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS syslog_events (
        id TEXT PRIMARY KEY,
        source_ip TEXT NOT NULL,
        facility TEXT NOT NULL DEFAULT 'local0',
        severity TEXT NOT NULL DEFAULT 'info',
        message TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS interface_traffic_samples (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        interface_name TEXT NOT NULL,
        in_bps REAL NOT NULL DEFAULT 0,
        out_bps REAL NOT NULL DEFAULT 0,
        timestamp TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS compliance_audit_results (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        status TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT '',
        checked_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_syslog_ts ON syslog_events(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_traffic_asset ON interface_traffic_samples(asset_id, timestamp DESC);
    `,
  },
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

export function runMigrations(db: SqliteDriver): { applied: number[] } {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db
    .prepare("SELECT version FROM schema_migrations ORDER BY version ASC")
    .all<{ version: number }>();
  const appliedSet = new Set(appliedRows.map((r) => r.version));
  const newlyApplied: number[] = [];

  for (const mig of MIGRATIONS) {
    if (appliedSet.has(mig.version)) continue;
    db.transaction(() => {
      db.exec(mig.sql);
      db.prepare(
        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)"
      ).run(mig.version, mig.name, new Date().toISOString());
    });
    newlyApplied.push(mig.version);
  }

  return { applied: newlyApplied };
}
