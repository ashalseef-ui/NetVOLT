import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { makeTempDbPath } from "../helpers/testEnv.js";

test("Stage 1: SQLite migrations, merge-don't-wipe provenance, and persistence across restart", async () => {
  const { dir, dbPath } = makeTempDbPath("stage1");
  try {
    const db1 = await openSqliteDatabase(dbPath, true);
    const mig = runMigrations(db1);
    assert.deepEqual(mig.applied, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    const tables = db1
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all<{ name: string }>()
      .map((r) => r.name);
    for (const requiredTable of ["vlans", "stp_bridges", "ip_routes", "routing_peers", "security_audit_logs"]) {
      assert.equal(tables.includes(requiredTable), true, `L1/L2/L3 & audit table ${requiredTable} should exist`);
    }
    for (const legacyTable of [
      "config_backups",
      "automation_jobs",
      "ipam_allocations",
      "routing_adjacencies",
      "syslog_events",
      "interface_traffic_samples",
      "compliance_audit_results",
      "cmdb_connections",
      "cmdb_racks",
      "cmdb_locations",
      "license_pools",
    ]) {
      assert.equal(tables.includes(legacyTable), false, `Legacy table ${legacyTable} should be dropped`);
    }

    const assets1 = new AssetsRepo(db1);
    const created = assets1.mergeDiscoveredAsset("10.20.1.50", {
      hostname: "app-srv-01",
      mac: "AA:BB:CC:11:22:33",
      vendor: "Dell",
      role: "server",
      kernel_version: "6.8.0-45-generic",
      architecture: "x86_64",
      firmware_version: "2.19.0",
      domain_workgroup: "corp.local",
      uptime: "up 14 days",
      industrial_info: [
        {
          protocol: "redfish",
          port: 443,
          transport: "https",
          vendor: "Dell",
          productName: "iDRAC9",
          revision: "1.15.0",
        },
      ],
      sourceMethod: "ICMP+TCP",
    });

    // User manually overrides hostname & asset_tag
    assets1.updateUserFields(created.id, {
      hostname: "core-billing-host",
      asset_tag: "TAG-9941",
      notes: "Rack A4 primary billing VM host",
    });

    // Subsequent automated scan attempts to overwrite hostname — user provenance must survive,
    // while new industrial protocol record merges by protocol:port
    assets1.mergeDiscoveredAsset("10.20.1.50", {
      hostname: "dhcp-10-20-1-50",
      mac: "AA:BB:CC:11:22:33",
      open_ports: [{ port: 443, protocol: "tcp", name: "HTTPS" }],
      industrial_info: [
        {
          protocol: "ipmi",
          port: 623,
          transport: "udp",
          deviceType: "IPMI / BMC Controller",
        },
      ],
      sourceMethod: "SNMP",
    });
    db1.close();

    // Reopen fresh SQLite instance to verify durable persistence
    const db2 = await openSqliteDatabase(dbPath, true);
    const mig2 = runMigrations(db2);
    assert.deepEqual(mig2.applied, []);

    const assets2 = new AssetsRepo(db2);
    const persisted = assets2.getByIp("10.20.1.50");
    assert.ok(persisted);
    assert.equal(persisted.hostname, "core-billing-host");
    assert.equal(persisted.provenance.hostname, "user");
    assert.equal(persisted.asset_tag, "TAG-9941");
    assert.equal(persisted.open_ports.length, 1);
    assert.equal(persisted.open_ports[0].port, 443);
    assert.equal(persisted.kernel_version, "6.8.0-45-generic");
    assert.equal(persisted.architecture, "x86_64");
    assert.equal(persisted.firmware_version, "2.19.0");
    assert.equal(persisted.domain_workgroup, "corp.local");
    assert.equal(persisted.uptime, "up 14 days");
    assert.equal(persisted.industrial_info.length, 2);
    assert.ok(persisted.industrial_info.some((r) => r.protocol === "redfish" && r.productName === "iDRAC9"));
    assert.ok(persisted.industrial_info.some((r) => r.protocol === "ipmi" && r.port === 623));
    db2.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
