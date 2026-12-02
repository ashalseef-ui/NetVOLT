import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { openSqliteDatabase } from "../server/db/sqliteDriver.js";
import { runMigrations } from "../server/db/migrations/index.js";
import { AssetsRepo } from "../server/db/repositories/assetsRepo.js";
import { NetworkRepo } from "../server/db/repositories/networkRepo.js";
import { AuditRepo } from "../server/db/repositories/auditRepo.js";
import { CmdbRepo } from "../server/db/repositories/cmdbRepo.js";
import { parseSnmpWalkFixture } from "../server/collectors/snmpCollector.js";
import { parseSshAuditOutput } from "../server/collectors/sshCollector.js";
import { parseWindowsAuditJson } from "../server/collectors/winrmCollector.js";
import { TopologyStitcher } from "../server/engines/topologyStitcher.js";
import { PortMapper } from "../server/engines/portMapper.js";
import { DiffEngine } from "../server/engines/diffEngine.js";
import { CmdbImpactEngine } from "../server/engines/cmdbImpactEngine.js";
import {
  buildCredentialPreview,
  decryptCredentialPayload,
  encryptCredentialPayload,
  setMasterPassphrase,
} from "../server/security/vaultCrypto.js";
import { escapeCsvCell, escapeHtml } from "../server/security/inputSanitizer.js";

function makeTempDbPath(name: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `netvolt-test-${name}-`));
  return { dir, dbPath: path.join(dir, "netvolt.db") };
}

test("Stage 1: SQLite migrations, merge-don't-wipe provenance, and persistence across restart", async () => {
  const { dir, dbPath } = makeTempDbPath("stage1");
  try {
    const db1 = await openSqliteDatabase(dbPath, true);
    const mig = runMigrations(db1);
    assert.deepEqual(mig.applied, [1, 2, 3, 4, 5, 6, 7]);

    const assets1 = new AssetsRepo(db1);
    const created = assets1.mergeDiscoveredAsset("10.20.1.50", {
      hostname: "app-srv-01",
      mac: "AA:BB:CC:11:22:33",
      vendor: "Dell",
      role: "server",
      sourceMethod: "ICMP+TCP",
    });

    // User manually overrides hostname & asset_tag
    assets1.updateUserFields(created.id, {
      hostname: "core-billing-host",
      asset_tag: "TAG-9941",
      notes: "Rack A4 primary billing VM host",
    });

    // Subsequent automated scan attempts to overwrite hostname — user provenance must survive
    assets1.mergeDiscoveredAsset("10.20.1.50", {
      hostname: "dhcp-10-20-1-50",
      mac: "AA:BB:CC:11:22:33",
      open_ports: [{ port: 443, protocol: "tcp", name: "HTTPS" }],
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
    db2.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 2 & 3: Recorded SNMP walk fixture -> FDB/LLDP stitching -> Netdisco Port & MAC Tracer excluding trunk uplinks", async () => {
  const { dir, dbPath } = makeTempDbPath("stage23");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);

    const coreSwitch = assetsRepo.mergeDiscoveredAsset("10.10.0.1", {
      hostname: "sw-core-01",
      role: "switch",
      sourceMethod: "SNMP",
    });
    const accessSwitch = assetsRepo.mergeDiscoveredAsset("10.10.0.2", {
      hostname: "sw-access-02",
      role: "switch",
      sourceMethod: "SNMP",
    });
    const workstation = assetsRepo.mergeDiscoveredAsset("10.10.10.42", {
      hostname: "ws-finance-42",
      mac: "00:1A:2B:3C:4D:5E",
      vendor: "Lenovo",
      role: "workstation",
      sourceMethod: "ARP+TCP",
    });

    // Simulated recorded SNMP walk from sw-access-02:
    // Port 1 (ifIndex 101): Gi1/0/1 access port on VLAN 10 learning ws-finance-42 MAC (00:1A:2B:3C:4D:5E -> decimal 0.26.43.60.77.94)
    // Port 24 (ifIndex 124): Gi1/0/24 trunk uplink to sw-core-01 via LLDP, ALSO seeing 5 upstream MACs including ws-finance-42
    const accessWalk = parseSnmpWalkFixture([
      { oid: "1.3.6.1.2.1.1.1.0", value: "Cisco IOS Switch Catalyst 2960X" },
      { oid: "1.3.6.1.2.1.1.5.0", value: "sw-access-02" },
      // Interfaces
      { oid: "1.3.6.1.2.1.31.1.1.1.1.101", value: "Gi1/0/1" },
      { oid: "1.3.6.1.2.1.2.2.1.8.101", value: 1 },
      { oid: "1.3.6.1.2.1.31.1.1.1.15.101", value: 1000 },
      { oid: "1.3.6.1.2.1.31.1.1.1.1.124", value: "Gi1/0/24" },
      { oid: "1.3.6.1.2.1.2.2.1.8.124", value: 1 },
      { oid: "1.3.6.1.2.1.31.1.1.1.15.124", value: 10000 },
      // Bridge port -> ifIndex mapping
      { oid: "1.3.6.1.2.1.17.1.4.1.2.1", value: 101 },
      { oid: "1.3.6.1.2.1.17.1.4.1.2.24", value: 124 },
      // PVID
      { oid: "1.3.6.1.2.1.17.7.1.4.5.1.1.1", value: 10 },
      { oid: "1.3.6.1.2.1.17.7.1.4.5.1.1.24", value: 1 },
      // Q-BRIDGE FDB on access port 1 -> VLAN 10 -> 00:1A:2B:3C:4D:5E
      { oid: "1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.26.43.60.77.94", value: 1 },
      // LLDP neighbor on local port 124 -> sw-core-01 Te1/0/1
      { oid: "1.0.8802.1.1.2.1.4.1.1.7.0.124.1", value: "Te1/0/1" },
      { oid: "1.0.8802.1.1.2.1.4.1.1.9.0.124.1", value: "sw-core-01" },
      { oid: "1.0.8802.1.1.2.1.4.2.1.3.0.124.1.1.4.10.10.0.1", value: 124 },
    ]);

    assert.equal(accessWalk.inferredRole, "switch");
    assert.equal(accessWalk.interfaces.length, 2);
    assert.equal(accessWalk.fdbTable.length, 1);
    assert.equal(accessWalk.fdbTable[0].port_name, "Gi1/0/1");
    assert.equal(accessWalk.fdbTable[0].vlan_id, 10);

    networkRepo.upsertInterfaces(accessSwitch.id, accessWalk.interfaces);
    networkRepo.upsertFdbEntries(accessSwitch.id, accessWalk.fdbTable);

    // Core switch ALSO learns ws-finance-42 MAC across its uplink trunk port (5 MACs total so it's marked uplink)
    networkRepo.upsertInterfaces(coreSwitch.id, [
      {
        if_index: 1,
        name: "Te1/0/1",
        description: "Uplink to sw-access-02",
        mac: "00:00:00:11:11:01",
        speed_mbps: 10000,
        admin_status: "up",
        oper_status: "up",
        vlan_id: 1,
        duplex: "full",
        ip_address: "",
        is_uplink: false,
      },
    ]);
    networkRepo.upsertFdbEntries(coreSwitch.id, [
      { if_index: 1, port_name: "Te1/0/1", mac_address: "00:1A:2B:3C:4D:5E", vlan_id: 10 },
      { if_index: 1, port_name: "Te1/0/1", mac_address: "00:1A:2B:3C:4D:01", vlan_id: 10 },
      { if_index: 1, port_name: "Te1/0/1", mac_address: "00:1A:2B:3C:4D:02", vlan_id: 10 },
      { if_index: 1, port_name: "Te1/0/1", mac_address: "00:1A:2B:3C:4D:03", vlan_id: 10 },
      { if_index: 1, port_name: "Te1/0/1", mac_address: "00:1A:2B:3C:4D:04", vlan_id: 10 },
    ]);

    const stitcher = new TopologyStitcher(assetsRepo, networkRepo);
    stitcher.correlateSnmpDevice(accessSwitch, accessWalk);
    stitcher.correlateSnmpDevice(coreSwitch, parseSnmpWalkFixture([]));

    const links = networkRepo.listTopologyLinks();
    assert.ok(links.some((l) => l.protocol === "LLDP" && l.link_type === "Trunk"));
    assert.ok(
      links.some(
        (l) =>
          l.protocol === "FDB" &&
          l.source_asset_id === accessSwitch.id &&
          l.target_asset_id === workstation.id &&
          l.source_port_name === "Gi1/0/1"
      )
    );

    const mapper = new PortMapper(assetsRepo, networkRepo);
    const trace = mapper.traceQuery("00:1A:2B:3C:4D:5E");
    assert.equal(trace.length, 1);
    assert.equal(trace[0].switch_name, "sw-access-02");
    assert.equal(trace[0].port_name, "Gi1/0/1");
    assert.equal(trace[0].vlan_id, 10);
    assert.equal(trace[0].is_uplink, false);
    assert.equal(trace[0].matched_ip, "10.10.10.42");
    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 4: Two endpoint audits on one host emit accurate hardware, software & port change diffs", async () => {
  const { dir, dbPath } = makeTempDbPath("stage4");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const auditRepo = new AuditRepo(db);
    const diffEngine = new DiffEngine(auditRepo);

    const srv = assetsRepo.mergeDiscoveredAsset("10.10.20.10", {
      hostname: "lin-db-01",
      role: "server",
      open_ports: [{ port: 22, protocol: "tcp", name: "SSH" }],
      sourceMethod: "SSH",
    });

    const sshScan1 = parseSshAuditOutput(
      `===HOSTNAME===
lin-db-01
===OS===
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===CPU===
model name : AMD EPYC 7543
8
===MEM===
34359738368
===DISK===
/dev/sda1 107374182400 20000000000 87374182400 19% /
===PKG===
postgresql-16\t16.3-1\tPostgreSQL
nginx\t1.24.0-2\tUbuntu
===SVC===
postgresql.service
ssh.service`,
      "sha256:hostkey1"
    );

    assert.equal(sshScan1.success, true);
    auditRepo.replaceHardwareForAsset(srv.id, sshScan1.hardware);
    auditRepo.replaceSoftwareForAsset(srv.id, sshScan1.software);
    const diff1 = diffEngine.captureAndDiff(
      srv,
      sshScan1.hardware,
      sshScan1.software,
      srv.open_ports,
      null
    );
    assert.equal(diff1.events.length, 0); // Initial baseline snapshot creates no spurious diffs

    // Second scan: RAM upgraded 32GB -> 64GB, nginx updated 1.24.0-2 -> 1.26.1-1, curl installed, port 5432 opened
    const winAuditCheck = parseWindowsAuditJson(
      JSON.stringify({
        hostname: "WIN-APP-01",
        osCaption: "Windows Server 2022",
        software: [{ name: "7-Zip 24.08", version: "24.08", publisher: "Igor Pavlov" }],
      })
    );
    assert.equal(winAuditCheck.osFamily, "Windows");
    assert.equal(winAuditCheck.software[0].name, "7-Zip 24.08");

    const sshScan2 = parseSshAuditOutput(
      `===HOSTNAME===
lin-db-01
===OS===
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===CPU===
model name : AMD EPYC 7543
8
===MEM===
68719476736
===DISK===
/dev/sda1 107374182400 25000000000 82374182400 24% /
===PKG===
postgresql-16\t16.3-1\tPostgreSQL
nginx\t1.26.1-1\tUbuntu
curl\t8.5.0-2\tUbuntu
===SVC===
postgresql.service
ssh.service`,
      "sha256:hostkey1"
    );

    const updatedSrv = assetsRepo.mergeDiscoveredAsset("10.10.20.10", {
      open_ports: [
        { port: 22, protocol: "tcp", name: "SSH" },
        { port: 5432, protocol: "tcp", name: "PostgreSQL" },
      ],
      sourceMethod: "TCP",
    });

    const diff2 = diffEngine.captureAndDiff(
      updatedSrv,
      sshScan2.hardware,
      sshScan2.software,
      updatedSrv.open_ports,
      null
    );

    const types = diff2.events.map((e) => e.event_type);
    assert.ok(types.includes("port_opened"));
    assert.ok(types.includes("hardware_changed"));
    assert.ok(types.includes("software_updated"));
    assert.ok(types.includes("software_installed"));
    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 5: Kuwaiba CMDB switch failure highlights all downstream devices and circuits", async () => {
  const { dir, dbPath } = makeTempDbPath("stage5");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const cmdbRepo = new CmdbRepo(db);

    const site = cmdbRepo.createLocation({ name: "HQ Campus", location_type: "site" });
    const rack = cmdbRepo.createRack({ location_id: site.id, name: "MDF-R01", total_u: 42 });

    const coreSw = assetsRepo.mergeDiscoveredAsset("10.0.0.1", {
      hostname: "mdf-core-sw01",
      role: "switch",
      sourceMethod: "SNMP",
    });
    const distSw = assetsRepo.mergeDiscoveredAsset("10.0.0.2", {
      hostname: "idf-dist-sw02",
      role: "switch",
      sourceMethod: "SNMP",
    });
    const erpServer = assetsRepo.mergeDiscoveredAsset("10.0.10.20", {
      hostname: "erp-prod-01",
      role: "server",
      sourceMethod: "SSH",
    });

    assetsRepo.updateUserFields(coreSw.id, { rack_id: rack.id, rack_u_start: 40, rack_u_height: 2 });

    networkRepo.upsertTopologyLink({
      source_asset_id: coreSw.id,
      source_port_name: "Te1/1",
      target_asset_id: distSw.id,
      target_port_name: "Te1/1",
      protocol: "LLDP",
      link_type: "Trunk",
      confidence: 95,
    });

    const fiberCircuit = cmdbRepo.createConnection({
      name: "IDF-2 Fiber Uplink",
      connection_type: "fiber",
      source_asset_id: distSw.id,
      source_port: "Gi0/24",
      target_asset_id: erpServer.id,
      target_port: "eth0",
      vlan_id: 100,
    });

    const impactEngine = new CmdbImpactEngine(assetsRepo, networkRepo, cmdbRepo);
    const report = impactEngine.analyzeImpact("asset", coreSw.id);

    const downstreamIds = new Set(report.downstream_assets.map((d) => d.asset.id));
    assert.ok(downstreamIds.has(distSw.id));
    assert.ok(downstreamIds.has(erpServer.id));
    assert.equal(report.total_impacted_count, 3);
    assert.ok(report.affected_connections.some((c) => c.id === fiberCircuit.id));
    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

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
