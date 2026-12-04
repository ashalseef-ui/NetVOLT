import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import http from "node:http";
import express from "express";
import { openSqliteDatabase } from "../server/db/sqliteDriver.js";
import { runMigrations } from "../server/db/migrations/index.js";
import { AssetsRepo } from "../server/db/repositories/assetsRepo.js";
import { NetworkRepo } from "../server/db/repositories/networkRepo.js";
import { AuditRepo } from "../server/db/repositories/auditRepo.js";
import { OpsRepo } from "../server/db/repositories/opsRepo.js";
import { parseSnmpWalkFixture } from "../server/collectors/snmpCollector.js";
import { parseSshAuditOutput } from "../server/collectors/sshCollector.js";
import {
  buildWindowsInventoryScript,
  collectWindowsAudit,
  parseWindowsAuditJson,
} from "../server/collectors/winrmCollector.js";
import { runNmapScan } from "../server/collectors/nmapCollector.js";
import { TopologyStitcher } from "../server/engines/topologyStitcher.js";
import { PortMapper } from "../server/engines/portMapper.js";
import { L3PathTracer } from "../server/engines/l3PathTracer.js";
import { DiffEngine } from "../server/engines/diffEngine.js";
import { EndpointIntelEngine } from "../server/engines/endpointIntelEngine.js";
import { AuthService, hashPassword } from "../server/security/authService.js";
import { ScanCoordinator } from "../server/services/scanCoordinator.js";
import { ExportService } from "../server/services/exportService.js";
import { AiAdvisorService } from "../server/services/aiAdvisorService.js";
import { createInventoryRouter } from "../server/routes/inventoryRoutes.js";
import { createTopologyRouter } from "../server/routes/topologyRoutes.js";
import { createOpsRouter } from "../server/routes/opsRoutes.js";
import { extractBearerToken } from "../server/routes/authRoutes.js";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../shared/agentScript.js";
import {
  buildCredentialPreview,
  decryptCredentialPayload,
  encryptCredentialPayload,
  initVaultCipher,
  isVaultMasterProtected,
  setMasterPassphrase,
  tryUnlockAndReencrypt,
} from "../server/security/vaultCrypto.js";
import {
  escapeCsvCell,
  escapeHtml,
  maskSnmpCommunity,
} from "../server/security/inputSanitizer.js";

import {
  parseBacnetIam,
  parseEtherNetIpListIdentity,
  parseIpmiRmcpPong,
  parseModbusDeviceIdResponse,
} from "../server/collectors/industrialCollector.js";
import { computeScanSafeLocalCidrs } from "../server/collectors/arpCollector.js";
import {
  extractUpnpXmlMetadata,
  parseMdnsResponsePacket,
} from "../server/collectors/udpDiscoveryCollector.js";
import { isPrivateRandomizedMac, lookupMacVendor } from "../server/oui.js";
import { inferRoleFromPorts } from "../server/services/scan/hostScanner.js";

function makeTempDbPath(name: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `netvolt-test-${name}-`));
  return { dir, dbPath: path.join(dir, "netvolt.db") };
}

test("Stage 1: SQLite migrations, merge-don't-wipe provenance, and persistence across restart", async () => {
  const { dir, dbPath } = makeTempDbPath("stage1");
  try {
    const db1 = await openSqliteDatabase(dbPath, true);
    const mig = runMigrations(db1);
    assert.deepEqual(mig.applied, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
    const tables = db1
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all<{ name: string }>()
      .map((r) => r.name);
    for (const requiredTable of ["vlans", "stp_bridges", "ip_routes", "routing_peers"]) {
      assert.equal(tables.includes(requiredTable), true, `L1/L2/L3 table ${requiredTable} should exist`);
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
      serial_number: "SN-FIN-4209",
      sourceMethod: "ARP+TCP",
    });
    assetsRepo.updateUserFields(workstation.id, { asset_tag: "FIN-TAG-42" });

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
    assert.equal(trace[0].matched_serial, "SN-FIN-4209");
    assert.equal(trace[0].matched_asset_tag, "FIN-TAG-42");
    assert.ok((trace[0].confidence ?? 0) >= 80);

    const traceBySerial = mapper.traceQuery("SN-FIN-4209");
    assert.equal(traceBySerial.length, 1);
    assert.equal(traceBySerial[0].matched_ip, "10.10.10.42");

    const traceByTag = mapper.traceQuery("FIN-TAG-42");
    assert.equal(traceByTag.length, 1);
    assert.equal(traceByTag[0].matched_hostname, "ws-finance-42");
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

test("Industrial & BMC binary parsers: Modbus/TCP FC43, EtherNet/IP CIP, IPMI RMCP, BACnet/IP I-Am", () => {
  // 1. Modbus/TCP FC 43 / MEI 14 Read Device Identification response
  const vendor = Buffer.from("Schneider Electric", "utf8");
  const prod = Buffer.from("BMXP342020", "utf8");
  const rev = Buffer.from("V03.40", "utf8");
  const modbusBuf = Buffer.concat([
    Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 31, 0x01, 0x2b, 0x0e, 0x01, 0x81, 0x00, 0x00, 0x03]),
    Buffer.from([0x00, vendor.length]),
    vendor,
    Buffer.from([0x01, prod.length]),
    prod,
    Buffer.from([0x02, rev.length]),
    rev,
  ]);
  const modbus = parseModbusDeviceIdResponse(modbusBuf);
  assert.ok(modbus);
  assert.equal(modbus.protocol, "modbus");
  assert.equal(modbus.vendor, "Schneider Electric");
  assert.equal(modbus.productCode, "BMXP342020");
  assert.equal(modbus.revision, "V03.40");

  // 2. ODVA EtherNet/IP ListIdentity (command 0x0063) response
  const eipName = Buffer.from("1756-L83E/B", "utf8");
  const eipItemLen = 33 + eipName.length + 1;
  const eipBuf = Buffer.alloc(24 + 2 + 4 + eipItemLen, 0);
  eipBuf.writeUInt16LE(0x0063, 0); // ListIdentity
  eipBuf.writeUInt16LE(2 + 4 + eipItemLen, 2);
  eipBuf.writeUInt16LE(1, 24); // itemCount = 1
  eipBuf.writeUInt16LE(0x000c, 26); // CIP Identity item
  eipBuf.writeUInt16LE(eipItemLen, 28);
  const itemStart = 30;
  eipBuf.writeUInt16LE(1, itemStart + 18); // ODVA Vendor 1 = Rockwell Automation / Allen-Bradley
  eipBuf.writeUInt16LE(14, itemStart + 20); // Device Type 14 = PLC
  eipBuf.writeUInt16LE(166, itemStart + 22); // Product Code
  eipBuf[itemStart + 24] = 35; // Rev Major
  eipBuf[itemStart + 25] = 11; // Rev Minor
  eipBuf.writeUInt32LE(0x1a2b3c4d, itemStart + 28); // Serial
  eipBuf[itemStart + 32] = eipName.length;
  eipName.copy(eipBuf, itemStart + 33);
  const eip = parseEtherNetIpListIdentity(eipBuf, "tcp");
  assert.ok(eip);
  assert.equal(eip.protocol, "ethernetip");
  assert.equal(eip.vendor, "Rockwell Automation / Allen-Bradley");
  assert.equal(eip.productName, "1756-L83E/B");
  assert.equal(eip.revision, "35.11");
  assert.equal(eip.serialNumber, "1A2B3C4D");
  assert.match(eip.deviceType || "", /PLC/i);

  // 3. IPMI RMCP Presence Pong (UDP 623)
  const ipmiBuf = Buffer.alloc(28, 0);
  ipmiBuf[0] = 0x06; // RMCP v1.0
  ipmiBuf[3] = 0x07; // ASF class
  ipmiBuf[8] = 0x40; // Presence Pong
  ipmiBuf.writeUInt32BE(4542, 12); // IANA ASF
  ipmiBuf[16] = 0x81; // IPMI supported bit set
  const ipmi = parseIpmiRmcpPong(ipmiBuf);
  assert.ok(ipmi);
  assert.equal(ipmi.protocol, "ipmi");
  assert.equal(ipmi.details?.ipmi_supported, true);

  // 4. BACnet/IP I-Am (UDP 47808)
  const bacnetBuf = Buffer.from([
    0x81, 0x0a, 0x00, 0x13, // BVLC
    0x01, 0x00, // NPDU
    0x10, 0x00, // Unconfirmed I-Am
    0xc4, 0x02, 0x00, 0x27, 0x10, // Object ID: Device 10000
    0x22, 0x05, 0xc4, // Max APDU unsigned(2) = 1476
    0x91, 0x03, // Segmentation = no-segmentation
    0x21, 0x0e, // Vendor ID unsigned(1) = 14 (Honeywell)
  ]);
  const bacnet = parseBacnetIam(bacnetBuf);
  assert.ok(bacnet);
  assert.equal(bacnet.protocol, "bacnet");
  assert.equal(bacnet.deviceId, "10000");
  assert.equal(bacnet.vendor, "Honeywell");
});

test("Expanded SNMP ENTITY-MIB / UPS-MIB & Endpoint OS/Kernel/FW/Hardware/Software parsing", () => {
  // SNMP UPS-MIB + ENTITY-MIB + hrSWInstalledTable
  const snmpUps = parseSnmpWalkFixture([
    { oid: "1.3.6.1.2.1.1.1.0", value: "APC Smart-UPS 3000 RM" },
    { oid: "1.3.6.1.2.1.33.1.1.1.0", value: "APC" },
    { oid: "1.3.6.1.2.1.33.1.1.2.0", value: "Smart-UPS 3000" },
    { oid: "1.3.6.1.2.1.33.1.1.3.0", value: "UPS 09.4" },
    { oid: "1.3.6.1.2.1.33.1.1.4.0", value: "v7.1.2" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.2.1", value: "Smart-UPS Chassis" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.5.1", value: 3 },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.9.1", value: "v7.1.2" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.11.1", value: "AS2341009912" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.12.1", value: "APC" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.13.1", value: "SMT3000RM2U" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.2.2", value: "Internal PSU" },
    { oid: "1.3.6.1.2.1.47.1.1.1.1.5.2", value: 6 },
    { oid: "1.3.6.1.2.1.25.6.3.1.2.1", value: "openssl-3.0.13" },
    { oid: "1.3.6.1.2.1.25.6.3.1.5.1", value: Buffer.from([0x07, 0xe9, 0x05, 0x10]) },
  ]);
  assert.equal(snmpUps.inferredRole, "ups");
  assert.equal(snmpUps.manufacturer, "APC");
  assert.equal(snmpUps.model, "SMT3000RM2U");
  assert.equal(snmpUps.serialNumber, "AS2341009912");
  assert.equal(snmpUps.firmwareVersion, "v7.1.2");
  assert.equal(snmpUps.industrialRecords.length, 1);
  assert.equal(snmpUps.industrialRecords[0].protocol, "ups-mib");
  assert.ok(snmpUps.entityComponents.some((c) => c.component_type === "chassis"));
  assert.ok(snmpUps.entityComponents.some((c) => c.component_type === "psu"));
  assert.equal(snmpUps.installedSoftware[0].name, "openssl");
  assert.equal(snmpUps.installedSoftware[0].version, "3.0.13");
  assert.equal(snmpUps.installedSoftware[0].install_date, "2025-05-16");

  // SSH expanded kernel/arch/uptime/DMI/NIC/apk
  const sshOut = parseSshAuditOutput(
    `===HOSTNAME===
edge-gw-01.plant.local
===OS===
PRETTY_NAME="Alpine Linux v3.20"
===KERNEL===
6.6.41-0-lts
x86_64
up 12 days, 4 hours
===CPU===
model name : Intel(R) Xeon(R) E-2388G
16
===MEM===
34359738368
===DMI===
Supermicro
X12STH-SYS
S123456789
2.1a
Supermicro
X12STH-F
===NIC===
eth0|00:25:90:AA:BB:CC|up|1000
===PKG===
busybox-1.36.1-r29`,
    "ssh-ed25519 AAAAC3"
  );
  assert.equal(sshOut.success, true);
  assert.equal(sshOut.kernelVersion, "6.6.41-0-lts");
  assert.equal(sshOut.architecture, "x86_64");
  assert.equal(sshOut.firmwareVersion, "2.1a");
  assert.equal(sshOut.domainWorkgroup, "plant.local");
  assert.equal(sshOut.uptime, "up 12 days, 4 hours");
  assert.ok(sshOut.hardware.some((h) => h.component_type === "chassis" && h.model === "X12STH-F"));
  assert.ok(sshOut.hardware.some((h) => h.component_type === "nic" && h.name === "eth0"));
  assert.equal(sshOut.software[0].name, "busybox");
  assert.equal(sshOut.software[0].version, "1.36.1-r29");

  // Windows expanded OS build/arch/domain/uptime/baseboard/NICs
  const winOut = parseWindowsAuditJson(
    JSON.stringify({
      hostname: "SCADA-HMI-01",
      domain: "OT.PLANT.LOCAL",
      osCaption: "Microsoft Windows 11 IoT Enterprise LTSC",
      osVersion: "10.0.26100",
      osBuild: "26100",
      osArchitecture: "64-bit",
      uptime: "5d 11:20:00",
      manufacturer: "Advantech",
      model: "UNO-2484G",
      serialNumber: "ADV-991022",
      biosVersion: "V1.08",
      baseboard: { manufacturer: "Advantech", product: "UNO-MB-84G", serialNumber: "BB-7788" },
      nics: [{ name: "Intel I219-LM", mac: "00:0B:AB:11:22:33", speedMbps: 1000 }],
      software: [{ name: "Ignition Edge", version: "8.1.44", publisher: "Inductive Automation", installDate: "20250115" }],
    })
  );
  assert.equal(winOut.success, true);
  assert.equal(winOut.kernelVersion, "Build 26100");
  assert.equal(winOut.architecture, "64-bit");
  assert.equal(winOut.firmwareVersion, "V1.08");
  assert.equal(winOut.domainWorkgroup, "OT.PLANT.LOCAL");
  assert.equal(winOut.uptime, "5d 11:20:00");
  assert.ok(winOut.hardware.some((h) => h.component_type === "chassis" && h.model === "UNO-MB-84G"));
  assert.ok(winOut.hardware.some((h) => h.component_type === "nic" && h.serial_number === "00:0B:AB:11:22:33"));
  assert.equal(winOut.software[0].version, "8.1.44");
});

test("Local NIC auto-detection filters loopback/APIPA, prioritizes RFC1918, and clamps /16 to /24", () => {
  const cidrs = computeScanSafeLocalCidrs([
    { name: "lo", address: "127.0.0.1", netmask: "255.0.0.0", cidr: "127.0.0.0/8", mac: "00:00:00:00:00:00", internal: true },
    { name: "eth-apipa", address: "169.254.12.5", netmask: "255.255.0.0", cidr: "169.254.0.0/16", mac: "00:11:22:33:44:55", internal: false },
    { name: "wan0", address: "203.0.113.10", netmask: "255.255.255.0", cidr: "203.0.113.0/24", mac: "00:11:22:33:44:66", internal: false },
    { name: "eth0", address: "192.168.50.25", netmask: "255.255.255.0", cidr: "192.168.50.0/24", mac: "00:11:22:33:44:77", internal: false },
    { name: "eth1-wide", address: "10.44.8.15", netmask: "255.255.0.0", cidr: "10.44.0.0/16", mac: "00:11:22:33:44:88", internal: false },
  ]);
  assert.deepEqual(cidrs, ["192.168.50.0/24", "10.44.8.0/24", "203.0.113.0/24"]);
});

test("Vault device_cipher AES-256-GCM, default admin/admin login, password change, and unthrottled concurrency defaults", async () => {
  const { dir, dbPath } = makeTempDbPath("auth-vault");
  try {
    setMasterPassphrase("");
    initVaultCipher(dir);

    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const opsRepo = new OpsRepo(db);

    // 1. Credentials saved without manual master passphrase still use 256-bit sealed AES-256-GCM cipher
    const savedCred = opsRepo.saveCredentialProfile({
      name: "Core Switch SSH",
      kind: "ssh",
      secret: { username: "netops", password: "TopSecretDevicePassword!" },
    });
    assert.equal(savedCred.protection_mode, "device_cipher");
    const rawRow = db
      .prepare("SELECT encrypted_payload FROM credential_profiles WHERE id = ?")
      .get<{ encrypted_payload: string }>(savedCred.id)!;
    assert.ok(!rawRow.encrypted_payload.includes("TopSecretDevicePassword!"));
    const parsedPayload = JSON.parse(rawRow.encrypted_payload);
    assert.equal(parsedPayload.cipher, "aes-256-gcm");
    assert.equal(parsedPayload.mode, "device_cipher");
    assert.equal(opsRepo.getDecryptedCredential(savedCred.id)?.secret.password, "TopSecretDevicePassword!");

    // 2. Unthrottled concurrency defaults
    const settings = opsRepo.getAppSettings({ aiModel: "gemini-4-hydrogen", bindHost: "127.0.0.1" });
    assert.equal(settings.scan_concurrency, 256);
    assert.equal(settings.max_cidr_hosts, 65536);

    // 3. Default admin/admin login + password rotation
    const authService = new AuthService(opsRepo, {
      isHostedPreview: false,
      isStandaloneLocal: true,
      nodeVersion: process.versions.node,
      nodeMajor: 22,
      nodeMinor: 5,
      supportsNodeSqlite: true,
      bindHost: "127.0.0.1",
      port: 3000,
      dataDir: dir,
      dbPath,
      logsDir: path.join(dir, "logs"),
      vaultMasterPassphrase: "",
      aiModel: "gemini-4-hydrogen",
    });

    authService.ensureDefaultAdmin();
    assert.equal(authService.isAuthRequired(), true);
    assert.equal(authService.getStatus(null).authenticated, false);
    assert.equal(authService.getStatus(null).using_default_password, true);

    const loginRes = authService.login("admin", "admin");
    assert.ok(loginRes.token);
    assert.equal(authService.getStatus(loginRes.token).authenticated, true);

    authService.changePassword(loginRes.user.id, "admin", "NewStrongAdminPass!99");
    assert.equal(authService.getStatus(loginRes.token).using_default_password, false);
    assert.throws(() => authService.login("admin", "admin"), /Invalid username or password/);
    assert.ok(authService.login("admin", "NewStrongAdminPass!99").token);

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Endpoint Intelligence (#1 Golden-Twin Drift, #3 Dependency Map, #4 Pre-Patch Simulator, #5 Ghost Software Hunter)", async () => {
  const { dir, dbPath } = makeTempDbPath("endpoint-intel");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);

    const plc1 = assetsRepo.mergeDiscoveredAsset("10.50.0.10", {
      hostname: "plc-line-a",
      role: "plc",
      open_ports: [{ port: 502, protocol: "tcp", name: "Modbus/TCP" }],
      sourceMethod: "OT-PROBE",
    });

    // Two twin Dell PowerEdge servers + one drifted twin
    const srv1 = assetsRepo.mergeDiscoveredAsset("10.50.1.10", {
      hostname: "app-node-01",
      role: "server",
      os_family: "Linux",
      os_version: "Ubuntu 24.04.1 LTS",
      kernel_version: "6.8.0-45-generic",
      architecture: "x86_64",
      firmware_version: "2.19.0",
      manufacturer: "Dell Inc.",
      model: "PowerEdge R650",
      open_ports: [
        { port: 22, protocol: "tcp", name: "SSH" },
        { port: 8080, protocol: "tcp", name: "HTTP-Alt" },
      ],
      sourceMethod: "SSH",
    });

    const srv2 = assetsRepo.mergeDiscoveredAsset("10.50.1.11", {
      hostname: "app-node-02",
      role: "server",
      os_family: "Linux",
      os_version: "Ubuntu 24.04.1 LTS",
      kernel_version: "6.8.0-45-generic",
      architecture: "x86_64",
      firmware_version: "2.19.0",
      manufacturer: "Dell Inc.",
      model: "PowerEdge R650",
      open_ports: [
        { port: 22, protocol: "tcp", name: "SSH" },
        { port: 8080, protocol: "tcp", name: "HTTP-Alt" },
      ],
      sourceMethod: "SSH",
    });

    const srv3 = assetsRepo.mergeDiscoveredAsset("10.50.1.12", {
      hostname: "app-node-03",
      role: "server",
      os_family: "Linux",
      os_version: "Ubuntu 24.04.1 LTS",
      kernel_version: "6.5.0-21-generic",
      architecture: "x86_64",
      firmware_version: "2.14.0",
      manufacturer: "Dell Inc.",
      model: "PowerEdge R650",
      open_ports: [
        { port: 22, protocol: "tcp", name: "SSH" },
        { port: 8080, protocol: "tcp", name: "HTTP-Alt" },
        { port: 9090, protocol: "tcp", name: "Alt" },
      ],
      sourceMethod: "SSH",
    });

    // Parse SSH output containing SOCKETS, TIMERS, and GHOST runtimes
    const parsedSsh1 = parseSshAuditOutput(`===HOSTNAME===
app-node-01
===OS===
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===MEM===
34359738368
===DISK===
/dev/sda1 107374182400 20000000000 87374182400 19% /
===PKG===
openssl\t3.0.13-0ubuntu3\tUbuntu
===SOCKETS===
tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("node",pid=1200,fd=12))
tcp ESTAB 0 0 10.50.1.10:52310 10.50.0.10:502 users:(("modbus-bridge",pid=1350,fd=9))
===TIMERS===
Mon 2026-12-02 12:00:00 UTC 10min left Mon 2026-12-02 11:00:00 UTC 50min ago logrotate.timer logrotate.service
===GHOST===
RT|node|/opt/node-v20/bin/node|v20.18.0
PROC|1350|modbus-bridge|/opt/custom/modbus-bridge`);

    assert.equal(parsedSsh1.connections?.length, 2);
    assert.ok(parsedSsh1.artifacts?.some((a) => a.name === "node" && a.is_unmanaged === true));
    assert.ok(parsedSsh1.artifacts?.some((a) => a.name === "modbus-bridge" && a.is_unmanaged === true));

    auditRepo.replaceHardwareForAsset(srv1.id, parsedSsh1.hardware);
    auditRepo.replaceSoftwareForAsset(srv1.id, parsedSsh1.software);
    auditRepo.replaceConnectionsForAsset(srv1.id, parsedSsh1.connections || []);
    auditRepo.replaceArtifactsForAsset(srv1.id, parsedSsh1.artifacts || []);

    auditRepo.replaceHardwareForAsset(srv2.id, parsedSsh1.hardware);
    auditRepo.replaceSoftwareForAsset(srv2.id, parsedSsh1.software);
    auditRepo.replaceConnectionsForAsset(srv2.id, [
      {
        protocol: "tcp",
        state: "ESTABLISHED",
        local_ip: "10.50.1.11",
        local_port: 49900,
        remote_ip: "10.50.1.10",
        remote_port: 8080,
        pid: 2211,
        process_name: "worker-sync",
        process_path: "",
      },
    ]);

    // srv3 has insufficient RAM (2 GB), low disk (3 GB free), and outdated openssl
    auditRepo.replaceHardwareForAsset(srv3.id, [
      {
        component_type: "memory",
        name: "System RAM (2.0 GB)",
        manufacturer: "",
        model: "RAM",
        serial_number: "",
        capacity_bytes: 2 * 1024 ** 3,
        details: {},
      },
      {
        component_type: "disk",
        name: "/dev/sda1 (/)",
        manufacturer: "",
        model: "/",
        serial_number: "",
        capacity_bytes: 20 * 1024 ** 3,
        details: { free_bytes: 3 * 1024 ** 3 },
      },
    ]);
    auditRepo.replaceSoftwareForAsset(srv3.id, [
      {
        name: "openssl",
        version: "1.1.1f",
        publisher: "Ubuntu",
        install_date: "",
        source_type: "package",
      },
    ]);

    // Parse WinRM sockets & ghosts fixture
    const parsedWin = parseWindowsAuditJson(
      JSON.stringify({
        hostname: "WIN-ENG-01",
        osCaption: "Microsoft Windows 11 Pro",
        sockets: [
          { protocol: "tcp", state: "Established", localAddr: "10.50.2.10", localPort: 50011, remoteAddr: "10.50.1.10", remotePort: 8080, pid: 440, processName: "hmi-client" },
        ],
        scheduledTasks: [
          { name: "ShiftSync", path: "\\Custom\\", state: "Ready", execute: "C:\\Tools\\sync.exe" },
        ],
        ghostRuntimes: [
          { name: "ngrok", version: "3.1.0", path: "C:\\Tools\\ngrok.exe", kind: "portable_binary", pid: 991 },
        ],
      })
    );
    assert.equal(parsedWin.connections?.length, 1);
    assert.equal(parsedWin.artifacts?.length, 2);
    assert.ok(parsedWin.artifacts?.every((a) => a.is_unmanaged));

    const engine = new EndpointIntelEngine(assetsRepo, networkRepo, auditRepo);

    // #1 Golden-Twin Drift check
    const twins = engine.analyzeGoldenTwins();
    assert.equal(twins.cohorts.length, 1);
    assert.equal(twins.cohorts[0].member_count, 3);
    assert.equal(twins.drifted_assets, 1);
    const driftedSrv3 = twins.cohorts[0].members.find((m) => m.asset_id === srv3.id)!;
    assert.equal(driftedSrv3.status, "drifted");
    assert.ok(driftedSrv3.deltas.some((d) => d.field === "BIOS / Firmware" && d.actual === "2.14.0"));
    assert.ok(driftedSrv3.version_mismatches.some((v) => v.name === "openssl" && v.actual === "1.1.1f"));
    assert.deepEqual(driftedSrv3.extra_ports, [9090]);

    // Pinning custom Golden Master recalculates reference
    auditRepo.upsertGoldenBaseline(twins.cohorts[0].cohort_key, srv1.id, "Approved prod node");
    const pinnedTwins = engine.analyzeGoldenTwins();
    assert.equal(pinnedTwins.cohorts[0].reference_source, "pinned");
    assert.equal(
      pinnedTwins.cohorts[0].members.find((m) => m.asset_id === srv1.id)?.status,
      "golden_reference"
    );

    // #3 Process-to-Peer Live App Dependency Map
    const depMap = engine.buildAppDependencyMap();
    assert.equal(depMap.summary.resolved_peer_edges, 2);
    assert.ok(
      depMap.edges.some(
        (e) =>
          e.source_asset_id === srv1.id &&
          e.process_name === "modbus-bridge" &&
          e.target_asset_id === plc1.id &&
          e.service_label === "Modbus/TCP"
      )
    );
    assert.equal(depMap.listening_services[0].inbound_peer_count, 1);

    // #4 Pre-Patch Compatibility Simulator
    const sim = engine.simulatePatchCompatibility({
      target_scope: "linux",
      patch_name: "Kernel 6.8 + OpenSSL 3 Upgrade",
      min_ram_gb: 8,
      min_free_disk_gb: 10,
      required_arch: "x86_64",
      min_kernel_prefix: "6.8",
      required_software: [{ name: "openssl", min_version: "3.0" }],
      flag_unmanaged_ghosts: true,
    });
    assert.equal(sim.summary.blocked_count, 1);
    const blocked = sim.hosts.find((h) => h.asset_id === srv3.id)!;
    assert.equal(blocked.verdict, "blocked");
    assert.ok(blocked.blockers.some((b) => /Insufficient RAM/i.test(b)));
    assert.ok(blocked.blockers.some((b) => /Low free disk/i.test(b)));
    assert.ok(blocked.blockers.some((b) => /openssl/i.test(b)));
    const srv1Sim = sim.hosts.find((h) => h.asset_id === srv1.id)!;
    assert.equal(srv1Sim.verdict, "warning");
    assert.equal(srv1Sim.inbound_dependents.length, 1);

    // #5 Ghost Software Hunter
    const ghosts = engine.getGhostSoftwareReport();
    assert.equal(ghosts.summary.hosts_with_ghosts, 1);
    assert.ok(ghosts.summary.unmanaged_count >= 2);

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Hardening: SNMP community masking in OpsRepo & ScanCoordinator, Nmap input rejection, and RBAC / mass-assignment enforcement", async () => {
  const { dir, dbPath } = makeTempDbPath("hardening");
  let httpServer: http.Server | null = null;
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const opsRepo = new OpsRepo(db);

    assert.equal(maskSnmpCommunity("public"), "public");
    assert.equal(maskSnmpCommunity("private-rw-secret"), "••••");

    // 1. OpsRepo masks raw SNMP community strings in stored and hydrated scan records
    opsRepo.upsertScan({
      id: "scn-mask-1",
      targets: ["127.0.0.1"],
      resolved_host_count: 1,
      methods: ["icmp"],
      ports: "22",
      credential_profile_id: null,
      snmp_community: "super-secret-community",
      status: "completed",
      progress: 100,
      stage: "Done",
      devices_found: 0,
      hosts_scanned: 1,
      logs: [],
      created_at: new Date().toISOString(),
    });
    const hydrated = opsRepo.getScan("scn-mask-1");
    assert.ok(hydrated);
    assert.equal(hydrated.snmp_community, "••••");

    // 2. Collector hardening: runNmapScan rejects flag injection targets & invalid port expressions
    const injectedTargetRes = await runNmapScan(["-iL", "--script=vuln"], "22,80");
    assert.equal(injectedTargetRes.hosts.length, 0);
    assert.match(injectedTargetRes.error || "", /No valid Nmap target/i);

    const badPortRes = await runNmapScan(["127.0.0.1"], "22;whoami");
    assert.equal(badPortRes.hosts.length, 0);
    assert.match(badPortRes.error || "", /Invalid Nmap port/i);

    // 3. Express inventory router RBAC + allowlist + removed mock audit-force
    const testConfig = {
      isHostedPreview: false,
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
      aiModel: "gemini-4-hydrogen",
    };

    const authService = new AuthService(opsRepo, testConfig);
    authService.ensureDefaultAdmin();
    const adminLogin = authService.login("admin", "admin");

    opsRepo.createUser({
      id: "usr-viewer-1",
      username: "viewer1",
      password_hash: hashPassword("viewerpass"),
      role: "viewer",
      created_at: new Date().toISOString(),
    });
    const viewerLogin = authService.login("viewer1", "viewerpass");

    const seededAsset = assetsRepo.mergeDiscoveredAsset("127.0.0.9", {
      hostname: "rbac-target",
      role: "server",
      sourceMethod: "TCP",
    });

    const coordinator = new ScanCoordinator(assetsRepo, networkRepo, auditRepo, opsRepo, testConfig);
    const app = express();
    app.use(express.json());
    app.use("/api", (req: any, res, next) => {
      const hdr = req.headers.authorization || "";
      const token = hdr.startsWith("Bearer ") ? hdr.slice(7).trim() : null;
      const status = authService.getStatus(token);
      if (!status.authenticated) {
        return res.status(401).json({ error: "Authentication required" });
      }
      req.user = status.user;
      next();
    });
    app.use("/api", createInventoryRouter(assetsRepo, networkRepo, auditRepo, opsRepo, coordinator));

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Mock /audit-force must no longer exist
    const mockAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit-force`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminLogin.token}` },
    });
    assert.equal(mockAuditRes.status, 404);

    // Viewer cannot mutate inventory or trigger live audit
    const viewerPutRes = await fetch(`${baseUrl}/api/devices/${seededAsset.ip}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerLogin.token}`,
      },
      body: JSON.stringify({ role: "switch" }),
    });
    assert.equal(viewerPutRes.status, 403);

    const viewerAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${viewerLogin.token}`,
      },
      body: JSON.stringify({}),
    });
    assert.equal(viewerAuditRes.status, 403);

    // Invalid enum value rejected with 400
    const badRoleRes = await fetch(`${baseUrl}/api/devices/${seededAsset.ip}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`,
      },
      body: JSON.stringify({ role: "not_a_real_role" }),
    });
    assert.equal(badRoleRes.status, 400);

    // Real single-host audit starts cleanly and masks non-public SNMP community string
    const realAuditRes = await fetch(`${baseUrl}/api/devices/${seededAsset.id}/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`,
      },
      body: JSON.stringify({ methods: ["ports"], ports: "65530", snmp_community: "private-audit-secret" }),
    });
    assert.equal(realAuditRes.status, 202);
    const auditPayload = (await realAuditRes.json()) as { scan: { id: string; snmp_community: string } };
    assert.equal(auditPayload.scan.snmp_community, "••••");

    // Wait briefly for ephemeral 1-port scan to finish cleanly before closing SQLite db
    for (let i = 0; i < 30; i++) {
      const check = opsRepo.getScan(auditPayload.scan.id);
      if (check && check.status !== "running") break;
      await new Promise((r) => setTimeout(r, 100));
    }

    db.close();
  } finally {
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Mobile & LAN discovery: RFC 1035 mDNS parser with compression pointers, UPnP XML, mobile OUIs, and role inference", () => {
  // 1. Build a raw mDNS response packet containing:
  //    PTR _device-info._tcp.local -> John's iPhone._device-info._tcp.local (with compression pointer)
  //    TXT model=iPhone16,2 osvers=18.1
  //    A 192.168.1.77 -> Johns-iPhone.local
  const encLabel = (s: string) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([b.length]), b]);
  };
  const header = Buffer.from([
    0x00, 0x00, // txId
    0x84, 0x00, // response + authoritative
    0x00, 0x00, // qd = 0
    0x00, 0x03, // an = 3 (A + SRV + TXT)
    0x00, 0x00,
    0x00, 0x00,
  ]);
  const rr1Name = Buffer.concat([encLabel("Johns-iPhone"), encLabel("local"), Buffer.from([0x00])]);
  const rr1 = Buffer.concat([
    rr1Name,
    Buffer.from([0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 168, 1, 77]),
  ]);

  // SRV record pointing to compressed offset 12 (Johns-iPhone.local)
  const svcName = Buffer.concat([
    encLabel("Johns iPhone"),
    encLabel("_companion-link"),
    encLabel("_tcp"),
    Buffer.from([0xc0, 25]), // pointer to "local" inside rr1Name (12 + 1 + 12 = 25)
  ]);
  const srvRdata = Buffer.from([0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0xc0, 12]);
  const rr2 = Buffer.concat([
    svcName,
    Buffer.from([0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, srvRdata.length]),
    srvRdata,
  ]);

  const txt1 = Buffer.from("model=iPhone16,2", "utf8");
  const txt2 = Buffer.from("osvers=18.1", "utf8");
  const txtRdata = Buffer.concat([
    Buffer.from([txt1.length]),
    txt1,
    Buffer.from([txt2.length]),
    txt2,
  ]);
  const rr3 = Buffer.concat([
    Buffer.from([0xc0, 12]), // compressed name Johns-iPhone.local
    Buffer.from([0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, txtRdata.length]),
    txtRdata,
  ]);

  const mdns = parseMdnsResponsePacket(Buffer.concat([header, rr1, rr2, rr3]));
  assert.ok(mdns);
  assert.deepEqual(mdns.ipv4s, ["192.168.1.77"]);
  assert.ok(mdns.hostnames.includes("Johns-iPhone.local"));
  assert.equal(mdns.txt.model, "iPhone16,2");
  assert.equal(mdns.txt.osvers, "18.1");

  // 2. UPnP device XML metadata parser
  const upnp = extractUpnpXmlMetadata(`<?xml version="1.0"?>
    <root><device>
      <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
      <friendlyName>Pixel 9 Pro</friendlyName>
      <manufacturer>Google, Inc.</manufacturer>
      <modelName>Pixel 9 Pro</modelName>
      <modelNumber>GEC77</modelNumber>
      <serialNumber>PX992811</serialNumber>
    </device></root>`);
  assert.equal(upnp.friendlyName, "Pixel 9 Pro");
  assert.equal(upnp.manufacturer, "Google, Inc.");
  assert.equal(upnp.model, "Pixel 9 Pro (GEC77)");
  assert.equal(upnp.serialNumber, "PX992811");

  // 3. Mobile OUI vendor & randomized Wi-Fi MAC detection
  assert.equal(lookupMacVendor("F4:5C:89:11:22:33"), "Apple, Inc.");
  assert.equal(lookupMacVendor("20:64:32:44:55:66"), "Samsung Electronics");
  assert.equal(lookupMacVendor("A0:91:A2:AA:BB:CC"), "OnePlus Technology");
  assert.equal(isPrivateRandomizedMac("DA:12:34:56:78:9A"), true);
  assert.equal(lookupMacVendor("DA:12:34:56:78:9A"), "Private / Randomized Wi-Fi MAC");

  // 4. Mobile role inference
  assert.equal(inferRoleFromPorts([{ port: 62078, protocol: "tcp", name: "iphone-sync" }]), "mobile");
  assert.equal(inferRoleFromPorts([{ port: 5555, protocol: "tcp", name: "adb" }]), "mobile");
  assert.equal(inferRoleFromPorts([], "Galaxy-S24-Ultra.local"), "mobile");
  assert.equal(inferRoleFromPorts([], "192.168.1.88", "OnePlus Technology"), "mobile");
});

test("Security Hardening Round 2: Agent auth/CORS, WinRM env-secrets & HTTPS, bearer header only, vault atomicity, ops RBAC, backup validation, and session revocation", async () => {
  const { dir, dbPath } = makeTempDbPath("sec-round2");
  let httpServer: http.Server | null = null;
  try {
    // 1. Local Python agent drops wildcard CORS and enforces token + Origin/Host validation
    assert.equal(PYTHON_LOCAL_AGENT_SCRIPT.includes("Access-Control-Allow-Origin: *"), false);
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("X-NetVOLT-Token"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("hmac.compare_digest"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("_is_valid_host"));
    assert.ok(PYTHON_LOCAL_AGENT_SCRIPT.includes("_validated_origin"));

    // 2. WinRM script passes credentials via env and refuses Basic over plain HTTP
    const psScript = buildWindowsInventoryScript("10.0.0.55");
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_USER"));
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_PASS"));
    assert.ok(psScript.includes("$env:NETVOLT_WINRM_TARGET"));
    assert.ok(!psScript.includes("10.0.0.55"));

    const httpWinrmRes = await collectWindowsAudit("10.0.0.55", {
      username: "Administrator",
      password: "Password123!",
      useHttps: false,
    });
    assert.equal(httpWinrmRes.success, false);
    assert.match(httpWinrmRes.error || "", /Refusing Basic authentication over unencrypted HTTP/i);

    // 3. extractBearerToken rejects ?token= query params
    assert.equal(
      extractBearerToken({ headers: {}, query: { token: "leaked-token" } } as any),
      null
    );
    assert.equal(
      extractBearerToken({ headers: { authorization: "Bearer valid-tok" }, query: {} } as any),
      "valid-tok"
    );

    // 4. Corrupted .vault.key fails loudly
    const badVaultDir = path.join(dir, "bad-vault");
    fs.mkdirSync(badVaultDir, { recursive: true });
    fs.writeFileSync(path.join(badVaultDir, ".vault.key"), "not-valid-hex", "utf8");
    assert.throws(() => initVaultCipher(badVaultDir), /Invalid hex format in vault key file/i);

    // 5. Vault atomic unlock rollback + DB integrity & schema checks
    initVaultCipher(dir);
    setMasterPassphrase("");
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const opsRepo = new OpsRepo(db);

    const cred = opsRepo.saveCredentialProfile({
      name: "Vault Atomic Test",
      kind: "ssh",
      secret: { username: "ops", password: "InitialSecretValue!" },
    });
    // Lock with master key
    tryUnlockAndReencrypt("MasterPassOne!", () => opsRepo.reencryptAllCredentials());
    assert.equal(isVaultMasterProtected(), true);

    // Attempt change with WRONG previous passphrase must throw and preserve MasterPassOne! + DB payload
    assert.throws(
      () =>
        tryUnlockAndReencrypt("MasterPassTwo!", () =>
          opsRepo.reencryptAllCredentials("WrongPreviousPass!")
        ),
      /Unsupported state or unable to authenticate data/i
    );
    assert.equal(
      opsRepo.getDecryptedCredential(cred.id)?.secret.password,
      "InitialSecretValue!"
    );
    // Restore device_cipher cleanly for subsequent tests
    tryUnlockAndReencrypt("", () => opsRepo.reencryptAllCredentials("MasterPassOne!"));
    assert.equal(isVaultMasterProtected(), false);

    // 6. Auth: per-account lockout across different IPs + changePassword invalidates other sessions
    const testConfig = {
      isHostedPreview: false,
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
      aiModel: "gemini-4-hydrogen",
    };
    const authService = new AuthService(opsRepo, testConfig);
    authService.ensureDefaultAdmin();
    opsRepo.createUser({
      id: "usr-viewer-2",
      username: "viewer2",
      password_hash: hashPassword("viewerpass2"),
      role: "viewer",
      created_at: new Date().toISOString(),
    });

    for (let i = 0; i < 5; i++) {
      assert.throws(
        () => authService.login("viewer2", "wrong-pass", `192.0.2.${i + 10}`),
        /Invalid username or password/
      );
    }
    assert.throws(
      () => authService.login("viewer2", "viewerpass2", "192.0.2.99"),
      /Too many failed login attempts/
    );
    authService.clearRateLimit("192.0.2.99", "viewer2");

    const s1 = authService.login("admin", "admin", "127.0.0.1");
    const s2 = authService.login("admin", "admin", "127.0.0.2");
    authService.changePassword(s1.user.id, "admin", "RotatedStrongPass#1", s1.token);
    assert.ok(authService.verifySession(s1.token));
    assert.equal(authService.verifySession(s2.token), null);

    // 7. ScanCoordinator startup cleans up leftover running scans
    opsRepo.upsertScan({
      id: "scn-stale-boot",
      targets: ["127.0.0.1"],
      resolved_host_count: 1,
      methods: ["icmp"],
      ports: "22",
      credential_profile_id: null,
      snmp_community: "public",
      status: "running",
      progress: 40,
      stage: "Running",
      devices_found: 0,
      hosts_scanned: 0,
      logs: [],
      created_at: new Date().toISOString(),
    });
    new ScanCoordinator(assetsRepo, networkRepo, auditRepo, opsRepo, testConfig);
    const cleanedScan = opsRepo.getScan("scn-stale-boot");
    assert.equal(cleanedScan?.status, "failed");

    // 8. Backup replaceDatabase rejects forged SQLite DB lacking NetVOLT tables while keeping active DB open
    const bogusPath = path.join(dir, "bogus.db");
    const bogusDb = await openSqliteDatabase(bogusPath, true);
    bogusDb.exec("CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT); INSERT INTO users VALUES ('1', 'viewer');");
    const bogusBuf = bogusDb.exportSnapshot();
    bogusDb.close();
    await assert.rejects(() => db.replaceDatabase(bogusBuf), /Invalid NetVOLT backup/i);
    assert.ok(opsRepo.countUsers() >= 2);

    // 9. OpsRouter enforces admin role on credentials, settings, backup/export, and download-app
    const viewerSession = authService.login("viewer2", "viewerpass2", "127.0.0.1");
    const exportService = new ExportService(assetsRepo, networkRepo, auditRepo);
    const aiAdvisor = new AiAdvisorService(assetsRepo, networkRepo, auditRepo, opsRepo, testConfig);
    const app = express();
    app.use(express.json());
    app.use("/api", (req: any, res, next) => {
      const token = extractBearerToken(req);
      const user = token ? authService.verifySession(token) : null;
      if (!user) return res.status(401).json({ error: "Authentication required" });
      req.user = user;
      next();
    });
    app.use("/api", createOpsRouter(opsRepo, db, exportService, aiAdvisor, testConfig));

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    for (const protectedPath of ["/api/credentials", "/api/settings", "/api/backup/export", "/api/download-app"]) {
      const res = await fetch(`${baseUrl}${protectedPath}`, {
        headers: { Authorization: `Bearer ${viewerSession.token}` },
      });
      assert.equal(res.status, 403, `Expected 403 for viewer on ${protectedPath}`);
    }

    const adminCredRes = await fetch(`${baseUrl}/api/credentials`, {
      headers: { Authorization: `Bearer ${s1.token}` },
    });
    assert.equal(adminCredRes.status, 200);

    db.close();
  } finally {
    setMasterPassphrase("");
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 8: L1/L2/L3 SNMP/SSH/WinRM telemetry, TopologyStitcher, L3PathTracer, and API routes", async () => {
  const { dir, dbPath } = makeTempDbPath("stage8-l1l2l3");
  let httpServer: http.Server | null = null;
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const opsRepo = new OpsRepo(db);

    // 1. SNMP L1/L2/L3 parsing fixture
    const switchWalk = parseSnmpWalkFixture([
      { oid: "1.3.6.1.2.1.1.1.0", value: "Cisco IOS Switch C9300-48P" },
      { oid: "1.3.6.1.2.1.1.5.0", value: "core-sw-01" },
      // Interface 1 (Gi1/0/1): L1 + PoE + STP + LAG + L3
      { oid: "1.3.6.1.2.1.31.1.1.1.1.1", value: "Gi1/0/1" },
      { oid: "1.3.6.1.2.1.2.2.1.3.1", value: 6 },
      { oid: "1.3.6.1.2.1.2.2.1.4.1", value: 9000 },
      { oid: "1.3.6.1.2.1.31.1.1.1.15.1", value: 10000 },
      { oid: "1.3.6.1.2.1.2.2.1.6.1", value: Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x01]) },
      { oid: "1.3.6.1.2.1.2.2.1.7.1", value: 1 },
      { oid: "1.3.6.1.2.1.2.2.1.8.1", value: 1 },
      { oid: "1.3.6.1.2.1.2.2.1.13.1", value: 2 },
      { oid: "1.3.6.1.2.1.2.2.1.14.1", value: 4 },
      { oid: "1.3.6.1.2.1.2.2.1.19.1", value: 1 },
      { oid: "1.3.6.1.2.1.2.2.1.20.1", value: 3 },
      { oid: "1.3.6.1.2.1.10.7.2.1.19.1", value: 3 }, // full duplex
      { oid: "1.3.6.1.2.1.4.20.1.2.10.10.1.1", value: 1 },
      { oid: "1.3.6.1.2.1.4.20.1.3.10.10.1.1", value: "255.255.255.0" },
      // Interface 2 (Po1 aggregator)
      { oid: "1.3.6.1.2.1.31.1.1.1.1.2", value: "Po1" },
      { oid: "1.3.6.1.2.1.2.2.1.8.2", value: 1 },
      { oid: "1.2.840.10006.300.43.1.2.1.1.12.1", value: 2 },
      // Bridge port mapping & STP root + port state
      { oid: "1.3.6.1.2.1.17.1.1.0", value: Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x00]) },
      { oid: "1.3.6.1.2.1.17.1.4.1.2.1", value: 1 },
      { oid: "1.3.6.1.2.1.17.2.1.0", value: 3 },
      { oid: "1.3.6.1.2.1.17.2.2.0", value: 4096 },
      { oid: "1.3.6.1.2.1.17.2.5.0", value: Buffer.from([0x10, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00]) },
      { oid: "1.3.6.1.2.1.17.2.6.0", value: 0 },
      { oid: "1.3.6.1.2.1.17.2.7.0", value: 0 },
      { oid: "1.3.6.1.2.1.17.2.15.1.3.1", value: 5 }, // forwarding
      // Q-BRIDGE VLAN 100 (port 1 tagged) + VLAN 20 (port 1 untagged)
      { oid: "1.3.6.1.2.1.17.7.1.4.5.1.1.1", value: 20 },
      { oid: "1.3.6.1.2.1.17.7.1.4.3.1.1.100", value: "CORP-SERVERS" },
      { oid: "1.3.6.1.2.1.17.7.1.4.3.1.2.100", value: Buffer.from([0x80]) },
      { oid: "1.3.6.1.2.1.17.7.1.4.3.1.4.100", value: Buffer.from([0x00]) },
      // PoE port 1 delivering Class 4 (15400 mW)
      { oid: "1.3.6.1.2.1.105.1.1.1.6.1.1", value: 3 },
      { oid: "1.3.6.1.2.1.105.1.1.1.10.1.1", value: 4 },
      // ENTITY-MIB + ENTITY-SENSOR-MIB optical DOM for Gi1/0/1
      { oid: "1.3.6.1.2.1.47.1.1.1.1.2.50", value: "SFP-10G-SR Transceiver Gi1/0/1" },
      { oid: "1.3.6.1.2.1.47.1.1.1.1.5.50", value: 8 },
      { oid: "1.3.6.1.2.1.47.1.1.1.1.7.50", value: "Gi1/0/1 Rx Power" },
      { oid: "1.3.6.1.2.1.47.1.1.1.1.13.50", value: "SFP-10G-SR" },
      { oid: "1.3.6.1.2.1.99.1.1.1.3.50", value: 1 },
      { oid: "1.3.6.1.2.1.99.1.1.1.4.50", value: -34 }, // -3.4 dBm
      { oid: "1.3.6.1.2.1.99.1.1.1.6.50", value: "dBm" },
      // L3 CIDR Route & OSPF/BGP/VRRP peers
      { oid: "1.3.6.1.2.1.4.24.4.1.5.10.20.0.0.255.255.255.0.0.10.10.1.2", value: 1 },
      { oid: "1.3.6.1.2.1.4.24.4.1.7.10.20.0.0.255.255.255.0.0.10.10.1.2", value: 13 }, // ospf
      { oid: "1.3.6.1.2.1.4.24.4.1.11.10.20.0.0.255.255.255.0.0.10.10.1.2", value: 20 },
      { oid: "1.3.6.1.2.1.14.10.1.3.10.10.1.2.0", value: "10.10.1.2" },
      { oid: "1.3.6.1.2.1.14.10.1.6.10.10.1.2.0", value: 8 }, // full
      { oid: "1.3.6.1.2.1.15.2.0", value: 65100 },
      { oid: "1.3.6.1.2.1.15.3.1.2.10.10.1.2", value: 6 }, // established
      { oid: "1.3.6.1.2.1.15.3.1.9.10.10.1.2", value: 65200 },
      { oid: "1.3.6.1.2.1.68.1.3.1.3.1.10", value: 3 }, // master
      { oid: "1.3.6.1.2.1.68.1.3.1.4.1.10", value: "10.10.1.254" },
      { oid: "1.3.6.1.2.1.68.1.3.1.5.1.10", value: 120 },
      // LLDP neighbor on Gi1/0/1 with half duplex mismatch test
      { oid: "1.0.8802.1.1.2.1.4.1.1.5.0.1.1", value: "00:11:22:33:55:01" },
      { oid: "1.0.8802.1.1.2.1.4.1.1.7.0.1.1", value: "eth0" },
      { oid: "1.0.8802.1.1.2.1.4.1.1.9.0.1.1", value: "dist-rtr-02" },
      { oid: "1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.10.10.1.2", value: 1 },
    ]);

    const gi1 = switchWalk.interfaces.find((i) => i.name === "Gi1/0/1")!;
    assert.ok(gi1);
    assert.equal(gi1.mtu, 9000);
    assert.equal(gi1.duplex, "full");
    assert.equal(gi1.in_errors, 4);
    assert.equal(gi1.out_errors, 3);
    assert.equal(gi1.in_discards, 2);
    assert.equal(gi1.out_discards, 1);
    assert.equal(gi1.poe_status, "delivering");
    assert.equal(gi1.poe_power_mw, 15400);
    assert.equal(gi1.optical_rx_dbm, -3.4);
    assert.equal(gi1.lag_group, "Po1");
    assert.equal(gi1.stp_state, "forwarding");
    assert.equal(gi1.cidr, "10.10.1.0/24");
    assert.deepEqual(gi1.tagged_vlans, [100]);
    assert.equal(switchWalk.stpBridge?.is_root, true);
    assert.equal(switchWalk.vlans.length, 1);
    assert.equal(switchWalk.ipRoutes[0].cidr, "10.20.0.0/24");
    assert.equal(switchWalk.ipRoutes[0].protocol, "ospf");
    assert.equal(switchWalk.routingPeers.length, 3);

    // 2. SSH & WinRM L1/L2/L3 parsing
    const sshParsed = parseSshAuditOutput(
      [
        "===HOST===",
        "app-node-01",
        "===OS===",
        'PRETTY_NAME="Ubuntu 24.04 LTS"',
        "===NIC===",
        "bond0|00:aa:bb:cc:dd:01|up|10000|2|9000|full|1|0|0|0|0|100000|200000|",
        "eth0|00:aa:bb:cc:dd:02|up|10000|3|9000|full|1|0|0|0|0|50000|80000|bond0",
        "===IP4===",
        "2: bond0    inet 10.20.0.50/24 brd 10.20.0.255 scope global bond0",
        "===ROUTE===",
        "default via 10.20.0.1 dev bond0 proto static metric 100",
        "10.20.0.0/24 dev bond0 proto kernel scope link src 10.20.0.50",
        "===NEIGH===",
        "10.20.0.1 dev bond0 lladdr 00:11:22:33:55:99 REACHABLE",
        "===VLAN===",
        "bond0.100 | 100 | bond0",
      ].join("\n")
    );
    assert.ok(sshParsed.interfaces && sshParsed.ipRoutes && sshParsed.arpTable && sshParsed.vlans);
    assert.equal(sshParsed.interfaces.length, 2);
    assert.equal(sshParsed.interfaces[0].cidr, "10.20.0.0/24");
    assert.equal(sshParsed.interfaces[1].lag_group, "bond0");
    assert.equal(sshParsed.ipRoutes[0].cidr, "0.0.0.0/0");
    assert.equal(sshParsed.ipRoutes[0].next_hop, "10.20.0.1");
    assert.equal(sshParsed.arpTable[0].mac_address, "00:11:22:33:55:99");
    assert.equal(sshParsed.vlans[0].vlan_id, 100);

    const winParsed = parseWindowsAuditJson(
      JSON.stringify({
        hostname: "WIN-CORE-01",
        osName: "Windows Server 2022",
        nics: [
          {
            name: "Ethernet0",
            ifIndex: 5,
            mac: "AA-BB-CC-DD-EE-05",
            operStatus: "Up",
            speedMbps: 1000,
            duplex: "full",
            mtu: 1500,
            ipAddress: "10.20.0.60",
            prefixLength: 24,
            inErrors: 1,
            outErrors: 0,
            inDiscards: 0,
            outDiscards: 0,
            inOctets: 12000,
            outOctets: 34000,
          },
        ],
        routes: [
          {
            destinationPrefix: "10.20.0.0/24",
            nextHop: "0.0.0.0",
            interfaceAlias: "Ethernet0",
            routeMetric: 5,
            protocol: "Local",
          },
        ],
        arp: [{ ipAddress: "10.20.0.1", linkLayerAddress: "00-11-22-33-55-99", interfaceAlias: "Ethernet0" }],
      })
    );
    assert.ok(winParsed.interfaces && winParsed.ipRoutes && winParsed.arpTable);
    assert.equal(winParsed.interfaces.length, 1);
    assert.equal(winParsed.interfaces[0].cidr, "10.20.0.0/24");
    assert.equal(winParsed.interfaces[0].in_errors, 1);
    assert.equal(winParsed.ipRoutes[0].cidr, "10.20.0.0/24");
    assert.equal(winParsed.arpTable[0].mac_address, "00:11:22:33:55:99");

    // 3. Persist L1/L2/L3 inventory -> TopologyStitcher -> L3PathTracer
    const swAsset = assetsRepo.mergeDiscoveredAsset("10.10.1.1", {
      hostname: "core-sw-01",
      mac: "00:11:22:33:44:00",
      role: "switch",
      sourceMethod: "SNMP",
    });
    const rtrAsset = assetsRepo.mergeDiscoveredAsset("10.10.1.2", {
      hostname: "dist-rtr-02",
      mac: "00:11:22:33:55:01",
      role: "router",
      sourceMethod: "SNMP",
    });
    const dstHost = assetsRepo.mergeDiscoveredAsset("10.20.0.50", {
      hostname: "app-node-01",
      mac: "00:AA:BB:CC:DD:01",
      role: "server",
      sourceMethod: "SSH",
    });

    networkRepo.upsertInterfaces(swAsset.id, switchWalk.interfaces);
    networkRepo.upsertVlans(swAsset.id, switchWalk.vlans);
    if (switchWalk.stpBridge) networkRepo.upsertStpBridge(swAsset.id, switchWalk.stpBridge);
    networkRepo.upsertIpRoutes(swAsset.id, switchWalk.ipRoutes);
    networkRepo.upsertRoutingPeers(swAsset.id, switchWalk.routingPeers);

    networkRepo.upsertInterfaces(rtrAsset.id, [
      {
        if_index: 1,
        name: "eth0",
        description: "Uplink to core-sw-01",
        mac: "00:11:22:33:55:01",
        speed_mbps: 1000,
        admin_status: "up",
        oper_status: "up",
        vlan_id: null,
        is_uplink: true,
        duplex: "half", // deliberate mismatch vs Gi1/0/1 full duplex
        ip_address: "10.10.1.2",
        subnet_mask: "255.255.255.0",
        cidr: "10.10.1.0/24",
      },
      {
        if_index: 2,
        name: "eth1",
        description: "Server VLAN 200",
        mac: "00:11:22:33:55:02",
        speed_mbps: 10000,
        admin_status: "up",
        oper_status: "up",
        vlan_id: 200,
        is_uplink: false,
        duplex: "full",
        ip_address: "10.20.0.1",
        subnet_mask: "255.255.255.0",
        cidr: "10.20.0.0/24",
      },
    ]);
    networkRepo.upsertArpEntries(rtrAsset.id, [
      { ip_address: "10.20.0.50", mac_address: "00:AA:BB:CC:DD:01", interface_name: "eth1" },
    ]);
    networkRepo.upsertFdbEntries(swAsset.id, [
      { if_index: 3, port_name: "Gi1/0/12", mac_address: "00:AA:BB:CC:DD:01", vlan_id: 200 },
    ]);

    const stitcher = new TopologyStitcher(assetsRepo, networkRepo);
    stitcher.correlateSnmpDevice(swAsset, switchWalk);
    stitcher.correlateL3Gateways();

    const links = networkRepo.listTopologyLinks();
    assert.ok(links.some((l) => l.protocol === "LLDP" && l.notes.includes("duplex mismatch")));
    assert.ok(links.some((l) => l.protocol === "OSPF" && l.link_type === "L3"));
    assert.ok(links.some((l) => l.protocol === "BGP" && l.link_type === "L3"));
    assert.ok(links.some((l) => l.protocol === "Route" && l.link_type === "L3"));

    const pathTracer = new L3PathTracer(assetsRepo, networkRepo);
    const traceRes = await pathTracer.tracePath({
      source_ip: swAsset.ip,
      destination_ip: dstHost.ip,
      run_live_traceroute: false,
    });
    assert.equal(traceRes.reachable, true);
    assert.equal(traceRes.mode, "rib");
    assert.equal(traceRes.hops.length, 3);
    assert.equal(traceRes.hops[0].matched_route_cidr, "10.20.0.0/24");
    assert.equal(traceRes.hops[1].route_protocol, "connected");
    assert.equal(traceRes.hops[1].arp_mac, "00:AA:BB:CC:DD:01");
    assert.equal(traceRes.l2_destination_port?.port_name, "Gi1/0/12");

    // 4. Verify HTTP /api/topology & /api/tracer/l3-path
    const app = express();
    app.use(express.json());
    const testConfig = {
      isHostedPreview: false,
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
      aiModel: "gemini-4-hydrogen",
    };
    app.use("/api", (req: any, _res, next) => {
      req.user = { id: "u1", username: "admin", role: "admin" };
      next();
    });
    app.use("/api", createTopologyRouter(assetsRepo, networkRepo, opsRepo, testConfig));

    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const topoRes = await fetch(`${baseUrl}/api/topology`);
    assert.equal(topoRes.status, 200);
    const topoJson = (await topoRes.json()) as any;
    assert.ok(Array.isArray(topoJson.vlans) && topoJson.vlans.length >= 1);
    assert.ok(Array.isArray(topoJson.stpBridges) && topoJson.stpBridges.length >= 1);
    assert.ok(Array.isArray(topoJson.ipRoutes) && topoJson.ipRoutes.length >= 1);
    assert.ok(Array.isArray(topoJson.routingPeers) && topoJson.routingPeers.length >= 3);
    assert.ok(Array.isArray(topoJson.l3Subnets) && topoJson.l3Subnets.length >= 2);

    const l3Res = await fetch(`${baseUrl}/api/tracer/l3-path`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_ip: swAsset.ip, destination_ip: dstHost.ip }),
    });
    assert.equal(l3Res.status, 200);
    const l3Json = (await l3Res.json()) as any;
    assert.equal(l3Json.reachable, true);
    assert.equal(l3Json.hops.length, 3);

    db.close();
  } finally {
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Stage 6: SNMP octet counter deltas, AI local NL queries, and proactive insights", async () => {
  const { dir, dbPath } = makeTempDbPath("stage6");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const opsRepo = new OpsRepo(db);

    const sw = assetsRepo.mergeDiscoveredAsset("10.50.0.2", {
      hostname: "core-sw-02",
      role: "switch",
      state: "down",
      vendor: "Cisco",
      sourceMethod: "snmp",
    });
    const unk = assetsRepo.mergeDiscoveredAsset("10.50.0.99", {
      hostname: "10.50.0.99",
      role: "unknown",
      vendor: "Unknown",
      state: "up",
      sourceMethod: "ports",
      open_ports: [{ port: 23, protocol: "tcp", name: "telnet" }],
    });
    assert.ok(sw.id && unk.id);

    // First interface sample, backdated by 15 seconds to simulate polling interval
    networkRepo.upsertInterfaces(sw.id, [
      {
        name: "Gi1/0/1",
        if_index: 1,
        mac: "",
        ip_address: "",
        description: "",
        admin_status: "up",
        duplex: "full",
        is_uplink: false,
        speed_mbps: 1000,
        oper_status: "up",
        vlan_id: 1,
        in_octets: 1_000_000,
        out_octets: 500_000,
      },
    ]);
    const fifteenSecAgo = new Date(Date.now() - 15_000).toISOString();
    db.prepare("UPDATE interfaces SET last_seen = ? WHERE asset_id = ?").run(fifteenSecAgo, sw.id);

    // Second interface sample (+2.5MB in, +1.2MB out)
    networkRepo.upsertInterfaces(sw.id, [
      {
        name: "Gi1/0/1",
        if_index: 1,
        mac: "",
        ip_address: "",
        description: "",
        admin_status: "up",
        duplex: "full",
        is_uplink: false,
        speed_mbps: 1000,
        oper_status: "up",
        vlan_id: 1,
        in_octets: 3_500_000,
        out_octets: 1_700_000,
      },
    ]);

    const series = networkRepo.listSnmpTrafficSeries(24);
    assert.ok(series.length >= 1, "Expected SNMP traffic delta series entry");
    assert.equal(series[0].source, "snmp_octets");

    const ai = new AiAdvisorService(assetsRepo, networkRepo, auditRepo, opsRepo, {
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
      aiModel: "gemini-4-hydrogen",
      isHostedPreview: false,
      isStandaloneLocal: true,
    });

    const insights = ai.getNetworkInsights();
    assert.ok(insights.length >= 2, "Expected proactive unknown-device and offline-switch insights");

    const unknownAnswer = await ai.answerQuery("Show me all unknown devices");
    assert.equal(unknownAnswer.engine, "local");
    assert.ok(unknownAnswer.highlight_asset_ids.includes(unk.id));

    const offlineSwitchAnswer = await ai.answerQuery("Show all offline switches");
    assert.ok(offlineSwitchAnswer.highlight_asset_ids.includes(sw.id));

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});






