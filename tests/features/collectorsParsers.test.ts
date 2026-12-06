import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import express from "express";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { parsePortList } from "../../server/core/net/ipRange.js";
import { isPrivateRandomizedMac, lookupMacVendor } from "../../server/core/net/oui.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { createAssetsRouter } from "../../server/features/assets/assets.routes.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { DiffEngine } from "../../server/features/assets/diff.engine.js";
import { AuthRepo } from "../../server/features/auth/auth.repo.js";
import { AuthService } from "../../server/features/auth/auth.service.js";
import { initVaultCipher, setMasterPassphrase } from "../../server/features/auth/vault.crypto.js";
import { CredentialsRepo } from "../../server/features/credentials/credentials.repo.js";
import { computeScanSafeLocalCidrs } from "../../server/features/discovery/collectors/arp/arp.collector.js";
import {
  buildOpcUaHelloPacket,
  parseBacnetIam,
  parseEtherNetIpListIdentity,
  parseIpmiRmcpPong,
  parseModbusDeviceIdResponse,
  parseOpcUaAckResponse,
  probeModbusTcp,
  probeOpcUaHello,
} from "../../server/features/discovery/collectors/industrial/industrial.collector.js";
import { parseSnmpWalkFixture } from "../../server/features/discovery/collectors/snmp/snmp.collector.js";
import { parseSshAuditOutput } from "../../server/features/discovery/collectors/ssh/ssh.collector.js";
import {
  extractUpnpXmlMetadata,
  parseMdnsResponsePacket,
} from "../../server/features/discovery/collectors/udp/udp.collector.js";
import {
  buildAuditFromWsmanMap,
  parseWindowsAuditJson,
  parseWsmanXmlItems,
} from "../../server/features/discovery/collectors/winrm/winrm.collector.js";
import { DiscoveryRepo } from "../../server/features/discovery/discovery.repo.js";
import {
  inferRoleFromPorts,
  selectOrderedCredentialsForHost,
} from "../../server/features/discovery/host.scanner.js";
import { ScanCoordinator } from "../../server/features/discovery/scan.coordinator.js";
import { simulatePatchCompatibility } from "../../server/features/endpoint-intel/analyzers/patchSimulator.analyzer.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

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

test("Mobile & LAN discovery: RFC 1035 mDNS parser with compression pointers, UPnP XML, mobile OUIs, and role inference", () => {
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

  assert.equal(lookupMacVendor("F4:5C:89:11:22:33"), "Apple, Inc.");
  assert.equal(lookupMacVendor("20:64:32:44:55:66"), "Samsung Electronics");
  assert.equal(lookupMacVendor("A0:91:A2:AA:BB:CC"), "OnePlus Technology");
  assert.equal(isPrivateRandomizedMac("DA:12:34:56:78:9A"), true);
  assert.equal(lookupMacVendor("DA:12:34:56:78:9A"), "Private / Randomized Wi-Fi MAC");

  assert.equal(inferRoleFromPorts([{ port: 62078, protocol: "tcp", name: "iphone-sync" }]), "mobile");
  assert.equal(inferRoleFromPorts([{ port: 5555, protocol: "tcp", name: "adb" }]), "mobile");
  assert.equal(inferRoleFromPorts([], "Galaxy-S24-Ultra.local"), "mobile");
  assert.equal(inferRoleFromPorts([], "192.168.1.88", "OnePlus Technology"), "mobile");
});

test("Vault credential auto-matching orders by OS/ports and /api/devices/:id/audit defaults to auto-match unless __none__", async () => {
  const winFirst = selectOrderedCredentialsForHost(
    {
      credKind: null,
      credSecret: null,
      candidateCredentials: [
        { id: "c-snmp", name: "Core SNMP", kind: "snmp_v1v2", secret: { community: "public" } },
        { id: "c-ssh", name: "Linux SSH", kind: "ssh", secret: { username: "root", password: "pw" } },
        { id: "c-win-http", name: "Win HTTP", kind: "winrm", secret: { username: "admin", password: "pw", useHttps: false } },
        { id: "c-win-tls", name: "Win TLS", kind: "winrm", secret: { username: "admin", password: "pw", useHttps: true } },
      ],
    },
    [{ port: 445, protocol: "tcp", name: "SMB" }, { port: 5986, protocol: "tcp", name: "WinRM-HTTPS" }],
    "Windows Server 2022"
  );
  assert.equal(winFirst[0].id, "c-win-tls");
  assert.equal(winFirst[1].id, "c-win-http");

  const linuxFirst = selectOrderedCredentialsForHost(
    {
      credKind: null,
      credSecret: null,
      candidateCredentials: [
        { id: "c-win", name: "Win TLS", kind: "winrm", secret: { username: "admin", password: "pw", useHttps: true } },
        { id: "c-ssh", name: "Linux SSH", kind: "ssh", secret: { username: "ubuntu", password: "pw" } },
      ],
    },
    [{ port: 22, protocol: "tcp", name: "SSH" }],
    "Ubuntu 24.04"
  );
  assert.equal(linuxFirst[0].id, "c-ssh");

  const { dir, dbPath } = makeTempDbPath("audit-automatch");
  let httpServer: http.Server | null = null;
  try {
    initVaultCipher(dir);
    setMasterPassphrase("");
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const authRepo = new AuthRepo(db);

    credentialsRepo.saveCredentialProfile({
      name: "Lab SSH",
      kind: "ssh",
      secret: { username: "ops", password: "secret" },
    });
    credentialsRepo.saveCredentialProfile({
      name: "Lab WinRM",
      kind: "winrm",
      secret: { username: "Admin", password: "secret", useHttps: true },
    });

    const target = assetsRepo.mergeDiscoveredAsset("127.0.0.10", {
      hostname: "ep-audit-target",
      role: "workstation",
      sourceMethod: "TCP",
    });

    const testConfig = makeTestConfig(dir, dbPath);
    const authService = new AuthService(authRepo, settingsRepo, testConfig);
    authService.ensureDefaultAdmin();
    const adminSession = authService.login("admin", "admin");
    const coordinator = new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );

    const app = express();
    app.use(express.json());
    app.use("/api", (req: any, _res, next) => {
      req.user = authService.verifySession(adminSession.token);
      next();
    });
    app.use(
      "/api",
      createAssetsRouter(assetsRepo, networkRepo, auditRepo, discoveryRepo, credentialsRepo, coordinator)
    );
    httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer!.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Empty body defaults to auto-match across all saved Vault profiles & full endpoint protocols
    const autoRes = await fetch(`${baseUrl}/api/devices/${target.id}/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ports: "65531" }),
    });
    assert.equal(autoRes.status, 202);
    const autoPayload = (await autoRes.json()) as {
      credential_profile_name: string | null;
      scan: { id: string; credential_profile_id: string | null; methods: string[] };
    };
    assert.equal(autoPayload.scan.credential_profile_id, null);
    assert.equal(autoPayload.credential_profile_name, "Auto-match (2 saved)");
    assert.ok(autoPayload.scan.methods.includes("winrm"));
    assert.ok(autoPayload.scan.methods.includes("ssh"));

    // Explicit __none__ skips Vault
    const noneRes = await fetch(`${baseUrl}/api/devices/${target.id}/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ credential_profile_id: "__none__", methods: ["ports"], ports: "65531" }),
    });
    assert.equal(noneRes.status, 202);
    const nonePayload = (await noneRes.json()) as {
      credential_profile_name: string | null;
      scan: { id: string; credential_profile_id: string | null };
    };
    assert.equal(nonePayload.scan.credential_profile_id, "__none__");
    assert.equal(nonePayload.credential_profile_name, "Unauthenticated only");

    for (const sid of [autoPayload.scan.id, nonePayload.scan.id]) {
      for (let i = 0; i < 80; i++) {
        const st = discoveryRepo.getScan(sid);
        if (st && st.status !== "running") break;
        await new Promise((r) => setTimeout(r, 100));
      }
      coordinator.cancelScan(sid);
    }
    await new Promise((r) => setTimeout(r, 50));
    db.close();
  } finally {
    setMasterPassphrase("");
    if (httpServer) await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Commercial Endpoint Collectors: Enriched Windows JSON, WS-Man XML WMI fallback, Linux SSH telemetry, and Patch Simulator DIMM guard", async () => {
  // 1. Enriched Windows JSON payload
  const gb = 1024 ** 3;
  const winEnriched = parseWindowsAuditJson(
    JSON.stringify({
      hostname: "WS-CAD-04",
      domain: "CORP.LOCAL",
      loggedOnUser: "CORP\\m.ali",
      timezone: "(UTC+00:00) UTC",
      uuid: "4C4C4544-0038-3310-8052-B1C04F4A3333",
      osCaption: "Microsoft Windows 10 Enterprise",
      osVersion: "10.0.19045",
      osBuild: "19045",
      osArchitecture: "64-bit",
      manufacturer: "Dell Inc.",
      model: "Precision 3660",
      biosVersion: "2.18.0",
      cpus: [
        { name: "13th Gen Intel Core i7-13700K", manufacturer: "GenuineIntel", cores: 16, threads: 24, clockMhz: 3400, socket: "LGA1700", l3CacheKb: 30720 },
      ],
      memoryBytes: 32 * gb,
      memoryUsedBytes: 18 * gb,
      memoryFreeBytes: 14 * gb,
      memoryModules: [
        { slot: "DIMM_A1", capacityBytes: 16 * gb, speedMhz: 4800, manufacturer: "Micron", partNumber: "MTC8C1084S1UC48BA1", memoryType: 34 },
        { slot: "DIMM_B1", capacityBytes: 16 * gb, speedMhz: 4800, manufacturer: "Micron", partNumber: "MTC8C1084S1UC48BA1", memoryType: 34 },
      ],
      disks: [{ name: "C:", model: "System", fileSystem: "NTFS", sizeBytes: 1000 * gb, freeBytes: 250 * gb }],
      physicalDisks: [{ name: "Samsung SSD 980 PRO 1TB", model: "Samsung SSD 980 PRO 1TB", interfaceType: "NVMe", mediaType: "SSD", sizeBytes: 1000 * gb, deviceId: "\\\\.\\PHYSICALDRIVE0" }],
      gpus: [{ name: "NVIDIA RTX A4000", adapterRam: 4 * gb, driverVersion: "551.86", videoProcessor: "NVIDIA RTX A4000" }],
      appx: [{ name: "Microsoft.WindowsTerminal", version: "1.20.11381.0", publisher: "CN=Microsoft", arch: "x64" }],
      services: [
        { name: "Spooler", displayName: "Print Spooler", state: "Running", startMode: "Auto", startName: "LocalSystem" },
        { name: "RemoteRegistry", displayName: "Remote Registry", state: "Stopped", startMode: "Disabled", startName: "NT AUTHORITY\\LocalService" },
      ],
      shares: [{ name: "Engineering$", path: "D:\\Engineering", description: "CAD Assets" }],
      defender: { amServiceEnabled: true, realTimeProtectionEnabled: true, antivirusSignatureVersion: "1.421.11.0", firewallProfiles: "Domain:On Private:On Public:On" },
      localAdmins: [{ name: "CORP\\Domain Admins", objectClass: "Group", principalSource: "ActiveDirectory" }],
    })
  );

  assert.equal(winEnriched.success, true);
  assert.ok(winEnriched.hardware.some((h) => h.component_type === "cpu" && h.details.cores === 16 && h.details.threads === 24));
  const ramSummary = winEnriched.hardware.find((h) => h.component_type === "memory" && !h.details.is_module)!;
  assert.equal(ramSummary.details.used_bytes, 18 * gb);
  assert.equal(winEnriched.hardware.filter((h) => h.component_type === "memory" && h.details.is_module).length, 2);
  assert.ok(winEnriched.hardware.some((h) => h.component_type === "disk" && h.details.filesystem === "NTFS" && !h.details.is_physical_drive));
  assert.ok(winEnriched.hardware.some((h) => h.component_type === "disk" && h.details.is_physical_drive === true));
  assert.ok(winEnriched.hardware.some((h) => h.component_type === "gpu" && h.name === "NVIDIA RTX A4000"));
  assert.ok(winEnriched.software.some((s) => s.source_type === "appx" && s.name === "Microsoft.WindowsTerminal"));
  assert.ok(winEnriched.software.some((s) => s.source_type === "service" && s.version === "Stopped (Disabled)"));
  assert.ok(winEnriched.artifacts?.some((a) => a.artifact_kind === "security_control" && a.version === "Protected" && !a.is_unmanaged));
  assert.ok(winEnriched.artifacts?.some((a) => a.artifact_kind === "share" && a.name === "Engineering$" && !a.is_unmanaged));
  assert.ok(winEnriched.artifacts?.some((a) => a.artifact_kind === "local_admin" && a.name === "CORP\\Domain Admins"));

  // Ensure Patch Simulator ignores DIMM detail rows & physical disk rows via real SQLite persistence
  const { dir, dbPath } = makeTempDbPath("patch-sim-dimm");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const winAsset = assetsRepo.mergeDiscoveredAsset("10.0.0.50", {
      hostname: "WS-CAD-04",
      role: "workstation",
      os_family: "Windows",
      os_version: winEnriched.osVersion || "Windows 10",
      kernel_version: winEnriched.kernelVersion || "",
      architecture: "64-bit",
      firmware_version: "2.18.0",
      manufacturer: "Dell Inc.",
      model: "Precision 3660",
      sourceMethod: "WINRM",
    });
    auditRepo.replaceHardwareForAsset(winAsset.id, winEnriched.hardware);
    auditRepo.replaceSoftwareForAsset(winAsset.id, winEnriched.software);
    auditRepo.replaceArtifactsForAsset(winAsset.id, winEnriched.artifacts || []);

    const simCheck = simulatePatchCompatibility(assetsRepo, networkRepo, auditRepo, {
      target_scope: "windows",
      patch_name: "Win11 24H2",
      min_ram_gb: 36,
      min_free_disk_gb: 200,
    });
    // 32 GB summary RAM should fail >= 36 GB check (would falsely pass as 64 GB if DIMMs were summed!)
    assert.equal(simCheck.hosts[0].verdict, "blocked");
    assert.ok(simCheck.hosts[0].blockers.some((b) => /Insufficient RAM: 32\.0 GB/i.test(b)));
    assert.ok(!simCheck.hosts[0].blockers.some((b) => /Low free disk/i.test(b)));
    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 2. WS-Man SOAP XML parser + builder
  const wsmanOsXml = `<s:Envelope><s:Body><wsen:PullResponse><wsen:Items>
    <p:Win32_OperatingSystem>
      <p:Caption>Microsoft Windows Server 2022 Standard</p:Caption>
      <p:Version>10.0.20348</p:Version>
      <p:BuildNumber>20348</p:BuildNumber>
      <p:OSArchitecture>64-bit</p:OSArchitecture>
      <p:FreePhysicalMemory>4194304</p:FreePhysicalMemory>
      <p:CSName>DC-01</p:CSName>
    </p:Win32_OperatingSystem>
  </wsen:Items></wsen:PullResponse></s:Body></s:Envelope>`;
  const wsmanCsXml = `<wsen:Items><p:Win32_ComputerSystem>
    <p:Name>DC-01</p:Name><p:Domain>AD.CORP</p:Domain>
    <p:Manufacturer>HPE</p:Manufacturer><p:Model>ProLiant DL380 Gen10</p:Model>
    <p:TotalPhysicalMemory>17179869184</p:TotalPhysicalMemory>
  </p:Win32_ComputerSystem></wsen:Items>`;
  const wsmanDiskXml = `<wsen:Items><p:Win32_LogicalDisk>
    <p:DeviceID>C:</p:DeviceID><p:DriveType>3</p:DriveType><p:FileSystem>NTFS</p:FileSystem>
    <p:Size>214748364800</p:Size><p:FreeSpace>107374182400</p:FreeSpace><p:VolumeName>OS</p:VolumeName>
  </p:Win32_LogicalDisk></wsen:Items>`;
  const wsmanRes = buildAuditFromWsmanMap({
    Win32_OperatingSystem: parseWsmanXmlItems(wsmanOsXml, "Win32_OperatingSystem"),
    Win32_ComputerSystem: parseWsmanXmlItems(wsmanCsXml, "Win32_ComputerSystem"),
    Win32_LogicalDisk: parseWsmanXmlItems(wsmanDiskXml, "Win32_LogicalDisk"),
  });
  assert.equal(wsmanRes.hostname, "DC-01");
  assert.equal(wsmanRes.domainWorkgroup, "AD.CORP");
  assert.equal(wsmanRes.hardware.find((h) => h.component_type === "memory")?.details.free_bytes, 4194304 * 1024);
  assert.equal(wsmanRes.hardware.find((h) => h.component_type === "disk")?.details.filesystem, "NTFS");

  // 3. Enriched Linux SSH telemetry parser
  const linuxEnriched = parseSshAuditOutput(
    `===HOSTNAME===
db-prod-01.infra.local
===OS===
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===KERNEL===
6.8.0-45-generic
x86_64
up 24 days, 3 hours
===CPU===
Architecture:                    x86_64
Vendor ID:                       AuthenticAMD
Model name:                      AMD EPYC 9354P 32-Core Processor
CPU(s):                          64
Thread(s) per core:              2
Core(s) per socket:              32
Socket(s):                       1
L3 cache:                        256 MiB
===MEM===
Mem: 137438953472 85899345920 17179869184 51539607552
Swap: 8589934592 1073741824 7516192768
===MEM_SLOTS===
Memory Device
\tSize: 32768 MB
\tLocator: DIMM_A1
\tType: DDR5
\tSpeed: 4800 MT/s
\tManufacturer: Samsung
\tSerial Number: SN1001
\tPart Number: M321R4GA3BB6-CQK
Memory Device
\tSize: 32768 MB
\tLocator: DIMM_B1
\tType: DDR5
\tSpeed: 4800 MT/s
\tManufacturer: Samsung
\tSerial Number: SN1002
\tPart Number: M321R4GA3BB6-CQK
===DISK===
/dev/nvme0n1p2 ext4 499963174912 145000000000 329463174912 31% /
/dev/nvme1n1p1 xfs 1999844147200 400000000000 1599844147200 20% /var/lib/postgresql
===BLKDEV===
nvme0n1 500107862016 nvme 0 S5GXNG0R Samsung SSD 980 PRO
===GPU===
01:00.0 VGA compatible controller [0300]: NVIDIA Corporation AD102GL [L40S]
===PKG===
postgresql-16\t16.4-1\tPostgreSQL Global Development Group
===EXTRA_PKG===
certbot\t2.11.0\tCanonical Snap
org.gimp.GIMP\t2.10.38\tflathub
===SVC===
postgresql.service loaded active running PostgreSQL RDBMS
fail2ban.service loaded active exited Ban hosts
cups.service loaded inactive dead CUPS Scheduler
===POSTURE===
FW|Status: active
MAC|Enforcing
EXPORT|/srv/nfs|10.0.0.0/24(rw,sync)
LOCALUSER|ops|/home/ops|/bin/bash`,
    "ssh-ed25519 AAAAC3"
  );
  assert.equal(linuxEnriched.success, true);
  assert.equal(linuxEnriched.hardware.find((h) => h.component_type === "cpu")?.details.cores, 32);
  assert.equal(linuxEnriched.hardware.find((h) => h.component_type === "memory" && !h.details.is_module)?.details.swap_total_bytes, 8589934592);
  assert.equal(linuxEnriched.hardware.filter((h) => h.component_type === "memory" && h.details.is_module).length, 2);
  assert.ok(linuxEnriched.hardware.some((h) => h.component_type === "disk" && h.details.filesystem === "xfs"));
  assert.ok(linuxEnriched.hardware.some((h) => h.component_type === "disk" && h.details.is_physical_drive === true));
  assert.ok(linuxEnriched.hardware.some((h) => h.component_type === "gpu" && h.name.includes("NVIDIA")));
  assert.ok(linuxEnriched.software.some((s) => s.source_type === "snap" && s.name === "certbot"));
  assert.ok(linuxEnriched.software.some((s) => s.source_type === "service" && s.name === "cups.service" && s.version === "dead"));
  assert.ok(linuxEnriched.artifacts?.some((a) => a.artifact_kind === "security_control" && /Host Firewall/i.test(a.name)));
  assert.ok(linuxEnriched.artifacts?.some((a) => a.artifact_kind === "share" && a.name === "/srv/nfs"));
  assert.ok(linuxEnriched.artifacts?.some((a) => a.artifact_kind === "local_admin" && a.name === "ops"));
});

test("Hardened OT framing, BACnet routed I-Am, IPMI ASF 0x06, OPC-UA HEL/ACK, and Q-BRIDGE TimeFilter.VID SNMP parsing", async () => {
  // 1. Truncated Modbus response is rejected until full MBAP length arrives
  const modbusFull = Buffer.concat([
    Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 26, 0x01, 0x2b, 0x0e, 0x01, 0x81, 0x00, 0x00, 0x02]),
    Buffer.from([0x00, 4]),
    Buffer.from("WAGO", "utf8"),
    Buffer.from([0x01, 10]),
    Buffer.from("750-8212  ", "utf8"),
  ]);
  assert.equal(parseModbusDeviceIdResponse(modbusFull.subarray(0, 18)), null);
  const modbusComplete = parseModbusDeviceIdResponse(modbusFull);
  assert.equal(modbusComplete?.vendor, "WAGO");
  assert.equal(modbusComplete?.details?.verification, "protocol_verified");

  // Local TCP fragmented Modbus server test: verifies probeModbusTcp waits for full MBAP frame
  const mbServer = net.createServer((sock) => {
    sock.once("data", () => {
      sock.write(modbusFull.subarray(0, 16));
      setTimeout(() => sock.write(modbusFull.subarray(16)), 20);
    });
  });
  await new Promise<void>((r) => mbServer.listen(0, "127.0.0.1", r));
  const mbPort = (mbServer.address() as net.AddressInfo).port;
  try {
    const mbLive = await probeModbusTcp("127.0.0.1", mbPort, 800);
    assert.equal(mbLive?.vendor, "WAGO");
    assert.equal(mbLive?.productCode, "750-8212");
  } finally {
    await new Promise<void>((r) => mbServer.close(() => r()));
  }

  // 2. IPMI ASF RMCP class 0x06 pong
  const asfPong = Buffer.alloc(28, 0);
  asfPong[0] = 0x06;
  asfPong[3] = 0x06; // standard ASF class
  asfPong[8] = 0x40;
  asfPong.writeUInt32BE(4542, 12);
  asfPong[16] = 0x80;
  const asfRes = parseIpmiRmcpPong(asfPong);
  assert.equal(asfRes?.protocol, "ipmi");
  assert.equal(asfRes?.details?.rmcp_class, 0x06);

  // 3. BACnet Forwarded-NPDU (0x04) with DNET/SNET containing decoy 0x10,0x00 + opening/closing context tags
  const bacnetRouted = Buffer.from([
    0x81, 0x04, 0x00, 0x24, // Forwarded-NPDU
    10, 0, 0, 5, 0xba, 0xc0, // orig IP + port (6 bytes -> NPDU starts at offset 10)
    0x01, 0x28, // NPDU v1 + DNET + SNET
    0x10, 0x00, 0x01, 0xaa, // DNET=0x1000 (decoy!), DLEN=1, DADR=0xaa
    0x00, 0x02, 0x01, 0xbb, // SNET=2, SLEN=1, SADR=0xbb
    0xfe, // Hop count = 254
    0x10, 0x00, // Real Unconfirmed-Request I-Am
    0xc4, 0x02, 0x00, 0x12, 0x34, // Device 0x1234 = 4660
    0x22, 0x04, 0x00, // Max APDU = 1024
    0x91, 0x00, // Segmentation = both
    0x21, 0x0a, // Vendor 10 = Schneider Electric
  ]);
  const bacRoutedParsed = parseBacnetIam(bacnetRouted);
  assert.equal(bacRoutedParsed?.deviceId, "4660");
  assert.equal(bacRoutedParsed?.vendor, "Schneider Electric");

  // Reject NPDU network layer message (bit 7 = 0x80) even if body has 0x10 0x00
  const bacNetLayer = Buffer.from([
    0x81, 0x0b, 0x00, 0x0c,
    0x01, 0x80, 0x01, 0x10, 0x00, 0xc4, 0x02, 0x00, 0x00, 0x01,
  ]);
  assert.equal(parseBacnetIam(bacNetLayer), null);

  // 4. OPC-UA HEL -> ACKF verification over local TCP socket
  const hel = buildOpcUaHelloPacket("opc.tcp://127.0.0.1:4840");
  assert.equal(hel.subarray(0, 4).toString("ascii"), "HELF");
  const ackPkt = Buffer.alloc(28, 0);
  ackPkt.write("ACKF", 0, "ascii");
  ackPkt.writeUInt32LE(28, 4);
  ackPkt.writeUInt32LE(0, 8);
  ackPkt.writeUInt32LE(65536, 12);
  ackPkt.writeUInt32LE(65536, 16);
  const parsedAck = parseOpcUaAckResponse(ackPkt, 4840);
  assert.equal(parsedAck?.protocol, "opcua");
  assert.equal(parsedAck?.details?.verification, "protocol_verified");

  const uaServer = net.createServer((sock) => {
    sock.once("data", () => sock.write(ackPkt));
  });
  await new Promise<void>((r) => uaServer.listen(0, "127.0.0.1", r));
  const uaPort = (uaServer.address() as net.AddressInfo).port;
  try {
    const uaLive = await probeOpcUaHello("127.0.0.1", uaPort, 800);
    assert.equal(uaLive?.details?.verification, "protocol_verified");
  } finally {
    await new Promise<void>((r) => uaServer.close(() => r()));
  }

  // 5. SNMP Q-BRIDGE TimeFilter.VID indexing
  const qbridge = parseSnmpWalkFixture([
    { oid: "1.3.6.1.2.1.1.1.0", value: "Cisco IOS Switch" },
    { oid: "1.3.6.1.2.1.17.7.1.4.3.1.1.20", value: "OT_CONTROL" },
    { oid: "1.3.6.1.2.1.17.7.1.4.2.1.3.0.30", value: Buffer.from([0xc0]) },
  ]);
  assert.ok(qbridge.vlans.some((v) => v.vlan_id === 20 && v.name === "OT_CONTROL"));
  assert.ok(qbridge.vlans.some((v) => v.vlan_id === 30));
});

test("ScanCoordinator: supports mid-scan cancellation and per-host fault isolation", async () => {
  const { dir, dbPath } = makeTempDbPath("coord-resilience");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const testConfig = makeTestConfig(dir, dbPath);

    // Stub assetsRepo.getByIp to fail only for 127.0.0.2 while allowing 127.0.0.1 to complete
    const origGetByIp = assetsRepo.getByIp.bind(assetsRepo);
    assetsRepo.getByIp = (ip: string) => {
      if (ip === "127.0.0.2") {
        throw new Error("Simulated single-host repo exception");
      }
      return origGetByIp(ip);
    };

    const coordinator = new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );

    const faultScan = await coordinator.startScan({
      targets: ["127.0.0.2", "127.0.0.1"],
      methods: ["icmp"],
      ports: "",
      credential_profile_id: "__none__",
    });

    let settledFault: any;
    for (let i = 0; i < 60; i++) {
      settledFault = discoveryRepo.getScan(faultScan.id);
      if (settledFault && settledFault.status !== "running") break;
      await new Promise((r) => setTimeout(r, 80));
    }
    assert.equal(settledFault?.status, "completed");
    assert.ok(settledFault?.logs?.some((l: any) => l.message.includes("Simulated single-host repo exception")));

    // Verify immediate cancelScan transitions to cancelled cleanly without worker crashes
    const cancelTarget = await coordinator.startScan({
      targets: ["192.0.2.1-192.0.2.30"],
      methods: ["ports"],
      ports: "65531,65532",
      credential_profile_id: "__none__",
    });
    const cancelledOk = coordinator.cancelScan(cancelTarget.id);
    assert.equal(cancelledOk, true);
    await new Promise((r) => setTimeout(r, 150));
    const cancelledState = discoveryRepo.getScan(cancelTarget.id);
    assert.equal(cancelledState?.status, "cancelled");
    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ScanCoordinator enforces total port cap, duplicate detection, max active scans, and bounded job queue", async () => {
  assert.throws(
    () => parsePortList("1-900,1001-1900,2001-2300"),
    /Total unique ports cannot exceed 2000/i
  );

  const { dir, dbPath } = makeTempDbPath("scan-limits");
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const auditRepo = new AuditRepo(db);
    const discoveryRepo = new DiscoveryRepo(db);
    const credentialsRepo = new CredentialsRepo(db);
    const settingsRepo = new SettingsRepo(db);
    const testConfig = makeTestConfig(dir, dbPath);

    const coordinator = new ScanCoordinator(
      assetsRepo,
      networkRepo,
      auditRepo,
      discoveryRepo,
      credentialsRepo,
      settingsRepo,
      testConfig
    );

    const launched: string[] = [];
    // Launch 2 active + 4 queued scans (total capacity 6)
    for (let i = 1; i <= 6; i++) {
      const s = await coordinator.startScan({
        targets: [`192.0.2.${i}-192.0.2.${i + 20}`],
        methods: ["ports"],
        ports: "65531,65532",
        credential_profile_id: "__none__",
      });
      launched.push(s.id);
      if (i <= 2) assert.equal(s.status, "running");
      else assert.equal(s.status, "queued");
    }

    // Duplicate of an active/queued scan must be rejected
    await assert.rejects(
      () =>
        coordinator.startScan({
          targets: ["192.0.2.1-192.0.2.21"],
          methods: ["ports"],
          ports: "65531,65532",
          credential_profile_id: "__none__",
        }),
      /SCAN_DUPLICATE/
    );

    // 7th distinct scan must be rejected because queue is full (2 active + 4 queued)
    await assert.rejects(
      () =>
        coordinator.startScan({
          targets: ["192.0.2.99-192.0.2.119"],
          methods: ["ports"],
          ports: "65531,65532",
          credential_profile_id: "__none__",
        }),
      /SCAN_QUEUE_FULL/
    );

    coordinator.cancelAllActiveScans("Test teardown");
    await new Promise((r) => setTimeout(r, 120));

    // Hard target limit (> 4096 hosts) must be rejected even if confirm_large_scan is true
    await assert.rejects(
      () =>
        coordinator.startScan({
          targets: ["10.0.0.0/16"],
          methods: ["icmp"],
          ports: "",
          confirm_large_scan: true,
        }),
      /exceeding cap|exceeds|4096/i
    );

    db.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});



