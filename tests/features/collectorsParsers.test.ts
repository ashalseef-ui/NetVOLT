import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { isPrivateRandomizedMac, lookupMacVendor } from "../../server/core/net/oui.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { DiffEngine } from "../../server/features/assets/diff.engine.js";
import { computeScanSafeLocalCidrs } from "../../server/features/discovery/collectors/arp/arp.collector.js";
import {
  parseBacnetIam,
  parseEtherNetIpListIdentity,
  parseIpmiRmcpPong,
  parseModbusDeviceIdResponse,
} from "../../server/features/discovery/collectors/industrial/industrial.collector.js";
import { parseSnmpWalkFixture } from "../../server/features/discovery/collectors/snmp/snmp.collector.js";
import { parseSshAuditOutput } from "../../server/features/discovery/collectors/ssh/ssh.collector.js";
import {
  extractUpnpXmlMetadata,
  parseMdnsResponsePacket,
} from "../../server/features/discovery/collectors/udp/udp.collector.js";
import { parseWindowsAuditJson } from "../../server/features/discovery/collectors/winrm/winrm.collector.js";
import { inferRoleFromPorts } from "../../server/features/discovery/host.scanner.js";
import { makeTempDbPath } from "../helpers/testEnv.js";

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
