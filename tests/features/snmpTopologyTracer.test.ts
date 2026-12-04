import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import express from "express";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { parseSnmpWalkFixture } from "../../server/features/discovery/collectors/snmp/snmp.collector.js";
import { parseSshAuditOutput } from "../../server/features/discovery/collectors/ssh/ssh.collector.js";
import { parseWindowsAuditJson } from "../../server/features/discovery/collectors/winrm/winrm.collector.js";
import { SettingsRepo } from "../../server/features/ops/settings.repo.js";
import { L3PathTracer } from "../../server/features/topology/l3.pathTracer.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { PortMapper } from "../../server/features/topology/port.mapper.js";
import { createTopologyRouter } from "../../server/features/topology/topology.routes.js";
import { TopologyStitcher } from "../../server/features/topology/topology.stitcher.js";
import { makeTempDbPath, makeTestConfig } from "../helpers/testEnv.js";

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

test("Stage 8: L1/L2/L3 SNMP/SSH/WinRM telemetry, TopologyStitcher, L3PathTracer, and API routes", async () => {
  const { dir, dbPath } = makeTempDbPath("stage8-l1l2l3");
  let httpServer: http.Server | null = null;
  try {
    const db = await openSqliteDatabase(dbPath, true);
    runMigrations(db);
    const assetsRepo = new AssetsRepo(db);
    const networkRepo = new NetworkRepo(db);
    const settingsRepo = new SettingsRepo(db);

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
    const testConfig = makeTestConfig(dir, dbPath);
    app.use("/api", (req: any, _res, next) => {
      req.user = { id: "u1", username: "admin", role: "admin" };
      next();
    });
    app.use("/api", createTopologyRouter(assetsRepo, networkRepo, settingsRepo, testConfig));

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
