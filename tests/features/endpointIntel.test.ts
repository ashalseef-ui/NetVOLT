import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { AuditRepo } from "../../server/features/assets/audit.repo.js";
import { parseSshAuditOutput } from "../../server/features/discovery/collectors/ssh/ssh.collector.js";
import { parseWindowsAuditJson } from "../../server/features/discovery/collectors/winrm/winrm.collector.js";
import { EndpointIntelEngine } from "../../server/features/endpoint-intel/endpointIntel.engine.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";
import { makeTempDbPath } from "../helpers/testEnv.js";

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
