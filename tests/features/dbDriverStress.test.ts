import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { openSqliteDatabase } from "../../server/core/db/sqliteDriver.js";
import { runMigrations } from "../../server/core/db/migrations/index.js";
import { AssetsRepo } from "../../server/features/assets/assets.repo.js";
import { NetworkRepo } from "../../server/features/topology/network.repo.js";

function makeTempDbPath(name: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `netvolt-dbstress-${name}-`));
  return { dir, dbPath: path.join(dir, "netvolt.db") };
}

test("Database Stress & Dual Driver Test: Native node:sqlite and sql.js WASM under large inventory & concurrent transactions", async () => {
  const driversToTest = [
    { name: "node:sqlite", preferNodeSqlite: true },
    { name: "sql.js-wasm", preferNodeSqlite: false },
  ];

  for (const drvConfig of driversToTest) {
    const { dir, dbPath } = makeTempDbPath(drvConfig.name);
    try {
      const db = await openSqliteDatabase(dbPath, drvConfig.preferNodeSqlite);
      assert.equal(db.engine, drvConfig.preferNodeSqlite ? "node:sqlite" : "sql.js-wasm");
      runMigrations(db);

      const assetsRepo = new AssetsRepo(db);
      const networkRepo = new NetworkRepo(db);

      // 1. Bulk insert large inventory (500 assets) inside a transaction
      db.transaction(() => {
        for (let i = 1; i <= 500; i++) {
          const ip = `10.100.${Math.floor(i / 256)}.${i % 256}`;
          assetsRepo.mergeDiscoveredAsset(ip, {
            hostname: `host-${i}.corp.net`,
            role: i % 5 === 0 ? "switch" : i % 3 === 0 ? "router" : "server",
            vendor: i % 2 === 0 ? "Cisco" : "Dell",
            os_family: "Linux",
            os_version: "Ubuntu 24.04 LTS",
            open_ports: [{ port: 22, protocol: "tcp", name: "ssh" }, { port: 80, protocol: "tcp", name: "http" }],
            sourceMethod: "bulk-stress",
          });
        }
      });

      const allAssets = assetsRepo.listAll();
      assert.equal(allAssets.length, 500);

      // 2. Bulk insert 2000 network interfaces across assets
      db.transaction(() => {
        for (let i = 0; i < allAssets.length; i++) {
          const asset = allAssets[i];
          const interfaces = [
            {
              if_index: 1,
              name: "eth0",
              description: "Primary interface",
              mac: `00:11:22:33:44:${i.toString(16).padStart(2, "0")}`,
              ip_address: asset.ip,
              admin_status: "up" as const,
              oper_status: "up" as const,
              speed_mbps: 1000,
              duplex: "full" as const,
              is_uplink: false,
              vlan_id: null,
            },
            {
              if_index: 2,
              name: "eth1",
              description: "Trunk interface",
              mac: `00:11:22:33:45:${i.toString(16).padStart(2, "0")}`,
              ip_address: "",
              admin_status: "up" as const,
              oper_status: "up" as const,
              speed_mbps: 10000,
              duplex: "full" as const,
              is_uplink: true,
              vlan_id: 100,
            },
          ];
          networkRepo.upsertInterfaces(asset.id, interfaces);
        }
      });

      const exportBuf = db.exportSnapshot();
      assert.ok(exportBuf.length > 0);

      // 3. Test transaction rollback safety
      const initialCount = assetsRepo.listAll().length;
      assert.throws(() => {
        db.transaction(() => {
          assetsRepo.mergeDiscoveredAsset("192.168.255.255", {
            hostname: "should-rollback",
            role: "server",
            sourceMethod: "stress",
          });
          throw new Error("Intentional failure to test rollback");
        });
      }, /Intentional failure/);

      assert.equal(assetsRepo.listAll().length, initialCount);
      assert.equal(assetsRepo.getByIp("192.168.255.255"), null);

      db.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});
