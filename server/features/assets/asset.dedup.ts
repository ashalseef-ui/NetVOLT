import { SqliteDriver } from "../../core/db/sqliteDriver.js";
import { isPrivateRandomizedMac } from "../../core/net/oui.js";
import { Asset } from "../../core/types/domain.js";
import type { AssetsRepo } from "./assets.repo.js";

export interface DeduplicateResult {
  mergedAssets: number;
  removedDuplicateSubnets: number;
  normalizedFields: number;
  orphansRemoved: number;
}

/**
 * Deduplicates physical assets sharing identical valid non-randomized MACs
 * (e.g., DHCP lease renumbering where the older IP went down/stale or holds partial metadata),
 * deduplicates identical CIDR subnets, normalizes Unknown/empty mac & vendor to N/A,
 * and prunes orphaned child records.
 */
export function deduplicateAssetInventory(
  db: SqliteDriver,
  assetsRepo: AssetsRepo
): DeduplicateResult {
  let mergedAssets = 0;
  let removedDuplicateSubnets = 0;
  let normalizedFields = 0;
  let orphansRemoved = 0;

  db.transaction(() => {
    // 1. Normalize any residual 'Unknown' / 'Unknown Vendor' / empty mac or vendor fields to 'N/A'
    const normMac = db
      .prepare("UPDATE assets SET mac = 'N/A' WHERE mac = '' OR mac IN ('Unknown', 'unknown', 'Unknown Vendor')")
      .run();
    const normVendor = db
      .prepare("UPDATE assets SET vendor = 'N/A' WHERE vendor = '' OR vendor IN ('Unknown', 'unknown', 'Unknown Vendor')")
      .run();
    normalizedFields = normMac.changes + normVendor.changes;

    // 2. Group assets by valid, globally unique (non-randomized) MAC address
    const allAssets = assetsRepo.listAll();
    const byMac = new Map<string, Asset[]>();
    for (const a of allAssets) {
      const macUpper = (a.mac || "").trim().toUpperCase();
      if (
        !macUpper ||
        macUpper === "N/A" ||
        macUpper === "00:00:00:00:00:00" ||
        !/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(macUpper) ||
        isPrivateRandomizedMac(macUpper)
      ) {
        continue;
      }
      const list = byMac.get(macUpper) || [];
      list.push(a);
      byMac.set(macUpper, list);
    }

    for (const group of byMac.values()) {
      if (group.length < 2) continue;
      // Prefer online/active, then newest last_seen
      const sorted = [...group].sort((a, b) => {
        const stateScore = (x: Asset) => (x.state === "up" ? 2 : 0) + (x.lifecycle_state === "active" ? 1 : 0);
        const sDiff = stateScore(b) - stateScore(a);
        if (sDiff !== 0) return sDiff;
        const tA = new Date(a.last_seen).getTime() || 0;
        const tB = new Date(b.last_seen).getTime() || 0;
        return tB - tA;
      });

      const keeper = sorted[0];
      for (let i = 1; i < sorted.length; i++) {
        const dup = sorted[i];
        // Only merge safely when duplicate is offline/stale OR shares the same hostname (or lacks a conflicting hostname)
        const sameOrMissingHost =
          !dup.hostname ||
          !keeper.hostname ||
          dup.hostname.toLowerCase() === keeper.hostname.toLowerCase();
        if (dup.state === "up" && keeper.state === "up" && !sameOrMissingHost) {
          continue;
        }

        // Merge open_ports & industrial_info & non-empty fields into keeper
        const mergedKeeper = assetsRepo.mergeDiscoveredAsset(keeper.ip, {
          hostname: dup.hostname || undefined,
          mac: dup.mac !== "N/A" ? dup.mac : undefined,
          vendor: dup.vendor !== "N/A" ? dup.vendor : undefined,
          role: dup.role !== "unknown" ? dup.role : undefined,
          os_family: dup.os_family || undefined,
          os_version: dup.os_version || undefined,
          kernel_version: dup.kernel_version || undefined,
          architecture: dup.architecture || undefined,
          firmware_version: dup.firmware_version || undefined,
          domain_workgroup: dup.domain_workgroup || undefined,
          uptime: dup.uptime || undefined,
          manufacturer: dup.manufacturer || undefined,
          model: dup.model || undefined,
          serial_number: dup.serial_number || undefined,
          open_ports: dup.open_ports,
          industrial_info: dup.industrial_info,
          snmp: dup.snmp,
          ssh_host_key: dup.ssh_host_key,
          sourceMethod: dup.source || "dedup",
          state: keeper.state,
        });

        // Preserve user-edited asset_tag, tags, notes if missing on keeper
        if (!mergedKeeper.asset_tag && dup.asset_tag) {
          assetsRepo.updateUserFields(mergedKeeper.ip, { asset_tag: dup.asset_tag });
        }
        if (dup.notes && !mergedKeeper.notes) {
          assetsRepo.updateUserFields(mergedKeeper.ip, { notes: dup.notes });
        }
        if (dup.tags.length > 0) {
          const combinedTags = Array.from(new Set([...mergedKeeper.tags, ...dup.tags]));
          assetsRepo.updateUserFields(mergedKeeper.ip, { tags: combinedTags });
        }

        db.prepare("DELETE FROM topology_links WHERE source_asset_id = ? OR target_asset_id = ?")
          .run(dup.id, dup.id);
        db.prepare("DELETE FROM assets WHERE id = ?").run(dup.id);
        mergedAssets++;
      }
    }

    // 3. Deduplicate subnets with identical CIDR
    const subnets = db
      .prepare("SELECT id, cidr FROM subnets ORDER BY created_at ASC")
      .all<{ id: string; cidr: string }>();
    const seenCidrs = new Set<string>();
    const delSubStmt = db.prepare("DELETE FROM subnets WHERE id = ?");
    for (const s of subnets) {
      const normCidr = s.cidr.trim().toLowerCase();
      if (seenCidrs.has(normCidr)) {
        delSubStmt.run(s.id);
        removedDuplicateSubnets++;
      } else {
        seenCidrs.add(normCidr);
      }
    }

    // 4. Prune orphaned rows
    const orphanTables = [
      "interfaces",
      "fdb_entries:switch_asset_id",
      "arp_entries:router_asset_id",
      "hardware_components",
      "software_items",
      "asset_snapshots",
      "change_events",
      "endpoint_connections",
      "endpoint_artifacts",
      "vlans",
      "stp_bridges",
      "ip_routes",
      "routing_peers",
      "snmp_traffic_history",
    ];
    for (const entry of orphanTables) {
      const [tbl, col = "asset_id"] = entry.split(":");
      const info = db
        .prepare(`DELETE FROM ${tbl} WHERE ${col} NOT IN (SELECT id FROM assets)`)
        .run();
      orphansRemoved += info.changes;
    }
    const linkOrphans = db
      .prepare(
        "DELETE FROM topology_links WHERE source_asset_id NOT IN (SELECT id FROM assets) OR target_asset_id NOT IN (SELECT id FROM assets)"
      )
      .run();
    orphansRemoved += linkOrphans.changes;
    const logOrphans = db
      .prepare("DELETE FROM scan_logs WHERE scan_id NOT IN (SELECT id FROM scans)")
      .run();
    orphansRemoved += logOrphans.changes;
  });

  return {
    mergedAssets,
    removedDuplicateSubnets,
    normalizedFields,
    orphansRemoved,
  };
}
