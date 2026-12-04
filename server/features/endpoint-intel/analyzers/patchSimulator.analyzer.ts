import { AssetsRepo } from "../../assets/assets.repo.js";
import { AuditRepo } from "../../assets/audit.repo.js";
import { NetworkRepo } from "../../topology/network.repo.js";
import {
  EndpointArtifact,
  HardwareComponent,
  PatchSimulationHostResult,
  PatchSimulationRuleInput,
  SoftwareItem,
} from "../../../core/types/domain.js";
import { compareVersionStrings, normText } from "./shared.js";

function countTopologyDownstream(
  rootAssetId: string,
  adjacency: Map<string, string[]>
): number {
  const visited = new Set<string>([rootAssetId]);
  const queue: string[] = [rootAssetId];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const next of adjacency.get(cur) || []) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
      }
    }
  }
  return Math.max(0, visited.size - 1);
}

export function simulatePatchCompatibility(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo,
  input: PatchSimulationRuleInput
) {
  const allAssets = assetsRepo.listAll();
  const assetById = new Map(allAssets.map((a) => [a.id, a]));
  const allLinks = networkRepo.listTopologyLinks();
  const adjacency = new Map<string, string[]>();
  for (const l of allLinks) {
    if (l.stale) continue;
    const list = adjacency.get(l.source_asset_id) || [];
    list.push(l.target_asset_id);
    adjacency.set(l.source_asset_id, list);
  }
  const allHw = auditRepo.listHardware();
  const allSw = auditRepo.listSoftware();
  const allConns = auditRepo.listConnections();
  const allArtifacts = auditRepo.listArtifacts();

  const hwByAsset = new Map<string, HardwareComponent[]>();
  for (const h of allHw) {
    const list = hwByAsset.get(h.asset_id) || [];
    list.push(h);
    hwByAsset.set(h.asset_id, list);
  }

  const swByAsset = new Map<string, SoftwareItem[]>();
  for (const s of allSw) {
    const list = swByAsset.get(s.asset_id) || [];
    list.push(s);
    swByAsset.set(s.asset_id, list);
  }

  const artByAsset = new Map<string, EndpointArtifact[]>();
  for (const art of allArtifacts) {
    const list = artByAsset.get(art.asset_id) || [];
    list.push(art);
    artByAsset.set(art.asset_id, list);
  }

  const selectedAssets = allAssets.filter((a) => {
    if (input.target_scope === "linux") {
      const txt = `${a.os_family} ${a.os_version}`.toLowerCase();
      return (
        txt.includes("linux") ||
        txt.includes("ubuntu") ||
        txt.includes("debian") ||
        txt.includes("rhel") ||
        txt.includes("alpine")
      );
    }
    if (input.target_scope === "windows") {
      const txt = `${a.os_family} ${a.os_version}`.toLowerCase();
      return txt.includes("windows");
    }
    if (input.target_scope === "role" && input.target_role) {
      return a.role === input.target_role;
    }
    if (input.target_scope === "custom" && input.target_asset_ids?.length) {
      return input.target_asset_ids.includes(a.id) || input.target_asset_ids.includes(a.ip);
    }
    return true;
  });

  const hostResults: PatchSimulationHostResult[] = [];
  let readyCount = 0;
  let warningCount = 0;
  let blockedCount = 0;
  let totalInboundDependents = 0;

  for (const a of selectedAssets) {
    const hw = hwByAsset.get(a.id) || [];
    const sw = swByAsset.get(a.id) || [];
    const arts = artByAsset.get(a.id) || [];

    const passed: string[] = [];
    const blockers: string[] = [];
    const warnings: string[] = [];

    if (input.min_ram_gb && input.min_ram_gb > 0) {
      const summaryMem = hw.filter(
        (h) => h.component_type === "memory" && h.capacity_bytes && !h.details?.is_module
      );
      const memComps =
        summaryMem.length > 0
          ? summaryMem
          : hw.filter((h) => h.component_type === "memory" && h.capacity_bytes);
      const totalRamBytes = memComps.reduce((sum, h) => sum + (h.capacity_bytes || 0), 0);
      if (totalRamBytes === 0) {
        warnings.push(`RAM capacity unverified (run SSH/WinRM/SNMP audit; requires >= ${input.min_ram_gb} GB)`);
      } else {
        const ramGb = totalRamBytes / 1024 ** 3;
        if (ramGb + 0.05 < input.min_ram_gb) {
          blockers.push(`Insufficient RAM: ${ramGb.toFixed(1)} GB < ${input.min_ram_gb} GB required`);
        } else {
          passed.push(`RAM ${ramGb.toFixed(1)} GB >= ${input.min_ram_gb} GB`);
        }
      }
    }

    if (input.min_free_disk_gb && input.min_free_disk_gb > 0) {
      const disks = hw.filter(
        (h) => h.component_type === "disk" && !h.details?.is_physical_drive
      );
      const freeBytesList = disks
        .map((d) => {
          if (typeof d.details?.free_bytes === "number") return d.details.free_bytes;
          if (d.capacity_bytes && typeof d.details?.used_bytes === "number") {
            return Math.max(0, d.capacity_bytes - d.details.used_bytes);
          }
          return null;
        })
        .filter((v): v is number => v !== null);

      if (freeBytesList.length === 0) {
        warnings.push(`Free disk unverified (requires >= ${input.min_free_disk_gb} GB free)`);
      } else {
        const maxFreeGb = Math.max(...freeBytesList) / 1024 ** 3;
        if (maxFreeGb < input.min_free_disk_gb) {
          blockers.push(`Low free disk: ${maxFreeGb.toFixed(1)} GB < ${input.min_free_disk_gb} GB required`);
        } else {
          passed.push(`Free disk ${maxFreeGb.toFixed(1)} GB >= ${input.min_free_disk_gb} GB`);
        }
      }
    }

    if (input.required_arch && input.required_arch.trim()) {
      const reqArch = normText(input.required_arch);
      const actualArch = normText(a.architecture || "");
      if (!actualArch) {
        warnings.push(`CPU architecture unknown (requires ${input.required_arch})`);
      } else {
        const archMatches =
          actualArch.includes(reqArch) ||
          (reqArch === "x86_64" && (actualArch.includes("amd64") || actualArch.includes("64-bit"))) ||
          (reqArch === "64-bit" && (actualArch.includes("x86_64") || actualArch.includes("amd64")));
        if (!archMatches) {
          blockers.push(`Architecture mismatch: ${a.architecture} != ${input.required_arch}`);
        } else {
          passed.push(`Architecture ${a.architecture}`);
        }
      }
    }

    if (input.required_os_contains && input.required_os_contains.trim()) {
      const q = normText(input.required_os_contains);
      const osStr = normText(`${a.os_family} ${a.os_version}`);
      if (!osStr.trim()) {
        warnings.push(`OS release unknown (expected "${input.required_os_contains}")`);
      } else if (!osStr.includes(q)) {
        blockers.push(`OS mismatch: "${a.os_version || a.os_family}" does not match "${input.required_os_contains}"`);
      } else {
        passed.push(`OS matches "${input.required_os_contains}"`);
      }
    }

    if (input.min_kernel_prefix && input.min_kernel_prefix.trim()) {
      if (!a.kernel_version) {
        warnings.push(`Kernel/build unknown (requires >= ${input.min_kernel_prefix})`);
      } else if (compareVersionStrings(a.kernel_version, input.min_kernel_prefix) < 0) {
        blockers.push(`Kernel/build ${a.kernel_version} < ${input.min_kernel_prefix}`);
      } else {
        passed.push(`Kernel/build ${a.kernel_version} >= ${input.min_kernel_prefix}`);
      }
    }

    for (const reqSw of input.required_software || []) {
      const reqName = reqSw.name.trim();
      if (!reqName) continue;
      const matched = sw.find((s) => normText(s.name).includes(normText(reqName)));
      if (!matched) {
        blockers.push(`Missing prerequisite: ${reqName}`);
      } else if (reqSw.min_version && reqSw.min_version.trim()) {
        if (!matched.version || compareVersionStrings(matched.version, reqSw.min_version) < 0) {
          blockers.push(
            `${matched.name} version ${matched.version || "unknown"} < ${reqSw.min_version} required`
          );
        } else {
          passed.push(`${matched.name} ${matched.version} >= ${reqSw.min_version}`);
        }
      } else {
        passed.push(`Prerequisite installed: ${matched.name}`);
      }
    }

    for (const blk of input.blocking_software || []) {
      const q = blk.trim();
      if (!q) continue;
      const matched = sw.find((s) => normText(s.name).includes(normText(q)));
      if (matched) {
        blockers.push(`Conflicting software present: ${matched.name} (${matched.version || "installed"})`);
      } else {
        passed.push(`No conflict with "${q}"`);
      }
    }

    if (input.flag_unmanaged_ghosts) {
      const unmanaged = arts.filter((art) => art.is_unmanaged);
      if (unmanaged.length > 0) {
        warnings.push(
          `${unmanaged.length} unmanaged/ghost runtime(s) or portable binaries (${unmanaged
            .slice(0, 2)
            .map((u) => u.name)
            .join(", ")})`
        );
      }
    }

    const inboundDeps = allConns
      .filter((c) => c.state !== "LISTEN" && c.remote_ip === a.ip && c.asset_id !== a.id)
      .map((c) => {
        const src = assetById.get(c.asset_id);
        return {
          source_asset_id: c.asset_id,
          source_ip: src?.ip || "unknown",
          source_hostname: src?.hostname || "unknown",
          process_name: c.process_name || "process",
          target_port: c.remote_port,
        };
      });

    if (inboundDeps.length > 0) {
      warnings.push(
        `${inboundDeps.length} live process dependency connection(s) rely on this endpoint`
      );
      totalInboundDependents += inboundDeps.length;
    }

    const downstreamCount = countTopologyDownstream(a.id, adjacency);
    if (downstreamCount > 0) {
      warnings.push(`${downstreamCount} downstream topology device(s) traverse this node`);
    }

    const verdict: PatchSimulationHostResult["verdict"] =
      blockers.length > 0 ? "blocked" : warnings.length > 0 ? "warning" : "ready";

    if (verdict === "blocked") blockedCount++;
    else if (verdict === "warning") warningCount++;
    else readyCount++;

    hostResults.push({
      asset_id: a.id,
      ip: a.ip,
      hostname: a.hostname,
      role: a.role,
      os_version: a.os_version || a.os_family || "Unknown",
      architecture: a.architecture || "",
      verdict,
      passed_checks: passed,
      blockers,
      warnings,
      inbound_dependents: inboundDeps,
      topology_downstream_count: downstreamCount,
    });
  }

  hostResults.sort((a, b) => {
    const rank = { blocked: 0, warning: 1, ready: 2 };
    return rank[a.verdict] - rank[b.verdict] || a.ip.localeCompare(b.ip);
  });

  return {
    patch_name: input.patch_name || "Custom Compatibility Simulation",
    evaluated_at: new Date().toISOString(),
    summary: {
      evaluated_count: hostResults.length,
      ready_count: readyCount,
      warning_count: warningCount,
      blocked_count: blockedCount,
      total_inbound_dependents: totalInboundDependents,
    },
    hosts: hostResults,
  };
}
