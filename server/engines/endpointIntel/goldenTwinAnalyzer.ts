import { AssetsRepo } from "../../db/repositories/assetsRepo.js";
import { AuditRepo } from "../../db/repositories/auditRepo.js";
import {
  Asset,
  DriftAttributeDelta,
  GoldenCohortHostResult,
  GoldenTwinCohort,
  SoftwareItem,
} from "../../types/domain.js";
import { modalValue, normText } from "./shared.js";

export function analyzeGoldenTwins(
  assetsRepo: AssetsRepo,
  auditRepo: AuditRepo
): {
  cohorts: GoldenTwinCohort[];
  total_assets: number;
  clustered_assets: number;
  drifted_assets: number;
} {
  const assets = assetsRepo.listAll();
  const allSoftware = auditRepo.listSoftware();
  const pins = auditRepo.listGoldenBaselines();
  const pinMap = new Map(pins.map((p) => [p.cohort_key, p.golden_asset_id]));

  const swByAsset = new Map<string, SoftwareItem[]>();
  for (const s of allSoftware) {
    const list = swByAsset.get(s.asset_id) || [];
    list.push(s);
    swByAsset.set(s.asset_id, list);
  }

  const groups = new Map<
    string,
    { label: string; basis: "hardware_model" | "role_os"; members: Asset[] }
  >();

  for (const a of assets) {
    const mfg = a.manufacturer.trim();
    const mdl = a.model.trim();
    let key: string;
    let label: string;
    let basis: "hardware_model" | "role_os";

    if (mfg && mdl) {
      key = `hw:${normText(mfg)}::${normText(mdl)}`;
      label = `${mfg} ${mdl}`;
      basis = "hardware_model";
    } else {
      const osFam = a.os_family.trim() || (a.os_version ? a.os_version.split(" ")[0] : "Generic");
      if (a.role === "unknown" && !a.os_family.trim()) continue;
      key = `role:${a.role}::${normText(osFam)}`;
      label = `${a.role.toUpperCase()} · ${osFam}`;
      basis = "role_os";
    }

    const existing = groups.get(key);
    if (existing) existing.members.push(a);
    else groups.set(key, { label, basis, members: [a] });
  }

  const cohorts: GoldenTwinCohort[] = [];
  let clusteredAssets = 0;
  let driftedAssets = 0;

  for (const [cohortKey, group] of groups.entries()) {
    if (group.members.length < 2) continue;
    clusteredAssets += group.members.length;

    const pinnedId = pinMap.get(cohortKey) || null;
    const pinnedAsset = pinnedId ? group.members.find((m) => m.id === pinnedId) || null : null;
    const referenceSource: "pinned" | "consensus" = pinnedAsset ? "pinned" : "consensus";

    let goldenOs: string;
    let goldenKernel: string;
    let goldenArch: string;
    let goldenFirmware: string;
    let goldenDomain: string;
    let commonPorts: number[];
    let baselineSoftware: Array<{ name: string; version: string; coverage_count: number }> = [];

    if (pinnedAsset) {
      goldenOs = pinnedAsset.os_version || pinnedAsset.os_family || "";
      goldenKernel = pinnedAsset.kernel_version || "";
      goldenArch = pinnedAsset.architecture || "";
      goldenFirmware = pinnedAsset.firmware_version || "";
      goldenDomain = pinnedAsset.domain_workgroup || "";
      commonPorts = pinnedAsset.open_ports.map((p) => p.port).sort((a, b) => a - b);

      const refSw = (swByAsset.get(pinnedAsset.id) || []).filter(
        (s) => s.source_type === "package" || s.source_type === "registry" || s.source_type === "hotfix"
      );
      const peerCounts = new Map<string, number>();
      for (const m of group.members) {
        const seen = new Set<string>();
        for (const s of swByAsset.get(m.id) || []) {
          seen.add(normText(s.name));
        }
        for (const k of seen) peerCounts.set(k, (peerCounts.get(k) || 0) + 1);
      }
      baselineSoftware = refSw.slice(0, 30).map((s) => ({
        name: s.name,
        version: s.version,
        coverage_count: peerCounts.get(normText(s.name)) || 1,
      }));
    } else {
      goldenOs = modalValue(group.members.map((m) => m.os_version || m.os_family));
      goldenKernel = modalValue(group.members.map((m) => m.kernel_version));
      goldenArch = modalValue(group.members.map((m) => m.architecture));
      goldenFirmware = modalValue(group.members.map((m) => m.firmware_version));
      goldenDomain = modalValue(group.members.map((m) => m.domain_workgroup));

      const threshold = Math.ceil(group.members.length * 0.5);
      const portCounts = new Map<number, number>();
      for (const m of group.members) {
        for (const p of new Set(m.open_ports.map((op) => op.port))) {
          portCounts.set(p, (portCounts.get(p) || 0) + 1);
        }
      }
      commonPorts = Array.from(portCounts.entries())
        .filter(([, cnt]) => cnt >= threshold)
        .map(([port]) => port)
        .sort((a, b) => a - b);

      const swStats = new Map<
        string,
        { displayName: string; versions: string[]; hostIds: Set<string> }
      >();
      for (const m of group.members) {
        for (const s of swByAsset.get(m.id) || []) {
          if (s.source_type === "service") continue;
          const k = normText(s.name);
          const bucket = swStats.get(k) || {
            displayName: s.name,
            versions: [],
            hostIds: new Set<string>(),
          };
          bucket.hostIds.add(m.id);
          if (s.version) bucket.versions.push(s.version);
          swStats.set(k, bucket);
        }
      }
      baselineSoftware = Array.from(swStats.values())
        .filter((b) => b.hostIds.size >= threshold)
        .sort((a, b) => b.hostIds.size - a.hostIds.size || a.displayName.localeCompare(b.displayName))
        .slice(0, 30)
        .map((b) => ({
          name: b.displayName,
          version: modalValue(b.versions),
          coverage_count: b.hostIds.size,
        }));
    }

    const commonPortSet = new Set(commonPorts);
    const members: GoldenCohortHostResult[] = [];
    let alignedCount = 0;
    let cohortDriftedCount = 0;

    for (const m of group.members) {
      const deltas: DriftAttributeDelta[] = [];
      let totalChecks = 0;
      let matchedChecks = 0;

      const checkAttr = (
        field: string,
        expected: string,
        actual: string,
        severity: DriftAttributeDelta["severity"]
      ) => {
        if (!expected) return;
        totalChecks++;
        if (normText(actual) === normText(expected)) {
          matchedChecks++;
        } else {
          deltas.push({ field, expected, actual: actual || "Missing", severity });
        }
      };

      checkAttr("OS Version", goldenOs, m.os_version || m.os_family, "warning");
      checkAttr("Kernel / Build", goldenKernel, m.kernel_version, "critical");
      checkAttr("Architecture", goldenArch, m.architecture, "critical");
      checkAttr("BIOS / Firmware", goldenFirmware, m.firmware_version, "critical");
      checkAttr("Domain / Workgroup", goldenDomain, m.domain_workgroup, "warning");

      const hostSwMap = new Map<string, SoftwareItem>();
      for (const s of swByAsset.get(m.id) || []) {
        hostSwMap.set(normText(s.name), s);
      }

      const missingSoftware: Array<{ name: string; expected_version: string }> = [];
      const versionMismatches: Array<{ name: string; expected: string; actual: string }> = [];

      if (hostSwMap.size > 0 && baselineSoftware.length > 0) {
        for (const baseSw of baselineSoftware) {
          totalChecks++;
          const found = hostSwMap.get(normText(baseSw.name));
          if (!found) {
            missingSoftware.push({
              name: baseSw.name,
              expected_version: baseSw.version || "installed",
            });
          } else if (baseSw.version && found.version && normText(baseSw.version) !== normText(found.version)) {
            versionMismatches.push({
              name: baseSw.name,
              expected: baseSw.version,
              actual: found.version,
            });
          } else {
            matchedChecks++;
          }
        }
      }

      const extraPorts = m.open_ports
        .map((p) => p.port)
        .filter((p) => !commonPortSet.has(p))
        .sort((a, b) => a - b);

      const isReference = Boolean(pinnedAsset && m.id === pinnedAsset.id);
      const hasDrift =
        !isReference &&
        (deltas.length > 0 ||
          missingSoftware.length > 0 ||
          versionMismatches.length > 0 ||
          extraPorts.length > 0);

      if (hasDrift) {
        cohortDriftedCount++;
        driftedAssets++;
      } else {
        alignedCount++;
      }

      members.push({
        asset_id: m.id,
        ip: m.ip,
        hostname: m.hostname,
        role: m.role,
        matched_checks: matchedChecks,
        total_checks: Math.max(totalChecks, 1),
        status: isReference ? "golden_reference" : hasDrift ? "drifted" : "aligned",
        deltas,
        missing_baseline_software: missingSoftware,
        version_mismatches: versionMismatches,
        extra_ports: extraPorts,
      });
    }

    members.sort((a, b) => {
      const order = { drifted: 0, aligned: 1, golden_reference: 2 };
      return order[a.status] - order[b.status] || a.ip.localeCompare(b.ip);
    });

    cohorts.push({
      cohort_key: cohortKey,
      label: group.label,
      grouping_basis: group.basis,
      member_count: group.members.length,
      pinned_golden_asset_id: pinnedAsset?.id || null,
      reference_source: referenceSource,
      golden_baseline: {
        os_version: goldenOs,
        kernel_version: goldenKernel,
        architecture: goldenArch,
        firmware_version: goldenFirmware,
        domain_workgroup: goldenDomain,
        common_ports: commonPorts,
        baseline_software: baselineSoftware,
      },
      aligned_count: alignedCount,
      drifted_count: cohortDriftedCount,
      members,
    });
  }

  cohorts.sort((a, b) => b.drifted_count - a.drifted_count || b.member_count - a.member_count);

  return {
    cohorts,
    total_assets: assets.length,
    clustered_assets: clusteredAssets,
    drifted_assets: driftedAssets,
  };
}
