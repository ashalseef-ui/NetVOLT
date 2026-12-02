import { AssetsRepo } from "../../db/repositories/assetsRepo.js";
import { AuditRepo } from "../../db/repositories/auditRepo.js";
import { Asset } from "../../types/domain.js";

export function getGhostSoftwareReport(assetsRepo: AssetsRepo, auditRepo: AuditRepo) {
  const assets = assetsRepo.listAll();
  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const artifacts = auditRepo.listArtifacts();

  const byKind: Record<string, number> = {};
  const hostsWithGhosts = new Set<string>();
  let unmanagedCount = 0;

  const enriched = artifacts.map((art) => {
    byKind[art.artifact_kind] = (byKind[art.artifact_kind] || 0) + 1;
    if (art.is_unmanaged) {
      unmanagedCount++;
      hostsWithGhosts.add(art.asset_id);
    }
    const asset = assetMap.get(art.asset_id);
    return {
      ...art,
      asset_ip: asset?.ip || "unknown",
      asset_hostname: asset?.hostname || "unknown",
      asset_role: asset?.role || ("unknown" as Asset["role"]),
      os_family: asset?.os_family || "",
    };
  });

  return {
    summary: {
      total_artifacts: enriched.length,
      unmanaged_count: unmanagedCount,
      hosts_with_ghosts: hostsWithGhosts.size,
      by_kind: byKind,
    },
    artifacts: enriched,
  };
}
