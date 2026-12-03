import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { CmdbRepo } from "../db/repositories/cmdbRepo.js";
import { EndpointIntelEngine } from "../engines/endpointIntelEngine.js";
import { PatchSimulationRuleInput } from "../types/domain.js";
import { requireAdmin } from "../security/middleware.js";

export function createEndpointIntelRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  auditRepo: AuditRepo,
  cmdbRepo: CmdbRepo
) {
  const router = express.Router();
  const engine = new EndpointIntelEngine(assetsRepo, networkRepo, auditRepo, cmdbRepo);

  // 1. Golden-Twin Fleet Drift & Outlier Radar
  router.get("/endpoints/golden-twins", (_req, res) => {
    res.json(engine.analyzeGoldenTwins());
  });

  router.post("/endpoints/golden-twins/pin", requireAdmin, (req, res) => {
    const { cohort_key, golden_asset_id, notes } = req.body || {};
    if (!cohort_key || !golden_asset_id) {
      return res.status(400).json({ error: "cohort_key and golden_asset_id are required" });
    }
    const asset = assetsRepo.getById(String(golden_asset_id));
    if (!asset) {
      return res.status(404).json({ error: "Selected golden asset not found" });
    }
    const saved = auditRepo.upsertGoldenBaseline(
      String(cohort_key),
      asset.id,
      notes ? String(notes) : ""
    );
    res.json(saved);
  });

  router.delete("/endpoints/golden-twins/pin", requireAdmin, (req, res) => {
    const cohortKey = typeof req.query.cohort_key === "string" ? req.query.cohort_key : "";
    if (!cohortKey) {
      return res.status(400).json({ error: "cohort_key query parameter is required" });
    }
    auditRepo.deleteGoldenBaseline(cohortKey);
    res.json({ success: true });
  });

  // 3. Process-to-Peer Live App Dependency Map
  router.get("/endpoints/dependency-map", (_req, res) => {
    res.json(engine.buildAppDependencyMap());
  });

  // 4. Pre-Patch Upgrade & Compatibility Blast Simulator
  router.post("/endpoints/patch-simulate", (req, res) => {
    const body = (req.body || {}) as Partial<PatchSimulationRuleInput>;
    const validScopes = new Set(["all", "linux", "windows", "role", "custom"]);
    const scope = validScopes.has(String(body.target_scope))
      ? (body.target_scope as PatchSimulationRuleInput["target_scope"])
      : "all";

    const rule: PatchSimulationRuleInput = {
      target_scope: scope,
      target_role: body.target_role,
      target_asset_ids: Array.isArray(body.target_asset_ids)
        ? body.target_asset_ids.map(String)
        : undefined,
      patch_name: body.patch_name ? String(body.patch_name).slice(0, 140) : "Pre-Patch Readiness Simulation",
      min_ram_gb:
        body.min_ram_gb !== undefined && body.min_ram_gb !== null && Number.isFinite(Number(body.min_ram_gb))
          ? Math.max(0, Number(body.min_ram_gb))
          : null,
      min_free_disk_gb:
        body.min_free_disk_gb !== undefined &&
        body.min_free_disk_gb !== null &&
        Number.isFinite(Number(body.min_free_disk_gb))
          ? Math.max(0, Number(body.min_free_disk_gb))
          : null,
      required_arch: body.required_arch ? String(body.required_arch).slice(0, 64) : undefined,
      required_os_contains: body.required_os_contains
        ? String(body.required_os_contains).slice(0, 128)
        : undefined,
      min_kernel_prefix: body.min_kernel_prefix
        ? String(body.min_kernel_prefix).slice(0, 64)
        : undefined,
      required_software: Array.isArray(body.required_software)
        ? body.required_software
            .filter((s) => s && typeof s.name === "string" && s.name.trim())
            .slice(0, 10)
            .map((s) => ({
              name: String(s.name).slice(0, 128),
              min_version: s.min_version ? String(s.min_version).slice(0, 64) : undefined,
            }))
        : [],
      blocking_software: Array.isArray(body.blocking_software)
        ? body.blocking_software
            .map((s) => String(s).trim().slice(0, 128))
            .filter(Boolean)
            .slice(0, 10)
        : [],
      flag_unmanaged_ghosts: Boolean(body.flag_unmanaged_ghosts),
    };

    res.json(engine.simulatePatchCompatibility(rule));
  });

  // 5. Shadow-Runtime & Non-Installer Ghost Software Hunter
  router.get("/endpoints/ghost-software", (_req, res) => {
    res.json(engine.getGhostSoftwareReport());
  });

  return router;
}
