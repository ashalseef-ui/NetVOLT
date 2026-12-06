import express from "express";
import { RuntimeConfig } from "../../core/config/runtime.js";
import {
  RequestValidationError,
  validateL3PathPayload,
  validateManualLink,
  validateTopologyPositions,
} from "../../core/validation/schemas.js";
import { TopologyLinkType } from "../../core/types/domain.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { L3PathTracer } from "./l3.pathTracer.js";
import { NetworkRepo } from "./network.repo.js";
import { PortMapper } from "./port.mapper.js";

export function createTopologyRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  settingsRepo: SettingsRepo,
  config: RuntimeConfig
) {
  const router = express.Router();
  const portMapper = new PortMapper(assetsRepo, networkRepo);
  const l3PathTracer = new L3PathTracer(assetsRepo, networkRepo);

  router.get("/topology", (_req, res) => {
    const assets = assetsRepo.listAll();
    const links = networkRepo.listTopologyLinks();
    const interfaces = networkRepo.listInterfaces();
    const vlans = networkRepo.listVlans();
    const stpBridges = networkRepo.listStpBridges();
    const ipRoutes = networkRepo.listIpRoutes();
    const routingPeers = networkRepo.listRoutingPeers();
    const l3Subnets = networkRepo.listL3Subnets();
    res.json({
      assets,
      links,
      interfaces,
      vlans,
      stpBridges,
      ipRoutes,
      routingPeers,
      l3Subnets,
    });
  });

  router.post("/topology/positions", requireAdmin, (req, res) => {
    try {
      const positions = validateTopologyPositions(req.body);
      const existingIds = new Set(assetsRepo.listAll().map((a) => a.id));
      const clean = positions.filter((p) => existingIds.has(p.id));
      if (clean.length !== positions.length) {
        return res.status(400).json({ error: "One or more position asset IDs do not exist." });
      }
      assetsRepo.saveCoordinates(clean);
      res.json({ saved: clean.length });
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid positions payload" });
    }
  });

  router.post("/topology/links", requireAdmin, (req, res) => {
    try {
      const validated = validateManualLink(req.body);
      const srcAsset = assetsRepo.getById(validated.source_asset_id);
      const dstAsset = assetsRepo.getById(validated.target_asset_id);
      if (!srcAsset || !dstAsset) {
        return res.status(404).json({ error: "Source or target asset not found" });
      }
      const mappedType: TopologyLinkType =
        validated.link_type === "Dependency"
          ? "L2"
          : (validated.link_type as TopologyLinkType);
      const link = networkRepo.upsertTopologyLink({
        source_asset_id: validated.source_asset_id,
        source_port_name: validated.source_port_name,
        target_asset_id: validated.target_asset_id,
        target_port_name: validated.target_port_name,
        protocol: "Manual",
        link_type: mappedType,
        confidence: 100,
        notes: validated.notes,
      });
      res.status(201).json(link);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid link payload" });
    }
  });

  router.delete("/topology/links/:id", requireAdmin, (req, res) => {
    if (!networkRepo.deleteTopologyLink(req.params.id)) {
      return res.status(404).json({ error: "Link not found" });
    }
    res.json({ success: true });
  });

  router.post("/topology/purge-stale", requireAdmin, (_req, res) => {
    const settings = settingsRepo.getAppSettings({
      aiModel: config.aiModel,
      bindHost: config.bindHost,
    });
    const result = networkRepo.purgeStaleRecords(settings.purge_after_days);
    res.json(result);
  });

  router.get("/tracer/search", (req, res) => {
    const q = typeof req.query.q === "string" ? req.query.q.slice(0, 128) : "";
    const results = q.trim() ? portMapper.traceQuery(q) : [];
    res.json({ results });
  });

  router.get("/tracer/heatmaps", (_req, res) => {
    res.json({ switches: portMapper.getSwitchHeatmaps() });
  });

  router.post("/tracer/l3-path", async (req, res) => {
    try {
      const validated = validateL3PathPayload(req.body);
      const result = await l3PathTracer.tracePath(validated);
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to trace L3 path" });
    }
  });

  return router;
}
