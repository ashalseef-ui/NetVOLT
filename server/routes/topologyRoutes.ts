import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { PortMapper } from "../engines/portMapper.js";
import { L3PathTracer } from "../engines/l3PathTracer.js";
import { RuntimeConfig } from "../config/runtime.js";
import { requireAdmin } from "../security/middleware.js";

export function createTopologyRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  opsRepo: OpsRepo,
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
    const positions = req.body?.positions;
    if (!Array.isArray(positions)) {
      return res.status(400).json({ error: "Expected positions array" });
    }
    const clean = positions
      .filter((p: any) => p && typeof p.id === "string" && Number.isFinite(p.x) && Number.isFinite(p.y))
      .map((p: any) => ({ id: p.id, x: Number(p.x), y: Number(p.y) }));
    assetsRepo.saveCoordinates(clean);
    res.json({ saved: clean.length });
  });

  router.post("/topology/links", requireAdmin, (req, res) => {
    const { source_asset_id, target_asset_id, source_port_name, target_port_name, link_type, notes } =
      req.body || {};
    if (!source_asset_id || !target_asset_id || source_asset_id === target_asset_id) {
      return res.status(400).json({ error: "Distinct source and target assets are required" });
    }
    const link = networkRepo.upsertTopologyLink({
      source_asset_id: String(source_asset_id),
      source_port_name: String(source_port_name || "port"),
      target_asset_id: String(target_asset_id),
      target_port_name: String(target_port_name || "port"),
      protocol: "Manual",
      link_type: link_type || "L2",
      confidence: 100,
      notes: notes ? String(notes) : "",
    });
    res.status(201).json(link);
  });

  router.delete("/topology/links/:id", requireAdmin, (req, res) => {
    if (!networkRepo.deleteTopologyLink(req.params.id)) {
      return res.status(404).json({ error: "Link not found" });
    }
    res.json({ success: true });
  });

  router.post("/topology/purge-stale", requireAdmin, (_req, res) => {
    const settings = opsRepo.getAppSettings({
      aiModel: config.aiModel,
      bindHost: config.bindHost,
    });
    const result = networkRepo.purgeStaleRecords(settings.purge_after_days);
    res.json(result);
  });

  // Netdisco Port & MAC Tracer
  router.get("/tracer/search", (req, res) => {
    const q = typeof req.query.q === "string" ? req.query.q : "";
    const results = q.trim() ? portMapper.traceQuery(q) : [];
    res.json({ results });
  });

  router.get("/tracer/heatmaps", (_req, res) => {
    res.json({ switches: portMapper.getSwitchHeatmaps() });
  });

  // L3 Hop-by-Hop Route & Live Traceroute Path Tracer
  router.post("/tracer/l3-path", async (req, res) => {
    const { source_ip, destination_ip, run_live_traceroute } = req.body || {};
    if (!destination_ip || typeof destination_ip !== "string") {
      return res.status(400).json({ error: "destination_ip is required" });
    }
    try {
      const result = await l3PathTracer.tracePath({
        source_ip: typeof source_ip === "string" ? source_ip : undefined,
        destination_ip,
        run_live_traceroute: Boolean(run_live_traceroute),
      });
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Failed to trace L3 path" });
    }
  });

  return router;
}
