import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { CmdbRepo } from "../db/repositories/cmdbRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { CmdbImpactEngine } from "../engines/cmdbImpactEngine.js";
import { requireAdmin } from "../security/middleware.js";

export function createCmdbRouter(
  assetsRepo: AssetsRepo,
  networkRepo: NetworkRepo,
  cmdbRepo: CmdbRepo
) {
  const router = express.Router();
  const impactEngine = new CmdbImpactEngine(assetsRepo, networkRepo, cmdbRepo);

  router.get("/state", (_req, res) => {
    res.json({
      locations: cmdbRepo.listLocations(),
      racks: cmdbRepo.listRacks(),
      connections: cmdbRepo.listConnections(),
      assets: assetsRepo.listAll(),
    });
  });

  router.post("/locations", requireAdmin, (req, res) => {
    const { parent_id, name, location_type, address, notes } = req.body || {};
    if (!name || !String(name).trim()) {
      return res.status(400).json({ error: "Location name is required" });
    }
    const created = cmdbRepo.createLocation({
      parent_id: parent_id ? String(parent_id) : null,
      name: String(name),
      location_type: location_type || "site",
      address: address ? String(address) : "",
      notes: notes ? String(notes) : "",
    });
    res.status(201).json(created);
  });

  router.delete("/locations/:id", requireAdmin, (req, res) => {
    if (!cmdbRepo.deleteLocation(req.params.id)) {
      return res.status(404).json({ error: "Location not found" });
    }
    res.json({ success: true });
  });

  router.post("/racks", requireAdmin, (req, res) => {
    const { location_id, name, total_u, power_capacity_w, notes } = req.body || {};
    if (!location_id || !name) {
      return res.status(400).json({ error: "Location and rack name are required" });
    }
    const created = cmdbRepo.createRack({
      location_id: String(location_id),
      name: String(name),
      total_u: total_u ? Number(total_u) : 42,
      power_capacity_w: power_capacity_w ? Number(power_capacity_w) : 5000,
      notes: notes ? String(notes) : "",
    });
    res.status(201).json(created);
  });

  router.delete("/racks/:id", requireAdmin, (req, res) => {
    if (!cmdbRepo.deleteRack(req.params.id)) {
      return res.status(404).json({ error: "Rack not found" });
    }
    res.json({ success: true });
  });

  router.post("/rack-assign", requireAdmin, (req, res) => {
    const { asset_id, rack_id, rack_u_start, rack_u_height, location_id } = req.body || {};
    if (!asset_id) return res.status(400).json({ error: "asset_id is required" });
    const updated = assetsRepo.updateUserFields(String(asset_id), {
      rack_id: rack_id ?? null,
      rack_u_start: rack_u_start !== undefined ? (rack_u_start === null ? null : Number(rack_u_start)) : undefined,
      rack_u_height: rack_u_height !== undefined ? (rack_u_height === null ? null : Number(rack_u_height)) : undefined,
      location_id: location_id !== undefined ? location_id : undefined,
    });
    if (!updated) return res.status(404).json({ error: "Asset not found" });
    res.json(updated);
  });

  router.post("/connections", requireAdmin, (req, res) => {
    const {
      name,
      connection_type,
      source_asset_id,
      source_port,
      target_asset_id,
      target_port,
      vlan_id,
      bandwidth_mbps,
      notes,
    } = req.body || {};
    if (!name || !source_asset_id || !target_asset_id) {
      return res.status(400).json({ error: "Name, source asset, and target asset are required" });
    }
    const created = cmdbRepo.createConnection({
      name: String(name),
      connection_type: connection_type || "copper",
      source_asset_id: String(source_asset_id),
      source_port: String(source_port || ""),
      target_asset_id: String(target_asset_id),
      target_port: String(target_port || ""),
      vlan_id: vlan_id !== undefined && vlan_id !== null && vlan_id !== "" ? Number(vlan_id) : null,
      bandwidth_mbps: bandwidth_mbps !== undefined && bandwidth_mbps !== null && bandwidth_mbps !== "" ? Number(bandwidth_mbps) : null,
      notes: notes ? String(notes) : "",
    });
    res.status(201).json(created);
  });

  router.delete("/connections/:id", requireAdmin, (req, res) => {
    if (!cmdbRepo.deleteConnection(req.params.id)) {
      return res.status(404).json({ error: "Connection not found" });
    }
    res.json({ success: true });
  });

  router.post("/impact", (req, res) => {
    const { target_type, target_id } = req.body || {};
    if (!target_type || !target_id) {
      return res.status(400).json({ error: "target_type and target_id are required" });
    }
    try {
      const report = impactEngine.analyzeImpact(target_type, String(target_id));
      res.json(report);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Impact analysis failed" });
    }
  });

  return router;
}
