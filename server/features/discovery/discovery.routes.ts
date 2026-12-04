import express from "express";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { expandTarget } from "../../core/net/ipRange.js";
import { ScanMethod } from "../../core/types/domain.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import {
  computeScanSafeLocalCidrs,
  getLocalInterfaces,
  getSuggestedLocalCidrs,
} from "./collectors/arp/arp.collector.js";
import { getWinRmSupportMatrix } from "./collectors/winrm/winrm.collector.js";
import { DiscoveryRepo } from "./discovery.repo.js";
import { ScanCoordinator } from "./scan.coordinator.js";

const ALLOWED_METHODS: ScanMethod[] = [
  "icmp",
  "ports",
  "arp",
  "udp_discovery",
  "snmp",
  "ssh",
  "winrm",
  "nmap",
];

export function createDiscoveryRouter(
  discoveryRepo: DiscoveryRepo,
  coordinator: ScanCoordinator,
  config: RuntimeConfig
) {
  const router = express.Router();

  router.get("/capabilities", async (_req, res) => {
    try {
      const capabilities = await coordinator.getCapabilities();
      res.json({
        capabilities,
        winrmMatrix: getWinRmSupportMatrix(),
      });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || "Failed to inspect capabilities" });
    }
  });

  router.get("/interfaces", (_req, res) => {
    const interfaces = getLocalInterfaces();
    res.json({
      interfaces,
      suggestedTargets: computeScanSafeLocalCidrs(interfaces),
    });
  });

  router.get("/network-context", (req, res) => {
    const ifaces = getLocalInterfaces();
    const suggestedTargets = computeScanSafeLocalCidrs(ifaces);
    const hasLanNic = ifaces.some(
      (i) => !i.internal && !i.address.startsWith("169.254.")
    );
    const forwarded = req.headers["x-forwarded-for"];
    const rawClientIp = Array.isArray(forwarded)
      ? forwarded[0]
      : typeof forwarded === "string"
      ? forwarded.split(",")[0].trim()
      : req.socket.remoteAddress || "";
    const clientPublicIp = rawClientIp.replace(/^::ffff:/, "");

    res.json({
      isCloudContainer: !hasLanNic,
      isStandaloneLocal: config.isStandaloneLocal,
      nodeVersion: config.nodeVersion,
      dataDir: config.dataDir,
      clientPublicIp:
        clientPublicIp && clientPublicIp !== "::1" && clientPublicIp !== "127.0.0.1"
          ? clientPublicIp
          : null,
      interfaces: ifaces,
      suggestedTargets,
    });
  });

  // Subnets CRUD
  router.get("/subnets", (_req, res) => {
    res.json(discoveryRepo.listSubnets());
  });

  router.post("/subnets", requireAdmin, (req, res) => {
    const { name, cidr, description, vlan_id } = req.body || {};
    if (!name || !cidr) {
      return res.status(400).json({ error: "Name and target CIDR/range are required" });
    }
    try {
      expandTarget(String(cidr), 65536);
      const created = discoveryRepo.createSubnet({
        name: String(name),
        cidr: String(cidr),
        description: description ? String(description) : "",
        vlan_id: vlan_id !== undefined && vlan_id !== null && vlan_id !== "" ? Number(vlan_id) : null,
      });
      res.status(201).json(created);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Invalid CIDR or range" });
    }
  });

  router.put("/subnets/:id", requireAdmin, (req, res) => {
    const { name, cidr, description, vlan_id } = req.body || {};
    try {
      if (cidr !== undefined) expandTarget(String(cidr), 65536);
      const updated = discoveryRepo.updateSubnet(req.params.id, {
        name: name !== undefined ? String(name) : undefined,
        cidr: cidr !== undefined ? String(cidr) : undefined,
        description: description !== undefined ? String(description) : undefined,
        vlan_id: vlan_id !== undefined ? (vlan_id === null || vlan_id === "" ? null : Number(vlan_id)) : undefined,
      });
      if (!updated) return res.status(404).json({ error: "Subnet not found" });
      res.json(updated);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Invalid subnet data" });
    }
  });

  router.delete("/subnets/:id", requireAdmin, (req, res) => {
    if (!discoveryRepo.deleteSubnet(req.params.id)) {
      return res.status(404).json({ error: "Subnet not found" });
    }
    res.json({ success: true });
  });

  // Schedules CRUD
  router.get("/schedules", (_req, res) => {
    res.json(discoveryRepo.listSchedules());
  });

  router.post("/schedules", requireAdmin, (req, res) => {
    const { id, name, targets, methods, ports, credential_profile_id, interval_minutes, enabled } =
      req.body || {};
    if (!name || !Array.isArray(targets) || targets.length === 0) {
      return res.status(400).json({ error: "Schedule name and targets are required" });
    }
    const saved = discoveryRepo.upsertSchedule({
      id: id ? String(id) : undefined,
      name: String(name),
      targets: targets.map(String),
      methods: (Array.isArray(methods) ? methods : ["icmp", "ports", "snmp"]) as ScanMethod[],
      ports: ports ? String(ports) : "22,80,443,161,3389,5985,8080",
      credential_profile_id: credential_profile_id ? String(credential_profile_id) : null,
      interval_minutes: Number(interval_minutes || 60),
      enabled: enabled !== false,
    });
    res.status(201).json(saved);
  });

  router.delete("/schedules/:id", requireAdmin, (req, res) => {
    if (!discoveryRepo.deleteSchedule(req.params.id)) {
      return res.status(404).json({ error: "Schedule not found" });
    }
    res.json({ success: true });
  });

  // Scans & SSE live stream
  router.get("/scans/stream", (req, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    let closed = false;
    let keepAlive: NodeJS.Timeout | null = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (keepAlive) {
        clearInterval(keepAlive);
        keepAlive = null;
      }
      coordinator.events.off("scan", onScan);
    };

    const onScan = (scan: any) => {
      if (closed || res.writableEnded || res.destroyed) {
        cleanup();
        return;
      }
      try {
        res.write(`event: scan\ndata: ${JSON.stringify(scan)}\n\n`);
      } catch {
        cleanup();
      }
    };

    coordinator.events.on("scan", onScan);

    keepAlive = setInterval(() => {
      if (closed || res.writableEnded || res.destroyed) {
        cleanup();
        return;
      }
      try {
        res.write(": ping\n\n");
      } catch {
        cleanup();
      }
    }, 15000);

    req.on("close", cleanup);
    res.on("close", cleanup);
    res.on("error", cleanup);
  });

  router.get("/scans", (_req, res) => {
    res.json(discoveryRepo.listScans(30));
  });

  router.get("/scan/:id", (req, res) => {
    const scan = discoveryRepo.getScan(req.params.id);
    if (!scan) return res.status(404).json({ error: "Scan not found" });
    res.json(scan);
  });

  router.post("/scan", requireAdmin, async (req, res) => {
    const { targets, methods, ports, snmp_community, credential_profile_id, confirm_large_scan } =
      req.body || {};

    let resolvedTargets = Array.isArray(targets)
      ? targets.map((t: any) => String(t).trim()).filter(Boolean)
      : [];

    if (
      resolvedTargets.length === 0 ||
      (resolvedTargets.length === 1 && resolvedTargets[0].toLowerCase() === "auto")
    ) {
      const localCidrs = getSuggestedLocalCidrs();
      if (localCidrs.length > 0) {
        resolvedTargets = localCidrs;
      } else {
        const savedSubnets = discoveryRepo.listSubnets();
        resolvedTargets = savedSubnets.length > 0 ? [savedSubnets[0].cidr] : ["127.0.0.1"];
      }
    }

    const requestedMethods: ScanMethod[] = Array.isArray(methods)
      ? methods.filter((m: any): m is ScanMethod => ALLOWED_METHODS.includes(m))
      : ["icmp", "ports", "arp"];

    if (requestedMethods.length === 0) {
      return res.status(400).json({ error: "Select at least one discovery method" });
    }

    try {
      const scan = await coordinator.startScan({
        targets: resolvedTargets,
        methods: requestedMethods,
        ports: ports ? String(ports) : "22,80,443,161,3389,5985,8080",
        credential_profile_id: credential_profile_id ? String(credential_profile_id) : null,
        snmp_community: snmp_community ? String(snmp_community) : "public",
        confirm_large_scan: Boolean(confirm_large_scan),
      });
      res.status(202).json(scan);
    } catch (err: any) {
      const msg = String(err?.message || "Failed to start scan");
      if (msg.startsWith("LARGE_SCAN_CONFIRM_REQUIRED:")) {
        const count = Number(msg.split(":")[1]) || 0;
        return res.status(409).json({
          requires_confirmation: true,
          host_count: count,
          error: `Target resolves to ${count} hosts (> 4096). Confirm large scan to proceed.`,
        });
      }
      res.status(400).json({ error: msg });
    }
  });

  router.post("/scan/:id/pause", requireAdmin, (req, res) => {
    if (!coordinator.pauseScan(req.params.id)) {
      return res.status(404).json({ error: "Running scan not found" });
    }
    res.json({ success: true });
  });

  router.post("/scan/:id/resume", requireAdmin, (req, res) => {
    if (!coordinator.resumeScan(req.params.id)) {
      return res.status(404).json({ error: "Paused scan not found" });
    }
    res.json({ success: true });
  });

  router.post("/scan/:id/cancel", requireAdmin, (req, res) => {
    if (!coordinator.cancelScan(req.params.id)) {
      return res.status(404).json({ error: "Active scan not found" });
    }
    res.json({ success: true });
  });

  return router;
}
