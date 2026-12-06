import express from "express";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { expandTarget } from "../../core/net/ipRange.js";
import {
  RequestValidationError,
  validateScanRequest,
  validateSchedulePayload,
  validateSubnetPayload,
} from "../../core/validation/schemas.js";
import { requireAdmin } from "../auth/auth.middleware.js";
import { SecurityAuditRepo } from "../ops/securityAudit.repo.js";
import {
  computeScanSafeLocalCidrs,
  getLocalInterfaces,
  getSuggestedLocalCidrs,
} from "./collectors/arp/arp.collector.js";
import { getWinRmSupportMatrix } from "./collectors/winrm/winrm.collector.js";
import { DiscoveryRepo } from "./discovery.repo.js";
import { ScanCoordinator } from "./scan.coordinator.js";

function canAccessOwnedResource(
  req: express.Request,
  ownerUserId?: string | null
): boolean {
  const user = (req as any).user as { id?: string; role?: string } | undefined;
  if (!user || user.role === "admin" || !ownerUserId) return true;
  return ownerUserId === user.id;
}

function getViewerScopeUserId(req: express.Request): string | undefined {
  const user = (req as any).user as { id?: string; role?: string } | undefined;
  if (!user || user.role === "admin") return undefined;
  return user.id;
}

export function createDiscoveryRouter(
  discoveryRepo: DiscoveryRepo,
  coordinator: ScanCoordinator,
  config: RuntimeConfig,
  securityAuditRepo?: SecurityAuditRepo
) {
  const router = express.Router();

  const clientIpOf = (req: express.Request) =>
    req.ip || req.socket.remoteAddress || "127.0.0.1";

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

  // Subnets CRUD (multi-user scoped)
  router.get("/subnets", (req, res) => {
    res.json(discoveryRepo.listSubnets(getViewerScopeUserId(req)));
  });

  router.post("/subnets", requireAdmin, (req, res) => {
    try {
      const validated = validateSubnetPayload(req.body, false);
      expandTarget(validated.cidr!, 65536);
      const user = (req as any).user as { id?: string } | undefined;
      const created = discoveryRepo.createSubnet({
        name: validated.name!,
        cidr: validated.cidr!,
        description: validated.description || "",
        vlan_id: validated.vlan_id ?? null,
        owner_user_id: user?.id ?? null,
      });
      res.status(201).json(created);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Invalid CIDR or range" });
    }
  });

  router.put("/subnets/:id", requireAdmin, (req, res) => {
    try {
      const existing = discoveryRepo.getSubnet(req.params.id);
      if (!existing) return res.status(404).json({ error: "Subnet not found" });
      if (!canAccessOwnedResource(req, existing.owner_user_id)) {
        return res.status(403).json({ error: "Access denied" });
      }
      const validated = validateSubnetPayload(req.body, true);
      if (validated.cidr !== undefined) expandTarget(validated.cidr, 65536);
      const updated = discoveryRepo.updateSubnet(req.params.id, validated);
      if (!updated) return res.status(404).json({ error: "Subnet not found" });
      res.json(updated);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "Invalid subnet data" });
    }
  });

  router.delete("/subnets/:id", requireAdmin, (req, res) => {
    const existing = discoveryRepo.getSubnet(req.params.id);
    if (!existing) return res.status(404).json({ error: "Subnet not found" });
    if (!canAccessOwnedResource(req, existing.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    if (!discoveryRepo.deleteSubnet(req.params.id)) {
      return res.status(404).json({ error: "Subnet not found" });
    }
    res.json({ success: true });
  });

  // Schedules CRUD (multi-user scoped)
  router.get("/schedules", (req, res) => {
    res.json(discoveryRepo.listSchedules(getViewerScopeUserId(req)));
  });

  router.post("/schedules", requireAdmin, (req, res) => {
    try {
      const validated = validateSchedulePayload(req.body);
      const user = (req as any).user as { id?: string } | undefined;
      if (validated.id) {
        const existing = discoveryRepo.getSchedule(validated.id);
        if (existing && !canAccessOwnedResource(req, existing.owner_user_id)) {
          return res.status(403).json({ error: "Access denied" });
        }
      }
      const saved = discoveryRepo.upsertSchedule({
        ...validated,
        owner_user_id: user?.id ?? null,
      });
      res.status(201).json(saved);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid schedule payload" });
    }
  });

  router.delete("/schedules/:id", requireAdmin, (req, res) => {
    const existing = discoveryRepo.getSchedule(req.params.id);
    if (!existing) return res.status(404).json({ error: "Schedule not found" });
    if (!canAccessOwnedResource(req, existing.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    if (!discoveryRepo.deleteSchedule(req.params.id)) {
      return res.status(404).json({ error: "Schedule not found" });
    }
    res.json({ success: true });
  });

  // Scans & SSE live stream (filtered per authenticated user)
  const MAX_GLOBAL_SSE = 32;
  const MAX_PER_USER_SSE = 5;
  let globalSseCount = 0;
  const userSseCounts = new Map<string, number>();

  router.get("/scans/stream", (req, res) => {
    const reqUser = (req as any).user as { id?: string; role?: string } | undefined;
    const userId = String(reqUser?.id || "anon");
    const userCount = userSseCounts.get(userId) || 0;
    if (globalSseCount >= MAX_GLOBAL_SSE || userCount >= MAX_PER_USER_SSE) {
      return res.status(429).json({ error: "Too many active scan stream connections." });
    }
    globalSseCount++;
    userSseCounts.set(userId, userCount + 1);

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    let closed = false;
    let keepAlive: NodeJS.Timeout | null = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      globalSseCount = Math.max(0, globalSseCount - 1);
      const cur = (userSseCounts.get(userId) || 1) - 1;
      if (cur <= 0) userSseCounts.delete(userId);
      else userSseCounts.set(userId, cur);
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
      if (
        reqUser &&
        reqUser.role !== "admin" &&
        scan?.owner_user_id &&
        scan.owner_user_id !== reqUser.id
      ) {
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

  router.get("/scans/queue", (req, res) => {
    const reqUser = (req as any).user as { id?: string; role?: string } | undefined;
    res.json(coordinator.getQueueSnapshot(reqUser || null));
  });

  router.get("/scans", (req, res) => {
    res.json(discoveryRepo.listScans(30, getViewerScopeUserId(req)));
  });

  router.get("/scan/:id", (req, res) => {
    const scan = discoveryRepo.getScan(req.params.id);
    if (!scan) return res.status(404).json({ error: "Scan not found" });
    if (!canAccessOwnedResource(req, scan.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    res.json(scan);
  });

  router.post("/scan", requireAdmin, async (req, res) => {
    try {
      const validated = validateScanRequest(req.body || {});
      let resolvedTargets = validated.targets;

      if (
        resolvedTargets.length === 0 ||
        (resolvedTargets.length === 1 && resolvedTargets[0].toLowerCase() === "auto")
      ) {
        const localCidrs = getSuggestedLocalCidrs();
        if (localCidrs.length > 0) {
          resolvedTargets = localCidrs;
        } else {
          const savedSubnets = discoveryRepo.listSubnets(getViewerScopeUserId(req));
          resolvedTargets = savedSubnets.length > 0 ? [savedSubnets[0].cidr] : ["127.0.0.1"];
        }
      }

      if (validated.methods.length === 0) {
        return res.status(400).json({ error: "Select at least one discovery method" });
      }

      const actor = (req as any).user as { id?: string; username?: string; role?: string } | undefined;
      const scan = await coordinator.startScan({
        targets: resolvedTargets,
        methods: validated.methods,
        ports: validated.ports,
        credential_profile_id: validated.credential_profile_id,
        snmp_community: validated.snmp_community,
        confirm_large_scan: validated.confirm_large_scan,
        owner_user_id: actor?.id ?? null,
      });

      securityAuditRepo?.record({
        event_type: "scan_started",
        actor: actor || null,
        client_ip: clientIpOf(req),
        outcome: "success",
        target: scan.id,
        details: {
          targets: scan.targets,
          methods: scan.methods,
          resolved_host_count: scan.resolved_host_count,
          status: scan.status,
        },
      });

      res.status(202).json(scan);
    } catch (err: any) {
      const msg = String(err?.message || "Failed to start scan");
      if (msg.startsWith("LARGE_SCAN_CONFIRM_REQUIRED:")) {
        const count = Number(msg.split(":")[1]) || 0;
        return res.status(409).json({
          requires_confirmation: true,
          host_count: count,
          error: `Target resolves to ${count} hosts (> 4096).`,
        });
      }
      if (msg.startsWith("SCAN_DUPLICATE:")) {
        return res.status(409).json({ error: msg.slice("SCAN_DUPLICATE:".length) });
      }
      if (msg.startsWith("SCAN_QUEUE_FULL:")) {
        return res.status(429).json({ error: msg.slice("SCAN_QUEUE_FULL:".length) });
      }
      res.status(400).json({ error: msg });
    }
  });

  router.post("/scan/:id/pause", requireAdmin, (req, res) => {
    const existing = discoveryRepo.getScan(req.params.id);
    if (existing && !canAccessOwnedResource(req, existing.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    if (!coordinator.pauseScan(req.params.id)) {
      return res.status(404).json({ error: "Running scan not found" });
    }
    res.json({ success: true });
  });

  router.post("/scan/:id/resume", requireAdmin, (req, res) => {
    const existing = discoveryRepo.getScan(req.params.id);
    if (existing && !canAccessOwnedResource(req, existing.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    if (!coordinator.resumeScan(req.params.id)) {
      return res.status(404).json({ error: "Paused scan not found" });
    }
    res.json({ success: true });
  });

  router.post("/scan/:id/cancel", requireAdmin, (req, res) => {
    const existing = discoveryRepo.getScan(req.params.id);
    if (existing && !canAccessOwnedResource(req, existing.owner_user_id)) {
      return res.status(403).json({ error: "Access denied" });
    }
    if (!coordinator.cancelScan(req.params.id)) {
      return res.status(404).json({ error: "Active scan not found" });
    }
    securityAuditRepo?.record({
      event_type: "scan_cancelled",
      actor: (req as any).user || null,
      client_ip: clientIpOf(req),
      outcome: "success",
      target: req.params.id,
    });
    res.json({ success: true });
  });

  return router;
}
