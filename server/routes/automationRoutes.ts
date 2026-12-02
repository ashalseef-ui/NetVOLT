import express from "express";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { AutomationRepo } from "../db/repositories/automationRepo.js";
import { executeDeviceCli, getNapalmFacts, NetworkDeviceDriver } from "../collectors/networkAutomationCollector.js";

export function createAutomationRouter(
  assetsRepo: AssetsRepo,
  opsRepo: OpsRepo,
  automationRepo: AutomationRepo
) {
  const router = express.Router();

  router.get("/automation/backups", (req, res) => {
    const assetId = typeof req.query.assetId === "string" ? req.query.assetId : undefined;
    res.json(automationRepo.listBackups(assetId));
  });

  router.get("/automation/jobs", (_req, res) => {
    res.json(automationRepo.listJobs());
  });

  // Execute Netmiko/Scrapli CLI command batch on target assets
  router.post("/automation/run-cli", async (req, res) => {
    const { target_asset_ids, commands, driver, credential_profile_id } = req.body || {};
    if (!Array.isArray(target_asset_ids) || target_asset_ids.length === 0) {
      return res.status(400).json({ error: "Select at least one target asset" });
    }
    if (!Array.isArray(commands) || commands.length === 0) {
      return res.status(400).json({ error: "Provide at least one CLI command" });
    }

    const netDriver: NetworkDeviceDriver = driver || "cisco_ios";
    let secret: any = {};
    if (credential_profile_id) {
      const cred = opsRepo.getDecryptedCredential(String(credential_profile_id));
      if (cred) {
        secret = cred.secret;
      }
    }

    const allAssets = assetsRepo.listAll();
    const targetAssets = allAssets.filter((a) => target_asset_ids.includes(a.id));
    const results: any[] = [];

    for (const asset of targetAssets) {
      try {
        const cliRes = await executeDeviceCli(asset.ip, 22, netDriver, secret, commands);
        results.push({
          asset_id: asset.id,
          ip: asset.ip,
          hostname: asset.hostname,
          success: true,
          outputs: cliRes,
        });

        // If running show running-config, automatically save a config backup
        if (commands.some((c: string) => c.toLowerCase().includes("run") || c.toLowerCase().includes("config"))) {
          const cfgText = cliRes.map((r) => r.output).join("\n");
          if (cfgText.trim()) {
            automationRepo.saveBackup({
              asset_id: asset.id,
              asset_ip: asset.ip,
              hostname: asset.hostname,
              config_text: cfgText,
            });
          }
        }
      } catch (err: any) {
        results.push({
          asset_id: asset.id,
          ip: asset.ip,
          hostname: asset.hostname,
          success: false,
          error: err?.message || "CLI execution failed",
        });
      }
    }

    const job = automationRepo.saveJob({
      name: `CLI Batch (${commands[0]})`,
      job_type: "netmiko_cli",
      target_asset_ids,
      commands,
      status: results.some((r) => !r.success) ? "failed" : "completed",
      result: { results },
    });

    res.status(201).json(job);
  });

  // NAPALM Normalized Facts
  router.get("/automation/napalm-facts/:id", async (req, res) => {
    const asset = assetsRepo.getById(req.params.id) || assetsRepo.getByIp(req.params.id);
    if (!asset) return res.status(404).json({ error: "Asset not found" });

    // Use default SSH or first available SSH credential profile
    const summaries = opsRepo.listCredentialSummaries();
    const sshSum = summaries.find((p) => p.kind === "ssh") || summaries[0];
    let secret: any = {};
    if (sshSum) {
      const cred = opsRepo.getDecryptedCredential(sshSum.id);
      if (cred) secret = cred.secret;
    }

    const driver: NetworkDeviceDriver = asset.role === "router" ? "cisco_ios" : "cisco_ios";
    try {
      const facts = await getNapalmFacts(asset.ip, 22, driver, secret);
      res.json(facts);
    } catch (err: any) {
      res.json({
        vendor: asset.vendor || "Unknown",
        model: asset.model || "Unknown",
        serialNumber: asset.serial_number || "Unknown",
        osVersion: asset.os_version || "Unknown",
        hostname: asset.hostname,
        uptimeSeconds: 0,
        interfaces: {},
        lldpNeighbors: [],
        error: err?.message || "Could not retrieve live NAPALM facts via SSH",
      });
    }
  });

  return router;
}
