import express from "express";
import { CredentialsRepo } from "./credentials.repo.js";
import { CredentialKind } from "../../core/types/domain.js";
import { requireAdmin } from "../auth/auth.middleware.js";

export function createCredentialsRouter(credentialsRepo: CredentialsRepo) {
  const router = express.Router();

  // Strictly masked summaries in GET; raw secrets NEVER leave server
  router.get("/credentials", requireAdmin, (_req, res) => {
    res.json({ profiles: credentialsRepo.listCredentialSummaries() });
  });

  router.post("/credentials", requireAdmin, (req, res) => {
    const { id, name, kind, secret } = req.body || {};
    if (!name || !kind || !secret || typeof secret !== "object") {
      return res.status(400).json({ error: "Name, kind, and secret object are required" });
    }
    const allowedKinds: CredentialKind[] = ["snmp_v1v2", "snmp_v3", "ssh", "winrm"];
    if (!allowedKinds.includes(kind)) {
      return res.status(400).json({ error: "Invalid credential kind" });
    }
    const summary = credentialsRepo.saveCredentialProfile({
      id: id ? String(id) : undefined,
      name: String(name),
      kind,
      secret,
    });
    res.status(201).json(summary);
  });

  router.delete("/credentials/:id", requireAdmin, (req, res) => {
    if (!credentialsRepo.deleteCredentialProfile(req.params.id)) {
      return res.status(404).json({ error: "Credential profile not found" });
    }
    res.json({ success: true });
  });

  return router;
}
