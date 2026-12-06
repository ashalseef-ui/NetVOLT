import express from "express";
import { CredentialsRepo } from "./credentials.repo.js";
import { CredentialProfileSecret } from "../../core/types/domain.js";
import {
  RequestValidationError,
  validateCredentialPayload,
} from "../../core/validation/schemas.js";
import { requireAdmin } from "../auth/auth.middleware.js";

export function createCredentialsRouter(credentialsRepo: CredentialsRepo) {
  const router = express.Router();

  // Strictly masked summaries in GET; raw secrets NEVER leave server
  router.get("/credentials", requireAdmin, (_req, res) => {
    res.json({ profiles: credentialsRepo.listCredentialSummaries() });
  });

  router.post("/credentials", requireAdmin, (req, res) => {
    try {
      const validated = validateCredentialPayload(req.body);
      if (validated.id && !credentialsRepo.hasProfile(validated.id)) {
        return res.status(400).json({ error: "Cannot specify non-existent credential ID." });
      }
      const summary = credentialsRepo.saveCredentialProfile({
        id: validated.id,
        name: validated.name,
        kind: validated.kind,
        secret: validated.secret as CredentialProfileSecret,
      });
      res.status(201).json(summary);
    } catch (err: any) {
      const status = err instanceof RequestValidationError ? 400 : 500;
      res.status(status).json({ error: err?.message || "Invalid credential payload" });
    }
  });

  router.delete("/credentials/:id", requireAdmin, (req, res) => {
    if (!credentialsRepo.deleteCredentialProfile(req.params.id)) {
      return res.status(404).json({ error: "Credential profile not found" });
    }
    res.json({ success: true });
  });

  return router;
}
