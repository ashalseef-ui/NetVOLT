import express from "express";
import { requireAdmin } from "../auth/auth.middleware.js";
import { AiAdvisorService } from "./ai.service.js";

export function createAiRouter(aiAdvisor: AiAdvisorService) {
  const router = express.Router();

  router.get("/ai/status", (_req, res) => {
    res.json(aiAdvisor.isConfigured());
  });

  router.get("/ai/insights", (_req, res) => {
    res.json({ insights: aiAdvisor.getNetworkInsights() });
  });

  router.post("/ai/query", async (req, res) => {
    try {
      const { question, selectedAssetId, activeTab } = req.body || {};
      if (!question || typeof question !== "string") {
        return res.status(400).json({ error: "Question string is required" });
      }
      const result = await aiAdvisor.answerQuery(question, {
        selectedAssetId: typeof selectedAssetId === "string" ? selectedAssetId : undefined,
        activeTab: typeof activeTab === "string" ? activeTab : undefined,
      });
      res.json(result);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "AI query failed" });
    }
  });

  router.post("/ai/analyze", requireAdmin, async (_req, res) => {
    try {
      const analysis = await aiAdvisor.analyzeInfrastructure();
      res.json({ analysis });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || "AI analysis failed" });
    }
  });

  return router;
}
