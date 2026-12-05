import { ServerContext } from "../../core/types/context.js";
import { RuntimeConfig } from "../../core/config/runtime.js";
import { AiInsightSummary, AiQueryResult } from "../../core/types/domain.js";
import { AssetsRepo } from "../assets/assets.repo.js";
import { AuditRepo } from "../assets/audit.repo.js";
import { DiscoveryRepo } from "../discovery/discovery.repo.js";
import { SettingsRepo } from "../ops/settings.repo.js";
import { NetworkRepo } from "../topology/network.repo.js";
import { askGeminiQuery, generateInfraAnalysis } from "./ai.gemini.js";
import { buildNetworkInsights } from "./ai.insights.js";
import { runLocalNlQuery } from "./ai.nlQuery.js";

export class AiAdvisorService {
  private get assetsRepo() { return this._ctx.assetsRepo; }
  private get networkRepo() { return this._ctx.networkRepo; }
  private get auditRepo() { return this._ctx.auditRepo; }
  private get discoveryRepo() { return this._ctx.discoveryRepo; }
  private get settingsRepo() { return this._ctx.settingsRepo; }
  private get config() { return this._ctx.config; }

  private _ctx!: ServerContext;

  constructor(ctx: ServerContext);
  constructor(
    assetsRepo: AssetsRepo,
    networkRepo: NetworkRepo,
    auditRepo: AuditRepo,
    discoveryRepo: DiscoveryRepo,
    settingsRepo: SettingsRepo,
    config: RuntimeConfig
  );
  constructor(
    ctxOrAssets: ServerContext | AssetsRepo,
    networkRepo?: NetworkRepo,
    auditRepo?: AuditRepo,
    discoveryRepo?: DiscoveryRepo,
    settingsRepo?: SettingsRepo,
    config?: RuntimeConfig
  ) {
    if (ctxOrAssets && typeof ctxOrAssets === "object" && "db" in ctxOrAssets && "config" in ctxOrAssets && "assetsRepo" in ctxOrAssets) {
      this._ctx = ctxOrAssets as ServerContext;
    } else {
      this._ctx = {
        db: (ctxOrAssets as any)?.db,
        config: config!,
        assetsRepo: ctxOrAssets as AssetsRepo,
        networkRepo: networkRepo!,
        auditRepo: auditRepo!,
        discoveryRepo: discoveryRepo!,
        settingsRepo: settingsRepo!,
        credentialsRepo: (config as any)?.credentialsRepo,
        authRepo: (config as any)?.authRepo,
      };
    }
  }

  isConfigured(): { enabled: boolean; model: string; local_nl_ready: boolean } {
    const settings = this.settingsRepo.getAppSettings({
      aiModel: this.config.aiModel,
      bindHost: this.config.bindHost,
    });
    return {
      enabled: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim()),
      model: settings.ai_model || "gemini-4-hydrogen",
      local_nl_ready: true,
    };
  }

  getNetworkInsights(): AiInsightSummary[] {
    return buildNetworkInsights({
      assets: this.assetsRepo.listAll(),
      links: this.networkRepo.listTopologyLinks(),
      changes: this.auditRepo.listChangeEvents(undefined, 40),
      artifacts: this.auditRepo.listArtifacts(),
    });
  }

  async answerQuery(
    question: string,
    context?: { selectedAssetId?: string; activeTab?: string }
  ): Promise<AiQueryResult> {
    const cleanQ = String(question || "").trim();
    if (!cleanQ) {
      throw new Error("Question is required.");
    }

    const assets = this.assetsRepo.listAll();
    const links = this.networkRepo.listTopologyLinks();
    const subnets = this.networkRepo.listL3Subnets();

    const localResult = runLocalNlQuery({
      rawQuestion: cleanQ,
      context,
      assets,
      links,
      subnets,
      changes: this.auditRepo.listChangeEvents(undefined, 50),
      scans: this.discoveryRepo.listScans(10),
      artifacts: this.auditRepo.listArtifacts(),
      stpBridges: this.networkRepo.listStpBridges(),
    });

    const { enabled, model } = this.isConfigured();
    if (!enabled) {
      return localResult;
    }

    try {
      const text = await askGeminiQuery({
        model,
        question: cleanQ,
        localResult,
        assetCount: assets.length,
        linkCount: links.length,
        subnetCount: subnets.length,
      });
      if (text) {
        return {
          ...localResult,
          answer: text,
          engine: "gemini",
        };
      }
    } catch {
      // Preserve local deterministic NL result when external Gemini API is unavailable
    }

    return localResult;
  }

  async analyzeInfrastructure(): Promise<string> {
    const { enabled, model } = this.isConfigured();
    if (!enabled) {
      throw new Error(
        "GEMINI_API_KEY is not configured. Core NetVOLT features and the local AI Assistant run 100% offline without an AI key."
      );
    }

    const assets = this.assetsRepo.listAll();
    if (assets.length === 0) {
      throw new Error("No discovered assets in inventory yet. Run a network scan first.");
    }

    return generateInfraAnalysis({
      model,
      assets,
      links: this.networkRepo.listTopologyLinks(),
      changes: this.auditRepo.listChangeEvents(undefined, 40),
    });
  }
}
