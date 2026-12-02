import { GoogleGenAI } from "@google/genai";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { RuntimeConfig } from "../config/runtime.js";

export class AiAdvisorService {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private auditRepo: AuditRepo,
    private opsRepo: OpsRepo,
    private config: RuntimeConfig
  ) {}

  isConfigured(): { enabled: boolean; model: string } {
    const settings = this.opsRepo.getAppSettings({
      aiModel: this.config.aiModel,
      bindHost: this.config.bindHost,
    });
    return {
      enabled: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim()),
      model: settings.ai_model,
    };
  }

  async analyzeInfrastructure(): Promise<string> {
    const { enabled, model } = this.isConfigured();
    if (!enabled) {
      throw new Error("GEMINI_API_KEY is not configured. Core NetVOLT features run 100% offline without an AI key.");
    }

    const assets = this.assetsRepo.listAll();
    if (assets.length === 0) {
      throw new Error("No discovered assets in inventory yet. Run a network scan first.");
    }

    const links = this.networkRepo.listTopologyLinks();
    const changes = this.auditRepo.listChangeEvents(undefined, 40);

    // Strip any raw notes/SNMP credentials — only pass sanitized topology/port/software metadata
    const compactAssets = assets.slice(0, 80).map((a) => ({
      ip: a.ip,
      hostname: a.hostname,
      role: a.role,
      vendor: a.vendor,
      os: a.os_version || a.os_family,
      state: a.state,
      open_ports: a.open_ports.map((p) => ({
        port: p.port,
        name: p.name,
        product: p.product,
        tlsExpiresAt: p.tlsExpiresAt,
      })),
    }));

    const ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });

    const prompt = `Review the real scanned infrastructure dataset from NetVOLT and provide a concise technical Markdown assessment covering:
1. Security exposure (cleartext protocols, TLS expirations, unnecessary open ports, SNMP posture).
2. Topology & single-point-of-failure observations from the L2/L3 links.
3. Priority hardening & segmentation recommendations.

Assets (${assets.length} total, showing up to 80):
${JSON.stringify(compactAssets, null, 2)}

Topology Links (${links.length} total):
${JSON.stringify(links.slice(0, 80).map((l) => ({ from: l.source_port_name, to: l.target_port_name, protocol: l.protocol, type: l.link_type })), null, 2)}

Recent Infrastructure Drift (${changes.length} events):
${JSON.stringify(changes.slice(0, 20).map((c) => ({ host: c.asset_hostname, type: c.event_type, summary: c.summary })), null, 2)}`;

    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: {
        systemInstruction:
          "You are a senior network and systems security architect. Base all recommendations strictly on the supplied scanned inventory, topology links, and change events.",
      },
    });

    return response.text || "No advisory text generated.";
  }
}
