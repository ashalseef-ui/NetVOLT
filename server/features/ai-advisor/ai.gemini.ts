import { GoogleGenAI } from "@google/genai";
import { AiQueryResult, Asset, ChangeEvent, TopologyLink } from "../../core/types/domain.js";

function createGeminiClient(): GoogleGenAI {
  return new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

export async function askGeminiQuery(params: {
  model: string;
  question: string;
  localResult: AiQueryResult;
  assetCount: number;
  linkCount: number;
  subnetCount: number;
}): Promise<string | null> {
  const ai = createGeminiClient();
  const response = await ai.models.generateContent({
    model: params.model,
    contents: `Operator question: "${params.question}"
Local telemetry match summary: "${params.localResult.answer}"
Matched assets (${params.localResult.matched_assets.length}): ${JSON.stringify(params.localResult.matched_assets)}
Network totals: ${params.assetCount} assets, ${params.linkCount} links, ${params.subnetCount} subnets.
Provide a concise 2-3 sentence NOC assistant answer strictly grounded in these facts without inventing any devices or numbers.`,
    config: {
      systemInstruction:
        "You are NetVOLT's embedded NOC Assistant. Be concise, accurate, and grounded strictly in the provided SQLite discovery facts. Never guess, fabricate, or hallucinate missing fields, software versions, CVEs, or connections; state 'N/A' when data is unavailable.",
    },
  });

  const text = response.text?.trim();
  return text || null;
}

export async function generateInfraAnalysis(params: {
  model: string;
  assets: Asset[];
  links: TopologyLink[];
  changes: ChangeEvent[];
}): Promise<string> {
  const { model, assets, links, changes } = params;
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

  const ai = createGeminiClient();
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
        "You are a senior network and systems security architect. Base all recommendations strictly on the supplied scanned inventory, topology links, and change events. Never fabricate or extrapolate unverified vulnerabilities, versions, or links; mark missing attributes as N/A.",
    },
  });

  return response.text || "No advisory text generated.";
}
