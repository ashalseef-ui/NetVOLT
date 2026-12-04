import { GoogleGenAI } from "@google/genai";
import { AssetsRepo } from "../db/repositories/assetsRepo.js";
import { NetworkRepo } from "../db/repositories/networkRepo.js";
import { AuditRepo } from "../db/repositories/auditRepo.js";
import { OpsRepo } from "../db/repositories/opsRepo.js";
import { RuntimeConfig } from "../config/runtime.js";
import {
  AiInsightSummary,
  AiQueryMatchedAsset,
  AiQueryResult,
  Asset,
} from "../types/domain.js";

const RISKY_CLEARTEXT_PORTS = new Set([21, 23, 69, 111, 135, 139, 161, 445, 512, 513, 514, 1433, 3389, 5555, 5900]);

function toMatchedAsset(a: Asset, reason?: string): AiQueryMatchedAsset {
  return {
    id: a.id,
    ip: a.ip,
    hostname: a.hostname && a.hostname !== a.ip ? a.hostname : a.ip,
    role: a.role,
    vendor: a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" ? a.vendor : "N/A",
    os: a.os_version || a.os_family || "N/A",
    state: a.state,
    reason,
  };
}

function getSecurityFlagsForAsset(a: Asset, ghostAssetIds: Set<string>): string[] {
  const flags: string[] = [];
  const riskyPorts = a.open_ports.filter((p) => RISKY_CLEARTEXT_PORTS.has(p.port));
  if (riskyPorts.length > 0) {
    flags.push(`Exposed ports: ${riskyPorts.map((p) => p.port).join(", ")}`);
  }
  const expiringTls = a.open_ports.filter((p) => {
    if (!p.tlsExpiresAt) return false;
    const ms = new Date(p.tlsExpiresAt).getTime();
    return !Number.isNaN(ms) && ms - Date.now() < 30 * 86400 * 1000;
  });
  if (expiringTls.length > 0) {
    flags.push(`TLS cert expiring/expired on port ${expiringTls.map((p) => p.port).join(", ")}`);
  }
  if (ghostAssetIds.has(a.id)) {
    flags.push("Unmanaged runtime or scheduled artifact detected");
  }
  if (a.role === "unknown" && (!a.vendor || a.vendor === "Unknown" || a.vendor === "N/A")) {
    flags.push("Unclassified asset (unknown role & vendor)");
  }
  return flags;
}

export class AiAdvisorService {
  constructor(
    private assetsRepo: AssetsRepo,
    private networkRepo: NetworkRepo,
    private auditRepo: AuditRepo,
    private opsRepo: OpsRepo,
    private config: RuntimeConfig
  ) {}

  isConfigured(): { enabled: boolean; model: string; local_nl_ready: boolean } {
    const settings = this.opsRepo.getAppSettings({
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
    const assets = this.assetsRepo.listAll();
    if (assets.length === 0) return [];

    const links = this.networkRepo.listTopologyLinks();
    const changes = this.auditRepo.listChangeEvents(undefined, 40);
    const artifacts = this.auditRepo.listArtifacts();
    const ghostAssetIds = new Set(artifacts.filter((a) => a.is_unmanaged).map((a) => a.asset_id));

    const insights: AiInsightSummary[] = [];

    const unknownDevices = assets.filter(
      (a) => a.role === "unknown" || !a.vendor || a.vendor === "Unknown" || a.vendor === "N/A"
    );
    if (unknownDevices.length > 0) {
      insights.push({
        id: "insight-unknown-devices",
        severity: "warning",
        title: `${unknownDevices.length} Unknown or Unclassified Device${unknownDevices.length === 1 ? "" : "s"}`,
        summary: `${unknownDevices.length} discovered endpoint${unknownDevices.length === 1 ? " is" : "s are"} missing vendor OUI or OS classification. Verify ownership or run SNMP/SSH credentialed audit.`,
        action_label: "Inspect Unknowns",
        target_tab: "devices",
        filter_query: "unknown",
        highlight_asset_ids: unknownDevices.map((a) => a.id),
      });
    }

    const offlineInfra = assets.filter(
      (a) =>
        a.state === "down" &&
        (a.role === "switch" || a.role === "router" || a.role === "firewall")
    );
    if (offlineInfra.length > 0) {
      insights.push({
        id: "insight-offline-infra",
        severity: "critical",
        title: `${offlineInfra.length} Core Infrastructure Node${offlineInfra.length === 1 ? "" : "s"} Offline`,
        summary: `${offlineInfra.map((a) => a.hostname || a.ip).slice(0, 3).join(", ")} unreachable in recent sweeps. Check upstream trunk links and blast radius.`,
        action_label: "Open Topology",
        target_tab: "topology",
        highlight_asset_ids: offlineInfra.map((a) => a.id),
      });
    }

    const exposedAssets = assets.filter((a) => getSecurityFlagsForAsset(a, ghostAssetIds).length > 0);
    if (exposedAssets.length > 0) {
      insights.push({
        id: "insight-security-exposures",
        severity: exposedAssets.some((a) =>
          a.open_ports.some((p) => p.port === 23 || p.port === 21 || p.port === 445 || p.port === 3389)
        )
          ? "critical"
          : "warning",
        title: `${exposedAssets.length} Host${exposedAssets.length === 1 ? "" : "s"} with Security Findings`,
        summary: `Detected exposed cleartext/management ports, expiring TLS certificates, or unmanaged ghost binaries across ${exposedAssets.length} asset(s).`,
        action_label: "Review Security",
        target_tab: "security",
        highlight_asset_ids: exposedAssets.map((a) => a.id),
      });
    }

    if (changes.length > 0) {
      const latest = changes[0];
      insights.push({
        id: "insight-recent-drift",
        severity: latest.severity === "critical" ? "critical" : "info",
        title: `${changes.length} Recorded Infrastructure Change${changes.length === 1 ? "" : "s"}`,
        summary: `Latest drift on ${latest.asset_hostname || latest.asset_ip}: ${latest.summary}`,
        action_label: "Compare Snapshots",
        target_tab: "history",
        highlight_asset_ids: [latest.asset_id],
      });
    }

    if (insights.length === 0) {
      insights.push({
        id: "insight-nominal",
        severity: "info",
        title: "Network Posture Nominal",
        summary: `All ${assets.length} discovered devices and ${links.length} topology links are classified with no critical exposures detected.`,
        action_label: "Explore Topology",
        target_tab: "topology",
        highlight_asset_ids: [],
      });
    }

    return insights;
  }

  private runLocalNlQuery(
    rawQuestion: string,
    context?: { selectedAssetId?: string; activeTab?: string }
  ): AiQueryResult {
    const q = rawQuestion.trim();
    const low = q.toLowerCase();
    const assets = this.assetsRepo.listAll();
    const links = this.networkRepo.listTopologyLinks();
    const subnets = this.networkRepo.listL3Subnets();
    const changes = this.auditRepo.listChangeEvents(undefined, 50);
    const scans = this.opsRepo.listScans(10);
    const artifacts = this.auditRepo.listArtifacts();
    const stpBridges = this.networkRepo.listStpBridges();
    const ghostAssetIds = new Set(artifacts.filter((a) => a.is_unmanaged).map((a) => a.asset_id));

    const defaultFollowUps = [
      "Show me all unknown devices",
      "Show devices with critical security findings",
      "Which subnet contains the most devices?",
      "Explain how this network is connected",
    ];

    if (assets.length === 0) {
      return {
        answer:
          "No devices have been discovered yet in the SQLite inventory. Launch a discovery scan on a local NIC or CIDR range to map live hosts and topology links.",
        engine: "local",
        matched_assets: [],
        suggested_tab: "discovery",
        highlight_asset_ids: [],
        follow_ups: ["How do I start a discovery scan?"],
      };
    }

    // 1. Contextual selected-device inspection
    if (
      context?.selectedAssetId &&
      /\b(this device|selected|current host|explain this)\b/.test(low)
    ) {
      const target = assets.find((a) => a.id === context.selectedAssetId || a.ip === context.selectedAssetId);
      if (target) {
        const peerLinks = links.filter(
          (l) => l.source_asset_id === target.id || l.target_asset_id === target.id
        );
        const flags = getSecurityFlagsForAsset(target, ghostAssetIds);
        return {
          answer: `${target.hostname || target.ip} (${target.ip}) is a ${target.state === "up" ? "online" : "offline"} ${target.role} (${target.vendor}, ${target.os_version || target.os_family || "OS unknown"}) with ${target.open_ports.length} open port(s) and ${peerLinks.length} topology connection(s).${flags.length ? ` Findings: ${flags.join("; ")}.` : ""}`,
          engine: "local",
          matched_assets: [toMatchedAsset(target, `${peerLinks.length} links`)],
          suggested_tab: "topology",
          highlight_asset_ids: [target.id],
          follow_ups: defaultFollowUps,
        };
      }
    }

    // 2. Unknown / unclassified devices
    if (/\b(unknown|unclassified|unidentified|rogue|mystery|unmanaged)\b/.test(low)) {
      const matches = assets.filter(
        (a) =>
          a.role === "unknown" ||
          !a.vendor ||
          a.vendor === "Unknown" ||
          a.vendor === "N/A" ||
          (!a.os_version && !a.os_family)
      );
      if (matches.length === 0) {
        return {
          answer: `All ${assets.length} discovered devices currently have identified roles and vendor metadata.`,
          engine: "local",
          matched_assets: [],
          suggested_tab: "devices",
          highlight_asset_ids: [],
          follow_ups: defaultFollowUps,
        };
      }
      return {
        answer: `I found ${matches.length} unknown or partially classified device${matches.length === 1 ? "" : "s"} in the inventory:`,
        engine: "local",
        matched_assets: matches.slice(0, 12).map((a) =>
          toMatchedAsset(
            a,
            !a.vendor || a.vendor === "Unknown" || a.vendor === "N/A"
              ? "Vendor N/A"
              : !a.os_version
              ? "OS N/A"
              : `${a.role} device`
          )
        ),
        suggested_tab: "topology",
        highlight_asset_ids: matches.map((a) => a.id),
        follow_ups: [
          "Show devices with critical security findings",
          "What changed since the last discovery?",
        ],
      };
    }

    // 3. Offline / down hosts or switches
    if (/\b(offline|down|unreachable|dead|disconnected)\b/.test(low)) {
      const roleWord = /\bswitch/.test(low)
        ? "switch"
        : /\brouter/.test(low)
        ? "router"
        : /\bfirewall/.test(low)
        ? "firewall"
        : /\bserver/.test(low)
        ? "server"
        : null;
      const offline = assets.filter(
        (a) => a.state === "down" && (!roleWord || a.role === roleWord)
      );
      if (offline.length === 0) {
        return {
          answer: roleWord
            ? `No offline ${roleWord} devices found. All monitored ${roleWord}s are currently reachable.`
            : `All ${assets.length} discovered devices are currently online.`,
          engine: "local",
          matched_assets: [],
          suggested_tab: "topology",
          highlight_asset_ids: [],
          follow_ups: defaultFollowUps,
        };
      }
      return {
        answer: `Found ${offline.length} offline ${roleWord ? `${roleWord} ` : ""}device${offline.length === 1 ? "" : "s"}:`,
        engine: "local",
        matched_assets: offline
          .slice(0, 12)
          .map((a) => toMatchedAsset(a, `Offline · missed ${a.missed_scans} scan(s)`)),
        suggested_tab: "topology",
        highlight_asset_ids: offline.map((a) => a.id),
        follow_ups: defaultFollowUps,
      };
    }

    // 4. Subnet ranking / CIDR breakdown
    if (/\b(subnet|cidr|vlan|network segment|most devices)\b/.test(low)) {
      if (subnets.length === 0) {
        return {
          answer: "No L3 subnets or CIDR prefixes have been correlated yet. Run an ICMP/SNMP discovery sweep to map subnets.",
          engine: "local",
          matched_assets: [],
          suggested_tab: "subnets",
          highlight_asset_ids: [],
          follow_ups: defaultFollowUps,
        };
      }
      const sorted = [...subnets].sort((a, b) => b.host_count - a.host_count);
      const top = sorted[0];
      const summaryLines = sorted
        .slice(0, 5)
        .map(
          (s) =>
            `${s.cidr}: ${s.host_count} device(s)${s.vlan_ids.length ? ` (VLAN ${s.vlan_ids.join(",")})` : ""}${s.gateway_ip ? ` via GW ${s.gateway_ip}` : ""}`
        )
        .join(" | ");
      return {
        answer: `Subnet ${top.cidr} contains the most devices (${top.host_count} host${top.host_count === 1 ? "" : "s"}). Top subnets: ${summaryLines}.`,
        engine: "local",
        matched_assets: [],
        suggested_tab: "subnets",
        highlight_asset_ids: top.gateway_asset_id ? [top.gateway_asset_id] : [],
        follow_ups: defaultFollowUps,
      };
    }

    // 5. Security findings / risky ports / TLS / ghosts
    if (/\b(security|risk|vulnerab|finding|critical|tls|cert|cleartext|telnet|ghost|exposed)\b/.test(low)) {
      const flagged = assets
        .map((a) => ({ asset: a, flags: getSecurityFlagsForAsset(a, ghostAssetIds) }))
        .filter((x) => x.flags.length > 0);
      if (flagged.length === 0) {
        return {
          answer: `No critical security exposures, expiring TLS certificates, or unmanaged ghost runtimes were detected across ${assets.length} scanned assets.`,
          engine: "local",
          matched_assets: [],
          suggested_tab: "security",
          highlight_asset_ids: [],
          follow_ups: defaultFollowUps,
        };
      }
      return {
        answer: `Found ${flagged.length} device${flagged.length === 1 ? "" : "s"} with security or configuration findings:`,
        engine: "local",
        matched_assets: flagged
          .slice(0, 12)
          .map((x) => toMatchedAsset(x.asset, x.flags[0])),
        suggested_tab: "security",
        highlight_asset_ids: flagged.map((x) => x.asset.id),
        follow_ups: [
          "What changed since the last discovery?",
          "Show me all unknown devices",
        ],
      };
    }

    // 6. Recent changes / drift / history
    if (/\b(change|changed|drift|diff|history|recent|last discovery|last scan)\b/.test(low)) {
      const lastScan = scans[0];
      if (changes.length === 0) {
        return {
          answer: lastScan
            ? `Last scan (${lastScan.targets.join(", ")}) finished with status "${lastScan.status}" finding ${lastScan.devices_found} device(s), with 0 configuration drift events recorded.`
            : "No change events or drift diffs have been recorded yet. Run two consecutive scans on the same hosts to detect drift.",
          engine: "local",
          matched_assets: [],
          suggested_tab: "history",
          highlight_asset_ids: [],
          follow_ups: defaultFollowUps,
        };
      }
      const assetMap = new Map(assets.map((a) => [a.id, a]));
      const uniqueMatched: AiQueryMatchedAsset[] = [];
      const seen = new Set<string>();
      for (const ch of changes) {
        if (seen.has(ch.asset_id)) continue;
        seen.add(ch.asset_id);
        const a = assetMap.get(ch.asset_id);
        if (a) uniqueMatched.push(toMatchedAsset(a, ch.summary));
      }
      return {
        answer: `Recorded ${changes.length} infrastructure change event${changes.length === 1 ? "" : "s"}. Most recent: ${changes
          .slice(0, 3)
          .map((c) => `${c.asset_hostname || c.asset_ip} (${c.summary})`)
          .join("; ")}.`,
        engine: "local",
        matched_assets: uniqueMatched.slice(0, 10),
        suggested_tab: "history",
        highlight_asset_ids: uniqueMatched.map((m) => m.id),
        follow_ups: defaultFollowUps,
      };
    }

    // 7. Topology explanation
    if (/\b(connect|connected|topology|map|uplink|stp|path|route|architecture)\b/.test(low)) {
      const cores = assets.filter((a) => a.role === "router" || a.role === "firewall");
      const switches = assets.filter((a) => a.role === "switch" || a.role === "ap");
      const servers = assets.filter((a) => a.role === "server" || a.role === "storage");
      const stpRoot = stpBridges.find((b) => b.is_root);
      const rootAsset = stpRoot ? assets.find((a) => a.id === stpRoot.asset_id) : null;
      const protoCounts = links.reduce<Record<string, number>>((acc, l) => {
        acc[l.protocol] = (acc[l.protocol] || 0) + 1;
        return acc;
      }, {});
      const protoSummary = Object.entries(protoCounts)
        .map(([p, c]) => `${c} ${p}`)
        .join(", ");

      return {
        answer: `Your topology maps ${assets.length} device(s) across ${subnets.length} subnet(s) using ${links.length} link(s)${protoSummary ? ` (${protoSummary})` : ""}. Core tier has ${cores.length} router/firewall node(s), switching tier has ${switches.length} switch/AP node(s), and compute tier has ${servers.length} server/storage host(s).${rootAsset ? ` STP root bridge is ${rootAsset.hostname || rootAsset.ip}.` : ""}`,
        engine: "local",
        matched_assets: [...cores, ...switches].slice(0, 10).map((a) => toMatchedAsset(a, a.role)),
        suggested_tab: "topology",
        highlight_asset_ids: [...cores, ...switches].map((a) => a.id),
        follow_ups: defaultFollowUps,
      };
    }

    // 8. Port / IP / Vendor / Role / OS free-text search
    const ipMatch = q.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/)?.[0];
    const portMatch = q.match(/\bport\s+(\d{1,5})\b/i)?.[1];
    const searchTokens = low
      .replace(/[^a-z0-9.:/-]+/g, " ")
      .split(/\s+/)
      .filter((t) => t.length >= 2 && !["show", "me", "all", "find", "list", "the", "with", "in", "on", "my", "network", "devices", "device"].includes(t));

    const matched = assets.filter((a) => {
      if (ipMatch && a.ip === ipMatch) return true;
      if (portMatch && a.open_ports.some((p) => p.port === Number(portMatch))) return true;
      if (searchTokens.length === 0) return false;
      const haystack = `${a.ip} ${a.hostname} ${a.mac} ${a.vendor} ${a.role} ${a.os_family} ${a.os_version} ${a.manufacturer} ${a.model} ${a.open_ports.map((p) => `${p.port} ${p.name}`).join(" ")}`.toLowerCase();
      return searchTokens.every((t) => haystack.includes(t));
    });

    if (matched.length > 0) {
      return {
        answer: `Found ${matched.length} matching device${matched.length === 1 ? "" : "s"} for "${q}":`,
        engine: "local",
        matched_assets: matched.slice(0, 12).map((a) =>
          toMatchedAsset(a, `${a.role} · ${a.open_ports.length} port(s)`)
        ),
        suggested_tab: "topology",
        highlight_asset_ids: matched.map((a) => a.id),
        follow_ups: defaultFollowUps,
      };
    }

    const upCount = assets.filter((a) => a.state === "up").length;
    return {
      answer: `Currently monitoring ${assets.length} devices (${upCount} online, ${assets.length - upCount} offline) across ${subnets.length} subnet(s) with ${links.length} topology link(s). Try asking about unknown devices, offline switches, largest subnet, security findings, or recent changes.`,
      engine: "local",
      matched_assets: [],
      suggested_tab: "dashboard",
      highlight_asset_ids: [],
      follow_ups: defaultFollowUps,
    };
  }

  async answerQuery(
    question: string,
    context?: { selectedAssetId?: string; activeTab?: string }
  ): Promise<AiQueryResult> {
    const cleanQ = String(question || "").trim();
    if (!cleanQ) {
      throw new Error("Question is required.");
    }

    const localResult = this.runLocalNlQuery(cleanQ, context);
    const { enabled, model } = this.isConfigured();
    if (!enabled) {
      return localResult;
    }

    try {
      const assets = this.assetsRepo.listAll();
      const links = this.networkRepo.listTopologyLinks();
      const subnets = this.networkRepo.listL3Subnets();
      const ai = new GoogleGenAI({
        apiKey: process.env.GEMINI_API_KEY,
        httpOptions: {
          headers: {
            "User-Agent": "aistudio-build",
          },
        },
      });

      const response = await ai.models.generateContent({
        model,
        contents: `Operator question: "${cleanQ}"
Local telemetry match summary: "${localResult.answer}"
Matched assets (${localResult.matched_assets.length}): ${JSON.stringify(localResult.matched_assets)}
Network totals: ${assets.length} assets, ${links.length} links, ${subnets.length} subnets.
Provide a concise 2-3 sentence NOC assistant answer strictly grounded in these facts without inventing any devices or numbers.`,
        config: {
          systemInstruction:
            "You are NetVOLT's embedded NOC Assistant. Be concise, accurate, and grounded strictly in the provided SQLite discovery facts.",
        },
      });

      const text = response.text?.trim();
      if (text) {
        return {
          ...localResult,
          answer: text,
          engine: "gemini",
        };
      }
    } catch {
      // Gracefully preserve local deterministic NL result when external Gemini API is unavailable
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
