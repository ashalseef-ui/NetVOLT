import {
  AiQueryMatchedAsset,
  AiQueryResult,
  Asset,
  ChangeEvent,
  EndpointArtifact,
  L3SubnetSummary,
  ScanTask,
  StpBridgeInfo,
  TopologyLink,
} from "../../core/types/domain.js";
import { getSecurityFlagsForAsset, toMatchedAsset } from "./ai.insights.js";

export function runLocalNlQuery(params: {
  rawQuestion: string;
  context?: { selectedAssetId?: string; activeTab?: string };
  assets: Asset[];
  links: TopologyLink[];
  subnets: L3SubnetSummary[];
  changes: ChangeEvent[];
  scans: ScanTask[];
  artifacts: EndpointArtifact[];
  stpBridges: StpBridgeInfo[];
}): AiQueryResult {
  const {
    rawQuestion,
    context,
    assets,
    links,
    subnets,
    changes,
    scans,
    artifacts,
    stpBridges,
  } = params;

  const q = rawQuestion.trim();
  const low = q.toLowerCase();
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
        answer: `${target.hostname || target.ip} (${target.ip}) is a ${target.state === "up" ? "online" : "offline"} ${target.role} (${target.vendor}, ${target.os_version || target.os_family || "OS N/A"}) with ${target.open_ports.length} open port(s) and ${peerLinks.length} topology connection(s).${flags.length ? ` Findings: ${flags.join("; ")}.` : ""}`,
        engine: "local",
        matched_assets: [toMatchedAsset(target, `${peerLinks.length} links`)],
        suggested_tab: "topology",
        highlight_asset_ids: [target.id],
        follow_ups: defaultFollowUps,
      };
    }
  }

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
