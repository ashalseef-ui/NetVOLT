import {
  AiInsightSummary,
  AiQueryMatchedAsset,
  Asset,
  ChangeEvent,
  EndpointArtifact,
  TopologyLink,
} from "../../core/types/domain.js";

export const RISKY_CLEARTEXT_PORTS = new Set([
  21, 23, 69, 111, 135, 139, 161, 445, 512, 513, 514, 1433, 3389, 5555, 5900,
]);

export function toMatchedAsset(a: Asset, reason?: string): AiQueryMatchedAsset {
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

export function getSecurityFlagsForAsset(a: Asset, ghostAssetIds: Set<string>): string[] {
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

export function buildNetworkInsights(params: {
  assets: Asset[];
  links: TopologyLink[];
  changes: ChangeEvent[];
  artifacts: EndpointArtifact[];
}): AiInsightSummary[] {
  const { assets, links, changes, artifacts } = params;
  if (assets.length === 0) return [];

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
