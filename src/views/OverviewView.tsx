import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Download,
  LayoutDashboard,
  Layers,
  Lightbulb,
  Maximize2,
  Minimize2,
  Network,
  Radar,
  Server,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Waypoints,
  Wifi,
} from "lucide-react";
import { apiFetch } from "../api/client";
import {
  AiInsightSummary,
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  L3SubnetSummary,
  LocalInterfaceInfo,
  ScanTask,
  StpBridgeInfo,
  Subnet,
  TopologyLink,
  TrafficActivityPoint,
  WorkspaceTab,
} from "../types/netvolt";
import { EmptyState } from "../components/common/EmptyState";
import { TopologyCanvas, TopologyZoomCommand } from "../components/topology/TopologyCanvas";
import { TopologyCanvas3D } from "../components/topology/TopologyCanvas3D";
import {
  DistributionDonutChart,
  HealthArcGauge,
  NetworkActivityChart,
  SecurityFindingsRingChart,
  SecurityRiskTierRingChart,
} from "../components/charts/NetworkCharts";
import {
  computeDeviceDistribution,
  computeNetworkHealthScore,
  computeOsDistribution,
  computeSecurityFindings,
  computeSecurityRiskTiers,
} from "../utils/networkInsights";
import { InlineDiscoveryWizardCard } from "../components/dashboard/InlineDiscoveryWizardCard";
import { InlineDeviceExplorerCard } from "../components/dashboard/InlineDeviceExplorerCard";

interface OverviewViewProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces?: AssetInterface[];
  stpBridges?: StpBridgeInfo[];
  l3Subnets?: L3SubnetSummary[];
  subnets: Subnet[];
  changes: ChangeEvent[];
  scans: ScanTask[];
  credentials?: CredentialSummary[];
  localInterfaces: LocalInterfaceInfo[];
  isCloudContainer: boolean;
  vaultStatus: {
    protection_mode: "master_key" | "device_cipher" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  };
  userRole?: "admin" | "viewer" | null;
  highlightAssetIds?: Set<string>;
  onClearHighlight?: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onTraceAsset?: (ipOrQuery: string) => void;
  onQuickTargetScan: (cidr: string) => void;
  onDownloadBundle: () => void;
  onAskAiPrompt: (prompt: string) => void;
  onRefreshAll?: () => Promise<void>;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

const WIDGET_PREFS_KEY = "netvolt_dashboard_widgets_v1";
const DASHBOARD_MODE_KEY = "netvolt_dashboard_screen_mode_v1";

type DashboardScreenMode = "command" | "explorer";
type ExplorerLayerFilter = "all" | "l3" | "l2" | "l1";

interface WidgetPrefs {
  topology: boolean;
  activityChart: boolean;
  distribution: boolean;
  security: boolean;
  recentActivity: boolean;
  aiInsights: boolean;
}

const DEFAULT_PREFS: WidgetPrefs = {
  topology: true,
  activityChart: true,
  distribution: true,
  security: true,
  recentActivity: true,
  aiInsights: true,
};

function formatTimeAgo(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  assets,
  links,
  interfaces = [],
  stpBridges = [],
  l3Subnets = [],
  subnets,
  changes,
  scans,
  credentials = [],
  localInterfaces,
  isCloudContainer,
  vaultStatus,
  userRole = "admin",
  highlightAssetIds,
  onClearHighlight,
  onNavigate,
  onNavigateDevicesFiltered,
  onOpenAssetDrawer,
  onTraceAsset,
  onQuickTargetScan,
  onDownloadBundle,
  onAskAiPrompt,
  onRefreshAll,
  onNotify,
}) => {
  const [screenMode, setScreenMode] = useState<DashboardScreenMode>(() => {
    try {
      const saved = localStorage.getItem(DASHBOARD_MODE_KEY);
      return saved === "explorer" || saved === "command" ? saved : "command";
    } catch {
      return "command";
    }
  });

  const handleSetScreenMode = (next: DashboardScreenMode) => {
    setScreenMode(next);
    try {
      localStorage.setItem(DASHBOARD_MODE_KEY, next);
    } catch {
      // ignore storage errors
    }
  };

  const [mapMode, setMapMode] = useState<"2d" | "3d">("2d");
  const [explorerLayer, setExplorerLayer] = useState<ExplorerLayerFilter>("all");
  const [showZones, setShowZones] = useState<boolean>(true);
  const [topoFullscreen, setTopoFullscreen] = useState<boolean>(false);
  const [floatingAssetId, setFloatingAssetId] = useState<string | null>(null);
  const [zoomCmd, setZoomCmd] = useState<TopologyZoomCommand | null>(null);

  const [hoursWindow, setHoursWindow] = useState<6 | 24 | 168>(24);
  const [trafficData, setTrafficData] = useState<{
    mode: "snmp_octets" | "scan_activity";
    series: TrafficActivityPoint[];
  }>({ mode: "scan_activity", series: [] });
  const [insights, setInsights] = useState<AiInsightSummary[]>([]);
  const [showCustomize, setShowCustomize] = useState(false);
  const [prefs, setPrefs] = useState<WidgetPrefs>(() => {
    try {
      const raw = localStorage.getItem(WIDGET_PREFS_KEY);
      return raw ? { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<WidgetPrefs>) } : DEFAULT_PREFS;
    } catch {
      return DEFAULT_PREFS;
    }
  });

  const updatePref = (key: keyof WidgetPrefs) => {
    setPrefs((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      try {
        localStorage.setItem(WIDGET_PREFS_KEY, JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  useEffect(() => {
    let cancelled = false;
    void apiFetch<{ mode: "snmp_octets" | "scan_activity"; series: TrafficActivityPoint[] }>(
      `/api/analytics/traffic?hours=${hoursWindow}`
    )
      .then((res) => {
        if (!cancelled && res) setTrafficData({ mode: res.mode, series: res.series || [] });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [hoursWindow, assets.length, scans.length]);

  useEffect(() => {
    let cancelled = false;
    void apiFetch<{ insights: AiInsightSummary[] }>("/api/ai/insights")
      .then((res) => {
        if (!cancelled && res?.insights) setInsights(res.insights);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [assets.length, changes.length]);

  const externalNics = useMemo(
    () => localInterfaces.filter((i) => !i.internal && i.cidr),
    [localInterfaces]
  );
  const isViewer = userRole === "viewer";

  const onlineCount = useMemo(() => assets.filter((a) => a.state === "up").length, [assets]);
  const offlineCount = assets.length - onlineCount;
  const subnetCount = useMemo(() => {
    const cidrs = new Set<string>();
    for (const s of subnets) cidrs.add(s.cidr);
    for (const l of l3Subnets) cidrs.add(l.cidr);
    return cidrs.size;
  }, [subnets, l3Subnets]);

  const findings = useMemo(
    () => computeSecurityFindings(assets, changes, vaultStatus.master_unlocked),
    [assets, changes, vaultStatus.master_unlocked]
  );

  const findingsCounts = useMemo(
    () => ({
      critical: findings.filter((f) => f.severity === "critical").length,
      warning: findings.filter((f) => f.severity === "warning").length,
      exposure: findings.filter((f) => f.severity === "exposure").length,
    }),
    [findings]
  );

  const riskTiers = useMemo(
    () => computeSecurityRiskTiers(changes, findings),
    [changes, findings]
  );

  const health = useMemo(
    () => computeNetworkHealthScore(assets, links, findings),
    [assets, links, findings]
  );

  const distribution = useMemo(() => computeDeviceDistribution(assets), [assets]);
  const osDistribution = useMemo(() => computeOsDistribution(assets), [assets]);

  const layerFilteredLinks = useMemo(() => {
    if (explorerLayer === "l3") {
      return links.filter(
        (l) =>
          l.link_type === "L3" ||
          l.protocol === "Route" ||
          l.protocol === "OSPF" ||
          l.protocol === "BGP" ||
          l.protocol === "VRRP" ||
          l.protocol === "Gateway"
      );
    }
    if (explorerLayer === "l2") {
      return links.filter(
        (l) =>
          l.link_type === "L2" ||
          l.link_type === "Trunk" ||
          l.protocol === "LLDP" ||
          l.protocol === "CDP" ||
          l.protocol === "FDB"
      );
    }
    return links;
  }, [links, explorerLayer]);

  const floatingAsset = useMemo(() => {
    if (!floatingAssetId) return null;
    return assets.find((a) => a.id === floatingAssetId) || null;
  }, [assets, floatingAssetId]);

  const recentFeed = useMemo(() => {
    const entries: Array<{
      id: string;
      tone: "critical" | "warning" | "nominal";
      title: string;
      time: string;
      rawTs: number;
      onClick: () => void;
    }> = [];

    for (const ch of changes.slice(0, 6)) {
      entries.push({
        id: `chg-${ch.id}`,
        tone: ch.severity === "critical" ? "critical" : ch.severity === "warning" ? "warning" : "nominal",
        title: ch.summary || `${ch.event_type}: ${ch.asset_hostname || ch.asset_ip}`,
        time: formatTimeAgo(ch.created_at),
        rawTs: new Date(ch.created_at).getTime(),
        onClick: () => onOpenAssetDrawer(ch.asset_ip || ch.asset_id),
      });
    }

    for (const sc of scans.slice(0, 4)) {
      const ts = sc.completed_at || sc.created_at;
      entries.push({
        id: `scn-${sc.id}`,
        tone: sc.status === "failed" ? "critical" : sc.status === "running" ? "warning" : "nominal",
        title:
          sc.status === "completed"
            ? `Scan completed (${sc.devices_found} device${sc.devices_found === 1 ? "" : "s"})`
            : sc.status === "running"
            ? `Scan running · ${sc.progress}%`
            : `Scan ${sc.status}`,
        time: formatTimeAgo(ts),
        rawTs: new Date(ts).getTime(),
        onClick: () => onNavigate("discovery"),
      });
    }

    return entries.sort((a, b) => b.rawTs - a.rawTs).slice(0, 6);
  }, [changes, scans, onOpenAssetDrawer, onNavigate]);

  const topInsight: AiInsightSummary = insights[0] || {
    id: "nominal",
    severity: "info" as const,
    title: "Network Status Nominal",
    summary:
      assets.length > 0
        ? `Your network is ${health.label.toLowerCase()}. Indexed ${assets.length} device${
            assets.length === 1 ? "" : "s"
          } and ${findings.length} security finding${findings.length === 1 ? "" : "s"}.`
        : "Run discovery to generate live AI infrastructure insights.",
    action_label: "Ask AI Assistant",
    target_tab: "ai" as WorkspaceTab,
  };

  if (assets.length === 0) {
    return (
      <div className="space-y-5">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
              Network Operations Center
            </h1>
            <p className="text-xs text-slate-500 dark:text-[#94A3B8]">
              Live L1/L2/L3 Discovery, Interactive 2D/3D Topology &amp; Endpoint Intelligence
            </p>
          </div>
          {externalNics.length > 0 && !isViewer && (
            <div className="flex items-center gap-2 flex-wrap">
              {externalNics.slice(0, 3).map((nic) => (
                <button
                  key={`${nic.name}-${nic.cidr}`}
                  type="button"
                  onClick={() => nic.cidr && onQuickTargetScan(nic.cidr)}
                  className="px-3 py-1.5 text-xs font-mono rounded-xl border border-cyan-500/35 bg-cyan-50/70 dark:bg-[#22D3EE]/10 text-cyan-700 dark:text-[#22D3EE] inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Wifi className="w-3.5 h-3.5" />
                  <span>Scan {nic.cidr}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <EmptyState
          icon={Radar}
          title="No live devices discovered yet"
          description="NetVOLT collects live telemetry strictly from your environment and never injects fake devices. Launch a subnet discovery scan or configure SNMP, SSH, and WinRM profiles."
          steps={["Select subnet or NIC", "Choose collector depth", "Explore 2D/3D topology"]}
          actionLabel={isViewer ? "Inspect Discovery" : "Launch Discovery Scan"}
          onAction={() => onNavigate("discovery")}
          secondaryLabel="Open Settings & Vault"
          onSecondary={() => onNavigate("settings")}
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header Toolbar: Screen 1 vs Screen 2 Mode Switch + Quick Actions */}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-3 flex-wrap">
          <h1 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            NOC Overview
          </h1>

          {/* Dual-Screen Mode Switch */}
          <div
            role="tablist"
            aria-label="Dashboard layout mode"
            className="inline-flex p-0.5 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] text-xs"
          >
            <button
              type="button"
              role="tab"
              aria-selected={screenMode === "command"}
              onClick={() => handleSetScreenMode("command")}
              className={`px-3 py-1 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap ${
                screenMode === "command"
                  ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <LayoutDashboard className="w-3.5 h-3.5" />
              <span>Command Center</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={screenMode === "explorer"}
              onClick={() => handleSetScreenMode("explorer")}
              className={`px-3 py-1 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap ${
                screenMode === "explorer"
                  ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <Network className="w-3.5 h-3.5" />
              <span>Topology &amp; Explorer</span>
            </button>
          </div>

          {highlightAssetIds && highlightAssetIds.size > 0 && (
            <button
              type="button"
              onClick={onClearHighlight}
              className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-[#22D3EE]/12 text-cyan-700 dark:text-[#22D3EE] cursor-pointer"
            >
              Highlighting {highlightAssetIds.size} device(s) · Clear
            </button>
          )}
          {isCloudContainer && (
            <button
              type="button"
              onClick={onDownloadBundle}
              className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-amber-400/40 bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-[#FBBF24] inline-flex items-center gap-1 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>Cloud Sandbox · Download Local Collector</span>
            </button>
          )}
        </div>

        <div className="relative flex items-center gap-2">
          {externalNics[0]?.cidr && !isViewer && (
            <button
              type="button"
              onClick={() => onQuickTargetScan(externalNics[0].cidr!)}
              className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] text-cyan-700 dark:text-[#22D3EE] hover:border-cyan-500/40 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Wifi className="w-3.5 h-3.5" />
              <span>{externalNics[0].cidr}</span>
            </button>
          )}
          {screenMode === "command" && (
            <button
              type="button"
              onClick={() => setShowCustomize((v) => !v)}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>Widgets</span>
            </button>
          )}

          {showCustomize && screenMode === "command" && (
            <div className="absolute right-0 top-10 z-20 w-56 rounded-xl border border-slate-200 dark:border-white/[0.12] bg-white dark:bg-[#0D1B2A] shadow-xl p-3 space-y-2 text-xs">
              <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Visible Dashboard Widgets
              </div>
              {(
                [
                  ["topology", "Network Topology (2D/3D)"],
                  ["activityChart", "Network Activity Chart"],
                  ["distribution", "Device Distribution"],
                  ["security", "Security Findings"],
                  ["recentActivity", "Recent Activity"],
                  ["aiInsights", "AI Network Insights"],
                ] as const
              ).map(([key, label]) => (
                <label key={key} className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-[#E2E8F0]">
                  <input
                    type="checkbox"
                    checked={prefs[key]}
                    onChange={() => updatePref(key)}
                    className="accent-[#22D3EE]"
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* ===================================================================== */}
      {/* SCREEN 2: TOPOLOGY & EXPLORER WORKSPACE                               */}
      {/* ===================================================================== */}
      {screenMode === "explorer" ? (
        <div className="space-y-4">
          {/* 1. Screen 2 Top Row: 4 Colored KPI Cards + Health Arc + AI Network Assistant Hero */}
          <section
            aria-label="Network Status and AI Assistant Summary"
            className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-12 gap-3.5 items-stretch"
          >
            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "all", role: "all" })}
              className="xl:col-span-2 text-left p-3.5 rounded-2xl border border-blue-500/35 dark:border-[#3B82F6]/40 bg-white dark:bg-[#0D1B2A] hover:border-blue-400 cursor-pointer transition-colors flex items-center gap-3"
            >
              <div className="w-10 h-10 rounded-xl bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-blue-600 dark:text-[#60A5FA] shrink-0">
                <Server className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {assets.length.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Total Devices</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "up", role: "all" })}
              className="xl:col-span-2 text-left p-3.5 rounded-2xl border border-emerald-500/35 dark:border-[#34D399]/40 bg-white dark:bg-[#0D1B2A] hover:border-emerald-400 cursor-pointer transition-colors flex items-center gap-3"
            >
              <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-600 dark:text-[#34D399] shrink-0">
                <CheckCircle2 className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {onlineCount.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Online</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "down", role: "all" })}
              className="xl:col-span-2 text-left p-3.5 rounded-2xl border border-rose-500/35 dark:border-[#FB7185]/40 bg-white dark:bg-[#0D1B2A] hover:border-rose-400 cursor-pointer transition-colors flex items-center gap-3"
            >
              <div className="w-10 h-10 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-600 dark:text-[#FB7185] shrink-0">
                <AlertCircle className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {offlineCount.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Offline</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate("subnets")}
              className="xl:col-span-2 text-left p-3.5 rounded-2xl border border-violet-500/35 dark:border-[#A78BFA]/40 bg-white dark:bg-[#0D1B2A] hover:border-violet-400 cursor-pointer transition-colors flex items-center gap-3"
            >
              <div className="w-10 h-10 rounded-xl bg-violet-500/15 border border-violet-500/30 flex items-center justify-center text-violet-600 dark:text-[#A78BFA] shrink-0">
                <Waypoints className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {subnetCount.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Subnets</div>
              </div>
            </button>

            <div className="col-span-2 sm:col-span-2 xl:col-span-2">
              <HealthArcGauge
                score={health.score}
                label={health.label}
                compact
                onClick={() => onNavigate(findings.length > 0 ? "security" : "analytics")}
              />
            </div>

            {/* AI Network Assistant Hero Card */}
            <div className="col-span-2 sm:col-span-2 xl:col-span-2 rounded-2xl border border-cyan-500/35 dark:border-[#22D3EE]/35 bg-white dark:bg-[#0D1B2A] p-3 flex flex-col justify-between space-y-2">
              <div className="flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                  AI Network Assistant
                </span>
              </div>
              <p className="text-[11px] text-slate-600 dark:text-[#E2E8F0] line-clamp-2 leading-snug">
                {topInsight.summary}
              </p>
              <button
                type="button"
                onClick={() => onAskAiPrompt("Summarize network health, recent devices, and security recommendations")}
                className="w-full py-1.5 px-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 dark:bg-[#2563EB] dark:hover:bg-blue-500 text-white text-[11px] font-semibold inline-flex items-center justify-center gap-1 cursor-pointer transition-colors"
              >
                <span>Ask Anything...</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </section>

          {/* 2. Screen 2 Middle Section: Interactive Network Topology + 2x2 Right Analytics Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            {/* Centerpiece Left: Interactive Network Topology */}
            <section
              className={
                topoFullscreen
                  ? "fixed inset-4 z-50 rounded-2xl border border-slate-200 dark:border-white/[0.12] bg-[#0D1B2A] shadow-2xl flex flex-col overflow-hidden"
                  : "lg:col-span-7 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] flex flex-col overflow-hidden"
              }
            >
              <div className="px-4 py-2.5 border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <Network className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Interactive Network Topology
                  </h2>
                </div>

                <div className="flex items-center gap-1.5 flex-wrap">
                  {mapMode === "2d" && (
                    <div className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-[#94A3B8] mr-1">
                      <span className="hidden sm:inline">Zoom:</span>
                      <button
                        type="button"
                        aria-label="Zoom in topology"
                        onClick={() => setZoomCmd((c) => ({ type: "in", seq: (c?.seq || 0) + 1 }))}
                        className="w-6 h-6 rounded-md border border-slate-200 dark:border-white/[0.1] bg-slate-50 dark:bg-[#07111F] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 cursor-pointer flex items-center justify-center font-bold"
                      >
                        +
                      </button>
                      <button
                        type="button"
                        aria-label="Zoom out topology"
                        onClick={() => setZoomCmd((c) => ({ type: "out", seq: (c?.seq || 0) + 1 }))}
                        className="w-6 h-6 rounded-md border border-slate-200 dark:border-white/[0.1] bg-slate-50 dark:bg-[#07111F] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 cursor-pointer flex items-center justify-center font-bold"
                      >
                        −
                      </button>
                    </div>
                  )}

                  <button
                    type="button"
                    onClick={() => setTopoFullscreen((f) => !f)}
                    title={topoFullscreen ? "Exit Fullscreen" : "Toggle Fullscreen Map"}
                    className="p-1.5 rounded-lg border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#07111F] text-slate-600 dark:text-[#E2E8F0] hover:border-cyan-500/40 cursor-pointer"
                  >
                    {topoFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                  </button>

                  {mapMode === "2d" && (
                    <button
                      type="button"
                      onClick={() => setShowZones((v) => !v)}
                      title="Toggle grouped category zones (Servers, Users, Printers, IoT)"
                      className={`px-2 py-1 text-[11px] font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer transition-colors ${
                        showZones
                          ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#22D3EE]/12 text-cyan-700 dark:text-[#22D3EE]"
                          : "border-slate-200 dark:border-white/[0.08] text-slate-600 dark:text-[#94A3B8]"
                      }`}
                    >
                      <Layers className="w-3 h-3" />
                      <span>Zones</span>
                    </button>
                  )}

                  <select
                    aria-label="Topology layer scope"
                    value={explorerLayer}
                    onChange={(e) => setExplorerLayer(e.target.value as ExplorerLayerFilter)}
                    className="px-2 py-1 text-xs rounded-lg border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#07111F] text-slate-800 dark:text-[#E2E8F0]"
                  >
                    <option value="all">All Layers</option>
                    <option value="l3">Layer 3</option>
                    <option value="l2">Layer 2</option>
                    <option value="l1">Layer 1</option>
                  </select>

                  <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] text-[11px]">
                    <button
                      type="button"
                      onClick={() => setMapMode("2d")}
                      className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                        mapMode === "2d"
                          ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                          : "text-slate-600 dark:text-[#94A3B8]"
                      }`}
                    >
                      2D
                    </button>
                    <button
                      type="button"
                      onClick={() => setMapMode("3d")}
                      className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                        mapMode === "3d"
                          ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                          : "text-slate-600 dark:text-[#94A3B8]"
                      }`}
                    >
                      3D
                    </button>
                  </div>
                </div>
              </div>

              <div className="p-3 bg-[#07111F] flex-1">
                {mapMode === "2d" ? (
                  <TopologyCanvas
                    assets={assets}
                    links={layerFilteredLinks}
                    interfaces={interfaces}
                    stpBridges={stpBridges}
                    perspective={explorerLayer === "l1" ? "physical" : explorerLayer === "l2" ? "l2" : explorerLayer === "l3" ? "l3" : "logical"}
                    layoutMode="hierarchical"
                    selectedAssetIds={floatingAssetId ? new Set([floatingAssetId]) : new Set()}
                    selectedLinkId={null}
                    highlightAssetIds={highlightAssetIds}
                    showWorldBackdrop={true}
                    showCategoryZones={showZones}
                    hideBuiltInControls={true}
                    zoomCommand={zoomCmd}
                    floatingAsset={floatingAsset}
                    onFloatingViewDetails={(a) => onOpenAssetDrawer(a.ip)}
                    onFloatingExplore={(a) => {
                      if (onTraceAsset) onTraceAsset(a.ip);
                      else onNavigate("topology");
                    }}
                    onCloseFloating={() => setFloatingAssetId(null)}
                    heightClass={topoFullscreen ? "h-[calc(100vh-110px)]" : "h-[415px]"}
                    onSelectAsset={(a) => setFloatingAssetId((cur) => (cur === a.id ? null : a.id))}
                    onSelectLink={() => onNavigate("topology")}
                    onSavePositions={() => {}}
                  />
                ) : (
                  <TopologyCanvas3D
                    assets={assets}
                    links={layerFilteredLinks}
                    highlightAssetIds={highlightAssetIds}
                    selectedAssetIds={floatingAssetId ? new Set([floatingAssetId]) : new Set()}
                    heightClass={topoFullscreen ? "h-[calc(100vh-110px)]" : "h-[415px]"}
                    onSelectAsset={(a) => onOpenAssetDrawer(a.ip)}
                  />
                )}
              </div>
            </section>

            {/* Right 2x2 Analytics Sub-grid: Network Overview, Security Risk, Network Traffic, Device Types */}
            <div className="lg:col-span-5 grid grid-cols-1 sm:grid-cols-2 gap-4">
              {/* Network Overview Donut */}
              <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-[#34D399]" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Network Overview
                  </h2>
                </div>
                <DistributionDonutChart
                  total={assets.length}
                  centerLabel="Devices"
                  slices={distribution}
                  onSliceClick={(slice) =>
                    onNavigateDevicesFiltered({
                      state: "all",
                      role:
                        slice.key === "server"
                          ? "server"
                          : slice.key === "workstation"
                          ? "workstation"
                          : slice.key === "network"
                          ? "switch"
                          : "all",
                    })
                  }
                />
              </section>

              {/* Security Risk 4-Tier Ring */}
              <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#FB7185]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Security Risk
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate("security")}
                    className="text-[11px] text-cyan-600 dark:text-[#22D3EE] hover:underline cursor-pointer"
                  >
                    Inspect
                  </button>
                </div>
                <SecurityRiskTierRingChart
                  critical={riskTiers.critical}
                  high={riskTiers.high}
                  medium={riskTiers.medium}
                  low={riskTiers.low}
                  riskLabel={riskTiers.riskLabel}
                  onClick={() => onNavigate("security")}
                />
              </section>

              {/* Network Traffic Chart */}
              <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-2.5 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Network Traffic
                    </h2>
                  </div>
                  <select
                    aria-label="Network traffic window"
                    value={hoursWindow}
                    onChange={(e) => setHoursWindow(Number(e.target.value) as 6 | 24 | 168)}
                    className="px-2 py-0.5 text-[11px] rounded-md border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#07111F] text-slate-700 dark:text-[#E2E8F0]"
                  >
                    <option value={6}>6h</option>
                    <option value={24}>24h</option>
                    <option value={168}>7d</option>
                  </select>
                </div>
                <NetworkActivityChart mode={trafficData.mode} series={trafficData.series} height={150} />
              </section>

              {/* Device Types (OS Breakdown) Donut */}
              <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-violet-600 dark:text-[#A78BFA]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Device Types
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate("analytics")}
                    className="text-[11px] text-cyan-600 dark:text-[#22D3EE] hover:underline cursor-pointer"
                  >
                    Analytics
                  </button>
                </div>
                <DistributionDonutChart
                  total={assets.length}
                  centerLabel="OS Mix"
                  slices={osDistribution}
                  onSliceClick={(slice) =>
                    onNavigateDevicesFiltered({
                      state: "all",
                      role: slice.key === "netos" ? "switch" : "all",
                    })
                  }
                />
              </section>
            </div>
          </div>

          {/* 3. Screen 2 Bottom Row: Working Inline Discovery Wizard + Paginated Device Explorer */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            <div className="lg:col-span-4">
              <InlineDiscoveryWizardCard
                localInterfaces={localInterfaces}
                subnets={subnets}
                scans={scans}
                credentials={credentials}
                userRole={userRole}
                onRefreshAll={onRefreshAll}
                onNavigate={onNavigate}
                onNotify={onNotify}
              />
            </div>

            <div className="lg:col-span-8">
              <InlineDeviceExplorerCard
                assets={assets}
                onOpenAssetDrawer={onOpenAssetDrawer}
                onNavigateDevices={onNavigateDevicesFiltered}
                onFocusTopologyAsset={(a) => setFloatingAssetId(a.id)}
                onNavigate={onNavigate}
              />
            </div>
          </div>
        </div>
      ) : (
        /* ===================================================================== */
        /* SCREEN 1: COMMAND CENTER WORKSPACE                                    */
        /* ===================================================================== */
        <>
          {/* 1. Top 5 KPI Cards + Network Health Arc Gauge */}
          <section aria-label="Network KPIs" className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "all", role: "all" })}
              className="text-left p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors flex items-center gap-3.5"
            >
              <div className="w-11 h-11 rounded-xl bg-cyan-500/12 border border-cyan-500/25 flex items-center justify-center text-cyan-600 dark:text-[#22D3EE] shrink-0">
                <Server className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {assets.length.toLocaleString()}
                </div>
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] truncate">Total Devices</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "up", role: "all" })}
              className="text-left p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-emerald-500/45 dark:hover:border-[#34D399]/45 cursor-pointer transition-colors flex items-center gap-3.5"
            >
              <div className="w-11 h-11 rounded-xl bg-emerald-500/12 border border-emerald-500/25 flex items-center justify-center text-emerald-600 dark:text-[#34D399] shrink-0">
                <CheckCircle2 className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {onlineCount.toLocaleString()}
                </div>
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] truncate">Online</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "down", role: "all" })}
              className="text-left p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-rose-500/45 dark:hover:border-[#FB7185]/45 cursor-pointer transition-colors flex items-center gap-3.5"
            >
              <div className="w-11 h-11 rounded-xl bg-rose-500/12 border border-rose-500/25 flex items-center justify-center text-rose-600 dark:text-[#FB7185] shrink-0">
                <AlertCircle className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {offlineCount.toLocaleString()}
                </div>
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] truncate">Offline</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate("subnets")}
              className="text-left p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-violet-500/45 dark:hover:border-[#A78BFA]/45 cursor-pointer transition-colors flex items-center gap-3.5"
            >
              <div className="w-11 h-11 rounded-xl bg-violet-500/12 border border-violet-500/25 flex items-center justify-center text-violet-600 dark:text-[#A78BFA] shrink-0">
                <Waypoints className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-2xl font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {subnetCount.toLocaleString()}
                </div>
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] truncate">Subnets</div>
              </div>
            </button>

            <div className="col-span-2 sm:col-span-1">
              <HealthArcGauge
                score={health.score}
                label={health.label}
                onClick={() => onNavigate(findings.length > 0 ? "security" : "analytics")}
              />
            </div>
          </section>

          {/* 2. Main NOC Workspace Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Left/Center: Interactive 2D/3D Network Topology + Recent Activity + AI Insights */}
            <div className="lg:col-span-7 space-y-4">
              {prefs.topology && (
                <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2">
                      <Network className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Network Topology
                      </h2>
                      <span className="text-[11px] font-mono text-slate-500 dark:text-[#64748B] tabular-nums">
                        {assets.length} nodes · {links.length} links
                      </span>
                    </div>

                    <div className="flex items-center gap-2">
                      <div className="hidden sm:flex items-center gap-3 text-[11px] text-slate-500 dark:text-[#94A3B8] mr-1">
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#34D399]" /> Online
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#FB7185]" /> Offline
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#FBBF24]" /> Unknown
                        </span>
                      </div>

                      <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] text-[11px]">
                        <button
                          type="button"
                          onClick={() => setMapMode("2d")}
                          className={`px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors ${
                            mapMode === "2d"
                              ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                              : "text-slate-600 dark:text-[#94A3B8]"
                          }`}
                        >
                          2D
                        </button>
                        <button
                          type="button"
                          onClick={() => setMapMode("3d")}
                          className={`px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors ${
                            mapMode === "3d"
                              ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                              : "text-slate-600 dark:text-[#94A3B8]"
                          }`}
                        >
                          3D
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() => onNavigate("topology")}
                        title="Open full topology workspace"
                        className="p-1.5 rounded-lg border border-slate-200 dark:border-white/[0.08] text-slate-600 dark:text-[#94A3B8] hover:text-cyan-600 dark:hover:text-[#22D3EE] cursor-pointer"
                      >
                        <Maximize2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="p-3 bg-[#07111F]">
                    {mapMode === "2d" ? (
                      <TopologyCanvas
                        assets={assets}
                        links={links}
                        interfaces={interfaces}
                        stpBridges={stpBridges}
                        layoutMode="hierarchical"
                        selectedAssetIds={floatingAssetId ? new Set([floatingAssetId]) : new Set()}
                        selectedLinkId={null}
                        highlightAssetIds={highlightAssetIds}
                        floatingAsset={floatingAsset}
                        onFloatingViewDetails={(a) => onOpenAssetDrawer(a.ip)}
                        onFloatingExplore={(a) => {
                          if (onTraceAsset) onTraceAsset(a.ip);
                          else onNavigate("topology");
                        }}
                        onCloseFloating={() => setFloatingAssetId(null)}
                        heightClass="h-[340px]"
                        onSelectAsset={(a) => setFloatingAssetId((cur) => (cur === a.id ? null : a.id))}
                        onSelectLink={() => onNavigate("topology")}
                        onSavePositions={() => {}}
                      />
                    ) : (
                      <TopologyCanvas3D
                        assets={assets}
                        links={links}
                        highlightAssetIds={highlightAssetIds}
                        heightClass="h-[340px]"
                        onSelectAsset={(a) => onOpenAssetDrawer(a.ip)}
                      />
                    )}
                  </div>
                </section>
              )}

              {/* Bottom-Left Pair: Recent Activity + AI Network Insights */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {prefs.recentActivity && (
                  <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 flex flex-col justify-between space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Activity className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          Recent Activity
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("history")}
                        className="text-xs font-medium text-cyan-600 dark:text-[#22D3EE] inline-flex items-center gap-1 hover:underline cursor-pointer"
                      >
                        <span>View All</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    </div>

                    {recentFeed.length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-500 dark:text-[#94A3B8]">
                        No topology or scan events logged yet.
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {recentFeed.map((ev) => (
                          <button
                            key={ev.id}
                            type="button"
                            onClick={ev.onClick}
                            className="w-full text-left py-1.5 px-2 rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.04] flex items-center justify-between gap-2 text-xs cursor-pointer transition-colors"
                          >
                            <span className="inline-flex items-center gap-2 min-w-0">
                              <span
                                className={`w-2 h-2 rounded-full shrink-0 ${
                                  ev.tone === "critical"
                                    ? "bg-[#FB7185]"
                                    : ev.tone === "warning"
                                    ? "bg-[#FBBF24]"
                                    : "bg-[#34D399]"
                                }`}
                              />
                              <span className="truncate text-slate-800 dark:text-[#E2E8F0]">
                                {ev.title}
                              </span>
                            </span>
                            <span className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] shrink-0 tabular-nums">
                              {ev.time}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </section>
                )}

                {prefs.aiInsights && (
                  <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 flex flex-col justify-between space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          AI Network Insights
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("ai")}
                        className="text-xs font-medium text-cyan-600 dark:text-[#22D3EE] inline-flex items-center gap-1 hover:underline cursor-pointer"
                      >
                        <span>View Details</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    </div>

                    <div className="flex items-center gap-3.5 py-1">
                      <div className="w-12 h-12 rounded-2xl bg-cyan-500/12 border border-cyan-500/30 flex items-center justify-center text-cyan-600 dark:text-[#22D3EE] shrink-0">
                        <Sparkles className="w-6 h-6" />
                      </div>
                      <div className="space-y-2.5 min-w-0">
                        <p className="text-xs text-slate-700 dark:text-[#E2E8F0] leading-relaxed">
                          {topInsight.summary}
                        </p>
                        <div className="flex items-center gap-2 flex-wrap">
                          <button
                            type="button"
                            onClick={() => {
                              if (topInsight.target_tab) {
                                onNavigate(topInsight.target_tab);
                              } else {
                                onAskAiPrompt("Explain security risks and unknown devices in my network");
                              }
                            }}
                            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-cyan-500/35 bg-cyan-50/70 dark:bg-[#22D3EE]/12 text-cyan-700 dark:text-[#22D3EE] hover:bg-cyan-100 dark:hover:bg-[#22D3EE]/20 inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <Lightbulb className="w-3.5 h-3.5" />
                            <span>{topInsight.action_label || "Take Action"}</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  </section>
                )}
              </div>
            </div>

            {/* Middle/Right Column: Network Activity + Device Distribution + Security Findings */}
            <div className="lg:col-span-5 space-y-4">
              {prefs.activityChart && (
                <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Activity className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Network Activity
                      </h2>
                    </div>
                    <select
                      aria-label="Network activity time window"
                      value={hoursWindow}
                      onChange={(e) => setHoursWindow(Number(e.target.value) as 6 | 24 | 168)}
                      className="px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#07111F] text-slate-700 dark:text-[#E2E8F0]"
                    >
                      <option value={6}>Last 6 Hours</option>
                      <option value={24}>Last 24 Hours</option>
                      <option value={168}>Last 7 Days</option>
                    </select>
                  </div>

                  <NetworkActivityChart mode={trafficData.mode} series={trafficData.series} />
                </section>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2 gap-4">
                {prefs.distribution && (
                  <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Server className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          Device Distribution
                        </h2>
                      </div>
                    </div>
                    <DistributionDonutChart
                      total={assets.length}
                      centerLabel="Total"
                      slices={distribution}
                      onSliceClick={(slice) =>
                        onNavigateDevicesFiltered({
                          state: "all",
                          role:
                            slice.key === "server"
                              ? "server"
                              : slice.key === "workstation"
                              ? "workstation"
                              : slice.key === "network"
                              ? "switch"
                              : "all",
                        })
                      }
                    />
                  </section>
                )}

                {prefs.security && (
                  <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-4 space-y-3 flex flex-col justify-between">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#FB7185]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          Security Findings
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("security")}
                        className="text-[11px] font-medium text-cyan-600 dark:text-[#22D3EE] hover:underline cursor-pointer"
                      >
                        Inspect
                      </button>
                    </div>
                    <SecurityFindingsRingChart
                      critical={findingsCounts.critical}
                      warning={findingsCounts.warning}
                      exposure={findingsCounts.exposure}
                      onClick={() => onNavigate("security")}
                    />
                  </section>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
