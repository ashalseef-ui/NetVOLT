import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  BarChart3,
  Bot,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Download,
  GripVertical,
  LayoutDashboard,
  Layers,
  Lightbulb,
  Maximize2,
  Minimize2,
  Network,
  Radar,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Waypoints,
  Wifi,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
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
} from "../../shared/types/netvolt";
import { TopologyCanvas, TopologyZoomCommand } from "../topology/TopologyCanvas";
import { TopologyCanvas3D } from "../topology/TopologyCanvas3D";
import {
  DistributionDonutChart,
  HealthArcGauge,
  HorizontalBarChart,
  HorizontalBarItem,
  NetworkActivityChart,
  SecurityFindingsRingChart,
  SecurityRiskTierRingChart,
} from "../../shared/components/charts/NetworkCharts";
import {
  computeDeviceDistribution,
  computeNetworkHealthScore,
  computeOsDistribution,
  computeSecurityFindings,
  computeSecurityRiskTiers,
} from "../../shared/utils/networkInsights";
import { AiBotAvatar } from "./AiBotAvatar";
import { InlineDiscoveryWizardCard } from "./InlineDiscoveryWizardCard";
import { InlineDeviceExplorerCard } from "./InlineDeviceExplorerCard";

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
const WIDGET_ORDER_KEY = "netvolt_dashboard_order_v1";
const DASHBOARD_MODE_KEY = "netvolt_dashboard_screen_mode_v1";

type DashboardScreenMode = "command" | "explorer";
type ExplorerLayerFilter = "all" | "l3" | "l2" | "l1";
type CommandSectionKey = "kpiRow" | "mainWorkspace" | "portsAndSubnets" | "moduleStrip";

const DEFAULT_SECTION_ORDER: CommandSectionKey[] = [
  "kpiRow",
  "mainWorkspace",
  "portsAndSubnets",
  "moduleStrip",
];

const SECTION_LABELS: Record<CommandSectionKey, string> = {
  kpiRow: "KPI & Health Row",
  mainWorkspace: "Topology, Traffic & Insights",
  portsAndSubnets: "Open Ports & Subnets Charts",
  moduleStrip: "Quick Module Strip",
};

interface WidgetPrefs {
  topology: boolean;
  activityChart: boolean;
  distribution: boolean;
  security: boolean;
  recentActivity: boolean;
  aiInsights: boolean;
  openPorts: boolean;
  subnetsChart: boolean;
  moduleStrip: boolean;
}

const DEFAULT_PREFS: WidgetPrefs = {
  topology: true,
  activityChart: true,
  distribution: true,
  security: true,
  recentActivity: true,
  aiInsights: true,
  openPorts: true,
  subnetsChart: true,
  moduleStrip: true,
};

function formatTimeAgo(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `${m} min ago`;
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
  const [draggingSection, setDraggingSection] = useState<CommandSectionKey | null>(null);
  const [sectionOrder, setSectionOrder] = useState<CommandSectionKey[]>(() => {
    try {
      const raw = localStorage.getItem(WIDGET_ORDER_KEY);
      if (!raw) return DEFAULT_SECTION_ORDER;
      const parsed = JSON.parse(raw) as CommandSectionKey[];
      const valid = parsed.filter((k) => DEFAULT_SECTION_ORDER.includes(k));
      for (const defKey of DEFAULT_SECTION_ORDER) {
        if (!valid.includes(defKey)) valid.push(defKey);
      }
      return valid;
    } catch {
      return DEFAULT_SECTION_ORDER;
    }
  });

  const [prefs, setPrefs] = useState<WidgetPrefs>(() => {
    try {
      const raw = localStorage.getItem(WIDGET_PREFS_KEY);
      return raw ? { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<WidgetPrefs>) } : DEFAULT_PREFS;
    } catch {
      return DEFAULT_PREFS;
    }
  });

  const persistSectionOrder = (next: CommandSectionKey[]) => {
    setSectionOrder(next);
    try {
      localStorage.setItem(WIDGET_ORDER_KEY, JSON.stringify(next));
    } catch {
      // ignore storage errors
    }
  };

  const moveSection = (key: CommandSectionKey, dir: -1 | 1) => {
    const idx = sectionOrder.indexOf(key);
    const targetIdx = idx + dir;
    if (idx < 0 || targetIdx < 0 || targetIdx >= sectionOrder.length) return;
    const next = [...sectionOrder];
    const [moved] = next.splice(idx, 1);
    next.splice(targetIdx, 0, moved);
    persistSectionOrder(next);
  };

  const reorderSections = (fromKey: CommandSectionKey, toKey: CommandSectionKey) => {
    if (fromKey === toKey) return;
    const fromIdx = sectionOrder.indexOf(fromKey);
    const toIdx = sectionOrder.indexOf(toKey);
    if (fromIdx < 0 || toIdx < 0) return;
    const next = [...sectionOrder];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    persistSectionOrder(next);
  };

  const resetDashboardLayout = () => {
    setPrefs(DEFAULT_PREFS);
    persistSectionOrder(DEFAULT_SECTION_ORDER);
    try {
      localStorage.setItem(WIDGET_PREFS_KEY, JSON.stringify(DEFAULT_PREFS));
    } catch {
      // ignore storage errors
    }
  };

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
  const unknownCount = useMemo(
    () =>
      assets.filter(
        (a) =>
          a.role === "unknown" ||
          !a.vendor ||
          a.vendor === "Unknown" ||
          a.vendor === "Unknown Vendor" ||
          a.vendor === "N/A"
      ).length,
    [assets]
  );
  const subnetCount = useMemo(() => {
    const cidrs = new Set<string>();
    for (const s of subnets) cidrs.add(s.cidr);
    for (const l of l3Subnets) cidrs.add(l.cidr);
    return cidrs.size;
  }, [subnets, l3Subnets]);

  const topOpenPortsData = useMemo<HorizontalBarItem[]>(() => {
    const counts = new Map<string, { label: string; count: number; port: number }>();
    for (const a of assets) {
      for (const p of a.open_ports) {
        const key = `${p.port}/${p.protocol || "tcp"}`;
        const cur = counts.get(key);
        if (cur) {
          cur.count += 1;
        } else {
          counts.set(key, {
            label: `${p.port}/${p.protocol || "tcp"}${p.name ? ` · ${p.name}` : ""}`,
            count: 1,
            port: p.port,
          });
        }
      }
    }
    const palette = ["#38BDF8", "#3B82F6", "#22C55E", "#A855F7", "#F59E0B"];
    return Array.from(counts.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 5)
      .map(([key, item], idx) => ({
        key,
        label: item.label,
        value: item.count,
        color: palette[idx % palette.length],
      }));
  }, [assets]);

  const subnetBarData = useMemo<HorizontalBarItem[]>(() => {
    if (l3Subnets.length > 0) {
      return [...l3Subnets]
        .sort((a, b) => b.host_count - a.host_count)
        .slice(0, 5)
        .map((s) => ({
          key: s.cidr,
          label: s.cidr,
          value: s.host_count,
          hint: s.vlan_ids?.length ? `VLAN ${s.vlan_ids.join(", ")}` : s.gateway_ip || undefined,
          color: "#8B5CF6",
        }));
    }
    return subnets.slice(0, 5).map((s) => ({
      key: s.cidr,
      label: `${s.name} (${s.cidr})`,
      value: 0,
      hint: s.vlan_id ? `VLAN ${s.vlan_id}` : undefined,
      color: "#8B5CF6",
    }));
  }, [l3Subnets, subnets]);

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

    return entries.sort((a, b) => b.rawTs - a.rawTs).slice(0, 5);
  }, [changes, scans, onOpenAssetDrawer, onNavigate]);

  const topInsight: AiInsightSummary = insights[0] || {
    id: "nominal",
    severity: "info" as const,
    title: "Network Status",
    summary:
      assets.length > 0
        ? `Your network is ${health.label.toLowerCase()}. Discovered ${assets.length} device${
            assets.length === 1 ? "" : "s"
          } and ${findings.length} security recommendation${findings.length === 1 ? "" : "s"}.`
        : "No devices scanned yet. Select a subnet or local NIC in the Discovery Wizard to map your infrastructure.",
    action_label: assets.length > 0 ? "Take Action" : "Start Discovery",
    target_tab: (assets.length > 0 ? "ai" : "discovery") as WorkspaceTab,
  };

  const renderEmptyTopologyOverlay = () => (
    <div className="h-[340px] rounded-2xl bg-[#050E22] border border-[#38BDF8]/[0.16] flex flex-col items-center justify-center p-6 text-center space-y-3 relative overflow-hidden">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-20"
        style={{
          backgroundImage:
            "linear-gradient(rgba(56,189,248,0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(56,189,248,0.12) 1px, transparent 1px)",
          backgroundSize: "32px 32px",
        }}
      />
      <div className="relative z-10 w-12 h-12 rounded-2xl bg-[#0E2552] border border-[#38BDF8]/35 flex items-center justify-center text-[#38BDF8]">
        <Radar className="w-6 h-6" />
      </div>
      <div className="relative z-10 space-y-1 max-w-md">
        <h3 className="text-sm font-semibold text-[#F8FAFC]">No live devices discovered yet</h3>
        <p className="text-xs text-[#93A8C8]">
          NetVOLT builds your interactive L1/L2/L3 map strictly from real telemetry. Run a subnet sweep to populate nodes and links.
        </p>
      </div>
      <div className="relative z-10 flex items-center justify-center gap-2 flex-wrap">
        {!isViewer && (
          <button
            type="button"
            onClick={() => onNavigate("discovery")}
            className="px-4 py-2 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] text-white cursor-pointer shadow-[0_4px_14px_rgba(37,99,235,0.35)]"
          >
            Launch Discovery Scan
          </button>
        )}
        {externalNics.slice(0, 2).map((nic) => (
          <button
            key={`${nic.name}-${nic.cidr}`}
            type="button"
            disabled={isViewer}
            onClick={() => nic.cidr && onQuickTargetScan(nic.cidr)}
            className="px-3 py-2 text-xs font-mono rounded-xl border border-[#38BDF8]/35 bg-[#0B1A36] text-[#38BDF8] hover:bg-[#11264D] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Wifi className="w-3.5 h-3.5" />
            <span>Scan {nic.cidr}</span>
          </button>
        ))}
      </div>
    </div>
  );

  const renderKpiRow = (compactMode: boolean) => (
    <>
      {/* 1. Total Devices - Cobalt Blue */}
      <button
        type="button"
        onClick={() => onNavigateDevicesFiltered({ state: "all", role: "all" })}
        className={`${
          compactMode ? "xl:col-span-2 p-3.5" : "p-4"
        } text-left rounded-2xl nv-kpi-blue hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
      >
        <div
          className={`${
            compactMode ? "w-10 h-10" : "w-11 h-11"
          } rounded-xl bg-gradient-to-br from-[#3B82F6] to-[#1D4ED8] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(37,99,235,0.45)]`}
        >
          <Server className="w-5 h-5" />
        </div>
        <div className="min-w-0">
          <div
            className={`${
              compactMode ? "text-xl" : "text-2xl"
            } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
          >
            {assets.length.toLocaleString()}
          </div>
          <div className="text-xs font-medium text-slate-600 dark:text-[#BFD6F6] truncate">
            Total Devices
          </div>
        </div>
      </button>

      {/* 2. Online - Emerald Green */}
      <button
        type="button"
        onClick={() => onNavigateDevicesFiltered({ state: "up", role: "all" })}
        className={`${
          compactMode ? "xl:col-span-2 p-3.5" : "p-4"
        } text-left rounded-2xl nv-kpi-green hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
      >
        <div
          className={`${
            compactMode ? "w-10 h-10" : "w-11 h-11"
          } rounded-xl bg-gradient-to-br from-[#22C55E] to-[#059669] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(16,185,129,0.4)]`}
        >
          <CheckCircle2 className="w-5 h-5" />
        </div>
        <div className="min-w-0">
          <div
            className={`${
              compactMode ? "text-xl" : "text-2xl"
            } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
          >
            {onlineCount.toLocaleString()}
          </div>
          <div className="text-xs font-medium text-slate-600 dark:text-[#A7F3D0] truncate">
            Online
          </div>
        </div>
      </button>

      {/* 3. Offline - Crimson Red */}
      <button
        type="button"
        onClick={() => onNavigateDevicesFiltered({ state: "down", role: "all" })}
        className={`${
          compactMode ? "xl:col-span-2 p-3.5" : "p-4"
        } text-left rounded-2xl nv-kpi-red hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
      >
        <div
          className={`${
            compactMode ? "w-10 h-10" : "w-11 h-11"
          } rounded-xl bg-gradient-to-br from-[#F43F5E] to-[#DC2626] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(239,68,68,0.42)]`}
        >
          <AlertCircle className="w-5 h-5" />
        </div>
        <div className="min-w-0">
          <div
            className={`${
              compactMode ? "text-xl" : "text-2xl"
            } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
          >
            {offlineCount.toLocaleString()}
          </div>
          <div className="text-xs font-medium text-slate-600 dark:text-[#FECACA] truncate">
            Offline
          </div>
        </div>
      </button>

      {/* 4. Subnets - Royal Purple */}
      <button
        type="button"
        onClick={() => onNavigate("subnets")}
        className={`${
          compactMode ? "xl:col-span-2 p-3.5" : "p-4"
        } text-left rounded-2xl nv-kpi-purple hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
      >
        <div
          className={`${
            compactMode ? "w-10 h-10" : "w-11 h-11"
          } rounded-xl bg-gradient-to-br from-[#8B5CF6] to-[#6D28D9] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(124,58,237,0.42)]`}
        >
          <Waypoints className="w-5 h-5" />
        </div>
        <div className="min-w-0">
          <div
            className={`${
              compactMode ? "text-xl" : "text-2xl"
            } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
          >
            {subnetCount.toLocaleString()}
          </div>
          <div className="text-xs font-medium text-slate-600 dark:text-[#DDD6FE] truncate">
            Subnets
          </div>
        </div>
      </button>
    </>
  );

  return (
    <div className="space-y-4">
      {/* Header Toolbar: Command Center vs Topology & Explorer Mode Switch + Quick Actions */}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-3 flex-wrap">
          <h1 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            NOC Overview
          </h1>

          {/* Dual-Screen Mode Switch */}
          <div
            role="tablist"
            aria-label="Dashboard layout mode"
            className="inline-flex p-0.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.2] bg-white dark:bg-[#0B1A36] text-xs"
          >
            <button
              type="button"
              role="tab"
              aria-selected={screenMode === "command"}
              onClick={() => handleSetScreenMode("command")}
              className={`px-3 py-1 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap ${
                screenMode === "command"
                  ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white font-semibold shadow-sm"
                  : "text-slate-600 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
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
                  ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white font-semibold shadow-sm"
                  : "text-slate-600 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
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
              className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-blue-700 dark:text-[#38BDF8] cursor-pointer"
            >
              Highlighting {highlightAssetIds.size} device(s) · Clear
            </button>
          )}
          {isCloudContainer && (
            <button
              type="button"
              onClick={onDownloadBundle}
              className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-amber-400/40 bg-amber-50 dark:bg-amber-500/10 text-amber-700 dark:text-[#F59E0B] inline-flex items-center gap-1 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>Cloud Sandbox · Download Local Collector</span>
            </button>
          )}
        </div>

        <div className="relative flex items-center gap-2 flex-wrap">
          {unknownCount > 0 && (
            <button
              type="button"
              onClick={() => onNavigateDevicesFiltered({ state: "all", role: "unknown" })}
              title="Inspect unclassified or unknown vendor devices"
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-amber-400/45 bg-amber-50 dark:bg-amber-500/12 text-amber-700 dark:text-[#F59E0B] hover:brightness-110 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              <span className="font-mono tabular-nums">{unknownCount}</span>
              <span>Unknown</span>
            </button>
          )}
          {externalNics[0]?.cidr && !isViewer && (
            <button
              type="button"
              onClick={() => onQuickTargetScan(externalNics[0].cidr!)}
              className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.2] bg-white dark:bg-[#0A1838] text-blue-700 dark:text-[#38BDF8] hover:border-blue-500/50 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Wifi className="w-3.5 h-3.5" />
              <span>{externalNics[0].cidr}</span>
            </button>
          )}
          {screenMode === "command" && (
            <button
              type="button"
              onClick={() => setShowCustomize((v) => !v)}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.2] bg-white dark:bg-[#0A1838] text-slate-600 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>Widgets</span>
            </button>
          )}

          {showCustomize && screenMode === "command" && (
            <div className="absolute right-0 top-10 z-30 w-72 rounded-2xl border border-slate-200 dark:border-[#38BDF8]/25 bg-white dark:bg-[#0A1838] shadow-2xl p-3.5 space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Customize Dashboard
                </span>
                <button
                  type="button"
                  onClick={resetDashboardLayout}
                  className="text-[11px] text-blue-600 dark:text-[#38BDF8] hover:underline inline-flex items-center gap-1 cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Reset</span>
                </button>
              </div>

              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-[#7B93B8]">
                  Visible Widgets
                </div>
                {(
                  [
                    ["topology", "Network Topology (2D/3D)"],
                    ["activityChart", "Network Activity Chart"],
                    ["distribution", "Device Distribution"],
                    ["security", "Security Findings"],
                    ["recentActivity", "Recent Activity"],
                    ["aiInsights", "AI Network Insights"],
                    ["openPorts", "Top Open Ports Bar Chart"],
                    ["subnetsChart", "Discovered Subnets Chart"],
                    ["moduleStrip", "Quick Module Launcher"],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-[#E2E8F0]">
                    <input
                      type="checkbox"
                      checked={prefs[key]}
                      onChange={() => updatePref(key)}
                      className="accent-[#38BDF8]"
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>

              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.14] space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-[#7B93B8]">
                  Section Order (Drag or Reorder)
                </div>
                {sectionOrder.map((secKey, idx) => (
                  <div
                    key={secKey}
                    draggable
                    onDragStart={() => setDraggingSection(secKey)}
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={() => {
                      if (draggingSection) reorderSections(draggingSection, secKey);
                      setDraggingSection(null);
                    }}
                    className="flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.14] bg-slate-50 dark:bg-[#050E22] cursor-grab"
                  >
                    <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-700 dark:text-[#E2E8F0] truncate">
                      <GripVertical className="w-3 h-3 text-slate-400 shrink-0" />
                      <span className="truncate">{SECTION_LABELS[secKey]}</span>
                    </span>
                    <div className="flex items-center gap-0.5 shrink-0">
                      <button
                        type="button"
                        disabled={idx === 0}
                        onClick={() => moveSection(secKey, -1)}
                        aria-label={`Move ${SECTION_LABELS[secKey]} up`}
                        className="p-0.5 rounded hover:bg-slate-200 dark:hover:bg-[#112654] disabled:opacity-30 cursor-pointer"
                      >
                        <ArrowUp className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        disabled={idx === sectionOrder.length - 1}
                        onClick={() => moveSection(secKey, 1)}
                        aria-label={`Move ${SECTION_LABELS[secKey]} down`}
                        className="p-0.5 rounded hover:bg-slate-200 dark:hover:bg-[#112654] disabled:opacity-30 cursor-pointer"
                      >
                        <ArrowDown className="w-3 h-3" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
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
            {renderKpiRow(true)}

            <div className="col-span-2 sm:col-span-2 xl:col-span-2">
              <HealthArcGauge
                score={health.score}
                label={health.label}
                compact
                onClick={() => onNavigate(findings.length > 0 ? "security" : "analytics")}
              />
            </div>

            {/* AI Network Assistant Hero Card with Bot Illustration & Speech Bubble */}
            <div className="col-span-2 sm:col-span-2 xl:col-span-2 rounded-2xl nv-noc-card p-3 flex flex-col justify-between space-y-2">
              <div className="text-[11px] font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                AI Network Assistant
              </div>
              <div className="flex items-center gap-2">
                <AiBotAvatar size="sm" />
                <p className="flex-1 text-[11px] text-slate-700 dark:text-[#E2E8F0] bg-slate-100/90 dark:bg-[#11264D] border border-slate-200 dark:border-[#38BDF8]/20 rounded-xl px-2 py-1.5 line-clamp-2 leading-snug">
                  {topInsight.summary}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onAskAiPrompt("Summarize network health, recent devices, and security recommendations")}
                className="w-full py-1.5 px-2.5 rounded-lg bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white text-[11px] font-semibold inline-flex items-center justify-center gap-1 cursor-pointer transition-colors shadow-sm"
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
                  ? "fixed inset-4 z-50 rounded-2xl border border-[#38BDF8]/30 bg-[#0B1A36] shadow-2xl flex flex-col overflow-hidden"
                  : "lg:col-span-7 rounded-2xl nv-noc-card flex flex-col overflow-hidden"
              }
            >
              <div className="px-4 py-2.5 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <Network className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Interactive Network Topology
                  </h2>
                </div>

                <div className="flex items-center gap-1.5 flex-wrap">
                  {mapMode === "2d" && assets.length > 0 && (
                    <div className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-[#93A8C8] mr-1">
                      <span className="hidden sm:inline">Zoom:</span>
                      <button
                        type="button"
                        aria-label="Zoom in topology"
                        onClick={() => setZoomCmd((c) => ({ type: "in", seq: (c?.seq || 0) + 1 }))}
                        className="w-6 h-6 rounded-md border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-700 dark:text-[#E2E8F0] hover:border-[#38BDF8]/50 cursor-pointer flex items-center justify-center font-bold"
                      >
                        +
                      </button>
                      <button
                        type="button"
                        aria-label="Zoom out topology"
                        onClick={() => setZoomCmd((c) => ({ type: "out", seq: (c?.seq || 0) + 1 }))}
                        className="w-6 h-6 rounded-md border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-700 dark:text-[#E2E8F0] hover:border-[#38BDF8]/50 cursor-pointer flex items-center justify-center font-bold"
                      >
                        −
                      </button>
                    </div>
                  )}

                  <button
                    type="button"
                    onClick={() => setTopoFullscreen((f) => !f)}
                    title={topoFullscreen ? "Exit Fullscreen" : "Toggle Fullscreen Map"}
                    className="p-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-600 dark:text-[#E2E8F0] hover:border-[#38BDF8]/50 cursor-pointer"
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
                          ? "border-blue-500/45 bg-blue-50 dark:bg-[#38BDF8]/14 text-blue-700 dark:text-[#38BDF8]"
                          : "border-slate-200 dark:border-[#38BDF8]/20 text-slate-600 dark:text-[#93A8C8]"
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
                    className="px-2 py-1 text-xs rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-800 dark:text-[#E2E8F0]"
                  >
                    <option value="all">All Layers</option>
                    <option value="l3">Layer 3</option>
                    <option value="l2">Layer 2</option>
                    <option value="l1">Layer 1</option>
                  </select>

                  <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/20 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setMapMode("2d")}
                      className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                        mapMode === "2d"
                          ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white"
                          : "text-slate-600 dark:text-[#93A8C8]"
                      }`}
                    >
                      2D
                    </button>
                    <button
                      type="button"
                      onClick={() => setMapMode("3d")}
                      className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                        mapMode === "3d"
                          ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white"
                          : "text-slate-600 dark:text-[#93A8C8]"
                      }`}
                    >
                      3D
                    </button>
                  </div>
                </div>
              </div>

              <div className="p-3 bg-[#050E22] flex-1">
                {assets.length === 0 ? (
                  renderEmptyTopologyOverlay()
                ) : mapMode === "2d" ? (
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
              <section className="rounded-2xl nv-noc-card p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-[#22C55E]" />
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
              <section className="rounded-2xl nv-noc-card p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#EF4444]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Security Risk
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate("security")}
                    className="text-[11px] text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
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
              <section className="rounded-2xl nv-noc-card p-4 space-y-2.5 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Network Traffic
                    </h2>
                  </div>
                  <select
                    aria-label="Network traffic window"
                    value={hoursWindow}
                    onChange={(e) => setHoursWindow(Number(e.target.value) as 6 | 24 | 168)}
                    className="px-2 py-0.5 text-[11px] rounded-md border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-700 dark:text-[#E2E8F0]"
                  >
                    <option value={6}>6h</option>
                    <option value={24}>24h</option>
                    <option value={168}>7d</option>
                  </select>
                </div>
                <NetworkActivityChart mode={trafficData.mode} series={trafficData.series} height={150} />
              </section>

              {/* Device Types (OS Breakdown) Donut */}
              <section className="rounded-2xl nv-noc-card p-4 space-y-3 flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-violet-600 dark:text-[#A855F7]" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Device Types
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate("analytics")}
                    className="text-[11px] text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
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

          {/* 4. Screen 2 Bottom Quick-Action Capabilities Strip */}
          <section
            aria-label="Platform Capabilities"
            className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5"
          >
            {[
              { title: "Interactive Topology", sub: `${links.length} live links`, tab: "topology" as WorkspaceTab, tone: "nv-kpi-blue", icon: Network },
              { title: "Real-Time Discovery", sub: `${scans.length} scan runs`, tab: "discovery" as WorkspaceTab, tone: "nv-kpi-cyan", icon: Radar },
              { title: "AI-Powered Insights", sub: "Natural-language Q&A", tab: "ai" as WorkspaceTab, tone: "nv-kpi-amber", icon: Sparkles },
              { title: "Security Exposure", sub: `${findings.length} active findings`, tab: "security" as WorkspaceTab, tone: "nv-kpi-red", icon: ShieldAlert },
              { title: "Visual Analytics", sub: "Traffic & OS mix", tab: "analytics" as WorkspaceTab, tone: "nv-kpi-purple", icon: BarChart3 },
              { title: "Full Asset Inventory", sub: `${assets.length} endpoints`, tab: "devices" as WorkspaceTab, tone: "nv-kpi-green", icon: Server },
            ].map((cap) => {
              const Icon = cap.icon;
              return (
                <button
                  key={cap.title}
                  type="button"
                  onClick={() => onNavigate(cap.tab)}
                  className={`text-left px-3 py-2.5 rounded-xl ${cap.tone} hover:brightness-110 cursor-pointer transition-all flex items-center gap-2.5`}
                >
                  <Icon className="w-4 h-4 shrink-0 text-slate-800 dark:text-[#F8FAFC]" />
                  <div className="min-w-0">
                    <div className="text-[11px] font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                      {cap.title}
                    </div>
                    <div className="text-[10px] text-slate-600 dark:text-[#CBD5E1] truncate">
                      {cap.sub}
                    </div>
                  </div>
                </button>
              );
            })}
          </section>
        </div>
      ) : (
        /* ===================================================================== */
        /* SCREEN 1: COMMAND CENTER WORKSPACE (REORDERABLE SECTIONS)             */
        /* ===================================================================== */
        <div className="space-y-4">
          {sectionOrder.map((secKey) => {
            if (secKey === "kpiRow") {
              return (
                <section
                  key="kpiRow"
                  aria-label="Network KPIs"
                  className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5 items-stretch"
                >
                  {renderKpiRow(false)}

                  <div className="col-span-2 sm:col-span-1">
                    <HealthArcGauge
                      score={health.score}
                      label={health.label}
                      onClick={() => onNavigate(findings.length > 0 ? "security" : "analytics")}
                    />
                  </div>
                </section>
              );
            }

            if (secKey === "portsAndSubnets") {
              if (!prefs.openPorts && !prefs.subnetsChart) return null;
              return (
                <div key="portsAndSubnets" className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {prefs.openPorts && (
                    <section className="rounded-2xl nv-noc-card p-4 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <BarChart3 className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                            Top Open Ports
                          </h2>
                        </div>
                        <button
                          type="button"
                          onClick={() => onNavigate("analytics")}
                          className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer"
                        >
                          <span>Full Breakdown</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                      </div>
                      <HorizontalBarChart
                        items={topOpenPortsData}
                        unit="hosts"
                        emptyLabel="Run a port or service scan to map open TCP/UDP services."
                        onBarClick={() => onNavigate("devices")}
                      />
                    </section>
                  )}

                  {prefs.subnetsChart && (
                    <section className="rounded-2xl nv-noc-card p-4 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Waypoints className="w-4 h-4 text-violet-600 dark:text-[#A855F7]" />
                          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                            Discovered Subnets
                          </h2>
                        </div>
                        <button
                          type="button"
                          onClick={() => onNavigate("subnets")}
                          className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer"
                        >
                          <span>Explore Subnets</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                      </div>
                      <HorizontalBarChart
                        items={subnetBarData}
                        unit="devices"
                        emptyLabel="No L3 subnets discovered yet. Launch a subnet sweep to map CIDRs."
                        onBarClick={() => onNavigate("subnets")}
                      />
                    </section>
                  )}
                </div>
              );
            }

            if (secKey === "moduleStrip") {
              if (!prefs.moduleStrip) return null;
              return (
                <section
                  key="moduleStrip"
                  aria-label="Quick Module Navigation"
                  className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3"
                >
                  <button
                    type="button"
                    onClick={() => onNavigate("topology")}
                    className="text-left p-3.5 rounded-2xl nv-kpi-blue hover:brightness-110 cursor-pointer transition-all flex items-center gap-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-blue-500/20 border border-blue-400/40 flex items-center justify-center text-blue-600 dark:text-[#38BDF8] shrink-0">
                      <Network className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Interactive Topology Maps
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#BFD6F6] truncate">
                        Explore {links.length} L2/L3 links
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onNavigate("security")}
                    className="text-left p-3.5 rounded-2xl nv-kpi-green hover:brightness-110 cursor-pointer transition-all flex items-center gap-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-emerald-500/20 border border-emerald-400/40 flex items-center justify-center text-emerald-600 dark:text-[#22C55E] shrink-0">
                      <ShieldCheck className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Advanced Security Analysis
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#A7F3D0] truncate">
                        {findings.length} finding{findings.length === 1 ? "" : "s"} active
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onNavigate("analytics")}
                    className="text-left p-3.5 rounded-2xl nv-kpi-purple hover:brightness-110 cursor-pointer transition-all flex items-center gap-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-violet-500/20 border border-violet-400/40 flex items-center justify-center text-violet-600 dark:text-[#A855F7] shrink-0">
                      <BarChart3 className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Real-Time Monitoring
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#DDD6FE] truncate">
                        Traffic &amp; OS breakdown
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onNavigate("ai")}
                    className="text-left p-3.5 rounded-2xl nv-kpi-amber hover:brightness-110 cursor-pointer transition-all flex items-center gap-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-amber-500/20 border border-amber-400/40 flex items-center justify-center text-amber-600 dark:text-[#F59E0B] shrink-0">
                      <Bot className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        AI-Powered Intelligence
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#FDE68A] truncate">
                        Natural-language insights
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onNavigate("discovery")}
                    className="text-left p-3.5 rounded-2xl nv-kpi-cyan hover:brightness-110 cursor-pointer transition-all flex items-center gap-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-cyan-500/20 border border-cyan-400/40 flex items-center justify-center text-cyan-700 dark:text-[#38BDF8] shrink-0">
                      <Radar className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Guided Discovery Console
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#BAE6FD] truncate">
                        {subnetCount} subnet{subnetCount === 1 ? "" : "s"} indexed
                      </div>
                    </div>
                  </button>
                </section>
              );
            }

            return (
          <div key="mainWorkspace" className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Left/Center: Interactive 2D/3D Network Topology + Recent Activity + AI Insights */}
            <div className="lg:col-span-7 space-y-4">
              {prefs.topology && (
                <section className="rounded-2xl nv-noc-card overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2">
                      <Network className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Network Topology
                      </h2>
                      <span className="text-[11px] font-mono text-slate-500 dark:text-[#7B93B8] tabular-nums">
                        {assets.length} nodes · {links.length} links
                      </span>
                    </div>

                    <div className="flex items-center gap-2">
                      <div className="hidden sm:flex items-center gap-3 text-[11px] text-slate-500 dark:text-[#93A8C8] mr-1">
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#22C55E]" /> Online
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#EF4444]" /> Offline
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <span className="w-2 h-2 rounded-full bg-[#F59E0B]" /> Unknown
                        </span>
                      </div>

                      <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/20 text-[11px]">
                        <button
                          type="button"
                          onClick={() => setMapMode("2d")}
                          className={`px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors ${
                            mapMode === "2d"
                              ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white"
                              : "text-slate-600 dark:text-[#93A8C8]"
                          }`}
                        >
                          2D
                        </button>
                        <button
                          type="button"
                          onClick={() => setMapMode("3d")}
                          className={`px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors ${
                            mapMode === "3d"
                              ? "bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white"
                              : "text-slate-600 dark:text-[#93A8C8]"
                          }`}
                        >
                          3D
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() => onNavigate("topology")}
                        title="Open full topology workspace"
                        className="p-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 text-slate-600 dark:text-[#93A8C8] hover:text-blue-600 dark:hover:text-[#38BDF8] cursor-pointer"
                      >
                        <Maximize2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="p-3 bg-[#050E22]">
                    {assets.length === 0 ? (
                      renderEmptyTopologyOverlay()
                    ) : mapMode === "2d" ? (
                      <TopologyCanvas
                        assets={assets}
                        links={links}
                        interfaces={interfaces}
                        stpBridges={stpBridges}
                        layoutMode="hierarchical"
                        selectedAssetIds={floatingAssetId ? new Set([floatingAssetId]) : new Set()}
                        selectedLinkId={null}
                        highlightAssetIds={highlightAssetIds}
                        verticalRightToolbar={true}
                        showCategoryZones={showZones}
                        onToggleZones={() => setShowZones((v) => !v)}
                        showMinimap={false}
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
                  <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Activity className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          Recent Activity
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("history")}
                        className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer"
                      >
                        <span>View All</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    </div>

                    {recentFeed.length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-500 dark:text-[#93A8C8]">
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
                                    ? "bg-[#EF4444]"
                                    : ev.tone === "warning"
                                    ? "bg-[#F59E0B]"
                                    : "bg-[#22C55E]"
                                }`}
                              />
                              <span className="truncate text-slate-800 dark:text-[#E2E8F0]">
                                {ev.title}
                              </span>
                            </span>
                            <span className="text-[11px] font-mono text-slate-400 dark:text-[#7B93B8] shrink-0 tabular-nums">
                              {ev.time}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </section>
                )}

                {prefs.aiInsights && (
                  <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          AI Network Insights
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("ai")}
                        className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer"
                      >
                        <span>View Details</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    </div>

                    <div className="flex items-center gap-3.5 py-1">
                      <AiBotAvatar size="lg" />
                      <div className="space-y-2.5 min-w-0 flex-1">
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
                            className="px-3.5 py-1.5 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white inline-flex items-center gap-1.5 cursor-pointer shadow-[0_3px_12px_rgba(37,99,235,0.35)]"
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
                <section className="rounded-2xl nv-noc-card p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Activity className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Network Activity
                      </h2>
                    </div>
                    <select
                      aria-label="Network activity time window"
                      value={hoursWindow}
                      onChange={(e) => setHoursWindow(Number(e.target.value) as 6 | 24 | 168)}
                      className="px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-700 dark:text-[#E2E8F0]"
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
                  <section className="rounded-2xl nv-noc-card p-4 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Server className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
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
                  <section className="rounded-2xl nv-noc-card p-4 space-y-3 flex flex-col justify-between">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#EF4444]" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                          Security Findings
                        </h2>
                      </div>
                      <button
                        type="button"
                        onClick={() => onNavigate("security")}
                        className="text-[11px] font-medium text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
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
            );
          })}
        </div>
      )}
    </div>
  );
};
