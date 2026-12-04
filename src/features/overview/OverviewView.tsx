import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Download,
  GripVertical,
  LayoutDashboard,
  Network,
  Radar,
  RotateCcw,
  SlidersHorizontal,
  Wifi,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import {
  AiInsightSummary,
  TrafficActivityPoint,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { TopologyZoomCommand } from "../topology/TopologyCanvas";
import { HorizontalBarItem } from "../../shared/components/charts/NetworkCharts";
import {
  computeDeviceDistribution,
  computeNetworkHealthScore,
  computeOsDistribution,
  computeSecurityFindings,
  computeSecurityRiskTiers,
} from "../../shared/utils/networkInsights";
import { OverviewCommandWorkspace } from "./OverviewCommandWorkspace";
import { OverviewExplorerWorkspace } from "./OverviewExplorerWorkspace";
import {
  CommandSectionKey,
  DASHBOARD_MODE_KEY,
  DEFAULT_PREFS,
  DEFAULT_SECTION_ORDER,
  DashboardScreenMode,
  ExplorerLayerFilter,
  OverviewViewProps,
  SECTION_LABELS,
  WIDGET_ORDER_KEY,
  WIDGET_PREFS_KEY,
  WidgetPrefs,
  formatTimeAgo,
} from "./overviewTypes";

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

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-3 flex-wrap">
          <h1 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            NOC Overview
          </h1>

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

      {screenMode === "explorer" ? (
        <OverviewExplorerWorkspace
          assets={assets}
          links={links}
          layerFilteredLinks={layerFilteredLinks}
          interfaces={interfaces}
          stpBridges={stpBridges}
          subnets={subnets}
          scans={scans}
          credentials={credentials}
          localInterfaces={localInterfaces}
          userRole={userRole}
          onlineCount={onlineCount}
          offlineCount={offlineCount}
          subnetCount={subnetCount}
          health={health}
          findingsCount={findings.length}
          distribution={distribution}
          osDistribution={osDistribution}
          riskTiers={riskTiers}
          trafficData={trafficData}
          hoursWindow={hoursWindow}
          setHoursWindow={setHoursWindow}
          topInsight={topInsight}
          mapMode={mapMode}
          setMapMode={setMapMode}
          explorerLayer={explorerLayer}
          setExplorerLayer={setExplorerLayer}
          showZones={showZones}
          setShowZones={setShowZones}
          topoFullscreen={topoFullscreen}
          setTopoFullscreen={setTopoFullscreen}
          floatingAsset={floatingAsset}
          floatingAssetId={floatingAssetId}
          setFloatingAssetId={setFloatingAssetId}
          zoomCmd={zoomCmd}
          setZoomCmd={setZoomCmd}
          highlightAssetIds={highlightAssetIds}
          renderEmptyTopologyOverlay={renderEmptyTopologyOverlay}
          onNavigate={onNavigate}
          onNavigateDevicesFiltered={onNavigateDevicesFiltered}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onTraceAsset={onTraceAsset}
          onAskAiPrompt={onAskAiPrompt}
          onRefreshAll={onRefreshAll}
          onNotify={onNotify}
        />
      ) : (
        <OverviewCommandWorkspace
          sectionOrder={sectionOrder}
          prefs={prefs}
          assets={assets}
          links={links}
          interfaces={interfaces}
          stpBridges={stpBridges}
          onlineCount={onlineCount}
          offlineCount={offlineCount}
          subnetCount={subnetCount}
          health={health}
          findingsCount={findings.length}
          findingsCounts={findingsCounts}
          topOpenPortsData={topOpenPortsData}
          subnetBarData={subnetBarData}
          distribution={distribution}
          trafficData={trafficData}
          hoursWindow={hoursWindow}
          setHoursWindow={setHoursWindow}
          recentFeed={recentFeed}
          topInsight={topInsight}
          mapMode={mapMode}
          setMapMode={setMapMode}
          showZones={showZones}
          setShowZones={setShowZones}
          floatingAsset={floatingAsset}
          floatingAssetId={floatingAssetId}
          setFloatingAssetId={setFloatingAssetId}
          highlightAssetIds={highlightAssetIds}
          renderEmptyTopologyOverlay={renderEmptyTopologyOverlay}
          onNavigate={onNavigate}
          onNavigateDevicesFiltered={onNavigateDevicesFiltered}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onTraceAsset={onTraceAsset}
          onAskAiPrompt={onAskAiPrompt}
        />
      )}
    </div>
  );
};
