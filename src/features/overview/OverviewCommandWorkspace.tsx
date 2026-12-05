import React, { useState } from "react";
import {
  Activity,
  ArrowRight,
  BarChart3,
  ChevronDown,
  ChevronUp,
  Lightbulb,
  Maximize2,
  Network,
  Server,
  ShieldAlert,
  Sparkles,
  Waypoints,
} from "lucide-react";
import {
  AiInsightSummary,
  Asset,
  AssetInterface,
  StpBridgeInfo,
  TopologyLink,
  TrafficActivityPoint,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import {
  DistributionDonutChart,
  HealthArcGauge,
  HorizontalBarChart,
  HorizontalBarItem,
  NetworkActivityChart,
  SecurityFindingsRingChart,
} from "../../shared/components/charts/NetworkCharts";
import { TopologyCanvas } from "../topology/TopologyCanvas";
import { TopologyCanvas3D } from "../topology/TopologyCanvas3D";
import { AiBotAvatar } from "./AiBotAvatar";
import { OverviewKpiCards } from "./OverviewKpiCards";
import { CommandSectionKey, WidgetPrefs } from "./overviewTypes";

interface OverviewCommandWorkspaceProps {
  sectionOrder: CommandSectionKey[];
  prefs: WidgetPrefs;
  assets: Asset[];
  links: TopologyLink[];
  interfaces: AssetInterface[];
  stpBridges: StpBridgeInfo[];
  onlineCount: number;
  offlineCount: number;
  subnetCount: number;
  health: { score: number; label: "Healthy" | "Attention" | "At Risk" };
  findingsCount: number;
  findingsCounts: { critical: number; warning: number; exposure: number };
  topOpenPortsData: HorizontalBarItem[];
  subnetBarData: HorizontalBarItem[];
  distribution: any[];
  trafficData: { mode: "snmp_octets" | "scan_activity"; series: TrafficActivityPoint[] };
  hoursWindow: 6 | 24 | 168;
  setHoursWindow: (w: 6 | 24 | 168) => void;
  recentFeed: Array<{
    id: string;
    tone: "critical" | "warning" | "nominal";
    title: string;
    time: string;
    onClick: () => void;
  }>;
  topInsight: AiInsightSummary;
  mapMode: "2d" | "3d";
  setMapMode: (m: "2d" | "3d") => void;
  showZones: boolean;
  setShowZones: React.Dispatch<React.SetStateAction<boolean>>;
  floatingAsset: Asset | null;
  floatingAssetId: string | null;
  setFloatingAssetId: React.Dispatch<React.SetStateAction<string | null>>;
  highlightAssetIds?: Set<string>;
  renderEmptyTopologyOverlay: () => React.ReactNode;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onTraceAsset?: (ipOrQuery: string) => void;
  onAskAiPrompt: (prompt: string) => void;
}

type AdjustableCardKey =
  | "openPorts"
  | "subnets"
  | "topology"
  | "recentActivity"
  | "aiInsights"
  | "traffic"
  | "distribution"
  | "security";

export const OverviewCommandWorkspace: React.FC<OverviewCommandWorkspaceProps> = ({
  sectionOrder,
  prefs,
  assets,
  links,
  interfaces,
  stpBridges,
  onlineCount,
  offlineCount,
  subnetCount,
  health,
  findingsCount,
  findingsCounts,
  topOpenPortsData,
  subnetBarData,
  distribution,
  trafficData,
  hoursWindow,
  setHoursWindow,
  recentFeed,
  topInsight,
  mapMode,
  setMapMode,
  showZones,
  setShowZones,
  floatingAsset,
  floatingAssetId,
  setFloatingAssetId,
  highlightAssetIds,
  renderEmptyTopologyOverlay,
  onNavigate,
  onNavigateDevicesFiltered,
  onOpenAssetDrawer,
  onTraceAsset,
  onAskAiPrompt,
}) => {
  const [topoHeight, setTopoHeight] = useState<"compact" | "tall">("compact");
  const [collapsed, setCollapsed] = useState<Partial<Record<AdjustableCardKey, boolean>>>({});

  const toggleCollapse = (key: AdjustableCardKey) =>
    setCollapsed((prev) => ({ ...prev, [key]: !prev[key] }));

  const CollapseToggle = ({ cardKey, label }: { cardKey: AdjustableCardKey; label: string }) => (
    <button
      type="button"
      onClick={() => toggleCollapse(cardKey)}
      aria-label={collapsed[cardKey] ? `Expand ${label}` : `Collapse ${label}`}
      title={collapsed[cardKey] ? `Expand ${label}` : `Collapse ${label}`}
      className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-[#F8FAFC] hover:bg-slate-100 dark:hover:bg-white/[0.06] cursor-pointer shrink-0"
    >
      {collapsed[cardKey] ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
    </button>
  );

  return (
    <div className="space-y-4">
      {sectionOrder.map((secKey) => {
        if (secKey === "kpiRow") {
          return (
            <section
              key="kpiRow"
              aria-label="Network KPIs"
              className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3.5 items-stretch"
            >
              <OverviewKpiCards
                compactMode={false}
                totalCount={assets.length}
                onlineCount={onlineCount}
                offlineCount={offlineCount}
                subnetCount={subnetCount}
                onNavigate={onNavigate}
                onNavigateDevicesFiltered={onNavigateDevicesFiltered}
              />

              <div className="col-span-2 sm:col-span-1 min-w-0">
                <HealthArcGauge
                  score={health.score}
                  label={health.label}
                  onClick={() => onNavigate(findingsCount > 0 ? "security" : "analytics")}
                />
              </div>
            </section>
          );
        }

        if (secKey === "portsAndSubnets") {
          if (!prefs.openPorts && !prefs.subnetsChart) return null;
          return (
            <div key="portsAndSubnets" className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
              {prefs.openPorts && (
                <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <BarChart3 className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Top Open Ports
                      </h2>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => onNavigate("analytics")}
                        className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer whitespace-nowrap"
                      >
                        <span>Full Breakdown</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                      <CollapseToggle cardKey="openPorts" label="Top Open Ports" />
                    </div>
                  </div>
                  {!collapsed.openPorts && (
                    <HorizontalBarChart
                      items={topOpenPortsData}
                      unit="hosts"
                      emptyLabel="Run a port or service scan to map open TCP/UDP services."
                      onBarClick={() => onNavigate("devices")}
                    />
                  )}
                </section>
              )}

              {prefs.subnetsChart && (
                <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <Waypoints className="w-4 h-4 text-violet-600 dark:text-[#A855F7] shrink-0" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Discovered Subnets
                      </h2>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => onNavigate("subnets")}
                        className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer whitespace-nowrap"
                      >
                        <span>Explore Subnets</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                      <CollapseToggle cardKey="subnets" label="Discovered Subnets" />
                    </div>
                  </div>
                  {!collapsed.subnets && (
                    <HorizontalBarChart
                      items={subnetBarData}
                      unit="devices"
                      emptyLabel="No L3 subnets discovered yet. Launch a subnet sweep to map CIDRs."
                      onBarClick={() => onNavigate("subnets")}
                    />
                  )}
                </section>
              )}
            </div>
          );
        }

        return (
          <div key="mainWorkspace" className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <div className="xl:col-span-7 space-y-4 min-w-0">
              {prefs.topology && (
                <section className="rounded-2xl nv-noc-card overflow-hidden min-w-0">
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2 min-w-0">
                      <Network className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Network Topology
                      </h2>
                      <span className="text-[11px] font-mono text-slate-500 dark:text-[#7B93B8] tabular-nums whitespace-nowrap">
                        {assets.length} nodes · {links.length} links
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                      <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/20 text-[11px]">
                        <button
                          type="button"
                          onClick={() => setTopoHeight("compact")}
                          className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                            topoHeight === "compact"
                              ? "bg-white dark:bg-[#11264D] text-slate-900 dark:text-[#F8FAFC] shadow-sm"
                              : "text-slate-600 dark:text-[#93A8C8]"
                          }`}
                        >
                          Compact
                        </button>
                        <button
                          type="button"
                          onClick={() => setTopoHeight("tall")}
                          className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                            topoHeight === "tall"
                              ? "bg-white dark:bg-[#11264D] text-slate-900 dark:text-[#F8FAFC] shadow-sm"
                              : "text-slate-600 dark:text-[#93A8C8]"
                          }`}
                        >
                          Tall
                        </button>
                      </div>

                      <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/20 text-[11px]">
                        <button
                          type="button"
                          onClick={() => setMapMode("2d")}
                          className={`px-2.5 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap transition-colors ${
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
                          className={`px-2.5 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap transition-colors ${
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
                        aria-label="Open full topology workspace"
                        className="p-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 text-slate-600 dark:text-[#93A8C8] hover:text-blue-600 dark:hover:text-[#38BDF8] cursor-pointer"
                      >
                        <Maximize2 className="w-3.5 h-3.5" />
                      </button>

                      <CollapseToggle cardKey="topology" label="Network Topology" />
                    </div>
                  </div>

                  {!collapsed.topology && (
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
                          showWorldBackdrop={false}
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
                          heightClass={topoHeight === "tall" ? "h-[460px]" : "h-[340px]"}
                          onSelectAsset={(a) => setFloatingAssetId((cur) => (cur === a.id ? null : a.id))}
                          onSelectLink={() => onNavigate("topology")}
                          onSavePositions={() => {}}
                        />
                      ) : (
                        <TopologyCanvas3D
                          assets={assets}
                          links={links}
                          highlightAssetIds={highlightAssetIds}
                          heightClass={topoHeight === "tall" ? "h-[460px]" : "h-[340px]"}
                          onSelectAsset={(a) => onOpenAssetDrawer(a.ip)}
                        />
                      )}
                    </div>
                  )}
                </section>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
                {prefs.recentActivity && (
                  <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3 min-w-0">
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <Activity className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                          Recent Activity
                        </h2>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => onNavigate("history")}
                          className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer whitespace-nowrap"
                        >
                          <span>View All</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                        <CollapseToggle cardKey="recentActivity" label="Recent Activity" />
                      </div>
                    </div>

                    {!collapsed.recentActivity && (
                      recentFeed.length === 0 ? (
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
                              className="w-full text-left py-1.5 px-2 rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.04] flex items-center justify-between gap-2 text-xs cursor-pointer transition-colors min-w-0"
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
                              <span className="text-[11px] font-mono text-slate-400 dark:text-[#7B93B8] shrink-0 tabular-nums whitespace-nowrap">
                                {ev.time}
                              </span>
                            </button>
                          ))}
                        </div>
                      )
                    )}
                  </section>
                )}

                {prefs.aiInsights && (
                  <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3 min-w-0">
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <Sparkles className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                          AI Network Insights
                        </h2>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => onNavigate("ai")}
                          className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 hover:underline cursor-pointer whitespace-nowrap"
                        >
                          <span>View Details</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                        <CollapseToggle cardKey="aiInsights" label="AI Network Insights" />
                      </div>
                    </div>

                    {!collapsed.aiInsights && (
                      <div className="flex items-center gap-3.5 py-1 min-w-0">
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
                              className="px-3.5 py-1.5 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white inline-flex items-center gap-1.5 cursor-pointer shadow-[0_3px_12px_rgba(37,99,235,0.35)] whitespace-nowrap"
                            >
                              <Lightbulb className="w-3.5 h-3.5 shrink-0" />
                              <span>{topInsight.action_label || "Take Action"}</span>
                            </button>
                          </div>
                        </div>
                      </div>
                    )}
                  </section>
                )}
              </div>
            </div>

            <div className="xl:col-span-5 space-y-4 min-w-0">
              {prefs.activityChart && (
                <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <Activity className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        Network Activity
                      </h2>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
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
                      <CollapseToggle cardKey="traffic" label="Network Activity" />
                    </div>
                  </div>

                  {!collapsed.traffic && (
                    <NetworkActivityChart mode={trafficData.mode} series={trafficData.series} />
                  )}
                </section>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
                {prefs.distribution && (
                  <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <Server className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                          Device Distribution
                        </h2>
                      </div>
                      <CollapseToggle cardKey="distribution" label="Device Distribution" />
                    </div>
                    {!collapsed.distribution && (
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
                    )}
                  </section>
                )}

                {prefs.security && (
                  <section className="rounded-2xl nv-noc-card p-4 space-y-3 flex flex-col justify-between min-w-0">
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#EF4444] shrink-0" />
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                          Security Findings
                        </h2>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => onNavigate("security")}
                          className="text-[11px] font-medium text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer whitespace-nowrap"
                        >
                          Inspect
                        </button>
                        <CollapseToggle cardKey="security" label="Security Findings" />
                      </div>
                    </div>
                    {!collapsed.security && (
                      <SecurityFindingsRingChart
                        critical={findingsCounts.critical}
                        warning={findingsCounts.warning}
                        exposure={findingsCounts.exposure}
                        onClick={() => onNavigate("security")}
                      />
                    )}
                  </section>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
};
