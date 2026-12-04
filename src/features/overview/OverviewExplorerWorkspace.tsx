import React from "react";
import {
  Activity,
  BarChart3,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  Radar,
  Server,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import {
  AiInsightSummary,
  Asset,
  AssetInterface,
  CredentialSummary,
  LocalInterfaceInfo,
  ScanTask,
  StpBridgeInfo,
  Subnet,
  TopologyLink,
  TrafficActivityPoint,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import {
  DistributionDonutChart,
  HealthArcGauge,
  NetworkActivityChart,
  SecurityRiskTierRingChart,
} from "../../shared/components/charts/NetworkCharts";
import { TopologyCanvas, TopologyZoomCommand } from "../topology/TopologyCanvas";
import { TopologyCanvas3D } from "../topology/TopologyCanvas3D";
import { AiBotAvatar } from "./AiBotAvatar";
import { InlineDeviceExplorerCard } from "./InlineDeviceExplorerCard";
import { InlineDiscoveryWizardCard } from "./InlineDiscoveryWizardCard";
import { OverviewKpiCards } from "./OverviewKpiCards";
import { ExplorerLayerFilter } from "./overviewTypes";

interface OverviewExplorerWorkspaceProps {
  assets: Asset[];
  links: TopologyLink[];
  layerFilteredLinks: TopologyLink[];
  interfaces: AssetInterface[];
  stpBridges: StpBridgeInfo[];
  subnets: Subnet[];
  scans: ScanTask[];
  credentials: CredentialSummary[];
  localInterfaces: LocalInterfaceInfo[];
  userRole: "admin" | "viewer" | null;
  onlineCount: number;
  offlineCount: number;
  subnetCount: number;
  health: { score: number; label: "Healthy" | "Attention" | "At Risk" };
  findingsCount: number;
  distribution: any[];
  osDistribution: any[];
  riskTiers: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    riskLabel: "Low Risk" | "Medium Risk" | "High Risk";
  };
  trafficData: { mode: "snmp_octets" | "scan_activity"; series: TrafficActivityPoint[] };
  hoursWindow: 6 | 24 | 168;
  setHoursWindow: (w: 6 | 24 | 168) => void;
  topInsight: AiInsightSummary;
  mapMode: "2d" | "3d";
  setMapMode: (m: "2d" | "3d") => void;
  explorerLayer: ExplorerLayerFilter;
  setExplorerLayer: (l: ExplorerLayerFilter) => void;
  showZones: boolean;
  setShowZones: React.Dispatch<React.SetStateAction<boolean>>;
  topoFullscreen: boolean;
  setTopoFullscreen: React.Dispatch<React.SetStateAction<boolean>>;
  floatingAsset: Asset | null;
  floatingAssetId: string | null;
  setFloatingAssetId: React.Dispatch<React.SetStateAction<string | null>>;
  zoomCmd: TopologyZoomCommand | null;
  setZoomCmd: React.Dispatch<React.SetStateAction<TopologyZoomCommand | null>>;
  highlightAssetIds?: Set<string>;
  renderEmptyTopologyOverlay: () => React.ReactNode;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onTraceAsset?: (ipOrQuery: string) => void;
  onAskAiPrompt: (prompt: string) => void;
  onRefreshAll?: () => Promise<void>;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

export const OverviewExplorerWorkspace: React.FC<OverviewExplorerWorkspaceProps> = ({
  assets,
  links,
  layerFilteredLinks,
  interfaces,
  stpBridges,
  subnets,
  scans,
  credentials,
  localInterfaces,
  userRole,
  onlineCount,
  offlineCount,
  subnetCount,
  health,
  findingsCount,
  distribution,
  osDistribution,
  riskTiers,
  trafficData,
  hoursWindow,
  setHoursWindow,
  topInsight,
  mapMode,
  setMapMode,
  explorerLayer,
  setExplorerLayer,
  showZones,
  setShowZones,
  topoFullscreen,
  setTopoFullscreen,
  floatingAsset,
  floatingAssetId,
  setFloatingAssetId,
  zoomCmd,
  setZoomCmd,
  highlightAssetIds,
  renderEmptyTopologyOverlay,
  onNavigate,
  onNavigateDevicesFiltered,
  onOpenAssetDrawer,
  onTraceAsset,
  onAskAiPrompt,
  onRefreshAll,
  onNotify,
}) => (
  <div className="space-y-4">
    {/* 1. Screen 2 Top Row: 4 Colored KPI Cards + Health Arc + AI Network Assistant Hero */}
    <section
      aria-label="Network Status and AI Assistant Summary"
      className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-12 gap-3.5 items-stretch"
    >
      <OverviewKpiCards
        compactMode={true}
        totalCount={assets.length}
        onlineCount={onlineCount}
        offlineCount={offlineCount}
        subnetCount={subnetCount}
        onNavigate={onNavigate}
        onNavigateDevicesFiltered={onNavigateDevicesFiltered}
      />

      <div className="col-span-2 sm:col-span-2 xl:col-span-2">
        <HealthArcGauge
          score={health.score}
          label={health.label}
          compact
          onClick={() => onNavigate(findingsCount > 0 ? "security" : "analytics")}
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

      {/* Right 2x2 Analytics Sub-grid */}
      <div className="lg:col-span-5 grid grid-cols-1 sm:grid-cols-2 gap-4">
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
          userRole={userRole}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onNavigateDevices={onNavigateDevicesFiltered}
          onFocusTopologyAsset={(a) => setFloatingAssetId(a.id)}
          onRefreshAll={onRefreshAll}
          onNotify={onNotify}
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
        { title: "Security Exposure", sub: `${findingsCount} active findings`, tab: "security" as WorkspaceTab, tone: "nv-kpi-red", icon: ShieldAlert },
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
);
