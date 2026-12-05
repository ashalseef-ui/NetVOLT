import React, { useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Cpu,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  ShieldAlert,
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
  SecurityRiskTierRingChart,
} from "../../shared/components/charts/NetworkCharts";
import { TopologyCanvas, TopologyZoomCommand } from "../topology/TopologyCanvas";
import { TopologyCanvas3D } from "../topology/TopologyCanvas3D";
import { AiBotAvatar } from "./AiBotAvatar";
import { InlineDeviceExplorerCard } from "./InlineDeviceExplorerCard";
import { InlineDiscoveryWizardCard } from "./InlineDiscoveryWizardCard";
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
  findingsCount,
  osDistribution,
  riskTiers,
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
}) => {
  const [mapHeight, setMapHeight] = useState<"compact" | "tall">("compact");
  const [collapseRisk, setCollapseRisk] = useState(false);
  const [collapseOs, setCollapseOs] = useState(false);
  const [collapseWizard, setCollapseWizard] = useState(false);

  return (
    <div className="space-y-4">
      {/* 1. Slim Operational Summary Bar (distinct from Command Center KPI cards) */}
      <section
        aria-label="Topology Explorer Summary"
        className="grid grid-cols-1 xl:grid-cols-12 gap-3.5 items-stretch"
      >
        <div className="xl:col-span-7 rounded-2xl nv-noc-card px-4 py-3 flex items-center justify-between gap-4 flex-wrap min-w-0">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
              Topology &amp; Live Endpoint Explorer
            </h2>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-[#93A8C8] font-mono tabular-nums flex-wrap mt-0.5">
              <span>{assets.length} endpoints ({onlineCount} up / {offlineCount} down)</span>
              <span aria-hidden="true">·</span>
              <span>{links.length} topology links</span>
              <span aria-hidden="true">·</span>
              <span>{subnetCount} subnets</span>
              <span aria-hidden="true">·</span>
              <span>{findingsCount} active alert{findingsCount === 1 ? "" : "s"}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate("topology")}
              className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/25 text-xs font-medium text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/50 cursor-pointer whitespace-nowrap"
            >
              Full Topology View
            </button>
          </div>
        </div>

        <div className="xl:col-span-5 rounded-2xl nv-noc-card px-4 py-3 flex items-center justify-between gap-3 min-w-0">
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
            <AiBotAvatar size="sm" />
            <div className="min-w-0 flex-1">
              <div className="text-[11px] font-semibold text-slate-900 dark:text-[#F8FAFC]">
                AI Network Assistant
              </div>
              <p className="text-[11px] text-slate-600 dark:text-[#CBD5E1] truncate">
                {topInsight.summary}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onAskAiPrompt("Summarize network health, recent devices, and security recommendations")}
            className="px-3 py-1.5 rounded-lg bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white text-xs font-semibold inline-flex items-center gap-1 cursor-pointer transition-colors shadow-sm shrink-0 whitespace-nowrap"
          >
            <span>Ask AI</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </section>

      {/* 2. Primary Interactive Map + Adjustable Security & OS Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <section
          className={
            topoFullscreen
              ? "fixed inset-4 z-50 rounded-2xl border border-[#38BDF8]/30 bg-[#0B1A36] shadow-2xl flex flex-col overflow-hidden"
              : "xl:col-span-8 rounded-2xl nv-noc-card flex flex-col overflow-hidden min-w-0"
          }
        >
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 min-w-0">
              <Network className="w-4 h-4 text-blue-600 dark:text-[#38BDF8] shrink-0" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                Interactive Network Topology
              </h2>
            </div>

            <div className="flex items-center gap-1.5 flex-wrap shrink-0">
              {!topoFullscreen && (
                <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/20 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setMapHeight("compact")}
                    className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                      mapHeight === "compact"
                        ? "bg-white dark:bg-[#11264D] text-slate-900 dark:text-[#F8FAFC] shadow-sm"
                        : "text-slate-600 dark:text-[#93A8C8]"
                    }`}
                  >
                    Compact
                  </button>
                  <button
                    type="button"
                    onClick={() => setMapHeight("tall")}
                    className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                      mapHeight === "tall"
                        ? "bg-white dark:bg-[#11264D] text-slate-900 dark:text-[#F8FAFC] shadow-sm"
                        : "text-slate-600 dark:text-[#93A8C8]"
                    }`}
                  >
                    Tall
                  </button>
                </div>
              )}

              {mapMode === "2d" && assets.length > 0 && (
                <div className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-[#93A8C8]">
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
                aria-label={topoFullscreen ? "Exit Fullscreen" : "Toggle Fullscreen Map"}
                className="p-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/20 bg-slate-50 dark:bg-[#050E22] text-slate-600 dark:text-[#E2E8F0] hover:border-[#38BDF8]/50 cursor-pointer"
              >
                {topoFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
              </button>

              {mapMode === "2d" && (
                <button
                  type="button"
                  onClick={() => setShowZones((v) => !v)}
                  title="Toggle grouped category zones (Servers, Users, Printers, IoT)"
                  className={`px-2 py-1 text-[11px] font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer transition-colors whitespace-nowrap ${
                    showZones
                      ? "border-blue-500/45 bg-blue-50 dark:bg-[#38BDF8]/14 text-blue-700 dark:text-[#38BDF8]"
                      : "border-slate-200 dark:border-[#38BDF8]/20 text-slate-600 dark:text-[#93A8C8]"
                  }`}
                >
                  <Layers className="w-3 h-3 shrink-0" />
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
                  className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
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
                  className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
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
                showWorldBackdrop={false}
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
                heightClass={
                  topoFullscreen
                    ? "h-[calc(100vh-110px)]"
                    : mapHeight === "tall"
                    ? "h-[520px]"
                    : "h-[380px]"
                }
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
                heightClass={
                  topoFullscreen
                    ? "h-[calc(100vh-110px)]"
                    : mapHeight === "tall"
                    ? "h-[520px]"
                    : "h-[380px]"
                }
                onSelectAsset={(a) => onOpenAssetDrawer(a.ip)}
              />
            )}
          </div>
        </section>

        {/* Right Side: Security Risk Tiers + OS Breakdown (non-overlapping, adjustable) */}
        <div className="xl:col-span-4 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-4 min-w-0">
          <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
            <div className="flex items-center justify-between gap-2 min-w-0">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldAlert className="w-4 h-4 text-rose-500 dark:text-[#EF4444] shrink-0" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                  Security Risk Tiers
                </h2>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => onNavigate("security")}
                  className="text-[11px] text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer whitespace-nowrap"
                >
                  Inspect
                </button>
                <button
                  type="button"
                  onClick={() => setCollapseRisk((v) => !v)}
                  aria-label={collapseRisk ? "Expand Security Risk Tiers" : "Collapse Security Risk Tiers"}
                  className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-[#F8FAFC] cursor-pointer"
                >
                  {collapseRisk ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
            {!collapseRisk && (
              <SecurityRiskTierRingChart
                critical={riskTiers.critical}
                high={riskTiers.high}
                medium={riskTiers.medium}
                low={riskTiers.low}
                riskLabel={riskTiers.riskLabel}
                onClick={() => onNavigate("security")}
              />
            )}
          </section>

          <section className="rounded-2xl nv-noc-card p-4 space-y-3 min-w-0">
            <div className="flex items-center justify-between gap-2 min-w-0">
              <div className="flex items-center gap-2 min-w-0">
                <Cpu className="w-4 h-4 text-violet-600 dark:text-[#A855F7] shrink-0" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                  OS &amp; Platform Mix
                </h2>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => onNavigate("analytics")}
                  className="text-[11px] text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer whitespace-nowrap"
                >
                  Analytics
                </button>
                <button
                  type="button"
                  onClick={() => setCollapseOs((v) => !v)}
                  aria-label={collapseOs ? "Expand OS & Platform Mix" : "Collapse OS & Platform Mix"}
                  className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-[#F8FAFC] cursor-pointer"
                >
                  {collapseOs ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
            {!collapseOs && (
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
            )}
          </section>
        </div>
      </div>

      {/* 3. Operational Bottom Row: Collapsible Quick Discovery Wizard + Adjustable Endpoint Explorer */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-4 min-w-0">
          {collapseWizard ? (
            <section className="rounded-2xl nv-noc-card p-4 flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Discovery Wizard
              </span>
              <button
                type="button"
                onClick={() => setCollapseWizard(false)}
                className="text-xs font-medium text-blue-600 dark:text-[#38BDF8] inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
              >
                <span>Expand</span>
                <ChevronDown className="w-3.5 h-3.5" />
              </button>
            </section>
          ) : (
            <div className="relative">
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
              <button
                type="button"
                onClick={() => setCollapseWizard(true)}
                aria-label="Collapse Discovery Wizard"
                title="Collapse Discovery Wizard"
                className="absolute top-3.5 right-24 p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-[#F8FAFC] cursor-pointer"
              >
                <ChevronUp className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>

        <div className="xl:col-span-8 min-w-0">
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
    </div>
  );
};
