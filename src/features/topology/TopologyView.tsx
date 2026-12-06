import React, { Suspense, lazy, useEffect, useMemo, useRef, useState } from "react";
import {
  Box,
  ChevronDown,
  Download,
  Maximize2,
  Minimize2,
  Network,
  Printer,
  Route,
  Share2,
  X,
} from "lucide-react";
import {
  AppDependencyEdge,
  AppDependencyMapResponse,
  Asset,
  AssetInterface,
  IpRouteEntry,
  L3SubnetSummary,
  RoutingPeer,
  StpBridgeInfo,
  TopologyLink,
  TopologyProtocol,
  VlanDefinition,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { apiFetch, downloadBlobFromApi } from "../../shared/api/client";
import { ConfirmDialog } from "../../shared/components/ConfirmDialog";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import {
  SavedFilterPreset,
  deleteSavedFilterPreset,
  formatHumanError,
  getSavedFilters,
  saveFilterPreset,
} from "../../shared/utils/cockpit";
import { PortTracerView } from "../port-tracer/PortTracerView";
import { TopologyCanvas } from "./TopologyCanvas";
import { TopologyFilterBar } from "./TopologyFilterBar";
import { TopologyInspectorPanel } from "./TopologyInspectorPanel";
import { TopologyTables } from "./TopologyTables";
import { exportTopologyPdfPrint, exportTopologyPng, exportTopologySvg } from "./topologyExports";
import {
  ALL_TOPOLOGY_PROTOCOLS,
  TopologyPerspective,
  TopologyViewMode,
  buildEndpointClusters,
  computeSwitchInsight,
  filterTopologyAssets,
  filterTopologyLinks,
  indexAssetIdsByVlan,
  indexInterfacesById,
  indexLinksByAssetId,
} from "./topologySelectors";

const LazyTopologyCanvas3D = lazy(() =>
  import("./TopologyCanvas3D").then((m) => ({ default: m.TopologyCanvas3D }))
);

interface TopologyViewProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces: AssetInterface[];
  vlans?: VlanDefinition[];
  stpBridges?: StpBridgeInfo[];
  ipRoutes?: IpRouteEntry[];
  routingPeers?: RoutingPeer[];
  l3Subnets?: L3SubnetSummary[];
  initialHealthFilter?: "all" | "up" | "down";
  initialTraceQuery?: string | null;
  initialWorkspaceSection?: "map" | "trace" | null;
  highlightAssetIds?: Set<string>;
  onClearInitialFilter?: () => void;
  onClearInitialTraceQuery?: () => void;
  onClearHighlight?: () => void;
  userRole?: "admin" | "viewer" | null;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

export const TopologyView: React.FC<TopologyViewProps> = ({
  assets,
  links,
  interfaces,
  vlans = [],
  stpBridges = [],
  ipRoutes = [],
  routingPeers = [],
  l3Subnets = [],
  initialHealthFilter = "all",
  initialTraceQuery = null,
  initialWorkspaceSection = null,
  highlightAssetIds,
  onClearInitialFilter,
  onClearInitialTraceQuery,
  onClearHighlight,
  userRole = "admin",
  onRefresh,
  onNavigate,
  onOpenAssetDrawer,
  onNotify,
}) => {
  const [workspaceSection, setWorkspaceSection] = useState<"map" | "trace">(
    initialTraceQuery ? "trace" : initialWorkspaceSection || "map"
  );
  const [dimension, setDimension] = useState<"2d" | "3d">("2d");
  const [fullscreen, setFullscreen] = useState(false);

  const [perspective, setPerspective] = useState<TopologyPerspective>("logical");
  const [enabledProtos, setEnabledProtos] = useState<Set<TopologyProtocol>>(
    () => new Set(ALL_TOPOLOGY_PROTOCOLS)
  );
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [vlanFilter, setVlanFilter] = useState<string>("all");
  const [lifecycleFilter, setLifecycleFilter] = useState<string>("all");
  const [healthFilter, setHealthFilter] = useState<"all" | "up" | "down">(initialHealthFilter);
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [layoutMode, setLayoutMode] = useState<"force" | "hierarchical">("force");
  const [showZones, setShowZones] = useState<boolean>(false);
  const [viewMode, setViewMode] = useState<TopologyViewMode>("map");
  const [localTraceQuery, setLocalTraceQuery] = useState<string | null>(initialTraceQuery);

  const [focusQuery, setFocusQuery] = useState("");
  const [focusAssetId, setFocusAssetId] = useState<string | null>(null);
  const [collapseEndpoints, setCollapseEndpoints] = useState(false);
  const [expandedClusterSwitchIds, setExpandedClusterSwitchIds] = useState<Set<string>>(new Set());

  const [impactMode, setImpactMode] = useState(false);
  const [selectedAssetIds, setSelectedAssetIds] = useState<Set<string>>(new Set());
  const [floatingAssetId, setFloatingAssetId] = useState<string | null>(null);
  const [selectedLink, setSelectedLink] = useState<TopologyLink | null>(null);
  const [topoError, setTopoError] = useState<string | null>(null);
  const [depEdges, setDepEdges] = useState<AppDependencyEdge[]>([]);

  const [savedPresets, setSavedPresets] = useState<SavedFilterPreset[]>(() =>
    getSavedFilters("topology")
  );
  const [presetNameDraft, setPresetNameDraft] = useState("");
  const [confirmDeleteLink, setConfirmDeleteLink] = useState<TopologyLink | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [showFilters, setShowFilters] = useState(false);

  const exportMenuRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!exportOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [exportOpen]);

  const activeFilterCount = useMemo(() => {
    let count = 0;
    if (perspective !== "logical") count++;
    if (enabledProtos.size < ALL_TOPOLOGY_PROTOCOLS.length) count++;
    if (roleFilter !== "all") count++;
    if (vlanFilter !== "all") count++;
    if (lifecycleFilter !== "all") count++;
    if (healthFilter !== "all") count++;
    if (sourceFilter !== "all") count++;
    return count;
  }, [perspective, enabledProtos, roleFilter, vlanFilter, lifecycleFilter, healthFilter, sourceFilter]);

  const [srcId, setSrcId] = useState("");
  const [tgtId, setTgtId] = useState("");
  const [srcPort, setSrcPort] = useState("Gi1/0/1");
  const [tgtPort, setTgtPort] = useState("eth0");

  const svgRef = useRef<SVGSVGElement | null>(null);
  const isViewer = userRole === "viewer";

  useEffect(() => {
    if (initialHealthFilter !== "all") {
      setHealthFilter(initialHealthFilter);
      onClearInitialFilter?.();
    }
  }, [initialHealthFilter, onClearInitialFilter]);

  useEffect(() => {
    if (initialTraceQuery) {
      setLocalTraceQuery(initialTraceQuery);
      setWorkspaceSection("trace");
    } else if (initialWorkspaceSection) {
      setWorkspaceSection(initialWorkspaceSection);
    }
  }, [initialTraceQuery, initialWorkspaceSection]);

  useEffect(() => {
    if (perspective !== "dependency" && depEdges.length > 0) return;
    let cancelled = false;
    void apiFetch<AppDependencyMapResponse>("/api/endpoints/dependency-map")
      .then((res) => {
        if (!cancelled) setDepEdges(res?.edges || []);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [perspective, depEdges.length]);

  const uniqueRoles = useMemo(
    () => Array.from(new Set(assets.map((a) => a.role))).sort(),
    [assets]
  );
  const uniqueSources = useMemo(
    () => Array.from(new Set(assets.map((a) => a.source).filter(Boolean))).sort(),
    [assets]
  );
  const uniqueVlans = useMemo(() => {
    const vlansSet = new Set<number>();
    for (const iface of interfaces) {
      if (iface.vlan_id !== null && iface.vlan_id !== undefined) vlansSet.add(iface.vlan_id);
    }
    return Array.from(vlansSet).sort((a, b) => a - b);
  }, [interfaces]);

  const interfaceById = useMemo(() => indexInterfacesById(interfaces), [interfaces]);
  const linksByAssetId = useMemo(() => indexLinksByAssetId(links), [links]);
  const assetIdsByVlan = useMemo(() => indexAssetIdsByVlan(interfaces), [interfaces]);

  const filteredAssets = useMemo(
    () =>
      filterTopologyAssets({
        assets,
        perspective,
        roleFilter,
        vlanFilter,
        lifecycleFilter,
        healthFilter,
        sourceFilter,
        assetIdsByVlan,
        linksByAssetId,
        interfaceById,
      }),
    [
      assets,
      perspective,
      roleFilter,
      vlanFilter,
      lifecycleFilter,
      healthFilter,
      sourceFilter,
      assetIdsByVlan,
      linksByAssetId,
      interfaceById,
    ]
  );

  const { canvasAssets, endpointClusters } = useMemo(
    () =>
      buildEndpointClusters({
        collapseEndpoints,
        filteredAssets,
        linksByAssetId,
        expandedClusterSwitchIds,
      }),
    [collapseEndpoints, filteredAssets, linksByAssetId, expandedClusterSwitchIds]
  );

  const visibleAssetIds = useMemo(
    () => new Set(canvasAssets.map((a) => a.id)),
    [canvasAssets]
  );

  const filteredLinks = useMemo(
    () =>
      filterTopologyLinks({
        links,
        visibleAssetIds,
        perspective,
        enabledProtos,
      }),
    [links, visibleAssetIds, perspective, enabledProtos]
  );

  const filteredInterfaces = useMemo(
    () => interfaces.filter((iface) => visibleAssetIds.has(iface.asset_id)),
    [interfaces, visibleAssetIds]
  );
  const filteredVlans = useMemo(
    () => vlans.filter((v) => visibleAssetIds.has(v.asset_id)),
    [vlans, visibleAssetIds]
  );
  const filteredRoutes = useMemo(
    () => ipRoutes.filter((r) => visibleAssetIds.has(r.asset_id)),
    [ipRoutes, visibleAssetIds]
  );
  const filteredPeers = useMemo(
    () => routingPeers.filter((p) => visibleAssetIds.has(p.asset_id)),
    [routingPeers, visibleAssetIds]
  );

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const switchInsight = useMemo(
    () =>
      computeSwitchInsight({
        selectedAssetIds,
        filteredLinks,
        assetById,
        impactMode,
      }),
    [selectedAssetIds, filteredLinks, assetById, impactMode]
  );

  const primarySelectedAsset = useMemo(() => {
    const firstId = Array.from(selectedAssetIds)[0];
    return firstId ? assetById.get(firstId) || null : null;
  }, [selectedAssetIds, assetById]);

  const focusMatches = useMemo(() => {
    const q = focusQuery.trim().toLowerCase();
    if (!q) return [];
    return filteredAssets
      .filter(
        (a) =>
          a.ip.toLowerCase().includes(q) ||
          a.hostname.toLowerCase().includes(q) ||
          a.mac.toLowerCase().includes(q)
      )
      .slice(0, 5);
  }, [filteredAssets, focusQuery]);

  const toggleProtocol = (proto: TopologyProtocol) => {
    setEnabledProtos((prev) => {
      const next = new Set(prev);
      if (next.has(proto)) {
        if (next.size > 1) next.delete(proto);
      } else {
        next.add(proto);
      }
      return next;
    });
  };

  const floatingAsset = useMemo(
    () => (floatingAssetId ? assetById.get(floatingAssetId) || null : null),
    [floatingAssetId, assetById]
  );

  const handleSelectNode = (asset: Asset, additive: boolean) => {
    setSelectedLink(null);
    setFocusAssetId(asset.id);
    if (impactMode || additive) {
      setSelectedAssetIds((prev) => {
        const next = new Set(prev);
        if (next.has(asset.id)) next.delete(asset.id);
        else next.add(asset.id);
        return next;
      });
    } else {
      setSelectedAssetIds(new Set([asset.id]));
      setFloatingAssetId((cur) => (cur === asset.id ? null : asset.id));
    }
  };

  const handleSavePositions = async (positions: Array<{ id: string; x: number; y: number }>) => {
    if (isViewer) return;
    setTopoError(null);
    try {
      await apiFetch("/api/topology/positions", {
        method: "POST",
        body: JSON.stringify({ positions }),
      });
    } catch (err: unknown) {
      setTopoError(formatHumanError(err, "Failed to save topology layout"));
    }
  };

  const handleAddManualLink = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !srcId || !tgtId || srcId === tgtId) return;
    setTopoError(null);
    try {
      await apiFetch("/api/topology/links", {
        method: "POST",
        body: JSON.stringify({
          source_asset_id: srcId,
          target_asset_id: tgtId,
          source_port_name: srcPort,
          target_port_name: tgtPort,
          link_type: "L2",
        }),
      });
      await onRefresh();
      onNotify?.("success", "Manual topology link saved");
    } catch (err: unknown) {
      setTopoError(formatHumanError(err, "Failed to create manual topology link"));
    }
  };

  const executeDeleteLink = async (link: TopologyLink) => {
    if (isViewer) return;
    setTopoError(null);
    try {
      await apiFetch(`/api/topology/links/${encodeURIComponent(link.id)}`, { method: "DELETE" });
      setSelectedLink(null);
      setConfirmDeleteLink(null);
      await onRefresh();
      onNotify?.("info", "Topology link removed");
    } catch (err: unknown) {
      setTopoError(formatHumanError(err, "Failed to delete link"));
    }
  };

  const handleSavePreset = () => {
    const clean = presetNameDraft.trim();
    if (!clean) return;
    const next = saveFilterPreset({
      id: `topo-${Date.now()}`,
      scope: "topology",
      name: clean,
      payload: {
        perspective,
        roleFilter,
        vlanFilter,
        healthFilter,
        lifecycleFilter,
      },
    });
    setSavedPresets(next);
    setPresetNameDraft("");
    onNotify?.("success", "Saved filter preset", clean);
  };

  const handleApplyPreset = (preset: SavedFilterPreset) => {
    if (typeof preset.payload.perspective === "string") {
      setPerspective(preset.payload.perspective as TopologyPerspective);
    }
    if (typeof preset.payload.roleFilter === "string") setRoleFilter(preset.payload.roleFilter);
    if (typeof preset.payload.vlanFilter === "string") setVlanFilter(preset.payload.vlanFilter);
    if (typeof preset.payload.healthFilter === "string") {
      setHealthFilter(preset.payload.healthFilter as "all" | "up" | "down");
    }
    if (typeof preset.payload.lifecycleFilter === "string") {
      setLifecycleFilter(preset.payload.lifecycleFilter);
    }
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={Network}
        title="No topology nodes discovered yet"
        description="Run a discovery scan with ICMP, TCP, or SNMP LLDP/CDP enabled to populate the interactive L2/L3 network topology map."
        steps={["Run SNMP or TCP discovery", "Stitch LLDP / FDB neighbors", "Inspect blast radius"]}
        actionLabel="Launch Discovery Scan"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  if (workspaceSection === "trace") {
    return (
      <div className="space-y-5">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838]">
            <button
              type="button"
              onClick={() => setWorkspaceSection("map")}
              className="px-3.5 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Topology Map</span>
            </button>
            <button
              type="button"
              onClick={() => setWorkspaceSection("trace")}
              className="px-3.5 py-1.5 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer"
            >
              <Route className="w-3.5 h-3.5" />
              <span>Port &amp; L3 Path Trace</span>
            </button>
          </div>
        </div>
        <PortTracerView
          assets={assets}
          initialQuery={localTraceQuery}
          onClearInitialQuery={() => {
            setLocalTraceQuery(null);
            onClearInitialTraceQuery?.();
          }}
          onNavigate={onNavigate}
          onOpenAssetDrawer={onOpenAssetDrawer}
        />
      </div>
    );
  }

  return (
    <div
      className={
        fullscreen
          ? "fixed inset-0 z-50 bg-slate-50 dark:bg-[#050E22] p-5 overflow-y-auto space-y-4"
          : "space-y-5"
      }
    >
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Interactive Topology Map
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Select a switch to inspect uplinks, downstream devices, and blast radius. Toggle between 2D force/hierarchical and 3D isometric layers.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838]">
            <button
              type="button"
              onClick={() => setWorkspaceSection("map")}
              className="px-3 py-1 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer"
            >
              <Share2 className="w-3.5 h-3.5" />
              <span>Map</span>
            </button>
            <button
              type="button"
              onClick={() => setWorkspaceSection("trace")}
              className="px-3 py-1 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer"
            >
              <Route className="w-3.5 h-3.5" />
              <span>Port Trace</span>
            </button>
          </div>

          <div className="inline-flex p-0.5 rounded-lg bg-slate-100 dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.18] text-xs font-semibold">
            <button
              type="button"
              onClick={() => {
                setViewMode("map");
                setDimension("2d");
              }}
              className={`px-2.5 py-1 rounded-md cursor-pointer ${
                dimension === "2d" && viewMode === "map"
                  ? "bg-blue-600 dark:bg-[#2563EB] text-white"
                  : "text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              2D
            </button>
            <button
              type="button"
              onClick={() => {
                setViewMode("map");
                setDimension("3d");
              }}
              className={`px-2.5 py-1 rounded-md inline-flex items-center gap-1 cursor-pointer ${
                dimension === "3d" && viewMode === "map"
                  ? "bg-blue-600 dark:bg-[#2563EB] text-white"
                  : "text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Box className="w-3 h-3" />
              <span>3D</span>
            </button>
          </div>

          {highlightAssetIds && highlightAssetIds.size > 0 && (
            <button
              type="button"
              onClick={onClearHighlight}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8] inline-flex items-center gap-1 cursor-pointer"
            >
              <span>Highlighted ({highlightAssetIds.size})</span>
              <X className="w-3 h-3" />
            </button>
          )}

          <button
            type="button"
            onClick={() => setFullscreen((f) => !f)}
            title={fullscreen ? "Exit Fullscreen" : "Fullscreen Topology"}
            className="px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] rounded-lg cursor-pointer inline-flex items-center gap-1 whitespace-nowrap"
          >
            {fullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            <span>{fullscreen ? "Exit" : "Fullscreen"}</span>
          </button>

          <div ref={exportMenuRef} className="relative">
            <button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              aria-expanded={exportOpen}
              className="px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] rounded-lg cursor-pointer inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
              <span>Export</span>
              <ChevronDown className="w-3 h-3 opacity-70" />
            </button>
            {exportOpen && (
              <div className="absolute right-0 mt-1.5 w-44 rounded-xl border border-slate-200 dark:border-[#38BDF8]/25 bg-white dark:bg-[#0A1838] shadow-xl p-1 z-30 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    exportTopologySvg(svgRef.current, onNotify);
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  Vector SVG
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    exportTopologyPng(svgRef.current, onNotify);
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  Raster PNG
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    exportTopologyPdfPrint(svgRef.current, canvasAssets.length, filteredLinks.length, onNotify);
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print / PDF</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml").catch(
                      (err: unknown) => setTopoError(formatHumanError(err, "Failed to download GraphML"))
                    );
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  GraphML (.graphml)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json").catch(
                      (err: unknown) => setTopoError(formatHumanError(err, "Failed to download JSON export"))
                    );
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  JSON Inventory
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {topoError && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {topoError}
        </div>
      )}

      <TopologyFilterBar
        viewMode={viewMode}
        onSetViewMode={setViewMode}
        filteredLinksCount={filteredLinks.length}
        filteredInterfacesCount={filteredInterfaces.length}
        filteredVlansCount={filteredVlans.length}
        filteredRoutesCount={filteredRoutes.length}
        focusQuery={focusQuery}
        onFocusQueryChange={setFocusQuery}
        focusMatches={focusMatches}
        onSelectFocusAsset={(id) => {
          setFocusAssetId(id);
          setSelectedAssetIds(new Set([id]));
          setFocusQuery("");
        }}
        showZones={showZones}
        layoutMode={layoutMode}
        onLayoutChange={(v) => {
          if (v === "zones") {
            setLayoutMode("hierarchical");
            setShowZones(true);
          } else {
            setShowZones(false);
            setLayoutMode(v);
          }
        }}
        collapseEndpoints={collapseEndpoints}
        onToggleCollapseEndpoints={() => {
          setCollapseEndpoints((v) => !v);
          setExpandedClusterSwitchIds(new Set());
        }}
        impactMode={impactMode}
        onToggleImpactMode={() => {
          setImpactMode((v) => !v);
          if (impactMode) setSelectedAssetIds(new Set());
        }}
        showFilters={showFilters}
        onToggleFilters={() => setShowFilters((v) => !v)}
        activeFilterCount={activeFilterCount}
        perspective={perspective}
        onPerspectiveChange={setPerspective}
        roleFilter={roleFilter}
        onRoleFilterChange={setRoleFilter}
        uniqueRoles={uniqueRoles}
        vlanFilter={vlanFilter}
        onVlanFilterChange={setVlanFilter}
        uniqueVlans={uniqueVlans}
        healthFilter={healthFilter}
        onHealthFilterChange={setHealthFilter}
        lifecycleFilter={lifecycleFilter}
        onLifecycleFilterChange={setLifecycleFilter}
        sourceFilter={sourceFilter}
        onSourceFilterChange={setSourceFilter}
        uniqueSources={uniqueSources}
        enabledProtos={enabledProtos}
        onToggleProtocol={toggleProtocol}
        savedPresets={savedPresets}
        onApplyPreset={handleApplyPreset}
        onDeletePreset={(id) => setSavedPresets(deleteSavedFilterPreset(id, "topology"))}
        presetNameDraft={presetNameDraft}
        onPresetNameDraftChange={setPresetNameDraft}
        onSavePreset={handleSavePreset}
      />

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-5">
        <div className="xl:col-span-3 space-y-4">
          <div className="md:hidden space-y-3">
            <div className="text-xs text-slate-500 dark:text-[#94A3B8] tabular-nums">
              Showing {filteredAssets.length} nodes · {filteredLinks.length} links
            </div>
            {filteredAssets.map((asset) => (
              <button
                key={asset.id}
                type="button"
                onClick={() => onOpenAssetDrawer(asset.ip)}
                className="w-full text-left p-4 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] flex items-center justify-between gap-3 cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {asset.hostname || asset.ip}
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-[#94A3B8] mt-0.5">
                    {asset.ip} · {asset.role}
                  </div>
                </div>
                <StatusLabel
                  tone={asset.state === "up" ? "nominal" : "critical"}
                  label={asset.state === "up" ? "Up" : "Down"}
                />
              </button>
            ))}
          </div>

          <div className="hidden md:block">
            {viewMode === "map" ? (
              dimension === "3d" ? (
                <Suspense
                  fallback={
                    <div className="h-[540px] rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] flex items-center justify-center text-xs text-slate-500 dark:text-[#94A3B8]">
                      Loading 3D topology renderer...
                    </div>
                  }
                >
                  <LazyTopologyCanvas3D
                    assets={canvasAssets}
                    links={filteredLinks}
                    highlightAssetIds={highlightAssetIds}
                    selectedAssetIds={selectedAssetIds}
                    heightClass={fullscreen ? "h-[660px]" : "h-[540px]"}
                    onSelectAsset={(a) => handleSelectNode(a, false)}
                  />
                </Suspense>
              ) : (
                <TopologyCanvas
                  assets={canvasAssets}
                  links={filteredLinks}
                  interfaces={interfaces}
                  stpBridges={stpBridges}
                  perspective={perspective}
                  layoutMode={layoutMode}
                  selectedAssetIds={selectedAssetIds}
                  selectedLinkId={selectedLink?.id || null}
                  impactedAssetIds={switchInsight.impactedAssetIds}
                  highlightAssetIds={highlightAssetIds}
                  uplinkLinkIds={switchInsight.uplinkLinkIds}
                  downstreamAssetIds={switchInsight.downstreamAssetIds}
                  dependencyEdges={depEdges}
                  showDependencies={perspective === "dependency"}
                  showWorldBackdrop={false}
                  showCategoryZones={showZones}
                  floatingAsset={floatingAsset}
                  onFloatingViewDetails={(a) => onOpenAssetDrawer(a.ip)}
                  onFloatingExplore={(a) => {
                    setLocalTraceQuery(a.ip);
                    setWorkspaceSection("trace");
                  }}
                  onCloseFloating={() => setFloatingAssetId(null)}
                  focusAssetId={focusAssetId}
                  heightClass={fullscreen ? "h-[660px]" : "h-[540px]"}
                  endpointClusters={endpointClusters}
                  onExpandCluster={(switchId) =>
                    setExpandedClusterSwitchIds((prev) => new Set([...prev, switchId]))
                  }
                  onSelectAsset={handleSelectNode}
                  onSelectLink={(l) => {
                    setSelectedLink(l);
                    setFloatingAssetId(null);
                    setSelectedAssetIds(new Set());
                  }}
                  onSavePositions={(pos) => void handleSavePositions(pos)}
                  svgRef={svgRef}
                />
              )
            ) : (
              <TopologyTables
                viewMode={viewMode}
                assetById={assetById}
                filteredLinks={filteredLinks}
                filteredInterfaces={filteredInterfaces}
                filteredVlans={filteredVlans}
                filteredRoutes={filteredRoutes}
                filteredPeers={filteredPeers}
                stpBridges={stpBridges}
                l3Subnets={l3Subnets}
                onOpenAssetDrawer={onOpenAssetDrawer}
              />
            )}
          </div>
        </div>

        <TopologyInspectorPanel
          assets={assets}
          interfaces={interfaces}
          assetById={assetById}
          primarySelectedAsset={primarySelectedAsset}
          selectedAssetCount={selectedAssetIds.size}
          selectedLink={selectedLink}
          switchInsight={switchInsight}
          impactMode={impactMode}
          isViewer={isViewer}
          srcId={srcId}
          tgtId={tgtId}
          srcPort={srcPort}
          tgtPort={tgtPort}
          onSetSrcId={setSrcId}
          onSetTgtId={setTgtId}
          onSetSrcPort={setSrcPort}
          onSetTgtPort={setTgtPort}
          onClearSelection={() => {
            setSelectedAssetIds(new Set());
            setFocusAssetId(null);
          }}
          onToggleImpactMode={() => setImpactMode((v) => !v)}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onRequestDeleteLink={setConfirmDeleteLink}
          onAddManualLink={handleAddManualLink}
        />
      </div>

      <ConfirmDialog
        open={Boolean(confirmDeleteLink)}
        title="Delete topology link?"
        description={
          confirmDeleteLink
            ? `Remove ${confirmDeleteLink.protocol} link (${confirmDeleteLink.source_port_name} <-> ${confirmDeleteLink.target_port_name}) from topology memory?`
            : ""
        }
        confirmLabel="Delete Link"
        onConfirm={() => confirmDeleteLink && void executeDeleteLink(confirmDeleteLink)}
        onCancel={() => setConfirmDeleteLink(null)}
      />
    </div>
  );
};
