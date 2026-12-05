import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  BookmarkPlus,
  Box,
  ChevronDown,
  Crosshair,
  Download,
  Filter,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  Printer,
  Route,
  Search,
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
import { apiFetch, downloadBlobFromApi, downloadTextFile } from "../../shared/api/client";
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
import { EndpointClusterBadge, TopologyCanvas } from "./TopologyCanvas";
import { TopologyCanvas3D } from "./TopologyCanvas3D";
import { TopologyInspectorPanel } from "./TopologyInspectorPanel";
import { TopologyTables } from "./TopologyTables";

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

const ALL_PROTOCOLS: TopologyProtocol[] = [
  "LLDP",
  "CDP",
  "FDB",
  "Gateway",
  "Route",
  "OSPF",
  "BGP",
  "VRRP",
  "Manual",
];
const SWITCH_CORE_ROLES = new Set(["switch", "router", "firewall"]);
const ENDPOINT_CLUSTER_ROLES = new Set(["workstation", "mobile", "printer", "camera", "iot", "unknown"]);

type TopologyPerspective = "logical" | "physical" | "l2" | "l3" | "dependency" | "unmanaged";
type TopologyViewMode = "map" | "table" | "l1" | "l2_vlans" | "l3_routes";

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
    () => new Set(ALL_PROTOCOLS)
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
    if (enabledProtos.size < ALL_PROTOCOLS.length) count++;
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
  }, [perspective]);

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

  const assetIdsByVlan = useMemo(() => {
    const map = new Map<number, Set<string>>();
    for (const iface of interfaces) {
      if (iface.vlan_id === null || iface.vlan_id === undefined) continue;
      if (!map.has(iface.vlan_id)) map.set(iface.vlan_id, new Set());
      map.get(iface.vlan_id)!.add(iface.asset_id);
    }
    return map;
  }, [interfaces]);

  const filteredAssets = useMemo(() => {
    return assets.filter((a) => {
      if (perspective === "unmanaged" && (a.snmp || a.role !== "unknown")) return false;
      if (roleFilter !== "all" && a.role !== roleFilter) return false;
      if (vlanFilter !== "all") {
        const vlanNum = Number(vlanFilter);
        const matchingSet = assetIdsByVlan.get(vlanNum);
        const touchesVlanLink = links.some((l) => {
          if (l.source_asset_id !== a.id && l.target_asset_id !== a.id) return false;
          const srcIf = interfaces.find((i) => i.id === l.source_interface_id);
          const tgtIf = interfaces.find((i) => i.id === l.target_interface_id);
          return srcIf?.vlan_id === vlanNum || tgtIf?.vlan_id === vlanNum;
        });
        if (!matchingSet?.has(a.id) && !touchesVlanLink) return false;
      }
      if (lifecycleFilter !== "all" && a.lifecycle_state !== lifecycleFilter) return false;
      if (healthFilter !== "all" && a.state !== healthFilter) return false;
      if (sourceFilter !== "all" && a.source !== sourceFilter) return false;
      return true;
    });
  }, [
    assets,
    perspective,
    roleFilter,
    vlanFilter,
    assetIdsByVlan,
    links,
    interfaces,
    lifecycleFilter,
    healthFilter,
    sourceFilter,
  ]);

  const { canvasAssets, endpointClusters } = useMemo(() => {
    if (!collapseEndpoints) {
      return { canvasAssets: filteredAssets, endpointClusters: [] as EndpointClusterBadge[] };
    }
    const assetByIdLocal = new Map(filteredAssets.map((a) => [a.id, a]));
    const collapsedIds = new Set<string>();
    const clusterMap = new Map<string, { count: number; downCount: number }>();

    for (const a of filteredAssets) {
      if (!ENDPOINT_CLUSTER_ROLES.has(a.role)) continue;
      const connectedSwitches = links
        .filter((l) => l.source_asset_id === a.id || l.target_asset_id === a.id)
        .map((l) => (l.source_asset_id === a.id ? l.target_asset_id : l.source_asset_id))
        .filter((peerId) => {
          const peer = assetByIdLocal.get(peerId);
          return peer && peer.role === "switch";
        });
      if (connectedSwitches.length === 1) {
        const swId = connectedSwitches[0];
        if (!expandedClusterSwitchIds.has(swId)) {
          collapsedIds.add(a.id);
          const entry = clusterMap.get(swId) || { count: 0, downCount: 0 };
          entry.count += 1;
          if (a.state === "down") entry.downCount += 1;
          clusterMap.set(swId, entry);
        }
      }
    }

    const clusters: EndpointClusterBadge[] = Array.from(clusterMap.entries()).map(
      ([switchId, stats]) => ({
        switchId,
        count: stats.count,
        downCount: stats.downCount,
      })
    );

    return {
      canvasAssets: filteredAssets.filter((a) => !collapsedIds.has(a.id)),
      endpointClusters: clusters,
    };
  }, [collapseEndpoints, filteredAssets, links, expandedClusterSwitchIds]);

  const visibleAssetIds = useMemo(
    () => new Set(canvasAssets.map((a) => a.id)),
    [canvasAssets]
  );

  const filteredLinks = useMemo(() => {
    return links.filter((l) => {
      if (!visibleAssetIds.has(l.source_asset_id) || !visibleAssetIds.has(l.target_asset_id)) {
        return false;
      }
      if (
        perspective === "physical" &&
        l.link_type !== "L1" &&
        l.link_type !== "L2" &&
        l.link_type !== "Trunk" &&
        l.link_type !== "Uplink"
      ) {
        return false;
      }
      if (
        perspective === "l2" &&
        l.link_type !== "L2" &&
        l.link_type !== "Trunk" &&
        l.link_type !== "Uplink"
      ) {
        return false;
      }
      if (perspective === "l3" && l.link_type !== "L3") return false;
      if (!enabledProtos.has(l.protocol)) return false;
      return true;
    });
  }, [links, visibleAssetIds, perspective, enabledProtos]);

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

  const switchInsight = useMemo(() => {
    if (selectedAssetIds.size === 0) {
      return {
        uplinkLinkIds: new Set<string>(),
        downstreamAssetIds: new Set<string>(),
        impactedAssetIds: undefined as Set<string> | undefined,
        uplinkPeers: [] as Array<{ asset: Asset; link: TopologyLink }>,
        downstreamDevices: [] as Array<{ asset: Asset; port: string }>,
      };
    }

    const uplinkLinkIds = new Set<string>();
    const downstreamAssetIds = new Set<string>();
    const uplinkPeers: Array<{ asset: Asset; link: TopologyLink }> = [];
    const downstreamDevices: Array<{ asset: Asset; port: string }> = [];

    for (const rootId of selectedAssetIds) {
      for (const l of filteredLinks) {
        const isSrc = l.source_asset_id === rootId;
        const isTgt = l.target_asset_id === rootId;
        if (!isSrc && !isTgt) continue;
        const otherId = isSrc ? l.target_asset_id : l.source_asset_id;
        const other = assetById.get(otherId);
        if (!other) continue;

        const isUplink =
          l.link_type === "Trunk" ||
          l.link_type === "Uplink" ||
          SWITCH_CORE_ROLES.has(other.role);
        if (isUplink) {
          uplinkLinkIds.add(l.id);
          uplinkPeers.push({ asset: other, link: l });
        } else {
          downstreamAssetIds.add(other.id);
          downstreamDevices.push({
            asset: other,
            port: isSrc ? l.source_port_name : l.target_port_name,
          });
        }
      }
    }

    let impactedAssetIds: Set<string> | undefined;
    if (impactMode || selectedAssetIds.size >= 2) {
      impactedAssetIds = new Set<string>(selectedAssetIds);
      const adj = new Map<string, string[]>();
      for (const l of filteredLinks) {
        if (!adj.has(l.source_asset_id)) adj.set(l.source_asset_id, []);
        if (!adj.has(l.target_asset_id)) adj.set(l.target_asset_id, []);
        adj.get(l.source_asset_id)!.push(l.target_asset_id);
        adj.get(l.target_asset_id)!.push(l.source_asset_id);
      }
      for (const rootId of selectedAssetIds) {
        for (const n of adj.get(rootId) || []) {
          impactedAssetIds.add(n);
        }
      }
    }

    return {
      uplinkLinkIds,
      downstreamAssetIds,
      impactedAssetIds,
      uplinkPeers,
      downstreamDevices,
    };
  }, [selectedAssetIds, filteredLinks, assetById, impactMode]);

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

  const floatingAsset = useMemo(() => {
    if (!floatingAssetId) return null;
    return assetById.get(floatingAssetId) || null;
  }, [floatingAssetId, assetById]);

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

  const handleExportSvg = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const svgStr = serializer.serializeToString(svgRef.current);
    downloadTextFile("netvolt-topology.svg", svgStr, "image/svg+xml;charset=utf-8");
    onNotify?.("success", "Topology SVG exported");
  };

  const handleExportPng = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const svgStr = serializer.serializeToString(svgRef.current);
    const img = new Image();
    const svgBlob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = 1600;
      canvas.height = 992;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#07111F";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        canvas.toBlob((blob) => {
          if (blob) {
            const dlUrl = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = dlUrl;
            a.download = "netvolt-topology.png";
            a.click();
            setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
            onNotify?.("success", "Topology PNG exported");
          }
        }, "image/png");
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  const handleExportPdf = () => {
    const svgMarkup = svgRef.current ? new XMLSerializer().serializeToString(svgRef.current) : "";
    const iframe = document.createElement("iframe");
    iframe.style.position = "fixed";
    iframe.style.right = "0";
    iframe.style.bottom = "0";
    iframe.style.width = "0";
    iframe.style.height = "0";
    iframe.style.border = "0";
    document.body.appendChild(iframe);
    const doc = iframe.contentWindow?.document;
    if (doc) {
      doc.open();
      doc.write(`<!doctype html><html><head><title>NetVOLT Topology Export</title><style>body{font-family:system-ui,sans-serif;padding:24px;color:#0f172a}h1{font-size:18px;margin:0 0 6px}p{font-size:12px;color:#475569;margin:0 0 16px}.frame{background:#07111F;border-radius:12px;padding:12px}svg{width:100%;height:auto}</style></head><body><h1>NetVOLT Network Topology Snapshot</h1><p>Nodes: ${canvasAssets.length} · Links: ${filteredLinks.length} · Exported ${new Date().toLocaleString()}</p><div class="frame">${svgMarkup}</div></body></html>`);
      doc.close();
      iframe.contentWindow?.focus();
      iframe.contentWindow?.print();
      onNotify?.("info", "Print / Save as PDF dialog opened");
    }
    setTimeout(() => {
      iframe.remove();
    }, 1500);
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
        <div className="flex items-center gap-4 flex-wrap">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
              Interactive Topology Map
            </h1>
            <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
              Select a switch to inspect uplinks, downstream devices, and blast radius. Toggle between 2D force/hierarchical and 3D isometric layers.
            </p>
          </div>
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
                    handleExportSvg();
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  Vector SVG
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    handleExportPng();
                  }}
                  className="w-full text-left px-3 py-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.06] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                >
                  Raster PNG
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    handleExportPdf();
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

      {/* Consolidated Control Toolbar */}
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-3 space-y-2.5">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-1 flex-wrap">
            {(
              [
                { id: "map", label: "Topology Map" },
                { id: "table", label: `Links (${filteredLinks.length})` },
                { id: "l1", label: `L1 Physical (${filteredInterfaces.length})` },
                { id: "l2_vlans", label: `L2 VLANs (${filteredVlans.length})` },
                { id: "l3_routes", label: `L3 Routes (${filteredRoutes.length})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setViewMode(tab.id)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-lg cursor-pointer whitespace-nowrap transition-colors ${
                  viewMode === tab.id
                    ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] text-white shadow-sm"
                    : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1.5 flex-wrap">
            <div className="relative w-52">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                aria-label="Search and focus asset on map"
                value={focusQuery}
                onChange={(e) => setFocusQuery(e.target.value)}
                placeholder="Focus host or IP..."
                className="w-full pl-8 pr-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              />
              {focusMatches.length > 0 && (
                <div className="absolute left-0 right-0 top-9 z-20 rounded-xl border border-slate-200 dark:border-white/[0.12] bg-white dark:bg-[#0A1838] shadow-xl divide-y divide-slate-200 dark:divide-white/[0.06]">
                  {focusMatches.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => {
                        setFocusAssetId(m.id);
                        setSelectedAssetIds(new Set([m.id]));
                        setFocusQuery("");
                      }}
                      className="w-full text-left px-3 py-2 text-xs hover:bg-slate-50 dark:hover:bg-[#112654] flex items-center justify-between gap-2 cursor-pointer"
                    >
                      <span className="truncate font-medium text-slate-900 dark:text-[#F8FAFC]">
                        {m.hostname || m.ip}
                      </span>
                      <span className="font-mono text-[11px] text-cyan-600 dark:text-[#38BDF8]">
                        {m.ip}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <select
              aria-label="Topology layout mode"
              value={showZones ? "zones" : layoutMode}
              onChange={(e) => {
                const v = e.target.value;
                if (v === "zones") {
                  setLayoutMode("hierarchical");
                  setShowZones(true);
                } else {
                  setShowZones(false);
                  setLayoutMode(v as "force" | "hierarchical");
                }
              }}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="force">Force Graph</option>
              <option value="hierarchical">Hierarchical</option>
              <option value="zones">Category Zones</option>
            </select>

            <button
              type="button"
              onClick={() => {
                setCollapseEndpoints((v) => !v);
                setExpandedClusterSwitchIds(new Set());
              }}
              aria-pressed={collapseEndpoints}
              title="Collapse endpoint clusters behind switches"
              className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                collapseEndpoints
                  ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Cluster</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setImpactMode((v) => !v);
                if (impactMode) setSelectedAssetIds(new Set());
              }}
              aria-pressed={impactMode}
              title="Toggle Blast Radius impact highlighting"
              className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                impactMode
                  ? "border-rose-400/50 bg-rose-500/15 text-rose-600 dark:text-[#FB7185]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Crosshair className="w-3.5 h-3.5" />
              <span>Blast</span>
            </button>

            <button
              type="button"
              onClick={() => setShowFilters((v) => !v)}
              aria-expanded={showFilters}
              className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                showFilters || activeFilterCount > 0
                  ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}</span>
              <ChevronDown className={`w-3 h-3 transition-transform ${showFilters ? "rotate-180" : ""}`} />
            </button>
          </div>
        </div>

        {showFilters && (
          <div className="pt-2.5 border-t border-slate-200 dark:border-white/[0.06] space-y-2.5 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
              <select
                aria-label="Topology perspective"
                value={perspective}
                onChange={(e) => setPerspective(e.target.value as TopologyPerspective)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="logical">Perspective: Logical All</option>
                <option value="physical">Perspective: Physical L1</option>
                <option value="l2">Perspective: L2 &amp; STP</option>
                <option value="l3">Perspective: L3 Routing</option>
                <option value="dependency">Perspective: App Dependencies</option>
                <option value="unmanaged">Perspective: Unmanaged</option>
              </select>

              <select
                aria-label="Filter by role"
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="all">Role: All</option>
                {uniqueRoles.map((r) => (
                  <option key={r} value={r}>
                    Role: {r}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by VLAN"
                value={vlanFilter}
                onChange={(e) => setVlanFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="all">VLAN: All</option>
                {uniqueVlans.map((v) => (
                  <option key={v} value={String(v)}>
                    VLAN {v}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by health"
                value={healthFilter}
                onChange={(e) => setHealthFilter(e.target.value as "all" | "up" | "down")}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="all">Status: All</option>
                <option value="up">Online Only</option>
                <option value="down">Offline Only</option>
              </select>

              <select
                aria-label="Filter by lifecycle"
                value={lifecycleFilter}
                onChange={(e) => setLifecycleFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="all">Lifecycle: All</option>
                <option value="active">Active</option>
                <option value="stale">Stale</option>
                <option value="planned">Planned</option>
                <option value="decommissioned">Decommissioned</option>
              </select>

              <select
                aria-label="Filter by source"
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="all">Source: All</option>
                {uniqueSources.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-[11px] text-slate-500 dark:text-[#64748B] mr-1">Protocols:</span>
                {ALL_PROTOCOLS.map((proto) => {
                  const active = enabledProtos.has(proto);
                  return (
                    <button
                      key={proto}
                      type="button"
                      onClick={() => toggleProtocol(proto)}
                      aria-pressed={active}
                      className={`px-2 py-0.5 text-[11px] font-mono rounded-md border cursor-pointer whitespace-nowrap transition-colors ${
                        active
                          ? "border-cyan-500/40 dark:border-[#38BDF8]/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                          : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-400 dark:text-[#64748B]"
                      }`}
                    >
                      {proto}
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-1.5 flex-wrap">
                {savedPresets.map((p) => (
                  <span
                    key={p.id}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#112654] text-[11px]"
                  >
                    <button
                      type="button"
                      onClick={() => handleApplyPreset(p)}
                      className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                    >
                      {p.name}
                    </button>
                    <button
                      type="button"
                      aria-label={`Remove preset ${p.name}`}
                      onClick={() => setSavedPresets(deleteSavedFilterPreset(p.id, "topology"))}
                      className="text-slate-400 hover:text-rose-500 cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </span>
                ))}
                <input
                  type="text"
                  value={presetNameDraft}
                  onChange={(e) => setPresetNameDraft(e.target.value)}
                  placeholder="Save filter preset..."
                  className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-md w-32 text-slate-900 dark:text-[#F8FAFC]"
                />
                <button
                  type="button"
                  onClick={handleSavePreset}
                  disabled={!presetNameDraft.trim()}
                  className="px-2 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.18] hover:border-cyan-500/40 inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 whitespace-nowrap"
                >
                  <BookmarkPlus className="w-3 h-3 text-cyan-600 dark:text-[#38BDF8]" />
                  <span>Save</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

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
                <TopologyCanvas3D
                  assets={canvasAssets}
                  links={filteredLinks}
                  highlightAssetIds={highlightAssetIds}
                  selectedAssetIds={selectedAssetIds}
                  heightClass={fullscreen ? "h-[660px]" : "h-[540px]"}
                  onSelectAsset={(a) => handleSelectNode(a, false)}
                />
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
