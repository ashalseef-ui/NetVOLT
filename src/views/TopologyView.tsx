import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  BookmarkPlus,
  Crosshair,
  ExternalLink,
  Layers,
  Network,
  Plus,
  Search,
  Table,
  Trash2,
  X,
} from "lucide-react";
import {
  AppDependencyEdge,
  AppDependencyMapResponse,
  Asset,
  AssetInterface,
  CmdbLocation,
  TopologyLink,
  TopologyProtocol,
  WorkspaceTab,
} from "../types/netvolt";
import { apiFetch, downloadBlobFromApi, downloadTextFile } from "../api/client";
import { EndpointClusterBadge, TopologyCanvas } from "../components/topology/TopologyCanvas";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import {
  SavedFilterPreset,
  deleteSavedFilterPreset,
  formatHumanError,
  getSavedFilters,
  saveFilterPreset,
} from "../utils/cockpit";

interface TopologyViewProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces: AssetInterface[];
  locations?: CmdbLocation[];
  initialHealthFilter?: "all" | "up" | "down";
  onClearInitialFilter?: () => void;
  userRole?: "admin" | "viewer" | null;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

const ALL_PROTOCOLS: TopologyProtocol[] = ["LLDP", "CDP", "FDB", "Gateway", "Manual"];
const SWITCH_CORE_ROLES = new Set(["switch", "router", "firewall"]);
const ENDPOINT_CLUSTER_ROLES = new Set(["workstation", "mobile", "printer", "camera", "iot", "unknown"]);

type TopologyPerspective = "logical" | "physical" | "l2" | "l3" | "dependency" | "unmanaged";

export const TopologyView: React.FC<TopologyViewProps> = ({
  assets,
  links,
  interfaces,
  locations = [],
  initialHealthFilter = "all",
  onClearInitialFilter,
  userRole = "admin",
  onRefresh,
  onNavigate,
  onOpenAssetDrawer,
  onNotify,
}) => {
  const [perspective, setPerspective] = useState<TopologyPerspective>("logical");
  const [enabledProtos, setEnabledProtos] = useState<Set<TopologyProtocol>>(
    () => new Set(ALL_PROTOCOLS)
  );
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [vlanFilter, setVlanFilter] = useState<string>("all");
  const [siteFilter, setSiteFilter] = useState<string>("all");
  const [lifecycleFilter, setLifecycleFilter] = useState<string>("all");
  const [healthFilter, setHealthFilter] = useState<"all" | "up" | "down">(initialHealthFilter);
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [layoutMode, setLayoutMode] = useState<"force" | "hierarchical">("force");
  const [viewMode, setViewMode] = useState<"map" | "table">("map");

  const [focusQuery, setFocusQuery] = useState("");
  const [focusAssetId, setFocusAssetId] = useState<string | null>(null);
  const [collapseEndpoints, setCollapseEndpoints] = useState(false);
  const [expandedClusterSwitchIds, setExpandedClusterSwitchIds] = useState<Set<string>>(new Set());

  const [impactMode, setImpactMode] = useState(false);
  const [selectedAssetIds, setSelectedAssetIds] = useState<Set<string>>(new Set());
  const [selectedLink, setSelectedLink] = useState<TopologyLink | null>(null);
  const [topoError, setTopoError] = useState<string | null>(null);
  const [depEdges, setDepEdges] = useState<AppDependencyEdge[]>([]);

  const [savedPresets, setSavedPresets] = useState<SavedFilterPreset[]>(() =>
    getSavedFilters("topology")
  );
  const [presetNameDraft, setPresetNameDraft] = useState("");
  const [confirmDeleteLink, setConfirmDeleteLink] = useState<TopologyLink | null>(null);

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
    const vlans = new Set<number>();
    for (const iface of interfaces) {
      if (iface.vlan_id !== null && iface.vlan_id !== undefined) vlans.add(iface.vlan_id);
    }
    return Array.from(vlans).sort((a, b) => a - b);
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
      if (siteFilter === "unassigned" && a.location_id) return false;
      if (siteFilter !== "all" && siteFilter !== "unassigned" && a.location_id !== siteFilter) {
        return false;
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
    siteFilter,
    lifecycleFilter,
    healthFilter,
    sourceFilter,
  ]);

  // Collapse endpoint clusters when toggle enabled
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
        (perspective === "l2" || perspective === "physical") &&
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

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  // 4-Part Switch Highlighting: Uplinks, Downstream Devices, FDB summary, Blast Radius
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
      if (!SWITCH_CORE_ROLES.has(asset.role)) {
        onOpenAssetDrawer(asset.ip);
      }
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
        siteFilter,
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
    if (typeof preset.payload.siteFilter === "string") setSiteFilter(preset.payload.siteFilter);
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

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Interactive Topology Map
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Select a switch to inspect uplinks, downstream devices, and blast radius. Hover any link for port, VLAN, and confidence details.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={handleExportSvg}
            className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] rounded-lg cursor-pointer whitespace-nowrap shrink-0"
          >
            Export SVG
          </button>
          <button
            type="button"
            onClick={handleExportPng}
            className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] rounded-lg cursor-pointer whitespace-nowrap shrink-0"
          >
            Export PNG
          </button>
          <button
            type="button"
            onClick={() =>
              void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml").catch(
                (err: unknown) => setTopoError(formatHumanError(err, "Failed to download GraphML"))
              )
            }
            className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] rounded-lg cursor-pointer whitespace-nowrap shrink-0"
          >
            GraphML
          </button>
          <button
            type="button"
            onClick={() =>
              void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json").catch(
                (err: unknown) => setTopoError(formatHumanError(err, "Failed to download JSON export"))
              )
            }
            className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] rounded-lg cursor-pointer whitespace-nowrap shrink-0"
          >
            JSON
          </button>
        </div>
      </div>

      {topoError && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {topoError}
        </div>
      )}

      {/* Multi-Facet Filter, View Switcher & Search-Focus Toolbar */}
      <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-4 space-y-3">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-1 flex-wrap">
            {(
              [
                { id: "logical", label: "Logical All" },
                { id: "physical", label: "Physical L2" },
                { id: "l2", label: "L2 Switched" },
                { id: "l3", label: "L3 Routed" },
                { id: "dependency", label: "Traffic Dependencies" },
                { id: "unmanaged", label: "Unmanaged" },
              ] as const
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setPerspective(mode.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg cursor-pointer whitespace-nowrap transition-colors ${
                  perspective === mode.id
                    ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                    : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>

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
                  className={`px-2.5 py-1 text-[11px] font-mono rounded-lg border cursor-pointer whitespace-nowrap transition-colors ${
                    active
                      ? "border-cyan-500/40 dark:border-[#22D3EE]/40 bg-cyan-50 dark:bg-[#22D3EE]/12 text-cyan-700 dark:text-[#22D3EE]"
                      : "border-slate-200 dark:border-white/[0.08] text-slate-400 dark:text-[#64748B]"
                  }`}
                >
                  {proto}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 pt-2 border-t border-slate-200 dark:border-white/[0.06]">
          <div className="relative col-span-2 sm:col-span-2 lg:col-span-2">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
            <input
              type="text"
              aria-label="Search and focus asset on map"
              value={focusQuery}
              onChange={(e) => setFocusQuery(e.target.value)}
              placeholder="Search & focus host, IP, MAC..."
              className="w-full pl-8 pr-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            />
            {focusMatches.length > 0 && (
              <div className="absolute left-0 right-0 top-9 z-20 rounded-xl border border-slate-200 dark:border-white/[0.12] bg-white dark:bg-[#0D1B2A] shadow-xl divide-y divide-slate-200 dark:divide-white/[0.06]">
                {focusMatches.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setFocusAssetId(m.id);
                      setSelectedAssetIds(new Set([m.id]));
                      setFocusQuery("");
                    }}
                    className="w-full text-left px-3 py-2 text-xs hover:bg-slate-50 dark:hover:bg-[#12263A] flex items-center justify-between gap-2 cursor-pointer"
                  >
                    <span className="truncate font-medium text-slate-900 dark:text-[#F8FAFC]">
                      {m.hostname || m.ip}
                    </span>
                    <span className="font-mono text-[11px] text-cyan-600 dark:text-[#22D3EE]">
                      {m.ip}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <select
            aria-label="Filter by role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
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
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="all">VLAN: All</option>
            {uniqueVlans.map((v) => (
              <option key={v} value={String(v)}>
                VLAN {v}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by site"
            value={siteFilter}
            onChange={(e) => setSiteFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="all">Site: All</option>
            <option value="unassigned">Unassigned</option>
            {locations.map((loc) => (
              <option key={loc.id} value={loc.id}>
                {loc.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by health"
            value={healthFilter}
            onChange={(e) => setHealthFilter(e.target.value as "all" | "up" | "down")}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="all">Status: All</option>
            <option value="up">Online Only</option>
            <option value="down">Offline Only</option>
          </select>

          <select
            aria-label="Topology layout mode"
            value={layoutMode}
            onChange={(e) => setLayoutMode(e.target.value as "force" | "hierarchical")}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="force">Force Graph</option>
            <option value="hierarchical">Hierarchical</option>
          </select>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setCollapseEndpoints((v) => !v);
                setExpandedClusterSwitchIds(new Set());
              }}
              aria-pressed={collapseEndpoints}
              title="Collapse endpoint clusters behind switches"
              className={`px-2 py-1.5 text-xs font-medium rounded-lg border cursor-pointer whitespace-nowrap ${
                collapseEndpoints
                  ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#22D3EE]/12 text-cyan-700 dark:text-[#22D3EE]"
                  : "border-slate-200 dark:border-white/[0.08] text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setImpactMode((v) => !v);
                if (impactMode) setSelectedAssetIds(new Set());
              }}
              aria-pressed={impactMode}
              title="Toggle Blast Radius impact highlighting"
              className={`flex-1 px-2 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center justify-center gap-1 cursor-pointer whitespace-nowrap ${
                impactMode
                  ? "border-rose-400/50 bg-rose-500/15 text-rose-600 dark:text-[#FB7185]"
                  : "border-slate-200 dark:border-white/[0.08] text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Crosshair className="w-3.5 h-3.5" />
              <span>Blast</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode((v) => (v === "map" ? "table" : "map"))}
              title="Switch between graph canvas and link table"
              className="px-2 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.08] rounded-lg inline-flex items-center cursor-pointer"
            >
              <Table className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Secondary Row: Lifecycle / Source + Saved Filter Presets */}
        <div className="flex items-center justify-between gap-3 flex-wrap pt-2 border-t border-slate-200 dark:border-white/[0.06] text-xs">
          <div className="flex items-center gap-2 flex-wrap">
            <select
              aria-label="Filter by lifecycle"
              value={lifecycleFilter}
              onChange={(e) => setLifecycleFilter(e.target.value)}
              className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-md text-slate-700 dark:text-[#E2E8F0]"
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
              className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-md text-slate-700 dark:text-[#E2E8F0]"
            >
              <option value="all">Source: All</option>
              {uniqueSources.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            {savedPresets.map((p) => (
              <span
                key={p.id}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#12263A] text-[11px]"
              >
                <button
                  type="button"
                  onClick={() => handleApplyPreset(p)}
                  className="text-cyan-700 dark:text-[#22D3EE] hover:underline cursor-pointer"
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
          </div>

          <div className="flex items-center gap-1.5">
            <input
              type="text"
              value={presetNameDraft}
              onChange={(e) => setPresetNameDraft(e.target.value)}
              placeholder="Save filter view..."
              className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-md w-32 text-slate-900 dark:text-[#F8FAFC]"
            />
            <button
              type="button"
              onClick={handleSavePreset}
              disabled={!presetNameDraft.trim()}
              className="px-2 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-white/[0.1] hover:border-cyan-500/40 inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
            >
              <BookmarkPlus className="w-3 h-3 text-cyan-600 dark:text-[#22D3EE]" />
              <span>Save Filter</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-5">
        <div className="xl:col-span-3 space-y-4">
          {/* Mobile List-First Topology View (<768px) */}
          <div className="md:hidden space-y-3">
            <div className="text-xs text-slate-500 dark:text-[#94A3B8] tabular-nums">
              Showing {filteredAssets.length} nodes · {filteredLinks.length} links
            </div>
            {filteredAssets.map((asset) => (
              <button
                key={asset.id}
                type="button"
                onClick={() => onOpenAssetDrawer(asset.ip)}
                className="w-full text-left p-4 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] flex items-center justify-between gap-3 cursor-pointer"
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

          {/* Desktop / Tablet Graph Canvas or Link Table */}
          <div className="hidden md:block">
            {viewMode === "map" ? (
              <TopologyCanvas
                assets={canvasAssets}
                links={filteredLinks}
                interfaces={interfaces}
                layoutMode={layoutMode}
                selectedAssetIds={selectedAssetIds}
                selectedLinkId={selectedLink?.id || null}
                impactedAssetIds={switchInsight.impactedAssetIds}
                uplinkLinkIds={switchInsight.uplinkLinkIds}
                downstreamAssetIds={switchInsight.downstreamAssetIds}
                dependencyEdges={depEdges}
                showDependencies={perspective === "dependency"}
                focusAssetId={focusAssetId}
                endpointClusters={endpointClusters}
                onExpandCluster={(switchId) =>
                  setExpandedClusterSwitchIds((prev) => new Set([...prev, switchId]))
                }
                onSelectAsset={handleSelectNode}
                onSelectLink={(l) => {
                  setSelectedLink(l);
                  setSelectedAssetIds(new Set());
                }}
                onSavePositions={(pos) => void handleSavePositions(pos)}
                svgRef={svgRef}
              />
            ) : (
              <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-white/[0.08] text-slate-500 dark:text-[#94A3B8]">
                      <th className="px-4 py-3">Source Device &amp; Port</th>
                      <th className="px-4 py-3">Target Device &amp; Port</th>
                      <th className="px-4 py-3">Protocol</th>
                      <th className="px-4 py-3">Link Type</th>
                      <th className="px-4 py-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                    {filteredLinks.map((l) => {
                      const src = assetById.get(l.source_asset_id);
                      const tgt = assetById.get(l.target_asset_id);
                      return (
                        <tr key={l.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                          <td className="px-4 py-2.5 font-mono">
                            <button
                              type="button"
                              onClick={() => src && onOpenAssetDrawer(src.ip)}
                              className="text-cyan-700 dark:text-[#22D3EE] hover:underline cursor-pointer"
                            >
                              {src?.hostname || src?.ip}
                            </button>{" "}
                            <span className="text-slate-500">({l.source_port_name})</span>
                          </td>
                          <td className="px-4 py-2.5 font-mono">
                            <button
                              type="button"
                              onClick={() => tgt && onOpenAssetDrawer(tgt.ip)}
                              className="text-cyan-700 dark:text-[#22D3EE] hover:underline cursor-pointer"
                            >
                              {tgt?.hostname || tgt?.ip}
                            </button>{" "}
                            <span className="text-slate-500">({l.target_port_name})</span>
                          </td>
                          <td className="px-4 py-2.5">{l.protocol}</td>
                          <td className="px-4 py-2.5">{l.link_type}</td>
                          <td className="px-4 py-2.5">
                            <StatusLabel
                              tone={l.stale ? "warning" : "nominal"}
                              label={l.stale ? "Stale" : "Observed"}
                            />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Right Side Inspector: Switch 4-Part Highlight + Manual Link Builder */}
        <div className="space-y-4">
          <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                {switchInsight.impactedAssetIds && switchInsight.impactedAssetIds.size > 0
                  ? `Blast Radius (${switchInsight.impactedAssetIds.size} nodes)`
                  : primarySelectedAsset
                  ? "Selected Node Insight"
                  : selectedLink
                  ? "Selected Link"
                  : "Topology Inspector"}
              </h2>
              {selectedAssetIds.size > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setSelectedAssetIds(new Set());
                    setFocusAssetId(null);
                  }}
                  className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer"
                >
                  Clear
                </button>
              )}
            </div>

            {primarySelectedAsset ? (
              <div className="space-y-3 text-xs">
                <div>
                  <div className="font-semibold text-sm text-slate-900 dark:text-[#F8FAFC]">
                    {primarySelectedAsset.hostname || primarySelectedAsset.ip}
                  </div>
                  <div className="font-mono text-slate-500 dark:text-[#94A3B8] mt-0.5">
                    {primarySelectedAsset.ip} · {primarySelectedAsset.role}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => onOpenAssetDrawer(primarySelectedAsset.ip)}
                  className="w-full py-2 px-3 rounded-xl bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>Open Asset Drawer</span>
                </button>

                {/* 1. Uplinks */}
                {switchInsight.uplinkPeers.length > 0 && (
                  <div className="pt-2 border-t border-slate-200 dark:border-white/[0.08] space-y-1">
                    <div className="font-medium text-emerald-700 dark:text-[#34D399]">
                      1. Uplinks ({switchInsight.uplinkPeers.length})
                    </div>
                    {switchInsight.uplinkPeers.map(({ asset, link }) => (
                      <div key={link.id} className="font-mono text-[11px] flex justify-between gap-2">
                        <span className="truncate text-slate-800 dark:text-[#E2E8F0]">
                          {asset.hostname || asset.ip}
                        </span>
                        <span className="text-slate-500 shrink-0">
                          {link.source_port_name} ({link.protocol})
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {/* 2. Downstream devices */}
                {switchInsight.downstreamDevices.length > 0 && (
                  <div className="pt-2 border-t border-slate-200 dark:border-white/[0.08] space-y-1">
                    <div className="font-medium text-cyan-700 dark:text-[#22D3EE]">
                      2. Downstream Devices ({switchInsight.downstreamDevices.length})
                    </div>
                    <div className="max-h-28 overflow-y-auto space-y-1">
                      {switchInsight.downstreamDevices.map(({ asset, port }) => (
                        <button
                          key={`${asset.id}-${port}`}
                          type="button"
                          onClick={() => onOpenAssetDrawer(asset.ip)}
                          className="w-full text-left font-mono text-[11px] flex justify-between gap-2 hover:text-cyan-600 dark:hover:text-[#22D3EE] cursor-pointer"
                        >
                          <span className="truncate">{asset.hostname || asset.ip}</span>
                          <span className="text-slate-500 shrink-0">{port}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* 3. Interfaces & FDB Ports */}
                <div className="pt-2 border-t border-slate-200 dark:border-white/[0.08]">
                  <div className="font-medium text-slate-800 dark:text-[#E2E8F0] mb-1.5">
                    3. Switch Interfaces ({interfaces.filter((i) => i.asset_id === primarySelectedAsset.id).length})
                  </div>
                  <div className="max-h-32 overflow-y-auto space-y-1 font-mono text-[11px]">
                    {interfaces
                      .filter((i) => i.asset_id === primarySelectedAsset.id)
                      .slice(0, 14)
                      .map((iface) => (
                        <div key={iface.id} className="flex justify-between gap-2">
                          <span className="truncate text-slate-700 dark:text-[#E2E8F0]">
                            {iface.name}
                            {iface.vlan_id ? ` · V${iface.vlan_id}` : ""}
                          </span>
                          <span
                            className={
                              iface.oper_status === "up"
                                ? "text-emerald-600 dark:text-[#34D399]"
                                : "text-slate-400"
                            }
                          >
                            {iface.oper_status} {iface.speed_mbps ? `${iface.speed_mbps}M` : ""}
                          </span>
                        </div>
                      ))}
                  </div>
                </div>

                {/* 4. Failure Impact Toggle */}
                <button
                  type="button"
                  onClick={() => setImpactMode((v) => !v)}
                  className="w-full py-1.5 px-3 rounded-lg border border-rose-400/40 bg-rose-500/5 hover:bg-rose-500/10 text-rose-600 dark:text-[#FB7185] font-medium cursor-pointer"
                >
                  {impactMode ? "Hide Failure Blast Radius" : "Show Failure Blast Radius"}
                </button>
              </div>
            ) : selectedLink ? (
              <div className="space-y-2.5 text-xs">
                <div className="font-mono text-slate-900 dark:text-[#F8FAFC]">
                  {assetById.get(selectedLink.source_asset_id)?.hostname || selectedLink.source_asset_id}{" "}
                  <span className="text-cyan-600 dark:text-[#22D3EE]">[{selectedLink.source_port_name}]</span>
                </div>
                <div className="text-slate-500 dark:text-[#94A3B8] flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-cyan-500 dark:text-[#22D3EE]" />
                  <span>
                    {selectedLink.protocol} ({selectedLink.link_type}) · {selectedLink.confidence}% confidence
                  </span>
                </div>
                <div className="font-mono text-slate-900 dark:text-[#F8FAFC]">
                  {assetById.get(selectedLink.target_asset_id)?.hostname || selectedLink.target_asset_id}{" "}
                  <span className="text-cyan-600 dark:text-[#22D3EE]">[{selectedLink.target_port_name}]</span>
                </div>
                {!isViewer && (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteLink(selectedLink)}
                    className="mt-2 px-3 py-1.5 text-xs text-rose-600 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/40 rounded-lg inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Delete Link</span>
                  </button>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-[#94A3B8]">
                Click a switch to view uplinks, downstream nodes, and failure blast radius. Click any endpoint to open its full slide-over drawer.
              </p>
            )}
          </div>

          {!isViewer && (
            <form
              onSubmit={handleAddManualLink}
              className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-2.5"
            >
              <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Add Manual Topology Link
              </h3>
              <select
                aria-label="Source device"
                value={srcId}
                onChange={(e) => setSrcId(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              >
                <option value="">Source Asset...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip} ({a.ip})
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={srcPort}
                onChange={(e) => setSrcPort(e.target.value)}
                placeholder="Source Port"
                className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <select
                aria-label="Target device"
                value={tgtId}
                onChange={(e) => setTgtId(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              >
                <option value="">Target Asset...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip} ({a.ip})
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={tgtPort}
                onChange={(e) => setTgtPort(e.target.value)}
                placeholder="Target Port"
                className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <button
                type="submit"
                className="w-full py-2 text-xs font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl inline-flex items-center justify-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Link Devices</span>
              </button>
            </form>
          )}
        </div>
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
