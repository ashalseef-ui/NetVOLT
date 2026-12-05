import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Cpu, Crosshair, HardDrive, Layers, Maximize2, Minus, Network, Plus, Printer, Radar, RotateCcw, Router, Server, Shield, Wifi, X } from "lucide-react";
import { AppDependencyEdge, Asset, AssetInterface, StpBridgeInfo, TopologyLink } from "../../shared/types/netvolt";

export interface EndpointClusterBadge {
  switchId: string;
  count: number;
  downCount: number;
}

export interface TopologyZoomCommand {
  type: "in" | "out" | "fit" | "reset";
  seq: number;
}

interface TopologyCanvasProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces?: AssetInterface[];
  stpBridges?: StpBridgeInfo[];
  perspective?: "logical" | "physical" | "l2" | "l3" | "dependency" | "unmanaged";
  layoutMode: "force" | "hierarchical";
  selectedAssetIds: Set<string>;
  selectedLinkId: string | null;
  impactedAssetIds?: Set<string>;
  highlightAssetIds?: Set<string>;
  uplinkLinkIds?: Set<string>;
  downstreamAssetIds?: Set<string>;
  dependencyEdges?: AppDependencyEdge[];
  showDependencies?: boolean;
  showWorldBackdrop?: boolean;
  showCategoryZones?: boolean;
  hideBuiltInControls?: boolean;
  verticalRightToolbar?: boolean;
  onToggleZones?: () => void;
  showMinimap?: boolean;
  zoomCommand?: TopologyZoomCommand | null;
  floatingAsset?: Asset | null;
  onFloatingViewDetails?: (asset: Asset) => void;
  onFloatingExplore?: (asset: Asset) => void;
  onCloseFloating?: () => void;
  focusAssetId?: string | null;
  heightClass?: string;
  endpointClusters?: EndpointClusterBadge[];
  onExpandCluster?: (switchId: string) => void;
  onSelectAsset: (asset: Asset, additive: boolean) => void;
  onSelectLink: (link: TopologyLink) => void;
  onSavePositions: (positions: Array<{ id: string; x: number; y: number }>) => void;
  svgRef?: React.RefObject<SVGSVGElement | null>;
}

interface NodePos {
  x: number;
  y: number;
}

const DEFAULT_CANVAS_W = 1000;
const DEFAULT_CANVAS_H = 620;

const ROLE_TIER: Record<string, number> = {
  firewall: 0,
  router: 0,
  switch: 1,
  ap: 2,
  storage: 2,
  server: 2,
  bmc: 2,
  ups: 2,
  plc: 2,
  scada: 2,
  workstation: 3,
  mobile: 3,
  printer: 3,
  camera: 3,
  iot: 3,
  unknown: 3,
};

type ZoneCategoryKey = "servers" | "users" | "printers" | "iot";

interface CategoryZoneBox {
  key: ZoneCategoryKey;
  label: string;
  color: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

const ZONE_META: Record<ZoneCategoryKey, { label: string; color: string }> = {
  servers: { label: "Servers", color: "#3B82F6" },
  users: { label: "Users", color: "#22C55E" },
  printers: { label: "Printers", color: "#A855F7" },
  iot: { label: "IoT Devices", color: "#F59E0B" },
};

function classifyZoneCategory(role: Asset["role"]): ZoneCategoryKey | null {
  if (role === "firewall" || role === "router" || role === "switch") return null;
  if (role === "server" || role === "storage" || role === "bmc" || role === "ups") return "servers";
  if (role === "workstation" || role === "mobile") return "users";
  if (role === "printer") return "printers";
  return "iot";
}

function computeZoneLayout(
  assets: Asset[],
  canvasW: number,
  canvasH: number
): {
  positions: Record<string, NodePos>;
  zones: CategoryZoneBox[];
} {
  const positions: Record<string, NodePos> = {};
  const tier0: Asset[] = [];
  const tier1: Asset[] = [];
  const zoneBuckets: Record<ZoneCategoryKey, Asset[]> = {
    servers: [],
    users: [],
    printers: [],
    iot: [],
  };

  for (const a of assets) {
    if (a.role === "firewall" || a.role === "router") {
      tier0.push(a);
    } else if (a.role === "switch") {
      tier1.push(a);
    } else {
      const zk = classifyZoneCategory(a.role) || "iot";
      zoneBuckets[zk].push(a);
    }
  }

  const placeRow = (row: Asset[], y: number) => {
    const usableRowW = Math.max(240, canvasW - 140);
    const spacing = Math.min(220, Math.max(135, usableRowW / Math.max(1, row.length)));
    const startX = canvasW / 2 - ((row.length - 1) * spacing) / 2;
    row.forEach((a, idx) => {
      positions[a.id] = { x: Math.round(startX + idx * spacing), y };
    });
  };

  if (tier0.length > 0) placeRow(tier0, 74);
  if (tier1.length > 0) placeRow(tier1, tier0.length > 0 ? 178 : 84);

  const activeZoneKeys = (["servers", "users", "printers", "iot"] as ZoneCategoryKey[]).filter(
    (k) => zoneBuckets[k].length > 0
  );

  const zones: CategoryZoneBox[] = [];
  if (activeZoneKeys.length === 0) return { positions, zones };

  const hasUpperTiers = tier0.length > 0 || tier1.length > 0;
  const topY = tier0.length > 0 && tier1.length > 0 ? 276 : hasUpperTiers ? 190 : 72;
  const totalMarginX = 36;
  const gapX = 16;
  const usableW = Math.max(
    activeZoneKeys.length * 150,
    canvasW - totalMarginX * 2 - gapX * (activeZoneKeys.length - 1)
  );
  const totalWeight = activeZoneKeys.reduce(
    (acc, k) => acc + Math.max(1, Math.min(3, Math.ceil(zoneBuckets[k].length / 2))),
    0
  );

  let cursorX = totalMarginX;
  for (const key of activeZoneKeys) {
    const bucket = zoneBuckets[key];
    const weight = Math.max(1, Math.min(3, Math.ceil(bucket.length / 2)));
    const boxW = Math.max(150, Math.round((usableW * weight) / totalWeight));
    const cols = boxW >= 280 && bucket.length > 2 ? 2 : 1;
    const rows = Math.ceil(bucket.length / cols);
    const cellH = 66;
    const maxBoxH = Math.max(150, canvasH - topY - 48);
    const boxH = Math.max(130, Math.min(maxBoxH, 48 + rows * cellH));

    zones.push({
      key,
      label: ZONE_META[key].label,
      color: ZONE_META[key].color,
      x: cursorX,
      y: topY,
      w: boxW,
      h: boxH,
    });

    bucket.forEach((a, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const colW = boxW / cols;
      positions[a.id] = {
        x: Math.round(cursorX + colW * col + colW / 2),
        y: Math.round(topY + 56 + row * Math.min(66, (boxH - 64) / Math.max(1, rows))),
      };
    });

    cursorX += boxW + gapX;
  }

  return { positions, zones };
}

function computeInitialPositions(
  assets: Asset[],
  links: TopologyLink[],
  mode: "force" | "hierarchical",
  canvasW: number,
  canvasH: number
): Record<string, NodePos> {
  const result: Record<string, NodePos> = {};
  if (assets.length === 0) return result;

  if (mode === "hierarchical") {
    const tiers: Record<number, Asset[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const a of assets) {
      const t = ROLE_TIER[a.role] ?? 3;
      tiers[t].push(a);
    }
    const populatedTiers = [0, 1, 2, 3].filter((t) => tiers[t].length > 0);
    const tierCount = populatedTiers.length;
    const usableH = Math.max(140, canvasH - 130);
    const rowGap = tierCount <= 1 ? 0 : Math.min(140, usableH / (tierCount - 1));
    const startY = tierCount <= 1 ? Math.round(canvasH / 2) : Math.round((canvasH - rowGap * (tierCount - 1)) / 2);

    populatedTiers.forEach((tierId, rowIndex) => {
      const row = tiers[tierId];
      const spacing = Math.min(210, Math.max(145, (canvasW - 100) / Math.max(1, row.length)));
      const startX = canvasW / 2 - ((row.length - 1) * spacing) / 2;
      const y = Math.round(startY + rowIndex * rowGap);
      row.forEach((a, idx) => {
        result[a.id] = {
          x: Math.round(startX + idx * spacing),
          y,
        };
      });
    });
    return result;
  }

  const n = assets.length;
  const cx = canvasW / 2;
  const cy = canvasH / 2;
  const r = Math.min(Math.min(canvasW, canvasH) * 0.36, 72 + n * 14);
  assets.forEach((a, idx) => {
    if (a.pos_x !== null && a.pos_x !== undefined && a.pos_y !== null && a.pos_y !== undefined) {
      result[a.id] = { x: a.pos_x, y: a.pos_y };
    } else {
      const angle = (idx / Math.max(1, n)) * Math.PI * 2;
      result[a.id] = {
        x: Math.round(cx + r * Math.cos(angle)),
        y: Math.round(cy + r * Math.sin(angle)),
      };
    }
  });

  const allSaved = assets.every(
    (a) => a.pos_x !== null && a.pos_x !== undefined && a.pos_y !== null && a.pos_y !== undefined
  );
  if (allSaved) return result;

  const padX = Math.min(90, Math.round(canvasW * 0.1));
  const padY = Math.min(70, Math.round(canvasH * 0.12));

  for (let iter = 0; iter < 40; iter++) {
    const disp: Record<string, NodePos> = {};
    for (const a of assets) disp[a.id] = { x: 0, y: 0 };

    for (let i = 0; i < assets.length; i++) {
      for (let j = i + 1; j < assets.length; j++) {
        const a = assets[i];
        const b = assets[j];
        const dx = result[a.id].x - result[b.id].x;
        const dy = result[a.id].y - result[b.id].y;
        const distSq = Math.max(25, dx * dx + dy * dy);
        const dist = Math.sqrt(distSq);
        const force = 5200 / distSq;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        disp[a.id].x += fx;
        disp[a.id].y += fy;
        disp[b.id].x -= fx;
        disp[b.id].y -= fy;
      }
    }

    for (const l of links) {
      const p1 = result[l.source_asset_id];
      const p2 = result[l.target_asset_id];
      if (!p1 || !p2) continue;
      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const dist = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      const ideal = 155;
      const f = (dist - ideal) * 0.08;
      disp[l.source_asset_id].x += (dx / dist) * f;
      disp[l.source_asset_id].y += (dy / dist) * f;
      disp[l.target_asset_id].x -= (dx / dist) * f;
      disp[l.target_asset_id].y -= (dy / dist) * f;
    }

    for (const a of assets) {
      result[a.id].x = Math.max(padX, Math.min(canvasW - padX, result[a.id].x + disp[a.id].x));
      result[a.id].y = Math.max(padY, Math.min(canvasH - padY, result[a.id].y + disp[a.id].y));
    }
  }

  return result;
}

function computeFitTransform(
  assets: Asset[],
  posMap: Record<string, NodePos>,
  canvasW: number,
  canvasH: number,
  zones?: CategoryZoneBox[]
): { zoom: number; pan: { x: number; y: number } } {
  const pts = assets.map((a) => posMap[a.id]).filter((p): p is NodePos => Boolean(p));
  if (pts.length === 0) return { zoom: 1, pan: { x: 0, y: 0 } };

  let minX = Math.min(...pts.map((p) => p.x)) - 75;
  let maxX = Math.max(...pts.map((p) => p.x)) + 75;
  let minY = Math.min(...pts.map((p) => p.y)) - 46;
  let maxY = Math.max(...pts.map((p) => p.y)) + 48;

  if (zones && zones.length > 0) {
    minX = Math.min(minX, ...zones.map((z) => z.x - 16));
    maxX = Math.max(maxX, ...zones.map((z) => z.x + z.w + 16));
    minY = Math.min(minY, ...zones.map((z) => z.y - 16));
    maxY = Math.max(maxY, ...zones.map((z) => z.y + z.h + 16));
  }

  const spanW = Math.max(140, maxX - minX);
  const spanH = Math.max(100, maxY - minY);
  const nextZoom = Math.max(
    0.45,
    Math.min(1.35, Number(Math.min((canvasW - 48) / spanW, (canvasH - 56) / spanH).toFixed(2)))
  );
  const centerX = (minX + maxX) / 2;
  const centerY = (minY + maxY) / 2;
  return {
    zoom: nextZoom,
    pan: {
      x: Math.round(canvasW / 2 - centerX * nextZoom),
      y: Math.round(canvasH / 2 - centerY * nextZoom),
    },
  };
}

export const TopologyCanvas: React.FC<TopologyCanvasProps> = ({
  assets,
  links,
  interfaces = [],
  stpBridges = [],
  perspective = "logical",
  layoutMode,
  selectedAssetIds,
  selectedLinkId,
  impactedAssetIds,
  highlightAssetIds,
  uplinkLinkIds,
  downstreamAssetIds,
  dependencyEdges = [],
  showDependencies = false,
  showWorldBackdrop = false,
  showCategoryZones = false,
  hideBuiltInControls = false,
  verticalRightToolbar = false,
  onToggleZones,
  showMinimap = true,
  zoomCommand = null,
  floatingAsset = null,
  onFloatingViewDetails,
  onFloatingExplore,
  onCloseFloating,
  focusAssetId = null,
  heightClass = "h-[560px]",
  endpointClusters = [],
  onExpandCluster,
  onSelectAsset,
  onSelectLink,
  onSavePositions,
  svgRef,
}) => {
  const internalRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const activeSvgRef = svgRef || internalRef;

  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>({
    w: DEFAULT_CANVAS_W,
    h: DEFAULT_CANVAS_H,
  });
  const canvasW = Math.max(320, canvasSize.w);
  const canvasH = Math.max(240, canvasSize.h);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () => {
      const rect = el.getBoundingClientRect();
      const w = Math.round(rect.width);
      const h = Math.round(rect.height);
      if (w >= 200 && h >= 160) {
        setCanvasSize((prev) => (prev.w === w && prev.h === h ? prev : { w, h }));
      }
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const zoneCompute = useMemo(
    () => (showCategoryZones && layoutMode === "hierarchical" ? computeZoneLayout(assets, canvasW, canvasH) : null),
    [assets, layoutMode, showCategoryZones, canvasW, canvasH]
  );

  const [positions, setPositions] = useState<Record<string, NodePos>>(() =>
    showCategoryZones && layoutMode === "hierarchical"
      ? computeZoneLayout(assets, canvasW, canvasH).positions
      : computeInitialPositions(assets, links, layoutMode, canvasW, canvasH)
  );
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragNodeId, setDragNodeId] = useState<string | null>(null);
  const [panning, setPanning] = useState(false);
  const [hoveredAssetId, setHoveredAssetId] = useState<string | null>(null);
  const [hoveredLinkId, setHoveredLinkId] = useState<string | null>(null);
  const dragOrigin = useRef({ x: 0, y: 0 });
  const nodeDragStart = useRef<{ x: number; y: number; additive: boolean } | null>(null);
  const didMoveRef = useRef(false);

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const linkById = useMemo(() => new Map(links.map((l) => [l.id, l])), [links]);
  const ifaceById = useMemo(() => new Map(interfaces.map((i) => [i.id, i])), [interfaces]);
  const stpRootIds = useMemo(
    () => new Set(stpBridges.filter((b) => b.is_root).map((b) => b.asset_id)),
    [stpBridges]
  );
  const l1FaultAssetIds = useMemo(() => {
    const s = new Set<string>();
    for (const i of interfaces) {
      if ((i.in_errors || 0) + (i.out_errors || 0) + (i.in_discards || 0) + (i.out_discards || 0) > 0) {
        s.add(i.asset_id);
      }
    }
    return s;
  }, [interfaces]);

  useEffect(() => {
    const nextPositions =
      showCategoryZones && layoutMode === "hierarchical" && zoneCompute
        ? zoneCompute.positions
        : computeInitialPositions(assets, links, layoutMode, canvasW, canvasH);
    setPositions(nextPositions);
    const fit = computeFitTransform(assets, nextPositions, canvasW, canvasH, zoneCompute?.zones);
    setZoom(fit.zoom);
    setPan(fit.pan);
  }, [assets.length, links.length, layoutMode, showCategoryZones, zoneCompute, canvasW, canvasH]);

  useEffect(() => {
    if (!focusAssetId) return;
    const pos = positions[focusAssetId];
    if (!pos) return;
    const targetZoom = Math.max(zoom, 1.15);
    setZoom(targetZoom);
    setPan({
      x: Math.round(canvasW / 2 - pos.x * targetZoom),
      y: Math.round(canvasH / 2 - pos.y * targetZoom),
    });
  }, [focusAssetId]);

  const fitToView = useCallback(() => {
    const fit = computeFitTransform(assets, positions, canvasW, canvasH, zoneCompute?.zones);
    setZoom(fit.zoom);
    setPan(fit.pan);
  }, [assets, positions, canvasW, canvasH, zoneCompute]);

  const resetView = useCallback(() => {
    const nextPositions =
      showCategoryZones && layoutMode === "hierarchical"
        ? computeZoneLayout(assets, canvasW, canvasH).positions
        : computeInitialPositions(assets, links, layoutMode, canvasW, canvasH);
    setPositions(nextPositions);
    const fit = computeFitTransform(
      assets,
      nextPositions,
      canvasW,
      canvasH,
      showCategoryZones && layoutMode === "hierarchical" ? zoneCompute?.zones : undefined
    );
    setZoom(fit.zoom);
    setPan(fit.pan);
  }, [assets, links, layoutMode, showCategoryZones, canvasW, canvasH, zoneCompute]);

  useEffect(() => {
    if (!zoomCommand) return;
    if (zoomCommand.type === "in") setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)));
    else if (zoomCommand.type === "out") setZoom((z) => Math.max(0.4, +(z - 0.15).toFixed(2)));
    else if (zoomCommand.type === "fit") fitToView();
    else if (zoomCommand.type === "reset") resetView();
  }, [zoomCommand, fitToView, resetView]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)));
    } else if (e.key === "-") {
      e.preventDefault();
      setZoom((z) => Math.max(0.45, +(z - 0.15).toFixed(2)));
    } else if (e.key === "0") {
      e.preventDefault();
      fitToView();
    }
  };

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 0.1 : -0.1;
    setZoom((z) => Math.max(0.4, Math.min(2.4, +(z + factor).toFixed(2))));
  };

  const handleSvgMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    if (e.target === activeSvgRef.current) {
      setPanning(true);
      dragOrigin.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
    }
  };

  const handleSvgMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (dragNodeId && activeSvgRef.current) {
      const rect = activeSvgRef.current.getBoundingClientRect();
      const scaleX = canvasW / Math.max(1, rect.width);
      const scaleY = canvasH / Math.max(1, rect.height);
      const svgX = (e.clientX - rect.left) * scaleX;
      const svgY = (e.clientY - rect.top) * scaleY;
      const x = (svgX - pan.x) / zoom;
      const y = (svgY - pan.y) / zoom;

      if (
        nodeDragStart.current &&
        (Math.abs(e.clientX - nodeDragStart.current.x) > 4 ||
          Math.abs(e.clientY - nodeDragStart.current.y) > 4)
      ) {
        didMoveRef.current = true;
      }

      setPositions((prev) => ({
        ...prev,
        [dragNodeId]: { x: Math.round(x), y: Math.round(y) },
      }));
    } else if (panning) {
      setPan({ x: e.clientX - dragOrigin.current.x, y: e.clientY - dragOrigin.current.y });
    }
  };

  const handleSvgMouseUp = () => {
    if (dragNodeId) {
      const asset = assetById.get(dragNodeId);
      if (didMoveRef.current) {
        const p = positions[dragNodeId];
        if (p) onSavePositions([{ id: dragNodeId, x: p.x, y: p.y }]);
      } else if (asset) {
        onSelectAsset(asset, Boolean(nodeDragStart.current?.additive));
      }
      setDragNodeId(null);
      nodeDragStart.current = null;
      didMoveRef.current = false;
    }
    setPanning(false);
  };

  const hoveredAsset = hoveredAssetId ? assetById.get(hoveredAssetId) || null : null;
  const hoveredLink = hoveredLinkId ? linkById.get(hoveredLinkId) || null : null;
  const hoveredLinkSrcIf = hoveredLink?.source_interface_id
    ? ifaceById.get(hoveredLink.source_interface_id)
    : undefined;
  const hoveredLinkTgtIf = hoveredLink?.target_interface_id
    ? ifaceById.get(hoveredLink.target_interface_id)
    : undefined;
  const hoveredLinkVlan = hoveredLinkSrcIf?.vlan_id ?? hoveredLinkTgtIf?.vlan_id ?? null;

  const viewBoxMinX = -pan.x / zoom;
  const viewBoxMinY = -pan.y / zoom;
  const viewBoxW = canvasW / zoom;
  const viewBoxH = canvasH / zoom;
  const effectiveMinimap = showMinimap && canvasW >= 680 && canvasH >= 380;

  const floatingMeta = useMemo(() => {
    if (!floatingAsset) return null;
    const assetIfaces = interfaces.filter((i) => i.asset_id === floatingAsset.id);
    const vlanSet = new Set<number>();
    for (const inf of assetIfaces) {
      if (inf.vlan_id !== null && inf.vlan_id !== undefined) vlanSet.add(inf.vlan_id);
    }
    const vlansList = Array.from(vlanSet).sort((a, b) => a - b);
    const portCount = Math.max(assetIfaces.length, floatingAsset.open_ports.length);
    return { vlansList, portCount };
  }, [floatingAsset, interfaces]);

  const renderFloatingRoleIcon = (role: Asset["role"]) => {
    if (role === "router") return <Router className="w-5 h-5 text-[#38BDF8]" />;
    if (role === "firewall") return <Shield className="w-5 h-5 text-[#FB7185]" />;
    if (role === "switch") return <Network className="w-5 h-5 text-[#38BDF8]" />;
    if (role === "ap") return <Wifi className="w-5 h-5 text-[#34D399]" />;
    if (role === "printer") return <Printer className="w-5 h-5 text-[#A78BFA]" />;
    if (role === "storage") return <HardDrive className="w-5 h-5 text-[#38BDF8]" />;
    if (role === "server" || role === "bmc") return <Server className="w-5 h-5 text-[#38BDF8]" />;
    if (role === "iot" || role === "plc" || role === "scada") return <Cpu className="w-5 h-5 text-[#FBBF24]" />;
    return <Radar className="w-5 h-5 text-[#34D399]" />;
  };

  return (
    <div
      ref={containerRef}
      tabIndex={0}
      onKeyDown={handleKeyDown}
      aria-label="Interactive L2/L3 network topology map. Scroll to zoom, drag to pan, +, -, or 0 to fit."
      className="relative rounded-2xl bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] overflow-hidden focus:outline-none focus:ring-2 focus:ring-[#38BDF8]"
    >
      {/* Top-right Controls or Screen 1 Vertical Right Zoom Strip */}
      {!hideBuiltInControls && !verticalRightToolbar && (
        <div className="absolute top-3 right-3 z-10 flex items-center gap-1 bg-[#0B1A36]/95 border border-[#38BDF8]/20 rounded-xl p-1 shadow-lg">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)))}
            title="Zoom in (+)"
            aria-label="Zoom in"
            className="p-1.5 text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg cursor-pointer text-xs font-bold leading-none w-7 h-7 flex items-center justify-center"
          >
            +
          </button>
          <span className="text-xs font-mono tabular-nums px-1.5 text-[#93A8C8]">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.4, +(z - 0.15).toFixed(2)))}
            title="Zoom out (-)"
            aria-label="Zoom out"
            className="p-1.5 text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg cursor-pointer"
          >
            <Minus className="w-3.5 h-3.5" />
          </button>
          <div className="w-px h-4 bg-white/[0.1] mx-0.5" />
          <button
            type="button"
            onClick={fitToView}
            title="Fit all nodes to view (0)"
            className="px-2 py-1 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
          >
            <Maximize2 className="w-3 h-3 text-[#38BDF8]" />
            <span>Fit</span>
          </button>
          <button
            type="button"
            onClick={resetView}
            title="Reset layout and zoom"
            className="px-2 py-1 text-xs font-medium text-[#93A8C8] hover:text-[#F8FAFC] hover:bg-white/[0.08] rounded-lg inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3 h-3" />
            <span>Reset</span>
          </button>
        </div>
      )}

      {!hideBuiltInControls && verticalRightToolbar && (
        <div className="absolute top-3 right-3 z-10 flex flex-col gap-1 bg-[#0B1A36]/95 border border-[#38BDF8]/25 rounded-xl p-1 shadow-lg">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)))}
            title="Zoom in (+)"
            aria-label="Zoom in"
            className="w-7 h-7 text-[#E2E8F0] hover:bg-[#11264D] hover:text-[#38BDF8] rounded-lg cursor-pointer flex items-center justify-center"
          >
            <Plus className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.4, +(z - 0.15).toFixed(2)))}
            title="Zoom out (-)"
            aria-label="Zoom out"
            className="w-7 h-7 text-[#E2E8F0] hover:bg-[#11264D] hover:text-[#38BDF8] rounded-lg cursor-pointer flex items-center justify-center"
          >
            <Minus className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={fitToView}
            title="Center & fit topology (0)"
            aria-label="Center topology"
            className="w-7 h-7 text-[#E2E8F0] hover:bg-[#11264D] hover:text-[#38BDF8] rounded-lg cursor-pointer flex items-center justify-center"
          >
            <Crosshair className="w-3.5 h-3.5" />
          </button>
          {onToggleZones && (
            <button
              type="button"
              onClick={onToggleZones}
              title="Toggle device zones"
              aria-label="Toggle device zones"
              className={`w-7 h-7 rounded-lg cursor-pointer flex items-center justify-center ${
                showCategoryZones
                  ? "bg-[#2563EB]/30 text-[#38BDF8]"
                  : "text-[#E2E8F0] hover:bg-[#11264D] hover:text-[#38BDF8]"
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Floating On-Canvas Device Detail Card (Screen 2 Popover) */}
      {floatingAsset && (
        <div
          className={`absolute ${
            verticalRightToolbar ? "top-3 left-3" : "top-14 right-3"
          } z-20 w-60 max-h-[calc(100%-3.5rem)] overflow-y-auto rounded-2xl bg-[#0B1A36]/95 backdrop-blur-md border border-[#38BDF8]/35 shadow-2xl p-3 space-y-2.5 text-xs`}
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-9 h-9 rounded-xl bg-[#11264D] border border-[#38BDF8]/30 flex items-center justify-center shrink-0">
                {renderFloatingRoleIcon(floatingAsset.role)}
              </div>
              <div className="min-w-0">
                <div className="font-semibold text-[#F8FAFC] truncate">
                  {floatingAsset.hostname || floatingAsset.ip}
                </div>
                <div className="inline-flex items-center gap-1.5 text-[11px] mt-0.5">
                  <span
                    className={`w-2 h-2 rounded-full ${
                      floatingAsset.state === "up" ? "bg-[#34D399]" : "bg-[#FB7185]"
                    }`}
                  />
                  <span className={floatingAsset.state === "up" ? "text-[#34D399]" : "text-[#FB7185]"}>
                    {floatingAsset.state === "up" ? "Online" : "Offline"}
                  </span>
                </div>
              </div>
            </div>
            {onCloseFloating && (
              <button
                type="button"
                aria-label="Close device card"
                onClick={onCloseFloating}
                className="p-1 text-[#94A3B8] hover:text-[#F8FAFC] rounded-md cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="space-y-1.5 text-[11px] border-t border-white/[0.08] pt-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#94A3B8]">IP Address:</span>
              <span className="font-mono text-[#F8FAFC] tabular-nums">{floatingAsset.ip}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#94A3B8]">Vendor:</span>
              <span className="text-[#E2E8F0] truncate max-w-[130px]">
                {floatingAsset.vendor &&
                floatingAsset.vendor !== "Unknown" &&
                floatingAsset.vendor !== "Unknown Vendor"
                  ? floatingAsset.vendor
                  : "N/A"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#94A3B8]">Model:</span>
              <span className="text-[#E2E8F0] truncate max-w-[130px]">
                {floatingAsset.model || floatingAsset.os_family || floatingAsset.os_version || "N/A"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#94A3B8]">Ports:</span>
              <span className="font-mono text-[#F8FAFC] tabular-nums">
                {floatingMeta?.portCount ?? 0}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#94A3B8]">VLANs:</span>
              <span className="font-mono text-[#38BDF8] tabular-nums truncate max-w-[130px]">
                {floatingMeta && floatingMeta.vlansList.length > 0
                  ? floatingMeta.vlansList.join(",")
                  : "N/A"}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 pt-1">
            {onFloatingViewDetails && (
              <button
                type="button"
                onClick={() => onFloatingViewDetails(floatingAsset)}
                className="px-2.5 py-1.5 text-[11px] font-semibold rounded-lg bg-[#2563EB] hover:bg-blue-500 text-white cursor-pointer transition-colors"
              >
                View Details
              </button>
            )}
            {onFloatingExplore && (
              <button
                type="button"
                onClick={() => onFloatingExplore(floatingAsset)}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-white/[0.14] bg-white/[0.04] hover:bg-white/[0.1] text-[#E2E8F0] cursor-pointer transition-colors"
              >
                Explore
              </button>
            )}
          </div>
        </div>
      )}

      {/* Node or Link Hover Tooltip */}
      {(hoveredAsset || hoveredLink) && (!floatingAsset || (hoveredAsset && hoveredAsset.id !== floatingAsset.id)) && (
        <div className="absolute top-3 left-3 z-10 pointer-events-none px-3 py-2.5 rounded-xl bg-[#0A1838]/95 border border-white/[0.12] text-xs shadow-lg max-w-sm space-y-0.5">
          {hoveredAsset ? (
            <>
              <div className="font-semibold text-[#F8FAFC] truncate">
                {hoveredAsset.hostname || hoveredAsset.ip}
              </div>
              <div className="font-mono text-[11px] text-[#38BDF8]">
                {hoveredAsset.ip} · {hoveredAsset.role.toUpperCase()}
              </div>
              <div className="text-[11px] text-[#94A3B8]">
                {hoveredAsset.state === "up" ? "Reachable" : "Offline"} · Last seen{" "}
                {new Date(hoveredAsset.last_seen).toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </div>
            </>
          ) : hoveredLink ? (
            <>
              <div className="font-mono font-semibold text-[#F8FAFC] truncate">
                {assetById.get(hoveredLink.source_asset_id)?.hostname || hoveredLink.source_asset_id}{" "}
                <span className="text-[#38BDF8]">[{hoveredLink.source_port_name}]</span> ↔{" "}
                {assetById.get(hoveredLink.target_asset_id)?.hostname || hoveredLink.target_asset_id}{" "}
                <span className="text-[#38BDF8]">[{hoveredLink.target_port_name}]</span>
              </div>
              <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                {hoveredLink.protocol} · {hoveredLink.link_type}
                {hoveredLinkVlan ? ` · VLAN ${hoveredLinkVlan}` : ""}
                {hoveredLinkSrcIf?.speed_mbps ? ` · ${hoveredLinkSrcIf.speed_mbps}M` : ""}
                {hoveredLinkSrcIf?.duplex ? ` ${hoveredLinkSrcIf.duplex}` : ""}
                {" · "}
                {hoveredLink.confidence}% confidence
              </div>
              {hoveredLink.notes && (
                <div className="text-[11px] font-mono text-[#FBBF24] truncate">
                  {hoveredLink.notes}
                </div>
              )}
              <div className="text-[11px] text-[#64748B]">
                Last seen {new Date(hoveredLink.last_seen).toLocaleString()}
                {hoveredLink.stale ? " · Stale" : ""}
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* Legend Bar Bottom-Left */}
      <div className="absolute bottom-3 left-3 z-10 pointer-events-none max-w-[calc(100%-1.5rem)] overflow-x-auto flex items-center gap-3 px-3 py-1.5 rounded-xl bg-[#0B1A36]/90 border border-[#38BDF8]/18 text-[11px] text-[#93A8C8] whitespace-nowrap">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#22C55E] inline-block" /> Observed / Uplink
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 border-t border-dashed border-[#64748B] inline-block" /> Stale / L3
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#F59E0B] inline-block" /> Mismatch
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#EF4444] inline-block" /> Blast Radius / Fault
        </span>
        {showDependencies && (
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-[#A855F7] inline-block" /> App Dependency
          </span>
        )}
      </div>

      {/* Mini-map Bottom-Right */}
      {effectiveMinimap && (
        <div className="absolute bottom-3 right-3 z-10 w-36 h-24 rounded-xl bg-[#0B1A36]/95 border border-[#38BDF8]/20 p-1 pointer-events-none hidden sm:block">
          <svg viewBox={`0 0 ${canvasW} ${canvasH}`} className="w-full h-full">
            {links.map((l) => {
              const p1 = positions[l.source_asset_id];
              const p2 = positions[l.target_asset_id];
              if (!p1 || !p2) return null;
              return (
                <line
                  key={l.id}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke="rgba(148,163,184,0.35)"
                  strokeWidth={8}
                />
              );
            })}
            {assets.map((a) => {
              const p = positions[a.id];
              if (!p) return null;
              const isSel = selectedAssetIds.has(a.id) || impactedAssetIds?.has(a.id);
              return (
                <circle
                  key={a.id}
                  cx={p.x}
                  cy={p.y}
                  r={isSel ? 22 : 14}
                  fill={a.state === "down" ? "#EF4444" : isSel ? "#38BDF8" : "#22C55E"}
                />
              );
            })}
            <rect
              x={Math.max(0, viewBoxMinX)}
              y={Math.max(0, viewBoxMinY)}
              width={Math.min(canvasW, viewBoxW)}
              height={Math.min(canvasH, viewBoxH)}
              fill="none"
              stroke="#38BDF8"
              strokeWidth={14}
              opacity={0.7}
            />
          </svg>
        </div>
      )}

      <svg
        ref={activeSvgRef}
        viewBox={`0 0 ${canvasW} ${canvasH}`}
        className={`w-full ${heightClass} select-none cursor-grab active:cursor-grabbing`}
        onWheel={handleWheel}
        onMouseDown={handleSvgMouseDown}
        onMouseMove={handleSvgMouseMove}
        onMouseUp={handleSvgMouseUp}
        onMouseLeave={handleSvgMouseUp}
      >
        <defs>
          <pattern id="netvolt-grid" width="32" height="32" patternUnits="userSpaceOnUse">
            <path
              d="M 32 0 L 0 0 0 32"
              fill="none"
              stroke="rgba(56,189,248,0.07)"
              strokeWidth="1"
            />
          </pattern>
          <filter id="nv-node-glow" x="-25%" y="-25%" width="150%" height="150%">
            <feDropShadow dx="0" dy="0" stdDeviation="3.5" floodColor="#38BDF8" floodOpacity="0.45" />
          </filter>
        </defs>
        <rect width={canvasW} height={canvasH} fill="url(#netvolt-grid)" pointerEvents="none" />

        {/* Subtle Geo-Cyber Mesh Backdrop (Screen 2 Map Aesthetics) */}
        {showWorldBackdrop && (
          <g opacity="0.16" pointerEvents="none">
            <path
              d="M 110 155 Q 190 105 280 140 T 360 220 Q 300 280 230 330 Q 170 280 130 215 Z M 430 120 Q 560 90 710 130 Q 820 155 890 210 Q 840 310 730 320 Q 640 270 550 285 Q 460 245 430 175 Z M 740 380 Q 845 360 905 425 Q 875 495 785 480 Z M 220 365 Q 290 360 325 445 Q 275 525 225 495 Z"
              fill="#1E3A5F"
              stroke="#38BDF8"
              strokeWidth="1"
            />
            <g stroke="#38BDF8" strokeWidth="0.6" strokeDasharray="4 6" opacity="0.55">
              <line x1="210" y1="185" x2="540" y2="165" />
              <line x1="540" y1="165" x2="790" y2="210" />
              <line x1="270" y1="420" x2="540" y2="165" />
              <line x1="540" y1="165" x2="825" y2="430" />
            </g>
          </g>
        )}

        <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
          {/* Category Zone Containers */}
          {zoneCompute?.zones.map((zone) => (
            <g key={`zone-${zone.key}`} pointerEvents="none">
              <rect
                x={zone.x}
                y={zone.y}
                width={zone.w}
                height={zone.h}
                rx={14}
                fill="rgba(13,27,42,0.52)"
                stroke={zone.color}
                strokeOpacity={0.55}
                strokeWidth={1.4}
                strokeDasharray="6 4"
              />
              <text
                x={zone.x + zone.w / 2}
                y={zone.y + 20}
                textAnchor="middle"
                fontSize="11.5"
                fontWeight="600"
                fill={zone.color}
              >
                {zone.label}
              </text>
            </g>
          ))}

          {/* Topology Edges */}
          {links.map((l) => {
            const p1 = positions[l.source_asset_id];
            const p2 = positions[l.target_asset_id];
            if (!p1 || !p2) return null;
            const srcAsset = assetById.get(l.source_asset_id);
            const tgtAsset = assetById.get(l.target_asset_id);
            const isSelected = l.id === selectedLinkId;
            const isHovered = l.id === hoveredLinkId;
            const isHighlightedUplink = uplinkLinkIds?.has(l.id);
            const touchesImpact =
              Boolean(impactedAssetIds?.has(l.source_asset_id)) &&
              Boolean(impactedAssetIds?.has(l.target_asset_id));
            const isBroken = srcAsset?.state === "down" || tgtAsset?.state === "down";
            const srcIf = l.source_interface_id ? ifaceById.get(l.source_interface_id) : undefined;
            const tgtIf = l.target_interface_id ? ifaceById.get(l.target_interface_id) : undefined;
            const hasL1Errors =
              ((srcIf?.in_errors || 0) + (srcIf?.out_errors || 0) + (tgtIf?.in_errors || 0) + (tgtIf?.out_errors || 0)) > 0;
            const isStpBlocked = srcIf?.stp_state === "blocking" || tgtIf?.stp_state === "blocking";
            const isDynamicL3 = l.protocol === "OSPF" || l.protocol === "BGP" || l.protocol === "VRRP" || l.protocol === "Route";
            const isMismatch =
              (l.stale && l.confidence < 70) ||
              l.notes?.toLowerCase().includes("mismatch") ||
              isStpBlocked ||
              (perspective === "physical" && hasL1Errors);
            const isStaleOrInferred = l.stale || l.protocol === "Gateway" || (l.link_type === "L3" && !isDynamicL3);

            const stroke =
              isBroken || touchesImpact
                ? "#EF4444"
                : isHighlightedUplink
                ? "#22C55E"
                : isMismatch
                ? "#F59E0B"
                : isDynamicL3
                ? "#A855F7"
                : isStaleOrInferred
                ? "#64748B"
                : "#22C55E";

            const midX = (p1.x + p2.x) / 2;
            const midY = (p1.y + p2.y) / 2;

            return (
              <g
                key={l.id}
                onMouseEnter={() => setHoveredLinkId(l.id)}
                onMouseLeave={() => setHoveredLinkId((cur) => (cur === l.id ? null : cur))}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectLink(l);
                }}
                className="cursor-pointer"
              >
                {/* Wide transparent hit target for effortless link hovering/clicking */}
                <line
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke="transparent"
                  strokeWidth={12}
                />
                <line
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={stroke}
                  strokeWidth={
                    isSelected || isHovered || isHighlightedUplink || touchesImpact
                      ? 3
                      : l.link_type === "Trunk"
                      ? 2.4
                      : 1.5
                  }
                  strokeDasharray={isStaleOrInferred && !isBroken ? "5 5" : undefined}
                  opacity={l.stale && !touchesImpact && !isSelected && !isHovered ? 0.55 : 0.9}
                />
                <text
                  x={midX}
                  y={midY - 5}
                  textAnchor="middle"
                  fontSize="9"
                  fill={stroke}
                  className="font-mono pointer-events-none"
                >
                  {l.protocol}
                </text>
              </g>
            );
          })}

          {/* Application Traffic Dependency Overlay */}
          {showDependencies &&
            dependencyEdges
              .filter((e) => e.target_asset_id && positions[e.source_asset_id] && positions[e.target_asset_id])
              .slice(0, 40)
              .map((edge) => {
                const p1 = positions[edge.source_asset_id];
                const p2 = positions[edge.target_asset_id!];
                if (!p1 || !p2 || edge.source_asset_id === edge.target_asset_id) return null;
                const ctrlX = (p1.x + p2.x) / 2;
                const ctrlY = (p1.y + p2.y) / 2 - 42;
                return (
                  <g key={`dep-${edge.id}`} pointerEvents="none">
                    <path
                      d={`M ${p1.x} ${p1.y} Q ${ctrlX} ${ctrlY} ${p2.x} ${p2.y}`}
                      fill="none"
                      stroke="#A78BFA"
                      strokeWidth={1.6}
                      className="nv-dash-flow"
                      opacity={0.85}
                    />
                    <text
                      x={ctrlX}
                      y={ctrlY + 12}
                      textAnchor="middle"
                      fontSize="8.5"
                      fill="#A78BFA"
                      className="font-mono"
                    >
                      {edge.process_name}:{edge.remote_port ?? edge.local_port}
                    </text>
                  </g>
                );
              })}

          {/* Nodes */}
          {assets.map((asset) => {
            const pos = positions[asset.id];
            if (!pos) return null;
            const isSelected = selectedAssetIds.has(asset.id);
            const isDownstream = downstreamAssetIds?.has(asset.id);
            const isImpacted = impactedAssetIds?.has(asset.id);
            const isHighlighted = highlightAssetIds?.has(asset.id);
            const isFocused = focusAssetId === asset.id;
            const isDown = asset.state === "down";
            const isCore = asset.role === "router" || asset.role === "firewall";
            const isSwitch = asset.role === "switch";
            const isEndpoint = !isCore && !isSwitch;

            const isStpRoot = stpRootIds.has(asset.id);
            const hasL1Fault = perspective === "physical" && l1FaultAssetIds.has(asset.id);
            const border = isImpacted
              ? "#EF4444"
              : isHighlighted || isSelected || isFocused
              ? "#38BDF8"
              : hasL1Fault
              ? "#F59E0B"
              : isDownstream
              ? "#22C55E"
              : isDown
              ? "#EF4444"
              : isStpRoot
              ? "#22C55E"
              : isCore || isSwitch
              ? "rgba(56,189,248,0.58)"
              : "rgba(56,189,248,0.24)";

            const roleColor =
              asset.role === "firewall"
                ? "#EF4444"
                : asset.role === "router"
                ? "#3B82F6"
                : asset.role === "switch"
                ? "#38BDF8"
                : asset.role === "ap" || asset.role === "workstation" || asset.role === "mobile"
                ? "#22C55E"
                : asset.role === "printer"
                ? "#A855F7"
                : asset.role === "iot" || asset.role === "camera" || asset.role === "plc" || asset.role === "scada"
                ? "#F59E0B"
                : asset.role === "server" || asset.role === "storage" || asset.role === "bmc" || asset.role === "ups"
                ? "#60A5FA"
                : "#94A3B8";

            const label =
              asset.hostname && asset.hostname !== asset.ip ? asset.hostname : asset.ip;
            const rx = isCore ? 7 : isSwitch ? 9 : isEndpoint ? 12 : 10;

            return (
              <g
                key={asset.id}
                transform={`translate(${pos.x}, ${pos.y})`}
                onMouseEnter={() => setHoveredAssetId(asset.id)}
                onMouseLeave={() => setHoveredAssetId((cur) => (cur === asset.id ? null : cur))}
                onMouseDown={(e) => {
                  e.stopPropagation();
                  didMoveRef.current = false;
                  nodeDragStart.current = {
                    x: e.clientX,
                    y: e.clientY,
                    additive: e.shiftKey || e.ctrlKey || e.metaKey,
                  };
                  setDragNodeId(asset.id);
                }}
                filter={isSelected || isHighlighted || isFocused ? "url(#nv-node-glow)" : undefined}
                className="cursor-pointer"
              >
                {(isCore || isHighlighted) && (
                  <rect
                    x={-67}
                    y={-28}
                    width={134}
                    height={56}
                    rx={rx + 3}
                    fill="none"
                    stroke={isHighlighted ? "#38BDF8" : "rgba(56,189,248,0.28)"}
                    strokeWidth={isHighlighted ? 2 : 1}
                  />
                )}
                <rect
                  x={-62}
                  y={-23}
                  width={124}
                  height={46}
                  rx={rx}
                  fill={isImpacted ? "#3B0D18" : isSelected || isFocused || isHighlighted ? "#12326B" : "#0A193B"}
                  stroke={border}
                  strokeWidth={isSelected || isImpacted || isDownstream || isFocused || isStpRoot || isHighlighted ? 2.25 : 1.35}
                />

                {/* Role Icon Badge */}
                <g transform="translate(-43, 0)">
                  <rect
                    x={-13}
                    y={-13}
                    width={26}
                    height={26}
                    rx={7}
                    fill={roleColor}
                    fillOpacity={0.18}
                    stroke={roleColor}
                    strokeOpacity={0.6}
                    strokeWidth={1}
                  />
                  {asset.role === "firewall" ? (
                    <g stroke={roleColor} strokeWidth={1.4} fill="none">
                      <rect x={-7} y={-5} width={14} height={10} rx={1.5} />
                      <line x1={-7} y1={0} x2={7} y2={0} />
                      <line x1={0} y1={-5} x2={0} y2={0} />
                      <line x1={-3.5} y1={0} x2={-3.5} y2={5} />
                      <line x1={3.5} y1={0} x2={3.5} y2={5} />
                    </g>
                  ) : asset.role === "router" ? (
                    <g stroke={roleColor} strokeWidth={1.4} fill="none" strokeLinecap="round">
                      <circle cx={0} cy={0} r={7} />
                      <path d="M -3.5 0 H 3.5 M 0 -3.5 V 3.5" />
                    </g>
                  ) : asset.role === "switch" ? (
                    <g stroke={roleColor} strokeWidth={1.4} fill="none" strokeLinecap="round">
                      <rect x={-7.5} y={-5} width={15} height={10} rx={2} />
                      <path d="M -4 -1.5 H 4 M 2 -3.2 L 4 -1.5 L 2 0.2 M 4 2 H -4 M -2 0.3 L -4 2 L -2 3.7" />
                    </g>
                  ) : asset.role === "server" || asset.role === "storage" || asset.role === "bmc" || asset.role === "ups" ? (
                    <g stroke={roleColor} strokeWidth={1.35} fill="none">
                      <rect x={-6.5} y={-6.5} width={13} height={5} rx={1} />
                      <rect x={-6.5} y={1.5} width={13} height={5} rx={1} />
                      <circle cx={-3.5} cy={-4} r={0.8} fill={roleColor} />
                      <circle cx={-3.5} cy={4} r={0.8} fill={roleColor} />
                    </g>
                  ) : asset.role === "printer" ? (
                    <g stroke={roleColor} strokeWidth={1.35} fill="none">
                      <rect x={-6.5} y={-2} width={13} height={6} rx={1} />
                      <path d="M -4 -2 V -6 H 4 V -2 M -4 4 V 7 H 4 V 4" />
                    </g>
                  ) : asset.role === "ap" ? (
                    <g stroke={roleColor} strokeWidth={1.4} fill="none" strokeLinecap="round">
                      <circle cx={0} cy={3.5} r={1.4} fill={roleColor} />
                      <path d="M -4.2 0 A 6 6 0 0 1 4.2 0 M -7 -3 A 10 10 0 0 1 7 -3" />
                    </g>
                  ) : asset.role === "iot" || asset.role === "camera" || asset.role === "plc" || asset.role === "scada" ? (
                    <g stroke={roleColor} strokeWidth={1.35} fill="none">
                      <circle cx={0} cy={0} r={4.5} />
                      <circle cx={0} cy={0} r={1.6} fill={roleColor} />
                      <path d="M -7.5 0 H -5.5 M 5.5 0 H 7.5 M 0 -7.5 V -5.5 M 0 5.5 V 7.5" />
                    </g>
                  ) : (
                    <g stroke={roleColor} strokeWidth={1.35} fill="none" strokeLinecap="round">
                      <rect x={-7} y={-6} width={14} height={9.5} rx={1.5} />
                      <path d="M -3 6.5 H 3 M 0 3.5 V 6.5" />
                    </g>
                  )}
                </g>

                {/* Reachability LED Dot */}
                <circle
                  cx={52}
                  cy={-13}
                  r={3.5}
                  fill={isDown ? "#EF4444" : hasL1Fault || asset.role === "unknown" ? "#F59E0B" : "#22C55E"}
                />

                <text
                  x={14}
                  y={-5}
                  textAnchor="middle"
                  fontSize="10"
                  fontWeight="600"
                  fill="#F8FAFC"
                >
                  {label.length > 12 ? `${label.slice(0, 11)}…` : label}
                </text>
                <text
                  x={14}
                  y={10}
                  textAnchor="middle"
                  fontSize="8.8"
                  fill="#93A8C8"
                  className="font-mono"
                >
                  {asset.ip}
                </text>
                {(asset.role !== "unknown" || isStpRoot) && (
                  <text
                    x={0}
                    y={35}
                    textAnchor="middle"
                    fontSize="8.5"
                    fill={isStpRoot ? "#22C55E" : "#7B93B8"}
                  >
                    {isStpRoot ? `${asset.role} · STP Root` : asset.role}
                  </text>
                )}
              </g>
            );
          })}

          {/* Collapsed Endpoint Cluster Badges */}
          {endpointClusters.map((cluster) => {
            const swPos = positions[cluster.switchId];
            if (!swPos) return null;
            return (
              <g
                key={`cluster-${cluster.switchId}`}
                transform={`translate(${swPos.x}, ${swPos.y + 52})`}
                onClick={(e) => {
                  e.stopPropagation();
                  onExpandCluster?.(cluster.switchId);
                }}
                className="cursor-pointer"
              >
                <line x1={0} y1={-30} x2={0} y2={-12} stroke="#38BDF8" strokeDasharray="3 3" strokeWidth={1.2} />
                <rect
                  x={-52}
                  y={-12}
                  width={104}
                  height={24}
                  rx={12}
                  fill="#112654"
                  stroke={cluster.downCount > 0 ? "#F59E0B" : "#38BDF8"}
                  strokeWidth={1.2}
                />
                <text
                  x={0}
                  y={4}
                  textAnchor="middle"
                  fontSize="9.5"
                  fontWeight="600"
                  fill="#F8FAFC"
                  className="font-mono"
                >
                  +{cluster.count} Endpoints
                </text>
              </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
};
