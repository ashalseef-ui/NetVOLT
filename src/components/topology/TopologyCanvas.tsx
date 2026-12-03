import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Maximize2, Minus, Plus, RotateCcw } from "lucide-react";
import { AppDependencyEdge, Asset, AssetInterface, TopologyLink } from "../../types/netvolt";

export interface EndpointClusterBadge {
  switchId: string;
  count: number;
  downCount: number;
}

interface TopologyCanvasProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces?: AssetInterface[];
  layoutMode: "force" | "hierarchical";
  selectedAssetIds: Set<string>;
  selectedLinkId: string | null;
  impactedAssetIds?: Set<string>;
  uplinkLinkIds?: Set<string>;
  downstreamAssetIds?: Set<string>;
  dependencyEdges?: AppDependencyEdge[];
  showDependencies?: boolean;
  focusAssetId?: string | null;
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

const CANVAS_W = 1000;
const CANVAS_H = 620;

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

function computeInitialPositions(
  assets: Asset[],
  links: TopologyLink[],
  mode: "force" | "hierarchical"
): Record<string, NodePos> {
  const result: Record<string, NodePos> = {};
  if (assets.length === 0) return result;

  if (mode === "hierarchical") {
    const tiers: Record<number, Asset[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const a of assets) {
      const t = ROLE_TIER[a.role] ?? 3;
      tiers[t].push(a);
    }
    for (let t = 0; t <= 3; t++) {
      const row = tiers[t];
      const spacing = Math.max(150, 940 / Math.max(1, row.length));
      const startX = 500 - ((row.length - 1) * spacing) / 2;
      row.forEach((a, idx) => {
        result[a.id] = {
          x: Math.round(startX + idx * spacing),
          y: 90 + t * 140,
        };
      });
    }
    return result;
  }

  const n = assets.length;
  const cx = 500;
  const cy = 310;
  const r = Math.min(240, 80 + n * 14);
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
      const ideal = 160;
      const f = (dist - ideal) * 0.08;
      disp[l.source_asset_id].x += (dx / dist) * f;
      disp[l.source_asset_id].y += (dy / dist) * f;
      disp[l.target_asset_id].x -= (dx / dist) * f;
      disp[l.target_asset_id].y -= (dy / dist) * f;
    }

    for (const a of assets) {
      result[a.id].x = Math.max(80, Math.min(920, result[a.id].x + disp[a.id].x));
      result[a.id].y = Math.max(70, Math.min(550, result[a.id].y + disp[a.id].y));
    }
  }

  return result;
}

export const TopologyCanvas: React.FC<TopologyCanvasProps> = ({
  assets,
  links,
  interfaces = [],
  layoutMode,
  selectedAssetIds,
  selectedLinkId,
  impactedAssetIds,
  uplinkLinkIds,
  downstreamAssetIds,
  dependencyEdges = [],
  showDependencies = false,
  focusAssetId = null,
  endpointClusters = [],
  onExpandCluster,
  onSelectAsset,
  onSelectLink,
  onSavePositions,
  svgRef,
}) => {
  const internalRef = useRef<SVGSVGElement | null>(null);
  const activeSvgRef = svgRef || internalRef;

  const [positions, setPositions] = useState<Record<string, NodePos>>(() =>
    computeInitialPositions(assets, links, layoutMode)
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

  useEffect(() => {
    setPositions(computeInitialPositions(assets, links, layoutMode));
  }, [assets.length, links.length, layoutMode]);

  useEffect(() => {
    if (!focusAssetId) return;
    const pos = positions[focusAssetId];
    if (!pos) return;
    const targetZoom = Math.max(zoom, 1.2);
    setZoom(targetZoom);
    setPan({
      x: Math.round(CANVAS_W / 2 - pos.x * targetZoom),
      y: Math.round(CANVAS_H / 2 - pos.y * targetZoom),
    });
  }, [focusAssetId]);

  const fitToView = useCallback(() => {
    const pts = assets
      .map((a) => positions[a.id])
      .filter((p): p is NodePos => Boolean(p));
    if (pts.length === 0) {
      setZoom(1);
      setPan({ x: 0, y: 0 });
      return;
    }
    const minX = Math.min(...pts.map((p) => p.x)) - 75;
    const maxX = Math.max(...pts.map((p) => p.x)) + 75;
    const minY = Math.min(...pts.map((p) => p.y)) - 45;
    const maxY = Math.max(...pts.map((p) => p.y)) + 45;
    const spanW = Math.max(120, maxX - minX);
    const spanH = Math.max(100, maxY - minY);
    const nextZoom = Math.max(
      0.45,
      Math.min(1.6, Number(Math.min((CANVAS_W - 60) / spanW, (CANVAS_H - 60) / spanH).toFixed(2)))
    );
    const centerX = (minX + maxX) / 2;
    const centerY = (minY + maxY) / 2;
    setZoom(nextZoom);
    setPan({
      x: Math.round(CANVAS_W / 2 - centerX * nextZoom),
      y: Math.round(CANVAS_H / 2 - centerY * nextZoom),
    });
  }, [assets, positions]);

  const resetView = useCallback(() => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setPositions(computeInitialPositions(assets, links, layoutMode));
  }, [assets, links, layoutMode]);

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
      const scaleX = CANVAS_W / Math.max(1, rect.width);
      const scaleY = CANVAS_H / Math.max(1, rect.height);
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

  // Viewport rectangle on minimap
  const viewBoxMinX = -pan.x / zoom;
  const viewBoxMinY = -pan.y / zoom;
  const viewBoxW = CANVAS_W / zoom;
  const viewBoxH = CANVAS_H / zoom;

  return (
    <div
      tabIndex={0}
      onKeyDown={handleKeyDown}
      aria-label="Interactive L2/L3 network topology map. Scroll to zoom, drag to pan, +, -, or 0 to fit."
      className="relative rounded-2xl bg-[#07111F] border border-slate-200 dark:border-white/[0.08] overflow-hidden focus:outline-none focus:ring-2 focus:ring-[#22D3EE]"
    >
      {/* Top-right Controls */}
      <div className="absolute top-3 right-3 z-10 flex items-center gap-1 bg-[#0D1B2A]/95 border border-white/[0.12] rounded-xl p-1 shadow-lg">
        <button
          type="button"
          onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)))}
          title="Zoom in (+)"
          aria-label="Zoom in"
          className="p-1.5 text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <span className="text-xs font-mono tabular-nums px-1.5 text-[#94A3B8]">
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
          <Maximize2 className="w-3 h-3 text-[#22D3EE]" />
          <span>Fit</span>
        </button>
        <button
          type="button"
          onClick={resetView}
          title="Reset layout and zoom"
          className="px-2 py-1 text-xs font-medium text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-white/[0.08] rounded-lg inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Reset</span>
        </button>
      </div>

      {/* Node or Link Hover Tooltip */}
      {(hoveredAsset || hoveredLink) && (
        <div className="absolute top-3 left-3 z-10 pointer-events-none px-3 py-2.5 rounded-xl bg-[#0D1B2A]/95 border border-white/[0.12] text-xs shadow-lg max-w-sm space-y-0.5">
          {hoveredAsset ? (
            <>
              <div className="font-semibold text-[#F8FAFC] truncate">
                {hoveredAsset.hostname || hoveredAsset.ip}
              </div>
              <div className="font-mono text-[11px] text-[#22D3EE]">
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
                <span className="text-[#22D3EE]">[{hoveredLink.source_port_name}]</span> ↔{" "}
                {assetById.get(hoveredLink.target_asset_id)?.hostname || hoveredLink.target_asset_id}{" "}
                <span className="text-[#22D3EE]">[{hoveredLink.target_port_name}]</span>
              </div>
              <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                {hoveredLink.protocol} · {hoveredLink.link_type}
                {hoveredLinkVlan ? ` · VLAN ${hoveredLinkVlan}` : ""} · {hoveredLink.confidence}% confidence
              </div>
              <div className="text-[11px] text-[#64748B]">
                Last seen {new Date(hoveredLink.last_seen).toLocaleString()}
                {hoveredLink.stale ? " · Stale" : ""}
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* Legend Bar Bottom-Left */}
      <div className="absolute bottom-3 left-3 z-10 pointer-events-none flex items-center gap-3 flex-wrap px-3 py-1.5 rounded-xl bg-[#0D1B2A]/90 border border-white/[0.1] text-[11px] text-[#94A3B8]">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#22D3EE] inline-block" /> Observed / Uplink
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 border-t border-dashed border-[#64748B] inline-block" /> Stale / L3
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#FBBF24] inline-block" /> Mismatch
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[#FB7185] inline-block" /> Blast Radius / Fault
        </span>
        {showDependencies && (
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-[#A78BFA] inline-block" /> App Dependency
          </span>
        )}
      </div>

      {/* Mini-map Bottom-Right */}
      <div className="absolute bottom-3 right-3 z-10 w-36 h-24 rounded-xl bg-[#0D1B2A]/95 border border-white/[0.12] p-1 pointer-events-none hidden sm:block">
        <svg viewBox={`0 0 ${CANVAS_W} ${CANVAS_H}`} className="w-full h-full">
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
                fill={a.state === "down" ? "#FB7185" : isSel ? "#22D3EE" : "#34D399"}
              />
            );
          })}
          <rect
            x={Math.max(0, viewBoxMinX)}
            y={Math.max(0, viewBoxMinY)}
            width={Math.min(CANVAS_W, viewBoxW)}
            height={Math.min(CANVAS_H, viewBoxH)}
            fill="none"
            stroke="#22D3EE"
            strokeWidth={14}
            opacity={0.7}
          />
        </svg>
      </div>

      <svg
        ref={activeSvgRef}
        viewBox={`0 0 ${CANVAS_W} ${CANVAS_H}`}
        className="w-full h-[560px] select-none cursor-grab active:cursor-grabbing"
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
              stroke="rgba(148,163,184,0.06)"
              strokeWidth="1"
            />
          </pattern>
        </defs>
        <rect width={CANVAS_W} height={CANVAS_H} fill="url(#netvolt-grid)" pointerEvents="none" />

        <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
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
            const isMismatch =
              (l.stale && l.confidence < 70) ||
              l.notes?.toLowerCase().includes("mismatch");
            const isStaleOrInferred = l.stale || l.protocol === "Gateway" || l.link_type === "L3";

            const stroke =
              isBroken || touchesImpact
                ? "#FB7185"
                : isHighlightedUplink
                ? "#34D399"
                : isMismatch
                ? "#FBBF24"
                : isStaleOrInferred
                ? "#64748B"
                : "#22D3EE";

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
            const isFocused = focusAssetId === asset.id;
            const isDown = asset.state === "down";
            const isCore = asset.role === "router" || asset.role === "firewall";
            const isSwitch = asset.role === "switch";
            const isEndpoint = !isCore && !isSwitch;

            const border = isImpacted
              ? "#FB7185"
              : isSelected || isFocused
              ? "#22D3EE"
              : isDownstream
              ? "#34D399"
              : isDown
              ? "#FB7185"
              : isCore || isSwitch
              ? "rgba(34,211,238,0.48)"
              : "rgba(255,255,255,0.16)";

            const label =
              asset.hostname && asset.hostname !== asset.ip ? asset.hostname : asset.ip;
            const rx = isCore ? 4 : isSwitch ? 7 : isEndpoint ? 13 : 10;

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
                className="cursor-pointer"
              >
                {isCore && (
                  <rect
                    x={-61}
                    y={-27}
                    width={122}
                    height={54}
                    rx={6}
                    fill="none"
                    stroke="rgba(34,211,238,0.22)"
                    strokeWidth={1}
                  />
                )}
                <rect
                  x={-56}
                  y={-22}
                  width={112}
                  height={44}
                  rx={rx}
                  fill={isImpacted ? "#3B0D18" : isSelected || isFocused ? "#12263A" : "#0D1B2A"}
                  stroke={border}
                  strokeWidth={isSelected || isImpacted || isDownstream || isFocused ? 2.25 : 1.25}
                />
                <circle
                  cx={-44}
                  cy={-9}
                  r={3.5}
                  fill={isDown ? "#FB7185" : "#34D399"}
                />
                <text
                  x={4}
                  y={-5}
                  textAnchor="middle"
                  fontSize="10.5"
                  fontWeight="600"
                  fill="#F8FAFC"
                >
                  {label.length > 14 ? `${label.slice(0, 13)}…` : label}
                </text>
                <text
                  x={0}
                  y={11}
                  textAnchor="middle"
                  fontSize="9"
                  fill="#94A3B8"
                  className="font-mono"
                >
                  {asset.ip}
                </text>
                {asset.role !== "unknown" && (
                  <text
                    x={0}
                    y={34}
                    textAnchor="middle"
                    fontSize="8.5"
                    fill="#64748B"
                  >
                    {asset.role}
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
                <line x1={0} y1={-30} x2={0} y2={-12} stroke="#22D3EE" strokeDasharray="3 3" strokeWidth={1.2} />
                <rect
                  x={-52}
                  y={-12}
                  width={104}
                  height={24}
                  rx={12}
                  fill="#12263A"
                  stroke={cluster.downCount > 0 ? "#FBBF24" : "#22D3EE"}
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
