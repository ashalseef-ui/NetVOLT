import React, { useEffect, useMemo, useRef, useState } from "react";
import { Asset, TopologyLink } from "../../types/netvolt";

interface TopologyCanvasProps {
  assets: Asset[];
  links: TopologyLink[];
  layoutMode: "force" | "hierarchical";
  selectedAssetId: string | null;
  selectedLinkId: string | null;
  impactedAssetIds?: Set<string>;
  onSelectAsset: (asset: Asset) => void;
  onSelectLink: (link: TopologyLink) => void;
  onSavePositions: (positions: Array<{ id: string; x: number; y: number }>) => void;
  svgRef?: React.RefObject<SVGSVGElement | null>;
}

interface NodePos {
  x: number;
  y: number;
}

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
      const spacing = Math.max(150, 960 / Math.max(1, row.length));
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

  // Deterministic circular seed + lightweight force-directed spring relaxation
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

  // Skip layout simulation if all nodes already have persisted coordinates
  const allSaved = assets.every(
    (a) => a.pos_x !== null && a.pos_x !== undefined && a.pos_y !== null && a.pos_y !== undefined
  );
  if (allSaved) return result;

  for (let iter = 0; iter < 40; iter++) {
    const disp: Record<string, NodePos> = {};
    for (const a of assets) disp[a.id] = { x: 0, y: 0 };

    // Repulsion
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

    // Spring attraction along links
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
      result[a.id].x = Math.max(70, Math.min(930, result[a.id].x + disp[a.id].x));
      result[a.id].y = Math.max(60, Math.min(560, result[a.id].y + disp[a.id].y));
    }
  }

  return result;
}

const LINK_COLOR: Record<string, string> = {
  LLDP: "#2563EB",
  CDP: "#0284C7",
  FDB: "#16A34A",
  Gateway: "#D97706",
  Manual: "#64748B",
};

export const TopologyCanvas: React.FC<TopologyCanvasProps> = ({
  assets,
  links,
  layoutMode,
  selectedAssetId,
  selectedLinkId,
  impactedAssetIds,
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
  const dragOrigin = useRef({ x: 0, y: 0 });

  useEffect(() => {
    setPositions(computeInitialPositions(assets, links, layoutMode));
  }, [assets.length, links.length, layoutMode]);

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const handleSvgMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    if (e.target === activeSvgRef.current) {
      setPanning(true);
      dragOrigin.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
    }
  };

  const handleSvgMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (dragNodeId && activeSvgRef.current) {
      const rect = activeSvgRef.current.getBoundingClientRect();
      const x = (e.clientX - rect.left - pan.x) / zoom;
      const y = (e.clientY - rect.top - pan.y) / zoom;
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
      const p = positions[dragNodeId];
      if (p) {
        onSavePositions([{ id: dragNodeId, x: p.x, y: p.y }]);
      }
      setDragNodeId(null);
    }
    setPanning(false);
  };

  return (
    <div className="relative bg-white dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-hidden">
      <div className="absolute top-3 right-3 z-10 flex items-center gap-1.5 bg-white/90 dark:bg-[#1E293B]/90 border border-[#E2E8F0] dark:border-[#334155] rounded-md p-1">
        <button
          type="button"
          onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.15).toFixed(2)))}
          className="px-2 py-1 text-xs font-mono text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer"
        >
          +
        </button>
        <span className="text-xs font-mono tabular-nums px-1 text-slate-600 dark:text-slate-300">
          {Math.round(zoom * 100)}%
        </span>
        <button
          type="button"
          onClick={() => setZoom((z) => Math.max(0.45, +(z - 0.15).toFixed(2)))}
          className="px-2 py-1 text-xs font-mono text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer"
        >
          -
        </button>
        <button
          type="button"
          onClick={() => {
            setZoom(1);
            setPan({ x: 0, y: 0 });
            setPositions(computeInitialPositions(assets, links, layoutMode));
          }}
          className="px-2 py-1 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer whitespace-nowrap"
        >
          Reset
        </button>
      </div>

      <svg
        ref={activeSvgRef}
        viewBox="0 0 1000 620"
        className="w-full h-[540px] select-none cursor-grab active:cursor-grabbing"
        onMouseDown={handleSvgMouseDown}
        onMouseMove={handleSvgMouseMove}
        onMouseUp={handleSvgMouseUp}
        onMouseLeave={handleSvgMouseUp}
      >
        <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
          {/* Edges */}
          {links.map((l) => {
            const p1 = positions[l.source_asset_id];
            const p2 = positions[l.target_asset_id];
            if (!p1 || !p2) return null;
            const selected = l.id === selectedLinkId;
            const stroke = LINK_COLOR[l.protocol] || "#64748B";
            const midX = (p1.x + p2.x) / 2;
            const midY = (p1.y + p2.y) / 2;
            return (
              <g
                key={l.id}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectLink(l);
                }}
                className="cursor-pointer"
              >
                <line
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={stroke}
                  strokeWidth={selected ? 3 : l.link_type === "Trunk" ? 2.5 : 1.5}
                  strokeDasharray={l.link_type === "L3" ? "6 4" : l.stale ? "3 3" : undefined}
                  opacity={l.stale ? 0.45 : 0.85}
                />
                <text
                  x={midX}
                  y={midY - 4}
                  textAnchor="middle"
                  fontSize="9"
                  fill="currentColor"
                  className="text-slate-500 dark:text-slate-400 font-mono pointer-events-none"
                >
                  {l.protocol}
                </text>
              </g>
            );
          })}

          {/* Nodes */}
          {assets.map((asset) => {
            const pos = positions[asset.id];
            if (!pos) return null;
            const isSelected = asset.id === selectedAssetId;
            const isImpacted = impactedAssetIds?.has(asset.id);
            const isDown = asset.state === "down";
            const border = isImpacted
              ? "#DC2626"
              : isSelected
              ? "#2563EB"
              : isDown
              ? "#DC2626"
              : "#334155";
            const label = asset.hostname && asset.hostname !== asset.ip ? asset.hostname : asset.ip;
            const isInfra =
              asset.role === "router" || asset.role === "switch" || asset.role === "firewall";

            return (
              <g
                key={asset.id}
                transform={`translate(${pos.x}, ${pos.y})`}
                onMouseDown={(e) => {
                  e.stopPropagation();
                  setDragNodeId(asset.id);
                  onSelectAsset(asset);
                }}
                className="cursor-pointer"
              >
                <rect
                  x={-54}
                  y={-22}
                  width={108}
                  height={44}
                  rx={isInfra ? 4 : 8}
                  fill={isImpacted ? "#450A0A" : "#1E293B"}
                  stroke={border}
                  strokeWidth={isSelected || isImpacted ? 2.5 : 1.25}
                />
                <text
                  x={0}
                  y={-4}
                  textAnchor="middle"
                  fontSize="11"
                  fontWeight="600"
                  fill="#F8FAFC"
                >
                  {label.length > 15 ? `${label.slice(0, 14)}…` : label}
                </text>
                <text
                  x={0}
                  y={12}
                  textAnchor="middle"
                  fontSize="9.5"
                  fill="#94A3B8"
                  className="font-mono"
                >
                  {asset.ip}
                </text>
                {asset.role !== "unknown" && (
                  <text
                    x={0}
                    y={33}
                    textAnchor="middle"
                    fontSize="9"
                    fill="#64748B"
                  >
                    {asset.role}
                  </text>
                )}
              </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
};
