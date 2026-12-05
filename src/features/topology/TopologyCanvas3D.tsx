import React, { useEffect, useMemo, useRef, useState } from "react";
import { Minus, Plus, RotateCcw } from "lucide-react";
import { Asset, TopologyLink } from "../../shared/types/netvolt";

interface TopologyCanvas3DProps {
  assets: Asset[];
  links: TopologyLink[];
  highlightAssetIds?: Set<string>;
  selectedAssetIds?: Set<string>;
  heightClass?: string;
  onSelectAsset: (asset: Asset) => void;
}

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

const LAYER_META = [
  { tier: 0, label: "CORE / EDGE", color: "rgba(56,189,248,0.18)" },
  { tier: 1, label: "DISTRIBUTION / SWITCH", color: "rgba(52,211,153,0.14)" },
  { tier: 2, label: "SERVERS & ENDPOINTS", color: "rgba(167,139,250,0.14)" },
];

function roleTier(role: string): 0 | 1 | 2 {
  if (role === "router" || role === "firewall") return 0;
  if (role === "switch" || role === "ap") return 1;
  return 2;
}

export const TopologyCanvas3D: React.FC<TopologyCanvas3DProps> = ({
  assets,
  links,
  highlightAssetIds,
  selectedAssetIds,
  heightClass = "h-[380px]",
  onSelectAsset,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>({ w: 840, h: 460 });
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

  const [yaw, setYaw] = useState(-0.48);
  const [pitch, setPitch] = useState(0.52);
  const [zoom, setZoom] = useState(1);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const dragRef = useRef<{ x: number; y: number; yaw: number; pitch: number } | null>(null);

  const visibleAssets = useMemo(() => assets.slice(0, 64), [assets]);

  const { activeLayers, nodes3D } = useMemo(() => {
    const map = new Map<string, { asset: Asset; pos: Vec3 }>();
    const tiers: Record<number, Asset[]> = { 0: [], 1: [], 2: [] };
    for (const a of visibleAssets) {
      tiers[roleTier(a.role)].push(a);
    }

    const populated = LAYER_META.filter((m) => tiers[m.tier].length > 0);
    const active = populated.length > 0 ? populated : [LAYER_META[2]];
    const stepY = active.length <= 1 ? 0 : active.length === 2 ? 120 : 115;
    const startY = -((active.length - 1) * stepY) / 2;

    const layersWithY = active.map((layer, idx) => ({
      ...layer,
      y: Math.round(startY + idx * stepY),
    }));

    for (const layer of layersWithY) {
      const list = tiers[layer.tier];
      const cols = Math.max(1, Math.ceil(Math.sqrt(list.length)));
      const rows = Math.max(1, Math.ceil(list.length / cols));
      list.forEach((asset, idx) => {
        const c = idx % cols;
        const r = Math.floor(idx / cols);
        const x = (c - (cols - 1) / 2) * 105;
        const z = (r - (rows - 1) / 2) * 90;
        map.set(asset.id, { asset, pos: { x, y: layer.y, z } });
      });
    }
    return { activeLayers: layersWithY, nodes3D: map };
  }, [visibleAssets]);

  const baseScale = Math.min(canvasW / 760, canvasH / 420);

  const project = (v: Vec3) => {
    const cosY = Math.cos(yaw);
    const sinY = Math.sin(yaw);
    const x1 = v.x * cosY - v.z * sinY;
    const z1 = v.x * sinY + v.z * cosY;

    const cosP = Math.cos(pitch);
    const sinP = Math.sin(pitch);
    const y2 = v.y * cosP - z1 * sinP;
    const z2 = v.y * sinP + z1 * cosP;

    const fov = 680;
    const scale = (fov / Math.max(220, fov + z2)) * zoom * Math.max(0.7, Math.min(1.25, baseScale));
    return {
      x: canvasW / 2 + x1 * scale,
      y: canvasH / 2 + y2 * scale,
      depth: z2,
      scale,
    };
  };

  const projectedNodes = useMemo(() => {
    return Array.from(nodes3D.values())
      .map(({ asset, pos }) => ({
        asset,
        proj: project(pos),
      }))
      .sort((a, b) => b.proj.depth - a.proj.depth);
  }, [nodes3D, yaw, pitch, zoom, canvasW, canvasH]);

  const projectedById = useMemo(() => {
    const m = new Map<string, { asset: Asset; proj: { x: number; y: number; depth: number; scale: number } }>();
    for (const item of projectedNodes) m.set(item.asset.id, item);
    return m;
  }, [projectedNodes]);

  const planePolygons = useMemo(() => {
    return activeLayers.map((layer) => {
      const halfW = 225;
      const halfD = 140;
      const corners = [
        project({ x: -halfW, y: layer.y + 12, z: -halfD }),
        project({ x: halfW, y: layer.y + 12, z: -halfD }),
        project({ x: halfW, y: layer.y + 12, z: halfD }),
        project({ x: -halfW, y: layer.y + 12, z: halfD }),
      ];
      return {
        ...layer,
        points: corners.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" "),
        labelPos: corners[0],
      };
    });
  }, [activeLayers, yaw, pitch, zoom, canvasW, canvasH]);

  const hoveredAsset = hoveredId ? projectedById.get(hoveredId)?.asset || null : null;

  return (
    <div
      ref={containerRef}
      className="relative rounded-2xl bg-[#040B1C] border border-slate-200 dark:border-[#38BDF8]/[0.16] overflow-hidden select-none"
    >
      {/* Controls */}
      <div className="absolute top-3 right-3 z-10 flex items-center gap-1 bg-[#0A1838]/95 border border-white/[0.12] rounded-xl p-1 shadow-lg">
        <button
          type="button"
          onClick={() => setZoom((z) => Math.min(1.8, +(z + 0.15).toFixed(2)))}
          title="Zoom in 3D"
          aria-label="Zoom in 3D"
          className="p-1.5 text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          onClick={() => setZoom((z) => Math.max(0.55, +(z - 0.15).toFixed(2)))}
          title="Zoom out 3D"
          aria-label="Zoom out 3D"
          className="p-1.5 text-[#E2E8F0] hover:bg-white/[0.08] rounded-lg cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          onClick={() => {
            setYaw(-0.48);
            setPitch(0.52);
            setZoom(1);
          }}
          title="Reset 3D orbit"
          className="px-2 py-1 text-xs font-medium text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-white/[0.08] rounded-lg inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Orbit</span>
        </button>
      </div>

      <div className="absolute bottom-3 left-3 z-10 px-2.5 py-1 rounded-lg bg-[#0A1838]/90 border border-white/[0.1] text-[11px] text-[#94A3B8] pointer-events-none whitespace-nowrap">
        3D Layer View · Drag to rotate · Click node to inspect
      </div>

      {hoveredAsset && (
        <div className="absolute top-3 left-3 z-10 pointer-events-none px-3 py-2 rounded-xl bg-[#0A1838]/95 border border-white/[0.12] text-xs shadow-lg max-w-xs">
          <div className="font-semibold text-[#F8FAFC] truncate">
            {hoveredAsset.hostname || hoveredAsset.ip}
          </div>
          <div className="font-mono text-[11px] text-[#38BDF8] truncate">
            {hoveredAsset.ip} · {hoveredAsset.role.toUpperCase()} · {hoveredAsset.state.toUpperCase()}
          </div>
        </div>
      )}

      <svg
        viewBox={`0 0 ${canvasW} ${canvasH}`}
        className={`w-full ${heightClass} cursor-grab active:cursor-grabbing`}
        onMouseDown={(e) => {
          dragRef.current = { x: e.clientX, y: e.clientY, yaw, pitch };
        }}
        onMouseMove={(e) => {
          if (!dragRef.current) return;
          const dx = e.clientX - dragRef.current.x;
          const dy = e.clientY - dragRef.current.y;
          setYaw(dragRef.current.yaw + dx * 0.006);
          setPitch(Math.max(0.15, Math.min(1.15, dragRef.current.pitch + dy * 0.005)));
        }}
        onMouseUp={() => {
          dragRef.current = null;
        }}
        onMouseLeave={() => {
          dragRef.current = null;
        }}
      >
        <defs>
          <radialGradient id="nv-3d-glow" cx="50%" cy="45%" r="55%">
            <stop offset="0%" stopColor="rgba(56,189,248,0.14)" />
            <stop offset="100%" stopColor="rgba(7,17,31,0)" />
          </radialGradient>
        </defs>
        <rect width={canvasW} height={canvasH} fill="url(#nv-3d-glow)" />

        {/* Populated Layer Planes Only */}
        {planePolygons.map((plane) => (
          <g key={plane.tier} pointerEvents="none">
            <polygon
              points={plane.points}
              fill="rgba(13,27,42,0.42)"
              stroke={plane.color}
              strokeWidth="1"
            />
            <text
              x={plane.labelPos.x + 8}
              y={plane.labelPos.y - 6}
              fontSize="9"
              fill="rgba(148,163,184,0.7)"
              className="font-mono"
            >
              {plane.label}
            </text>
          </g>
        ))}

        {/* 3D Links */}
        {links.map((l) => {
          const p1 = projectedById.get(l.source_asset_id)?.proj;
          const p2 = projectedById.get(l.target_asset_id)?.proj;
          if (!p1 || !p2) return null;
          const isHighlighted =
            highlightAssetIds?.has(l.source_asset_id) ||
            highlightAssetIds?.has(l.target_asset_id);
          const stroke = isHighlighted
            ? "#22D3EE"
            : l.link_type === "L3"
            ? "#A78BFA"
            : l.stale
            ? "#64748B"
            : "#34D399";
          return (
            <line
              key={l.id}
              x1={p1.x}
              y1={p1.y}
              x2={p2.x}
              y2={p2.y}
              stroke={stroke}
              strokeWidth={isHighlighted ? 2.4 : 1.3}
              strokeOpacity={isHighlighted ? 0.95 : 0.65}
              strokeDasharray={l.link_type === "L3" || l.stale ? "4 4" : undefined}
            />
          );
        })}

        {/* 3D Nodes */}
        {projectedNodes.map(({ asset, proj }) => {
          const isSelected = selectedAssetIds?.has(asset.id);
          const isHighlighted = highlightAssetIds?.has(asset.id);
          const isDown = asset.state === "down";
          const isUnknown = asset.role === "unknown";
          const fill = isDown
            ? "#FB7185"
            : isUnknown
            ? "#FBBF24"
            : roleTier(asset.role) === 0
            ? "#22D3EE"
            : "#34D399";
          const w = Math.max(36, 48 * proj.scale);
          const h = Math.max(16, 20 * proj.scale);
          const label =
            asset.hostname && asset.hostname !== asset.ip ? asset.hostname : asset.ip;

          return (
            <g
              key={asset.id}
              transform={`translate(${proj.x.toFixed(1)}, ${proj.y.toFixed(1)})`}
              onMouseEnter={() => setHoveredId(asset.id)}
              onMouseLeave={() => setHoveredId((c) => (c === asset.id ? null : c))}
              onClick={(e) => {
                e.stopPropagation();
                onSelectAsset(asset);
              }}
              className="cursor-pointer"
            >
              {(isHighlighted || isSelected) && (
                <ellipse
                  cx={0}
                  cy={2}
                  rx={w * 0.78}
                  ry={h * 0.88}
                  fill="none"
                  stroke="#38BDF8"
                  strokeWidth={2}
                  opacity={0.9}
                />
              )}
              <polygon
                points={`${-w / 2},${h / 2} 0,${h / 2 + 6} ${w / 2},${h / 2} 0,${h / 2 - 6}`}
                fill="#0D1B2A"
                stroke={fill}
                strokeWidth={1.3}
              />
              <rect
                x={-w / 2}
                y={-h / 2}
                width={w}
                height={h}
                rx={5}
                fill={isSelected || isHighlighted ? "#12263A" : "#0D1B2A"}
                stroke={isHighlighted ? "#22D3EE" : fill}
                strokeWidth={isHighlighted || isSelected ? 2.2 : 1.3}
              />
              <circle cx={-w / 2 + 8} cy={0} r={3} fill={fill} />
              <text
                x={3}
                y={3}
                textAnchor="middle"
                fontSize={Math.max(8, Math.round(9.5 * proj.scale))}
                fill="#F8FAFC"
                className="font-mono font-semibold pointer-events-none"
              >
                {label.length > 10 ? `${label.slice(0, 9)}…` : label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
