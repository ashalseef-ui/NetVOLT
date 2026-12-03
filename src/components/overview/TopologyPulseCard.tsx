import React, { useMemo, useState } from "react";
import { ArrowRight, Network } from "lucide-react";
import { Asset, TopologyLink } from "../../types/netvolt";

interface TopologyPulseCardProps {
  assets: Asset[];
  links: TopologyLink[];
  isScanning?: boolean;
  onExploreMap: () => void;
  onSelectAsset: (ip: string) => void;
}

const INFRA_PRIORITY: Record<string, number> = {
  firewall: 0,
  router: 1,
  switch: 2,
  ap: 3,
  storage: 4,
  server: 5,
  workstation: 6,
  mobile: 6,
  plc: 7,
  scada: 7,
  bmc: 8,
  ups: 8,
  camera: 9,
  printer: 9,
  iot: 9,
  unknown: 10,
};

function getRoleTier(role: string): 0 | 1 | 2 {
  if (role === "firewall" || role === "router") return 0;
  if (role === "switch" || role === "ap") return 1;
  return 2;
}

export const TopologyPulseCard: React.FC<TopologyPulseCardProps> = ({
  assets,
  links,
  isScanning = false,
  onExploreMap,
  onSelectAsset,
}) => {
  const [hoveredAssetId, setHoveredAssetId] = useState<string | null>(null);

  const layout = useMemo(() => {
    const sorted = [...assets]
      .sort((a, b) => (INFRA_PRIORITY[a.role] ?? 10) - (INFRA_PRIORITY[b.role] ?? 10))
      .slice(0, 18);
    const idSet = new Set(sorted.map((a) => a.id));

    const tier0 = sorted.filter((a) => getRoleTier(a.role) === 0);
    const tier1 = sorted.filter((a) => getRoleTier(a.role) === 1);
    const tier2 = sorted.filter((a) => getRoleTier(a.role) === 2);

    const coords = new Map<string, { x: number; y: number }>();
    const w = 560;

    const placeRow = (items: Asset[], yPos: number) => {
      items.forEach((asset, idx) => {
        const spacing = w / (items.length + 1);
        coords.set(asset.id, {
          x: Math.round(spacing * (idx + 1)),
          y: yPos,
        });
      });
    };

    if (tier0.length > 0 && tier1.length > 0) {
      placeRow(tier0, 38);
      placeRow(tier1, 108);
    } else if (tier0.length > 0) {
      placeRow(tier0, 56);
    } else if (tier1.length > 0) {
      placeRow(tier1, 56);
    }

    if (tier2.length > 0) {
      const splitRows = tier2.length > 6;
      const firstCount = splitRows ? Math.ceil(tier2.length / 2) : tier2.length;
      const rowA = tier2.slice(0, firstCount);
      const rowB = tier2.slice(firstCount);
      const baseTop = tier0.length > 0 || tier1.length > 0 ? 178 : 78;
      placeRow(rowA, baseTop);
      if (rowB.length > 0) placeRow(rowB, baseTop + 56);
    }

    const visibleLinks = links.filter(
      (l) => idSet.has(l.source_asset_id) && idSet.has(l.target_asset_id)
    );

    const roleCounts = {
      core: tier0.length,
      switches: tier1.length,
      servers: tier2.filter((a) => a.role === "server" || a.role === "storage").length,
      endpoints: tier2.filter((a) => a.role === "workstation" || a.role === "mobile").length,
      special: tier2.filter((a) =>
        ["camera", "plc", "scada", "bmc", "ups", "printer", "iot"].includes(a.role)
      ).length,
    };

    return {
      nodes: sorted,
      coords,
      visibleLinks,
      roleCounts,
      assetMap: new Map(sorted.map((a) => [a.id, a])),
    };
  }, [assets, links]);

  const hoveredAsset = hoveredAssetId ? layout.assetMap.get(hoveredAssetId) || null : null;

  return (
    <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] overflow-hidden flex flex-col">
      <div className="px-5 py-4 border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Live Network Health &amp; Topology Preview
          </h2>
          <div className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5 tabular-nums flex items-center gap-2 flex-wrap">
            <span>{layout.roleCounts.core} routers/FW</span>
            <span aria-hidden="true">·</span>
            <span>{layout.roleCounts.switches} switches</span>
            <span aria-hidden="true">·</span>
            <span>{layout.roleCounts.servers} servers</span>
            <span aria-hidden="true">·</span>
            <span>{layout.roleCounts.endpoints} endpoints</span>
            {layout.roleCounts.special > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span>{layout.roleCounts.special} OT/BMC/cameras</span>
              </>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onExploreMap}
          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-white/[0.1] bg-slate-50 dark:bg-[#12263A] text-slate-800 dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
        >
          <span>Full Topology Map</span>
          <ArrowRight className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE]" />
        </button>
      </div>

      <div className="p-4 flex-1 flex flex-col justify-between gap-3">
        {layout.nodes.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500 dark:text-[#94A3B8]">
            <Network className="w-6 h-6 mx-auto mb-2 opacity-60" />
            Run discovery to plot live switches, gateways, and endpoints.
          </div>
        ) : (
          <div className="relative rounded-xl bg-[#07111F] border border-slate-200/80 dark:border-white/[0.08] p-2">
            {hoveredAsset && (
              <div className="absolute top-2.5 left-2.5 z-10 pointer-events-none px-2.5 py-1.5 rounded-lg bg-[#0D1B2A]/95 border border-white/[0.12] text-[11px] text-[#F8FAFC]">
                <span className="font-semibold">{hoveredAsset.hostname || hoveredAsset.ip}</span>
                <span className="font-mono text-[#22D3EE] ml-2">{hoveredAsset.ip}</span>
                <span className="text-[#94A3B8] ml-2">
                  {hoveredAsset.role} · {hoveredAsset.state === "up" ? "Online" : "Offline"}
                  {hoveredAsset.latency_ms !== null && hoveredAsset.latency_ms !== undefined
                    ? ` · ${hoveredAsset.latency_ms}ms`
                    : ""}
                </span>
              </div>
            )}

            <svg
              viewBox="0 0 560 264"
              className="w-full h-64 select-none"
              aria-label="Live network health topology preview"
            >
              {/* Edges */}
              {layout.visibleLinks.map((l) => {
                const p1 = layout.coords.get(l.source_asset_id);
                const p2 = layout.coords.get(l.target_asset_id);
                if (!p1 || !p2) return null;
                const src = layout.assetMap.get(l.source_asset_id);
                const tgt = layout.assetMap.get(l.target_asset_id);
                const isBroken = src?.state === "down" || tgt?.state === "down";
                const isWarning = l.confidence < 70 || l.notes?.toLowerCase().includes("mismatch");
                const isStaleOrInferred = l.stale || l.protocol === "Gateway" || l.link_type === "L3";

                const stroke = isBroken
                  ? "#FB7185"
                  : isWarning
                  ? "#FBBF24"
                  : isStaleOrInferred
                  ? "#64748B"
                  : l.link_type === "Trunk" || l.link_type === "Uplink"
                  ? "#34D399"
                  : "#22D3EE";

                return (
                  <line
                    key={l.id}
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={stroke}
                    strokeWidth={l.link_type === "Trunk" ? 2 : 1.35}
                    strokeDasharray={isStaleOrInferred && !isScanning ? "4 4" : undefined}
                    className={isScanning && !isBroken ? "nv-dash-flow" : undefined}
                    opacity={isStaleOrInferred ? 0.65 : 0.85}
                  />
                );
              })}

              {/* Nodes */}
              {layout.nodes.map((asset) => {
                const pos = layout.coords.get(asset.id);
                if (!pos) return null;
                const isCore = asset.role === "firewall" || asset.role === "router";
                const isSwitch = asset.role === "switch" || asset.role === "ap";
                const isSpecial = ["camera", "plc", "scada", "bmc", "ups", "iot"].includes(asset.role);
                const isDown = asset.state === "down";
                const label =
                  asset.hostname && asset.hostname !== asset.ip ? asset.hostname : asset.ip;
                const rx = isCore ? 4 : isSwitch ? 6 : isSpecial ? 8 : 13;

                return (
                  <g
                    key={asset.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onMouseEnter={() => setHoveredAssetId(asset.id)}
                    onMouseLeave={() => setHoveredAssetId((cur) => (cur === asset.id ? null : cur))}
                    onClick={() => onSelectAsset(asset.ip)}
                    className="cursor-pointer"
                  >
                    {isCore && (
                      <rect
                        x={-45}
                        y={-19}
                        width={90}
                        height={38}
                        rx={6}
                        fill="none"
                        stroke="rgba(34,211,238,0.28)"
                        strokeWidth={1}
                      />
                    )}
                    <rect
                      x={-41}
                      y={-15}
                      width={82}
                      height={30}
                      rx={rx}
                      fill="#0D1B2A"
                      stroke={
                        isDown
                          ? "#FB7185"
                          : isCore || isSwitch
                          ? "#22D3EE"
                          : isSpecial
                          ? "#A78BFA"
                          : "rgba(255,255,255,0.2)"
                      }
                      strokeWidth={isCore || isSwitch ? 1.5 : 1}
                    />
                    <circle
                      cx={-30}
                      cy={0}
                      r={3}
                      fill={isDown ? "#FB7185" : "#34D399"}
                    />
                    <text
                      x={4}
                      y={3}
                      textAnchor="middle"
                      fontSize="9"
                      fontWeight="600"
                      fill="#F8FAFC"
                    >
                      {label.length > 9 ? `${label.slice(0, 8)}…` : label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        )}

        <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-[#94A3B8] flex-wrap gap-2">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 bg-[#34D399] inline-block" /> Healthy Trunk
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 bg-[#22D3EE] inline-block" /> Active Path
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 bg-[#FB7185] inline-block" /> Offline / Fault
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 border-t border-dashed border-slate-500 inline-block" /> Stale / L3
            </span>
          </div>
          <span>Click any device for slide-over drawer</span>
        </div>
      </div>
    </section>
  );
};
