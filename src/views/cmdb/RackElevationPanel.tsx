import React, { useMemo, useState } from "react";
import { AlertTriangle, Cable, Database, GripVertical, Trash2, Zap } from "lucide-react";
import { apiFetch } from "../../api/client";
import { ConfirmDialog } from "../../components/common/ConfirmDialog";
import { EmptyState } from "../../components/common/EmptyState";
import { Asset, CmdbConnection, CmdbRack } from "../../types/netvolt";
import { formatHumanError } from "../../utils/cockpit";

interface RackElevationPanelProps {
  racks: CmdbRack[];
  assets: Asset[];
  allAssets: Asset[];
  connections: CmdbConnection[];
  selectedRackId: string;
  setSelectedRackId: (v: string) => void;
  impactedAssetIds?: Set<string>;
  isViewer?: boolean;
  onBeforeRackEdit?: (asset: Asset, label: string) => void;
  onRefresh: () => Promise<void>;
  onRunImpact: (targetType: "asset" | "rack", targetId: string) => Promise<void>;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onError: (msg: string | null) => void;
}

interface RackSlotItem {
  uTop: number;
  uBottom: number;
  spanU: number;
  occupant: Asset | null;
}

function estimateAssetWatts(asset: Asset): number {
  switch (asset.role) {
    case "server":
    case "storage":
      return 320;
    case "switch":
    case "router":
    case "firewall":
      return 140;
    case "ups":
      return 80;
    default:
      return 95;
  }
}

export const RackElevationPanel: React.FC<RackElevationPanelProps> = ({
  racks,
  assets,
  allAssets,
  connections,
  selectedRackId,
  setSelectedRackId,
  impactedAssetIds,
  isViewer = false,
  onBeforeRackEdit,
  onRefresh,
  onRunImpact,
  onOpenAssetDrawer,
  onError,
}) => {
  const [assignAssetId, setAssignAssetId] = useState("");
  const [assignUStart, setAssignUStart] = useState(40);
  const [assignUHeight, setAssignUHeight] = useState(2);
  const [dragOverU, setDragOverU] = useState<number | null>(null);
  const [hoveredAssetId, setHoveredAssetId] = useState<string | null>(null);
  const [confirmDeleteRack, setConfirmDeleteRack] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const activeRack = racks.find((r) => r.id === selectedRackId) || racks[0] || null;
  const effectiveRackId = activeRack?.id || "";

  const rackAssets = useMemo(
    () => assets.filter((a) => a.rack_id === effectiveRackId),
    [assets, effectiveRackId]
  );

  const unmountedAssets = useMemo(
    () => allAssets.filter((a) => !a.rack_id).slice(0, 8),
    [allAssets]
  );

  const assetById = useMemo(() => new Map(allAssets.map((a) => [a.id, a])), [allAssets]);

  // Detect any overlapping U-slots inside this rack
  const { rackSlots, occupiedUCount, collisionWarnings, estimatedWatts } = useMemo(() => {
    if (!activeRack) {
      return {
        rackSlots: [] as RackSlotItem[],
        occupiedUCount: 0,
        collisionWarnings: [] as string[],
        estimatedWatts: 0,
      };
    }

    const totalU = activeRack.total_u;
    const occupiedTopMap = new Map<number, Asset>();
    const coveredU = new Map<number, Asset[]>();
    let watts = 0;

    for (const a of rackAssets) {
      watts += estimateAssetWatts(a);
      if (!a.rack_u_start || a.rack_u_start < 1) continue;
      const height = Math.max(1, a.rack_u_height || 1);
      const uBottom = a.rack_u_start;
      const uTop = Math.min(totalU, uBottom + height - 1);
      if (!occupiedTopMap.has(uTop)) {
        occupiedTopMap.set(uTop, a);
      }
      for (let u = uBottom; u <= uTop; u++) {
        const list = coveredU.get(u) || [];
        list.push(a);
        coveredU.set(u, list);
      }
    }

    const collisions: string[] = [];
    for (const [uSlot, list] of coveredU.entries()) {
      if (list.length > 1) {
        collisions.push(
          `U${uSlot} overlap: ${list.map((x) => x.hostname || x.ip).join(" & ")}`
        );
      }
    }

    const items: RackSlotItem[] = [];
    let u = totalU;
    while (u >= 1) {
      const occ = occupiedTopMap.get(u);
      if (occ && occ.rack_u_start) {
        const uBottom = Math.max(1, occ.rack_u_start);
        const spanU = Math.max(1, u - uBottom + 1);
        items.push({ uTop: u, uBottom, spanU, occupant: occ });
        u = uBottom - 1;
      } else if (coveredU.has(u)) {
        u -= 1;
      } else {
        items.push({ uTop: u, uBottom: u, spanU: 1, occupant: null });
        u -= 1;
      }
    }

    return {
      rackSlots: items,
      occupiedUCount: coveredU.size,
      collisionWarnings: collisions,
      estimatedWatts: watts,
    };
  }, [activeRack, rackAssets]);

  const hoveredConnections = useMemo(() => {
    if (!hoveredAssetId) return [];
    return connections.filter(
      (c) => c.source_asset_id === hoveredAssetId || c.target_asset_id === hoveredAssetId
    );
  }, [connections, hoveredAssetId]);

  const assignToRack = async (assetId: string, uStart: number, uHeight: number, actionLabel: string) => {
    if (isViewer || !effectiveRackId || !assetId) return;
    const targetAsset = allAssets.find((a) => a.id === assetId);
    if (targetAsset) {
      onBeforeRackEdit?.(targetAsset, actionLabel);
    }
    onError(null);
    try {
      await apiFetch("/api/cmdb/rack-assign", {
        method: "POST",
        body: JSON.stringify({
          asset_id: assetId,
          rack_id: effectiveRackId,
          rack_u_start: uStart,
          rack_u_height: uHeight,
        }),
      });
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to update rack placement"));
    }
  };

  const handleAssignRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignAssetId) return;
    await assignToRack(assignAssetId, assignUStart, assignUHeight, "Mount asset");
  };

  const handleDeleteRackConfirm = async () => {
    if (isViewer || !activeRack) return;
    onError(null);
    setDeleting(true);
    try {
      await apiFetch(`/api/cmdb/racks/${encodeURIComponent(activeRack.id)}`, { method: "DELETE" });
      setConfirmDeleteRack(false);
      setSelectedRackId("");
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to delete rack"));
    } finally {
      setDeleting(false);
    }
  };

  const uPct = activeRack && activeRack.total_u > 0 ? Math.min(100, Math.round((occupiedUCount / activeRack.total_u) * 100)) : 0;
  const powerCapW = activeRack?.power_capacity_w || 5000;
  const powerPct = Math.min(100, Math.round((estimatedWatts / powerCapW) * 100));

  return (
    <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
          Proportional Rack Elevation
        </h2>
        {racks.length > 0 && (
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Select rack cabinet"
              value={effectiveRackId}
              onChange={(e) => setSelectedRackId(e.target.value)}
              className="px-2.5 py-1 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            >
              {racks.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.total_u}U)
                </option>
              ))}
            </select>
            {activeRack && !isViewer && (
              <button
                type="button"
                aria-label={`Delete rack ${activeRack.name}`}
                onClick={() => setConfirmDeleteRack(true)}
                className="p-1 text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                title="Delete selected rack"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        )}
      </div>

      {!activeRack ? (
        <EmptyState
          icon={Database}
          title="No racks in this view"
          description="Create a Site/Room and add a 42U Rack cabinet to mount discovered chassis, switches, and PDUs."
        />
      ) : (
        <>
          {/* Capacity & Power Telemetry Bars */}
          <div className="grid grid-cols-2 gap-3 p-3 rounded-xl bg-slate-50 dark:bg-[#12263A]/60 border border-slate-200 dark:border-white/[0.06] text-[11px]">
            <div className="space-y-1">
              <div className="flex items-center justify-between font-mono tabular-nums">
                <span className="text-slate-500 dark:text-[#94A3B8]">Space Capacity</span>
                <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {occupiedUCount}/{activeRack.total_u}U ({uPct}%)
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-slate-200 dark:bg-[#07111F] overflow-hidden">
                <div
                  className={`h-full ${uPct > 85 ? "bg-amber-500" : "bg-cyan-500 dark:bg-[#22D3EE]"}`}
                  style={{ width: `${uPct}%` }}
                />
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between font-mono tabular-nums">
                <span className="inline-flex items-center gap-1 text-slate-500 dark:text-[#94A3B8]">
                  <Zap className="w-3 h-3 text-amber-500" />
                  <span>Est. Power</span>
                </span>
                <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {estimatedWatts}W / {powerCapW}W
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-slate-200 dark:bg-[#07111F] overflow-hidden">
                <div
                  className={`h-full ${powerPct > 85 ? "bg-rose-500" : "bg-emerald-500 dark:bg-[#34D399]"}`}
                  style={{ width: `${powerPct}%` }}
                />
              </div>
            </div>
          </div>

          {collisionWarnings.length > 0 && (
            <div className="p-2.5 rounded-xl border border-amber-400/50 bg-amber-50 dark:bg-amber-500/10 text-[11px] text-amber-800 dark:text-[#FBBF24] space-y-0.5">
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>Rack Unit Occupancy Collision Detected</span>
              </div>
              {collisionWarnings.slice(0, 3).map((msg, i) => (
                <div key={i} className="font-mono">
                  {msg}
                </div>
              ))}
            </div>
          )}

          {!isViewer && (
            <form onSubmit={handleAssignRack} className="grid grid-cols-5 gap-2 text-xs">
              <select
                aria-label="Asset to mount"
                value={assignAssetId}
                onChange={(e) => setAssignAssetId(e.target.value)}
                className="col-span-2 px-2 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              >
                <option value="">Mount Asset...</option>
                {allAssets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip}
                  </option>
                ))}
              </select>
              <input
                type="number"
                min={1}
                max={activeRack.total_u}
                value={assignUStart}
                onChange={(e) => setAssignUStart(Number(e.target.value))}
                title="Start U"
                aria-label="Start rack U"
                className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <input
                type="number"
                min={1}
                max={16}
                value={assignUHeight}
                onChange={(e) => setAssignUHeight(Math.max(1, Number(e.target.value)))}
                title="Height (U)"
                aria-label="Height in rack units"
                className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <button
                type="submit"
                className="px-2 py-1.5 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-lg cursor-pointer"
              >
                Mount
              </button>
            </form>
          )}

          {/* Unmounted Devices Draggable Strip */}
          {!isViewer && unmountedAssets.length > 0 && (
            <div className="space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#64748B]">
                Drag Unmounted Devices Into Any Empty U Slot
              </div>
              <div className="flex items-center gap-1.5 flex-wrap">
                {unmountedAssets.map((a) => (
                  <div
                    key={a.id}
                    draggable
                    onDragStart={(e) => {
                      e.dataTransfer.setData(
                        "text/plain",
                        JSON.stringify({ assetId: a.id, height: a.rack_u_height || 1 })
                      );
                    }}
                    className="px-2 py-1 text-[10px] font-mono rounded-lg border border-dashed border-slate-300 dark:border-white/[0.15] bg-slate-50 dark:bg-[#12263A]/60 text-slate-700 dark:text-[#E2E8F0] inline-flex items-center gap-1 cursor-grab"
                  >
                    <GripVertical className="w-3 h-3 text-slate-400" />
                    <span>{a.hostname || a.ip}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="max-h-[380px] overflow-y-auto border border-slate-200 dark:border-white/[0.1] rounded-xl bg-slate-50 dark:bg-[#07111F] p-1.5 space-y-1 font-mono text-[11px]">
            {rackSlots.map((slot) => {
              const occ = slot.occupant;
              if (!occ) {
                const isDropTarget = dragOverU === slot.uTop;
                return (
                  <div
                    key={`empty-${slot.uTop}`}
                    onDragOver={(e) => {
                      if (isViewer) return;
                      e.preventDefault();
                      setDragOverU(slot.uTop);
                    }}
                    onDragLeave={() => setDragOverU((prev) => (prev === slot.uTop ? null : prev))}
                    onDrop={(e) => {
                      if (isViewer) return;
                      e.preventDefault();
                      setDragOverU(null);
                      try {
                        const payload = JSON.parse(e.dataTransfer.getData("text/plain"));
                        if (payload?.assetId) {
                          void assignToRack(
                            payload.assetId,
                            slot.uTop,
                            Math.max(1, Number(payload.height) || 1),
                            `Move to U${slot.uTop}`
                          );
                        }
                      } catch {
                        // ignore invalid drop payload
                      }
                    }}
                    className={`px-2.5 h-6 flex items-center justify-between rounded border transition-colors ${
                      isDropTarget
                        ? "border-cyan-500 dark:border-[#22D3EE] bg-cyan-500/15 text-cyan-700 dark:text-[#22D3EE]"
                        : "border-transparent text-slate-400 dark:text-[#64748B]/70"
                    }`}
                  >
                    <span className="w-10 tabular-nums">U{String(slot.uTop).padStart(2, "0")}</span>
                    <span className="flex-1 truncate text-[10px]">
                      {isDropTarget ? "Drop to mount here" : "—"}
                    </span>
                  </div>
                );
              }

              const isImpacted = impactedAssetIds?.has(occ.id);
              const isMuted =
                occ.lifecycle_state === "planned" || occ.lifecycle_state === "decommissioned";
              const isDown = occ.state === "down";
              const heightPx = Math.max(30, slot.spanU * 28);
              const tooltip = [
                occ.hostname || occ.ip,
                occ.ip,
                [occ.manufacturer, occ.model].filter(Boolean).join(" "),
                occ.serial_number ? `SN ${occ.serial_number}` : "",
                occ.asset_tag ? `Tag ${occ.asset_tag}` : "",
                `U${slot.uBottom}${slot.spanU > 1 ? `-U${slot.uTop}` : ""} (${slot.spanU}U)`,
              ]
                .filter(Boolean)
                .join(" · ");

              return (
                <button
                  key={occ.id}
                  type="button"
                  draggable={!isViewer}
                  onDragStart={(e) => {
                    if (isViewer) return;
                    e.dataTransfer.setData(
                      "text/plain",
                      JSON.stringify({ assetId: occ.id, height: slot.spanU })
                    );
                  }}
                  onMouseEnter={() => setHoveredAssetId(occ.id)}
                  onMouseLeave={() => setHoveredAssetId((prev) => (prev === occ.id ? null : prev))}
                  onFocus={() => setHoveredAssetId(occ.id)}
                  onClick={() => onOpenAssetDrawer?.(occ.ip)}
                  title={tooltip}
                  style={{ minHeight: `${heightPx}px` }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg border flex items-center justify-between gap-2 cursor-pointer transition-colors ${
                    isMuted ? "opacity-60" : ""
                  } ${
                    isImpacted
                      ? "bg-rose-500/15 border-rose-400 text-rose-800 dark:text-[#FB7185]"
                      : isDown
                      ? "bg-rose-500/10 border-rose-400/40 text-slate-900 dark:text-[#F8FAFC]"
                      : "bg-cyan-50 dark:bg-[#12263A] border-cyan-500/35 dark:border-[#22D3EE]/35 text-slate-900 dark:text-[#F8FAFC] hover:border-cyan-500 dark:hover:border-[#22D3EE]"
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {!isViewer && <GripVertical className="w-3 h-3 text-slate-400 shrink-0" />}
                    <span className="w-12 shrink-0 tabular-nums text-[10px] text-cyan-700 dark:text-[#22D3EE]">
                      {slot.spanU > 1
                        ? `U${slot.uTop}-U${slot.uBottom}`
                        : `U${String(slot.uTop).padStart(2, "0")}`}
                    </span>
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        isDown ? "bg-[#FB7185]" : "bg-[#34D399]"
                      }`}
                    />
                    <div className="min-w-0">
                      <div className="font-semibold truncate">{occ.hostname || occ.ip}</div>
                      {slot.spanU > 1 && (
                        <div className="text-[10px] text-slate-500 dark:text-[#94A3B8] truncate">
                          {occ.ip} · {[occ.manufacturer, occ.model].filter(Boolean).join(" ") || occ.role}
                        </div>
                      )}
                    </div>
                  </div>
                  <span className="text-[10px] shrink-0 text-slate-500 dark:text-[#94A3B8]">
                    {slot.spanU}U{occ.lifecycle_state !== "active" ? ` · ${occ.lifecycle_state}` : ""}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Cable Connections Visible on Hover */}
          {hoveredAssetId && hoveredConnections.length > 0 && (
            <div className="p-2.5 rounded-xl border border-cyan-500/30 dark:border-[#22D3EE]/30 bg-cyan-50/50 dark:bg-[#22D3EE]/8 text-[11px] space-y-1">
              <div className="font-semibold text-cyan-800 dark:text-[#22D3EE] flex items-center gap-1.5">
                <Cable className="w-3.5 h-3.5" />
                <span>
                  Cables for {assetById.get(hoveredAssetId)?.hostname || hoveredAssetId} (
                  {hoveredConnections.length})
                </span>
              </div>
              {hoveredConnections.map((c) => {
                const src = assetById.get(c.source_asset_id)?.hostname || c.source_asset_id;
                const tgt = assetById.get(c.target_asset_id)?.hostname || c.target_asset_id;
                return (
                  <div key={c.id} className="font-mono text-slate-700 dark:text-[#E2E8F0] truncate">
                    {c.connection_type.toUpperCase()} · {src} [{c.source_port}] -&gt; {tgt} [
                    {c.target_port}]
                  </div>
                );
              })}
            </div>
          )}

          <button
            type="button"
            onClick={() => void onRunImpact("rack", activeRack.id)}
            className="w-full py-2 text-xs font-semibold text-rose-600 dark:text-[#FB7185] border border-rose-400/45 bg-rose-500/5 hover:bg-rose-500/10 rounded-xl inline-flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Impact Analysis · Rack Power Failure</span>
          </button>
        </>
      )}

      <ConfirmDialog
        open={confirmDeleteRack}
        title="Delete Rack Cabinet"
        message={`Delete rack "${activeRack?.name || ""}"? Mounted devices will be unmounted automatically.`}
        confirmLabel="Delete Rack"
        tone="danger"
        busy={deleting}
        onConfirm={() => void handleDeleteRackConfirm()}
        onCancel={() => setConfirmDeleteRack(false)}
      />
    </div>
  );
};
