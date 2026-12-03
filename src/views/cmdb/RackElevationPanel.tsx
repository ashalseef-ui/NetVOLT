import React, { useState } from "react";
import { AlertTriangle, Database, Trash2 } from "lucide-react";
import { apiFetch } from "../../api/client";
import { EmptyState } from "../../components/common/EmptyState";
import { Asset, CmdbRack } from "../../types/netvolt";

interface RackElevationPanelProps {
  racks: CmdbRack[];
  assets: Asset[];
  selectedRackId: string;
  setSelectedRackId: (v: string) => void;
  onRefresh: () => Promise<void>;
  onRunImpact: (targetType: "asset" | "rack", targetId: string) => Promise<void>;
  onError: (msg: string | null) => void;
}

export const RackElevationPanel: React.FC<RackElevationPanelProps> = ({
  racks,
  assets,
  selectedRackId,
  setSelectedRackId,
  onRefresh,
  onRunImpact,
  onError,
}) => {
  const [assignAssetId, setAssignAssetId] = useState("");
  const [assignUStart, setAssignUStart] = useState(40);
  const [assignUHeight, setAssignUHeight] = useState(2);

  const activeRack = racks.find((r) => r.id === selectedRackId) || null;
  const rackAssets = assets.filter((a) => a.rack_id === selectedRackId);

  const handleAssignRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignAssetId || !selectedRackId) return;
    onError(null);
    try {
      await apiFetch("/api/cmdb/rack-assign", {
        method: "POST",
        body: JSON.stringify({
          asset_id: assignAssetId,
          rack_id: selectedRackId,
          rack_u_start: assignUStart,
          rack_u_height: assignUHeight,
        }),
      });
      await onRefresh();
    } catch (err: any) {
      onError(err?.message || "Failed to assign asset to rack");
    }
  };

  const handleDeleteRack = async (id: string) => {
    onError(null);
    try {
      await apiFetch(`/api/cmdb/racks/${encodeURIComponent(id)}`, { method: "DELETE" });
      setSelectedRackId("");
      await onRefresh();
    } catch (err: any) {
      onError(err?.message || "Failed to delete rack");
    }
  };

  return (
    <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Rack Elevation Grid
        </h2>
        {racks.length > 0 && (
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Select rack cabinet"
              value={selectedRackId}
              onChange={(e) => setSelectedRackId(e.target.value)}
              className="px-2 py-1 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            >
              {racks.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.total_u}U)
                </option>
              ))}
            </select>
            {activeRack && (
              <button
                type="button"
                aria-label={`Delete rack ${activeRack.name}`}
                onClick={() => void handleDeleteRack(activeRack.id)}
                className="p-1 text-slate-400 hover:text-[#DC2626] cursor-pointer"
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
          title="No racks defined"
          description="Create a Site/Room and add a 42U Rack cabinet to begin mounting discovered chassis and switches."
        />
      ) : (
        <>
          <form onSubmit={handleAssignRack} className="grid grid-cols-5 gap-2 text-xs">
            <select
              aria-label="Asset to mount"
              value={assignAssetId}
              onChange={(e) => setAssignAssetId(e.target.value)}
              className="col-span-2 px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            >
              <option value="">Mount Asset...</option>
              {assets.map((a) => (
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
              className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            />
            <input
              type="number"
              min={1}
              max={16}
              value={assignUHeight}
              onChange={(e) => setAssignUHeight(Math.max(1, Number(e.target.value)))}
              title="Height (U)"
              aria-label="Height in rack units"
              className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            />
            <button
              type="submit"
              className="px-2 py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
            >
              Mount
            </button>
          </form>

          <div className="max-h-96 overflow-y-auto border border-[#E2E8F0] dark:border-[#334155] rounded font-mono text-[11px] divide-y divide-[#E2E8F0] dark:divide-[#334155]">
            {Array.from({ length: activeRack.total_u }, (_, i) => activeRack.total_u - i).map(
              (u) => {
                const occupant = rackAssets.find(
                  (a) =>
                    a.rack_u_start &&
                    u >= a.rack_u_start &&
                    u < a.rack_u_start + (a.rack_u_height || 1)
                );
                return (
                  <div
                    key={u}
                    className={`px-2.5 py-1 flex items-center justify-between ${
                      occupant
                        ? "bg-blue-50 dark:bg-blue-950/40 text-slate-900 dark:text-slate-100"
                        : "text-slate-400"
                    }`}
                  >
                    <span className="w-8 tabular-nums">U{String(u).padStart(2, "0")}</span>
                    <span className="flex-1 truncate">
                      {occupant ? `${occupant.hostname} (${occupant.ip})` : "Empty"}
                    </span>
                  </div>
                );
              }
            )}
          </div>

          <button
            type="button"
            onClick={() => void onRunImpact("rack", activeRack.id)}
            className="w-full py-2 text-xs font-medium text-[#DC2626] border border-[#DC2626]/40 rounded-md inline-flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Simulate Rack Power Failure Impact</span>
          </button>
        </>
      )}
    </div>
  );
};
