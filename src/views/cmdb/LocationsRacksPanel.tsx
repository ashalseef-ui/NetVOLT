import React, { useState } from "react";
import { Trash2 } from "lucide-react";
import { apiFetch } from "../../api/client";
import { ConfirmDialog } from "../../components/common/ConfirmDialog";
import { CmdbLocation } from "../../types/netvolt";
import { formatHumanError } from "../../utils/cockpit";

interface LocationsRacksPanelProps {
  locations: CmdbLocation[];
  rackLocId: string;
  setRackLocId: (v: string) => void;
  isViewer?: boolean;
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const LocationsRacksPanel: React.FC<LocationsRacksPanelProps> = ({
  locations,
  rackLocId,
  setRackLocId,
  isViewer = false,
  onRefresh,
  onError,
}) => {
  const [locName, setLocName] = useState("");
  const [locType, setLocType] = useState<CmdbLocation["location_type"]>("site");
  const [locParentId, setLocParentId] = useState("");

  const [rackName, setRackName] = useState("");
  const [rackU, setRackU] = useState(42);
  const [pendingDeleteLoc, setPendingDeleteLoc] = useState<CmdbLocation | null>(null);
  const [deleting, setDeleting] = useState(false);

  const handleCreateLocation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !locName.trim()) return;
    onError(null);
    try {
      await apiFetch("/api/cmdb/locations", {
        method: "POST",
        body: JSON.stringify({
          name: locName,
          location_type: locType,
          parent_id: locParentId || null,
        }),
      });
      setLocName("");
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to add location"));
    }
  };

  const confirmDeleteLocation = async () => {
    if (isViewer || !pendingDeleteLoc) return;
    onError(null);
    setDeleting(true);
    try {
      await apiFetch(`/api/cmdb/locations/${encodeURIComponent(pendingDeleteLoc.id)}`, {
        method: "DELETE",
      });
      setPendingDeleteLoc(null);
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to delete location"));
    } finally {
      setDeleting(false);
    }
  };

  const handleCreateRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !rackName.trim() || !rackLocId) return;
    onError(null);
    try {
      await apiFetch("/api/cmdb/racks", {
        method: "POST",
        body: JSON.stringify({
          location_id: rackLocId,
          name: rackName,
          total_u: rackU,
        }),
      });
      setRackName("");
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to create rack cabinet"));
    }
  };

  return (
    <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-5">
      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Location Containment Hierarchy
      </h2>

      {!isViewer && (
        <form onSubmit={handleCreateLocation} className="space-y-2 text-xs">
          <input
            type="text"
            placeholder="Location name (e.g. HQ Data Center)"
            value={locName}
            onChange={(e) => setLocName(e.target.value)}
            className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
          <div className="flex gap-2">
            <select
              aria-label="Location type"
              value={locType}
              onChange={(e) => setLocType(e.target.value as CmdbLocation["location_type"])}
              className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            >
              <option value="region">Region</option>
              <option value="site">Site</option>
              <option value="building">Building</option>
              <option value="floor">Floor</option>
              <option value="room">Room</option>
            </select>
            <select
              aria-label="Parent location"
              value={locParentId}
              onChange={(e) => setLocParentId(e.target.value)}
              className="flex-1 px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            >
              <option value="">Root Level</option>
              {locations.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} ({l.location_type})
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            className="w-full py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl cursor-pointer"
          >
            Add Location
          </button>
        </form>
      )}

      {locations.length > 0 && (
        <div className="divide-y divide-slate-200 dark:divide-white/[0.06] text-xs">
          {locations.map((loc) => (
            <div key={loc.id} className="py-2.5 flex items-center justify-between gap-2">
              <div className="min-w-0 truncate">
                <span className="font-medium text-slate-900 dark:text-[#F8FAFC]">{loc.name}</span>{" "}
                <span className="text-slate-500 dark:text-[#94A3B8]">· {loc.location_type}</span>
              </div>
              {!isViewer && (
                <button
                  type="button"
                  aria-label={`Delete location ${loc.name}`}
                  onClick={() => setPendingDeleteLoc(loc)}
                  className="text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      {locations.length > 0 && !isViewer && (
        <form
          onSubmit={handleCreateRack}
          className="pt-4 border-t border-slate-200 dark:border-white/[0.08] space-y-2 text-xs"
        >
          <h3 className="font-semibold text-slate-900 dark:text-[#F8FAFC]">Add Rack Cabinet</h3>
          <select
            aria-label="Rack location"
            value={rackLocId}
            onChange={(e) => setRackLocId(e.target.value)}
            className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="">Select Location...</option>
            {locations.map((l) => (
              <option key={l.id} value={l.id}>
                {l.name}
              </option>
            ))}
          </select>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="Rack A1"
              value={rackName}
              onChange={(e) => setRackName(e.target.value)}
              className="flex-1 px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <input
              type="number"
              min={4}
              max={60}
              aria-label="Total rack units"
              value={rackU}
              onChange={(e) => setRackU(Number(e.target.value))}
              className="w-16 px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <button
            type="submit"
            className="w-full py-2 font-semibold bg-slate-900 dark:bg-[#12263A] border border-slate-200 dark:border-white/[0.12] text-white dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 rounded-xl cursor-pointer"
          >
            Create Rack
          </button>
        </form>
      )}

      <ConfirmDialog
        open={Boolean(pendingDeleteLoc)}
        title="Delete CMDB Location"
        message={`Remove "${pendingDeleteLoc?.name || ""}" from the site containment hierarchy? Racks inside will lose their location reference.`}
        confirmLabel="Delete Location"
        tone="danger"
        busy={deleting}
        onConfirm={() => void confirmDeleteLocation()}
        onCancel={() => setPendingDeleteLoc(null)}
      />
    </div>
  );
};
