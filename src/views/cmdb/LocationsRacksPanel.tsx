import React, { useState } from "react";
import { Trash2 } from "lucide-react";
import { apiFetch } from "../../api/client";
import { CmdbLocation } from "../../types/netvolt";

interface LocationsRacksPanelProps {
  locations: CmdbLocation[];
  rackLocId: string;
  setRackLocId: (v: string) => void;
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const LocationsRacksPanel: React.FC<LocationsRacksPanelProps> = ({
  locations,
  rackLocId,
  setRackLocId,
  onRefresh,
  onError,
}) => {
  const [locName, setLocName] = useState("");
  const [locType, setLocType] = useState<CmdbLocation["location_type"]>("site");
  const [locParentId, setLocParentId] = useState("");

  const [rackName, setRackName] = useState("");
  const [rackU, setRackU] = useState(42);

  const handleCreateLocation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!locName.trim()) return;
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
    } catch (err: any) {
      onError(err?.message || "Failed to add location");
    }
  };

  const handleDeleteLocation = async (id: string) => {
    onError(null);
    try {
      await apiFetch(`/api/cmdb/locations/${encodeURIComponent(id)}`, { method: "DELETE" });
      await onRefresh();
    } catch (err: any) {
      onError(err?.message || "Failed to delete location");
    }
  };

  const handleCreateRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rackName.trim() || !rackLocId) return;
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
    } catch (err: any) {
      onError(err?.message || "Failed to create rack cabinet");
    }
  };

  return (
    <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-5">
      <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
        Location Containment Hierarchy
      </h2>

      <form onSubmit={handleCreateLocation} className="space-y-2 text-xs">
        <input
          type="text"
          placeholder="Location name (e.g. HQ Data Center)"
          value={locName}
          onChange={(e) => setLocName(e.target.value)}
          className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
        />
        <div className="flex gap-2">
          <select
            aria-label="Location type"
            value={locType}
            onChange={(e) => setLocType(e.target.value as CmdbLocation["location_type"])}
            className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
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
            className="flex-1 px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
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
          className="w-full py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
        >
          Add Location
        </button>
      </form>

      {locations.length > 0 && (
        <div className="divide-y divide-[#E2E8F0] dark:divide-[#334155] text-xs">
          {locations.map((loc) => (
            <div key={loc.id} className="py-2 flex items-center justify-between">
              <div>
                <span className="font-medium">{loc.name}</span>{" "}
                <span className="text-slate-500">· {loc.location_type}</span>
              </div>
              <button
                type="button"
                aria-label={`Delete location ${loc.name}`}
                onClick={() => void handleDeleteLocation(loc.id)}
                className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}

      {locations.length > 0 && (
        <form
          onSubmit={handleCreateRack}
          className="pt-4 border-t border-[#E2E8F0] dark:border-[#334155] space-y-2 text-xs"
        >
          <h3 className="font-semibold">Add Rack Cabinet</h3>
          <select
            aria-label="Rack location"
            value={rackLocId}
            onChange={(e) => setRackLocId(e.target.value)}
            className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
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
              className="flex-1 px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            />
            <input
              type="number"
              min={4}
              max={60}
              aria-label="Total rack units"
              value={rackU}
              onChange={(e) => setRackU(Number(e.target.value))}
              className="w-16 px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            />
          </div>
          <button
            type="submit"
            className="w-full py-1.5 font-medium bg-slate-900 dark:bg-slate-700 text-white rounded cursor-pointer"
          >
            Create Rack
          </button>
        </form>
      )}
    </div>
  );
};
