import React, { useEffect, useState } from "react";
import { AlertTriangle, Database, Plus, Trash2 } from "lucide-react";
import {
  Asset,
  CmdbConnection,
  CmdbLocation,
  CmdbRack,
  ImpactReport,
} from "../types/netvolt";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";

export const CmdbView: React.FC = () => {
  const [locations, setLocations] = useState<CmdbLocation[]>([]);
  const [racks, setRacks] = useState<CmdbRack[]>([]);
  const [connections, setConnections] = useState<CmdbConnection[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedRackId, setSelectedRackId] = useState<string>("");
  const [impact, setImpact] = useState<ImpactReport | null>(null);

  // Location form
  const [locName, setLocName] = useState("");
  const [locType, setLocType] = useState<CmdbLocation["location_type"]>("site");
  const [locParentId, setLocParentId] = useState("");

  // Rack form
  const [rackName, setRackName] = useState("");
  const [rackLocId, setRackLocId] = useState("");
  const [rackU, setRackU] = useState(42);

  // Rack assign form
  const [assignAssetId, setAssignAssetId] = useState("");
  const [assignUStart, setAssignUStart] = useState(40);
  const [assignUHeight, setAssignUHeight] = useState(2);

  // Circuit/Cable form
  const [connName, setConnName] = useState("");
  const [connType, setConnType] = useState("fiber");
  const [connSrc, setConnSrc] = useState("");
  const [connSrcPort, setConnSrcPort] = useState("SFP+1");
  const [connTgt, setConnTgt] = useState("");
  const [connTgtPort, setConnTgtPort] = useState("eth0");
  const [connVlan, setConnVlan] = useState("");

  const loadCmdb = async () => {
    const res = await apiFetch("/api/cmdb/state");
    setLocations(res.locations || []);
    setRacks(res.racks || []);
    setConnections(res.connections || []);
    setAssets(res.assets || []);
    if (!selectedRackId && res.racks?.length > 0) {
      setSelectedRackId(res.racks[0].id);
    }
    if (!rackLocId && res.locations?.length > 0) {
      setRackLocId(res.locations[0].id);
    }
  };

  useEffect(() => {
    void loadCmdb();
  }, []);

  const handleCreateLocation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!locName.trim()) return;
    await apiFetch("/api/cmdb/locations", {
      method: "POST",
      body: JSON.stringify({
        name: locName,
        location_type: locType,
        parent_id: locParentId || null,
      }),
    });
    setLocName("");
    await loadCmdb();
  };

  const handleCreateRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rackName.trim() || !rackLocId) return;
    await apiFetch("/api/cmdb/racks", {
      method: "POST",
      body: JSON.stringify({
        location_id: rackLocId,
        name: rackName,
        total_u: rackU,
      }),
    });
    setRackName("");
    await loadCmdb();
  };

  const handleAssignRack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assignAssetId || !selectedRackId) return;
    await apiFetch("/api/cmdb/rack-assign", {
      method: "POST",
      body: JSON.stringify({
        asset_id: assignAssetId,
        rack_id: selectedRackId,
        rack_u_start: assignUStart,
        rack_u_height: assignUHeight,
      }),
    });
    await loadCmdb();
  };

  const handleCreateConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connName.trim() || !connSrc || !connTgt) return;
    await apiFetch("/api/cmdb/connections", {
      method: "POST",
      body: JSON.stringify({
        name: connName,
        connection_type: connType,
        source_asset_id: connSrc,
        source_port: connSrcPort,
        target_asset_id: connTgt,
        target_port: connTgtPort,
        vlan_id: connVlan ? Number(connVlan) : null,
      }),
    });
    setConnName("");
    await loadCmdb();
  };

  const runImpact = async (targetType: "asset" | "rack", targetId: string) => {
    const res = await apiFetch<ImpactReport>("/api/cmdb/impact", {
      method: "POST",
      body: JSON.stringify({ target_type: targetType, target_id: targetId }),
    });
    setImpact(res);
  };

  const activeRack = racks.find((r) => r.id === selectedRackId) || null;
  const rackAssets = assets.filter((a) => a.rack_id === selectedRackId);
  const assetById = new Map(assets.map((a) => [a.id, a]));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Kuwaiba CMDB, Racks & Impact Analysis
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Model hierarchical sites, rack U-elevations, physical fiber/copper cables, and simulate downstream blast radius.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Column 1: Locations & Racks Tree */}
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
                value={locType}
                onChange={(e) => setLocType(e.target.value as any)}
                className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              >
                <option value="region">Region</option>
                <option value="site">Site</option>
                <option value="building">Building</option>
                <option value="floor">Floor</option>
                <option value="room">Room</option>
              </select>
              <select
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
                    onClick={() => void apiFetch(`/api/cmdb/locations/${loc.id}`, { method: "DELETE" }).then(loadCmdb)}
                    className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* Create Rack */}
          {locations.length > 0 && (
            <form onSubmit={handleCreateRack} className="pt-4 border-t border-[#E2E8F0] dark:border-[#334155] space-y-2 text-xs">
              <h3 className="font-semibold">Add Rack Cabinet</h3>
              <select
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

        {/* Column 2: Rack Elevation Grid */}
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Rack Elevation Grid
            </h2>
            {racks.length > 0 && (
              <select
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
              <form onSubmit={handleAssignRack} className="grid grid-cols-4 gap-2 text-xs">
                <select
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
                onClick={() => void runImpact("rack", activeRack.id)}
                className="w-full py-2 text-xs font-medium text-[#DC2626] border border-[#DC2626]/40 rounded-md inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Simulate Rack Power Failure Impact</span>
              </button>
            </>
          )}
        </div>

        {/* Column 3: Cables/Circuits & Impact Analysis */}
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Cables, Circuits & Impact Analysis
          </h2>

          <form onSubmit={handleCreateConnection} className="space-y-2 text-xs">
            <input
              type="text"
              placeholder="Circuit / Patch label"
              value={connName}
              onChange={(e) => setConnName(e.target.value)}
              className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={connType}
                onChange={(e) => setConnType(e.target.value)}
                className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              >
                <option value="fiber">Fiber Patch</option>
                <option value="copper">Copper Cat6A</option>
                <option value="uplink">Trunk Uplink</option>
                <option value="vlan_circuit">VLAN Circuit</option>
                <option value="wan_circuit">WAN MPLS</option>
                <option value="power">PDU Power Feed</option>
              </select>
              <input
                type="number"
                placeholder="VLAN ID"
                value={connVlan}
                onChange={(e) => setConnVlan(e.target.value)}
                className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <select
                value={connSrc}
                onChange={(e) => setConnSrc(e.target.value)}
                className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              >
                <option value="">Source Asset...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip}
                  </option>
                ))}
              </select>
              <input
                type="text"
                placeholder="Port"
                value={connSrcPort}
                onChange={(e) => setConnSrcPort(e.target.value)}
                className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <select
                value={connTgt}
                onChange={(e) => setConnTgt(e.target.value)}
                className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              >
                <option value="">Target Asset...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip}
                  </option>
                ))}
              </select>
              <input
                type="text"
                placeholder="Port"
                value={connTgtPort}
                onChange={(e) => setConnTgtPort(e.target.value)}
                className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
              />
            </div>
            <button
              type="submit"
              className="w-full py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
            >
              Add CMDB Connection
            </button>
          </form>

          {connections.length > 0 && (
            <div className="divide-y divide-[#E2E8F0] dark:divide-[#334155] text-xs max-h-40 overflow-y-auto">
              {connections.map((c) => (
                <div key={c.id} className="py-2 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium truncate">{c.name} ({c.connection_type})</div>
                    <div className="font-mono text-[11px] text-slate-500 truncate">
                      {assetById.get(c.source_asset_id)?.hostname || c.source_asset_id} [{c.source_port}] -&gt;{" "}
                      {assetById.get(c.target_asset_id)?.hostname || c.target_asset_id} [{c.target_port}]
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void apiFetch(`/api/cmdb/connections/${c.id}`, { method: "DELETE" }).then(loadCmdb)}
                    className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* Simulate Switch/Node Outage */}
          {assets.length > 0 && (
            <div className="pt-3 border-t border-[#E2E8F0] dark:border-[#334155] space-y-2 text-xs">
              <div className="font-semibold">Simulate Switch / Asset Outage</div>
              <div className="flex gap-2">
                <select
                  onChange={(e) => {
                    if (e.target.value) void runImpact("asset", e.target.value);
                  }}
                  defaultValue=""
                  className="flex-1 px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                >
                  <option value="">Pick node to simulate failure...</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.hostname || a.ip} ({a.role})
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}

          {impact && (
            <div className="p-3 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md space-y-2 text-xs">
              <div className="font-semibold text-[#DC2626] dark:text-red-300">
                Impact Report: {impact.root_label} ({impact.total_impacted_count} impacted)
              </div>
              {impact.downstream_assets.length === 0 ? (
                <div className="text-slate-600 dark:text-slate-300">
                  No downstream dependent assets found.
                </div>
              ) : (
                <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px]">
                  {impact.downstream_assets.map((d) => (
                    <div key={d.asset.id}>
                      [Hop {d.hop_distance}] {d.asset.hostname || d.asset.ip} ({d.asset.ip})
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
