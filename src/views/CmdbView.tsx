import React, { useEffect, useMemo, useState } from "react";
import { MapPin, RotateCcw, Server } from "lucide-react";
import { apiFetch } from "../api/client";
import { ToastMessage } from "../components/common/ToastContainer";
import {
  Asset,
  CmdbConnection,
  CmdbLocation,
  CmdbRack,
  ImpactReport,
} from "../types/netvolt";
import { formatHumanError } from "../utils/cockpit";
import { CircuitsImpactPanel } from "./cmdb/CircuitsImpactPanel";
import { LocationsRacksPanel } from "./cmdb/LocationsRacksPanel";
import { RackElevationPanel } from "./cmdb/RackElevationPanel";

interface CmdbViewProps {
  userRole?: "admin" | "viewer" | null;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefreshAll?: () => Promise<void>;
}

interface CmdbUndoEntry {
  label: string;
  ip: string;
  rack_id: string | null;
  rack_u_start: number | null;
  rack_u_height: number | null;
  location_id: string | null;
}

const CRITICAL_ROLES = new Set(["router", "switch", "firewall", "plc", "scada", "ups"]);

export const CmdbView: React.FC<CmdbViewProps> = ({
  userRole = "admin",
  onOpenAssetDrawer,
  onNotify,
  onRefreshAll,
}) => {
  const [locations, setLocations] = useState<CmdbLocation[]>([]);
  const [racks, setRacks] = useState<CmdbRack[]>([]);
  const [connections, setConnections] = useState<CmdbConnection[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedSiteId, setSelectedSiteId] = useState<string>("all");
  const [selectedRackId, setSelectedRackId] = useState<string>("");
  const [rackLocId, setRackLocId] = useState<string>("");
  const [impact, setImpact] = useState<ImpactReport | null>(null);
  const [undoStack, setUndoStack] = useState<CmdbUndoEntry[]>([]);
  const [undoing, setUndoing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadCmdb = async () => {
    try {
      const res = await apiFetch<{
        locations: CmdbLocation[];
        racks: CmdbRack[];
        connections: CmdbConnection[];
        assets: Asset[];
      }>("/api/cmdb/state");
      setLocations(res.locations || []);
      setRacks(res.racks || []);
      setConnections(res.connections || []);
      setAssets(res.assets || []);
      if ((!selectedRackId || !res.racks?.some((r) => r.id === selectedRackId)) && res.racks?.length > 0) {
        setSelectedRackId(res.racks[0].id);
      }
      if ((!rackLocId || !res.locations?.some((l) => l.id === rackLocId)) && res.locations?.length > 0) {
        setRackLocId(res.locations[0].id);
      }
    } catch (err: unknown) {
      setErrorMsg(formatHumanError(err, "Failed to load CMDB state"));
    }
  };

  useEffect(() => {
    void loadCmdb();
  }, []);

  const handleRefresh = async () => {
    await loadCmdb();
    if (onRefreshAll) await onRefreshAll();
  };

  const runImpact = async (targetType: "asset" | "rack", targetId: string) => {
    setErrorMsg(null);
    try {
      const res = await apiFetch<ImpactReport>("/api/cmdb/impact", {
        method: "POST",
        body: JSON.stringify({ target_type: targetType, target_id: targetId }),
      });
      setImpact(res);
    } catch (err: unknown) {
      setErrorMsg(formatHumanError(err, "Impact analysis failed"));
    }
  };

  const pushUndoSnapshot = (asset: Asset, actionLabel: string) => {
    setUndoStack((prev) => [
      {
        label: `${actionLabel}: ${asset.hostname || asset.ip}`,
        ip: asset.ip,
        rack_id: asset.rack_id ?? null,
        rack_u_start: asset.rack_u_start ?? null,
        rack_u_height: asset.rack_u_height ?? null,
        location_id: asset.location_id ?? null,
      },
      ...prev.slice(0, 14),
    ]);
  };

  const handleUndoLastEdit = async () => {
    const latest = undoStack[0];
    if (!latest || isViewer || undoing) return;
    setUndoing(true);
    setErrorMsg(null);
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(latest.ip)}`, {
        method: "PUT",
        body: JSON.stringify({
          rack_id: latest.rack_id,
          rack_u_start: latest.rack_u_start,
          rack_u_height: latest.rack_u_height,
          location_id: latest.location_id,
        }),
      });
      setUndoStack((prev) => prev.slice(1));
      onNotify?.({ tone: "info", title: "Reverted CMDB placement", detail: latest.label });
      await handleRefresh();
    } catch (err: unknown) {
      setErrorMsg(formatHumanError(err, "Failed to undo CMDB edit"));
    } finally {
      setUndoing(false);
    }
  };

  const impactedAssetIds = useMemo(() => {
    const set = new Set<string>();
    if (!impact) return set;
    for (const a of impact.directly_affected_assets) set.add(a.id);
    for (const d of impact.downstream_assets) set.add(d.asset.id);
    return set;
  }, [impact]);

  // Helper to collect descendant location ids for hierarchical Site filtering
  const scopedLocationIds = useMemo(() => {
    if (selectedSiteId === "all") return null;
    const set = new Set<string>([selectedSiteId]);
    let added = true;
    while (added) {
      added = false;
      for (const loc of locations) {
        if (loc.parent_id && set.has(loc.parent_id) && !set.has(loc.id)) {
          set.add(loc.id);
          added = true;
        }
      }
    }
    return set;
  }, [locations, selectedSiteId]);

  const scopedRacks = useMemo(() => {
    if (!scopedLocationIds) return racks;
    return racks.filter((r) => scopedLocationIds.has(r.location_id));
  }, [racks, scopedLocationIds]);

  const scopedAssets = useMemo(() => {
    if (!scopedLocationIds) return assets;
    const rackSet = new Set(scopedRacks.map((r) => r.id));
    return assets.filter(
      (a) => (a.location_id && scopedLocationIds.has(a.location_id)) || (a.rack_id && rackSet.has(a.rack_id))
    );
  }, [assets, scopedLocationIds, scopedRacks]);

  const siteSummaries = useMemo(() => {
    return locations.map((loc) => {
      const locRacks = racks.filter((r) => r.location_id === loc.id);
      const locRackIds = new Set(locRacks.map((r) => r.id));
      const locAssets = assets.filter(
        (a) => a.location_id === loc.id || (a.rack_id && locRackIds.has(a.rack_id))
      );
      const upCount = locAssets.filter((a) => a.state === "up").length;
      const critCount = locAssets.filter((a) => CRITICAL_ROLES.has(a.role)).length;
      const healthPct = locAssets.length > 0 ? Math.round((upCount / locAssets.length) * 100) : 0;
      const latestSeen = locAssets
        .map((a) => a.last_seen)
        .filter(Boolean)
        .sort()
        .slice(-1)[0];

      return {
        loc,
        rackCount: locRacks.length,
        assetCount: locAssets.length,
        upCount,
        critCount,
        healthPct,
        latestSeen,
      };
    });
  }, [locations, racks, assets]);

  const isViewer = userRole === "viewer";

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Visual CMDB Infrastructure Board
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
            Interactive site/room boards, drag-and-drop rack U elevations, power &amp; collision meters, and outage impact simulation.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {!isViewer && undoStack.length > 0 && (
            <button
              type="button"
              disabled={undoing}
              onClick={() => void handleUndoLastEdit()}
              className="px-3 py-1.5 text-xs font-medium rounded-xl border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] text-slate-800 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE]" />
              <span>Undo: {undoStack[0].label}</span>
            </button>
          )}
          {selectedSiteId !== "all" && (
            <button
              type="button"
              onClick={() => setSelectedSiteId("all")}
              className="px-3 py-1.5 text-xs font-medium rounded-xl border border-cyan-500/40 bg-cyan-50/60 dark:bg-[#22D3EE]/10 text-cyan-700 dark:text-[#22D3EE] cursor-pointer whitespace-nowrap"
            >
              Show All Sites
            </button>
          )}
          {impact && (
            <button
              type="button"
              onClick={() => setImpact(null)}
              className="px-3 py-1.5 text-xs font-medium rounded-xl border border-rose-400/50 bg-rose-500/10 text-rose-600 dark:text-[#FB7185] cursor-pointer whitespace-nowrap"
            >
              Clear Impact Highlight ({impact.total_impacted_count})
            </button>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {errorMsg}
        </div>
      )}

      {/* Interactive Site & Room Boards */}
      {siteSummaries.length > 0 && (
        <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4" aria-label="Site health summaries">
          {siteSummaries.map((s) => {
            const active = selectedSiteId === s.loc.id;
            return (
              <button
                key={s.loc.id}
                type="button"
                onClick={() => {
                  const next = active ? "all" : s.loc.id;
                  setSelectedSiteId(next);
                  const firstRack = racks.find((r) => r.location_id === s.loc.id);
                  if (firstRack && !active) setSelectedRackId(firstRack.id);
                }}
                className={`text-left rounded-2xl border p-4 space-y-2.5 transition-colors cursor-pointer ${
                  active
                    ? "border-cyan-500 dark:border-[#22D3EE] bg-cyan-50/60 dark:bg-[#22D3EE]/10"
                    : "border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                      <MapPin className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                      <span className="truncate">{s.loc.name}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-0.5 capitalize">
                      {s.loc.location_type} · {s.rackCount} rack(s)
                    </div>
                  </div>
                  <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC] inline-flex items-center gap-1">
                    <Server className="w-3 h-3 text-slate-400" />
                    {s.assetCount}
                  </span>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] tabular-nums">
                    <span className="text-emerald-600 dark:text-[#34D399]">
                      {s.assetCount > 0 ? `${s.upCount}/${s.assetCount} reachable` : "No mounted assets"}
                    </span>
                    <span className="font-mono text-slate-500 dark:text-[#94A3B8]">
                      {s.critCount} critical infra
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-100 dark:bg-[#12263A] overflow-hidden">
                    <div
                      className="h-full bg-emerald-500 dark:bg-[#34D399]"
                      style={{ width: `${s.healthPct}%` }}
                    />
                  </div>
                </div>

                <div className="text-[10px] font-mono text-slate-400 dark:text-[#64748B]">
                  {s.latestSeen ? `Last telemetry: ${new Date(s.latestSeen).toLocaleString()}` : "Click to scope site board"}
                </div>
              </button>
            );
          })}
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <LocationsRacksPanel
          locations={locations}
          rackLocId={rackLocId}
          setRackLocId={setRackLocId}
          isViewer={isViewer}
          onRefresh={handleRefresh}
          onError={setErrorMsg}
        />

        <RackElevationPanel
          racks={scopedRacks}
          assets={scopedAssets}
          allAssets={assets}
          connections={connections}
          selectedRackId={selectedRackId}
          setSelectedRackId={setSelectedRackId}
          impactedAssetIds={impactedAssetIds}
          isViewer={isViewer}
          onBeforeRackEdit={pushUndoSnapshot}
          onRefresh={handleRefresh}
          onRunImpact={runImpact}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onError={setErrorMsg}
        />

        <CircuitsImpactPanel
          connections={connections}
          assets={assets}
          impact={impact}
          isViewer={isViewer}
          onRefresh={handleRefresh}
          onRunImpact={runImpact}
          onOpenAssetDrawer={onOpenAssetDrawer}
          onError={setErrorMsg}
        />
      </div>
    </div>
  );
};
