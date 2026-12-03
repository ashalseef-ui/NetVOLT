import React, { useEffect, useState } from "react";
import { apiFetch } from "../api/client";
import {
  Asset,
  CmdbConnection,
  CmdbLocation,
  CmdbRack,
  ImpactReport,
} from "../types/netvolt";
import { CircuitsImpactPanel } from "./cmdb/CircuitsImpactPanel";
import { LocationsRacksPanel } from "./cmdb/LocationsRacksPanel";
import { RackElevationPanel } from "./cmdb/RackElevationPanel";

export const CmdbView: React.FC = () => {
  const [locations, setLocations] = useState<CmdbLocation[]>([]);
  const [racks, setRacks] = useState<CmdbRack[]>([]);
  const [connections, setConnections] = useState<CmdbConnection[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedRackId, setSelectedRackId] = useState<string>("");
  const [rackLocId, setRackLocId] = useState<string>("");
  const [impact, setImpact] = useState<ImpactReport | null>(null);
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
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load CMDB state");
    }
  };

  useEffect(() => {
    void loadCmdb();
  }, []);

  const runImpact = async (targetType: "asset" | "rack", targetId: string) => {
    setErrorMsg(null);
    try {
      const res = await apiFetch<ImpactReport>("/api/cmdb/impact", {
        method: "POST",
        body: JSON.stringify({ target_type: targetType, target_id: targetId }),
      });
      setImpact(res);
    } catch (err: any) {
      setErrorMsg(err?.message || "Impact analysis failed");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Kuwaiba CMDB, Racks &amp; Impact Analysis
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Model hierarchical sites, rack U-elevations, physical fiber/copper cables, and simulate downstream blast radius.
        </p>
      </div>

      {errorMsg && (
        <div className="p-3 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <LocationsRacksPanel
          locations={locations}
          rackLocId={rackLocId}
          setRackLocId={setRackLocId}
          onRefresh={loadCmdb}
          onError={setErrorMsg}
        />

        <RackElevationPanel
          racks={racks}
          assets={assets}
          selectedRackId={selectedRackId}
          setSelectedRackId={setSelectedRackId}
          onRefresh={loadCmdb}
          onRunImpact={runImpact}
          onError={setErrorMsg}
        />

        <CircuitsImpactPanel
          connections={connections}
          assets={assets}
          impact={impact}
          onRefresh={loadCmdb}
          onRunImpact={runImpact}
          onError={setErrorMsg}
        />
      </div>
    </div>
  );
};
