import React, { useCallback, useEffect, useState } from "react";
import { Activity, Cpu, Ghost, GitCompare, ShieldAlert } from "lucide-react";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import {
  AppDependencyMapResponse,
  Asset,
  GhostArtifactsResponse,
  GoldenTwinCohort,
  WorkspaceTab,
} from "../types/netvolt";
import { AppDependencyPanel } from "./endpointIntel/AppDependencyPanel";
import { GhostSoftwarePanel } from "./endpointIntel/GhostSoftwarePanel";
import { GoldenTwinDriftPanel } from "./endpointIntel/GoldenTwinDriftPanel";
import { PatchSimulatorPanel } from "./endpointIntel/PatchSimulatorPanel";

interface EndpointIntelViewProps {
  assets: Asset[];
  onNavigate: (tab: WorkspaceTab) => void;
}

type IntelTab = "drift" | "dependencies" | "simulator" | "ghosts";

export const EndpointIntelView: React.FC<EndpointIntelViewProps> = ({
  assets,
  onNavigate,
}) => {
  const [subTab, setSubTab] = useState<IntelTab>("drift");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [twinData, setTwinData] = useState<{
    cohorts: GoldenTwinCohort[];
    total_assets: number;
    clustered_assets: number;
    drifted_assets: number;
  } | null>(null);
  const [selectedCohortKey, setSelectedCohortKey] = useState<string | null>(null);
  const [pinBusy, setPinBusy] = useState(false);

  const [depMap, setDepMap] = useState<AppDependencyMapResponse | null>(null);
  const [ghostData, setGhostData] = useState<GhostArtifactsResponse | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [twins, deps, ghosts] = await Promise.all([
        apiFetch("/api/endpoints/golden-twins"),
        apiFetch("/api/endpoints/dependency-map"),
        apiFetch("/api/endpoints/ghost-software"),
      ]);
      setTwinData(twins);
      setDepMap(deps);
      setGhostData(ghosts);
      if (twins.cohorts?.length > 0) {
        setSelectedCohortKey((prev) =>
          prev && twins.cohorts.some((c: GoldenTwinCohort) => c.cohort_key === prev)
            ? prev
            : twins.cohorts[0].cohort_key
        );
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load endpoint intelligence data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, assets.length]);

  const handlePinGolden = async (cohortKey: string, assetId: string) => {
    setPinBusy(true);
    try {
      await apiFetch("/api/endpoints/golden-twins/pin", {
        method: "POST",
        body: JSON.stringify({ cohort_key: cohortKey, golden_asset_id: assetId }),
      });
      await loadAll();
    } finally {
      setPinBusy(false);
    }
  };

  const handleUnpinGolden = async (cohortKey: string) => {
    setPinBusy(true);
    try {
      await apiFetch(
        `/api/endpoints/golden-twins/pin?cohort_key=${encodeURIComponent(cohortKey)}`,
        { method: "DELETE" }
      );
      await loadAll();
    } finally {
      setPinBusy(false);
    }
  };

  if (assets.length === 0 && !loading) {
    return (
      <EmptyState
        icon={Cpu}
        title="No endpoints discovered yet"
        description="Run a discovery scan with SSH, WinRM, SNMP, or OT probes to unlock Golden-Twin Drift analysis, Process-to-Peer dependency mapping, Pre-Patch simulations, and Ghost Software detection."
        actionLabel="Open Discovery"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Endpoint Intelligence &amp; Readiness
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Golden-Twin fleet drift, live process-to-peer dependency mapping, pre-patch compatibility simulation, and unmanaged ghost runtime detection.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-x-auto">
          {[
            { id: "drift" as IntelTab, label: "Golden-Twin Drift", icon: GitCompare },
            { id: "dependencies" as IntelTab, label: "App Dependency Map", icon: Activity },
            { id: "simulator" as IntelTab, label: "Pre-Patch Simulator", icon: ShieldAlert },
            { id: "ghosts" as IntelTab, label: "Ghost Software Hunter", icon: Ghost },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = subTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSubTab(tab.id)}
                className={`inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? "bg-white dark:bg-[#1E293B] text-slate-900 dark:text-slate-100 shadow-xs"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {error && (
        <div className="p-3 text-xs text-[#DC2626] bg-red-50 dark:bg-red-950/30 border border-[#DC2626]/40 rounded-md">
          {error}
        </div>
      )}

      {subTab === "drift" && (
        <GoldenTwinDriftPanel
          totalAssetsFallback={assets.length}
          twinData={twinData}
          selectedCohortKey={selectedCohortKey}
          onSelectCohort={setSelectedCohortKey}
          pinBusy={pinBusy}
          onPinGolden={handlePinGolden}
          onUnpinGolden={handleUnpinGolden}
          onNavigate={onNavigate}
        />
      )}

      {subTab === "dependencies" && (
        <AppDependencyPanel depMap={depMap} onNavigate={onNavigate} />
      )}

      {subTab === "simulator" && (
        <PatchSimulatorPanel totalAssetCount={assets.length} onError={setError} />
      )}

      {subTab === "ghosts" && (
        <GhostSoftwarePanel ghostData={ghostData} onNavigate={onNavigate} />
      )}
    </div>
  );
};
