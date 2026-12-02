import React from "react";
import { GitCompare, Pin, PinOff } from "lucide-react";
import { EmptyState } from "../../components/common/EmptyState";
import { StatusLabel } from "../../components/common/StatusLabel";
import { GoldenTwinCohort, WorkspaceTab } from "../../types/netvolt";

interface GoldenTwinDriftPanelProps {
  totalAssetsFallback: number;
  twinData: {
    cohorts: GoldenTwinCohort[];
    total_assets: number;
    clustered_assets: number;
    drifted_assets: number;
  } | null;
  selectedCohortKey: string | null;
  onSelectCohort: (key: string) => void;
  pinBusy: boolean;
  onPinGolden: (cohortKey: string, assetId: string) => Promise<void>;
  onUnpinGolden: (cohortKey: string) => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const GoldenTwinDriftPanel: React.FC<GoldenTwinDriftPanelProps> = ({
  totalAssetsFallback,
  twinData,
  selectedCohortKey,
  onSelectCohort,
  pinBusy,
  onPinGolden,
  onUnpinGolden,
  onNavigate,
}) => {
  const activeCohort = twinData?.cohorts.length
    ? twinData.cohorts.find((c) => c.cohort_key === selectedCohortKey) || twinData.cohorts[0]
    : null;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Peer Cohorts (2+ Hosts)</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {twinData?.cohorts.length ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Clustered Endpoints</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {twinData?.clustered_assets ?? 0}{" "}
            <span className="text-xs font-normal text-slate-400">
              / {twinData?.total_assets ?? totalAssetsFallback}
            </span>
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Aligned Twins</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-[#16A34A] mt-1">
            {(twinData?.clustered_assets ?? 0) - (twinData?.drifted_assets ?? 0)}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Drifted Outliers</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-[#D97706] mt-1">
            {twinData?.drifted_assets ?? 0}
          </div>
        </div>
      </div>

      {!twinData || twinData.cohorts.length === 0 ? (
        <EmptyState
          icon={GitCompare}
          title="Need at least 2 peer endpoints in a model or role cohort"
          description="Golden-Twin Drift automatically clusters endpoints sharing the same hardware model or role + OS family, derives the fleet consensus baseline (or your pinned Golden Master), and isolates exact firmware, kernel, package, and port drift."
          actionLabel="Run Discovery Scan"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg divide-y divide-[#E2E8F0] dark:divide-[#334155] self-start">
            <div className="px-4 py-3 text-xs font-semibold text-slate-700 dark:text-slate-200">
              Detected Hardware &amp; OS Cohorts
            </div>
            {twinData.cohorts.map((cohort) => {
              const selected = activeCohort?.cohort_key === cohort.cohort_key;
              return (
                <button
                  key={cohort.cohort_key}
                  type="button"
                  onClick={() => onSelectCohort(cohort.cohort_key)}
                  className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                    selected
                      ? "bg-blue-50/70 dark:bg-blue-950/30"
                      : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {cohort.label}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500 shrink-0">
                      {cohort.member_count} hosts
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                    <span>{cohort.grouping_basis === "hardware_model" ? "Hardware Model" : "Role & OS"}</span>
                    <span aria-hidden="true">·</span>
                    <span>{cohort.reference_source === "pinned" ? "Pinned Master" : "Consensus"}</span>
                    <span aria-hidden="true">·</span>
                    <span className={cohort.drifted_count > 0 ? "text-[#D97706] font-medium" : "text-[#16A34A]"}>
                      {cohort.drifted_count} drifted
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          {activeCohort && (
            <div className="lg:col-span-2 space-y-5">
              <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
                <div className="flex items-center justify-between gap-4 flex-wrap">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      {activeCohort.label} · Golden Baseline
                    </h2>
                    <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Reference mode:{" "}
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {activeCohort.reference_source === "pinned"
                          ? "Pinned Golden Master Endpoint"
                          : "Automated Fleet Consensus"}
                      </span>
                    </div>
                  </div>
                  {activeCohort.pinned_golden_asset_id && (
                    <button
                      type="button"
                      disabled={pinBusy}
                      onClick={() => void onUnpinGolden(activeCohort.cohort_key)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <PinOff className="w-3.5 h-3.5" />
                      <span>Reset to Fleet Consensus</span>
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs pt-2 border-t border-[#E2E8F0] dark:border-[#334155]">
                  <div>
                    <div className="text-slate-500">OS Target</div>
                    <div className="font-mono mt-0.5 truncate">
                      {activeCohort.golden_baseline.os_version || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Kernel / Build</div>
                    <div className="font-mono mt-0.5 truncate">
                      {activeCohort.golden_baseline.kernel_version || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">BIOS / Firmware</div>
                    <div className="font-mono mt-0.5 truncate">
                      {activeCohort.golden_baseline.firmware_version || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Architecture</div>
                    <div className="font-mono mt-0.5">
                      {activeCohort.golden_baseline.architecture || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Domain / Workgroup</div>
                    <div className="font-mono mt-0.5 truncate">
                      {activeCohort.golden_baseline.domain_workgroup || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Standard Open Ports</div>
                    <div className="font-mono tabular-nums mt-0.5 truncate">
                      {activeCohort.golden_baseline.common_ports.join(", ") || "-"}
                    </div>
                  </div>
                </div>
              </div>

              <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                      <th className="px-4 py-3">Endpoint</th>
                      <th className="px-4 py-3">Alignment</th>
                      <th className="px-4 py-3">Checks</th>
                      <th className="px-4 py-3">Exact Drift Findings</th>
                      <th className="px-4 py-3 text-right">Reference</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                    {activeCohort.members.map((m) => (
                      <tr key={m.asset_id} className="align-top">
                        <td className="px-4 py-3">
                          <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                            {m.ip}
                          </div>
                          <div className="text-[11px] text-slate-500">{m.hostname}</div>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <StatusLabel
                            tone={
                              m.status === "golden_reference"
                                ? "neutral"
                                : m.status === "drifted"
                                ? "warning"
                                : "nominal"
                            }
                            label={
                              m.status === "golden_reference"
                                ? "Golden Master"
                                : m.status === "drifted"
                                ? "Drifted"
                                : "Aligned"
                            }
                          />
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums whitespace-nowrap">
                          {m.matched_checks}/{m.total_checks}
                        </td>
                        <td className="px-4 py-3 space-y-1 text-[11px]">
                          {m.deltas.length === 0 &&
                          m.missing_baseline_software.length === 0 &&
                          m.version_mismatches.length === 0 &&
                          m.extra_ports.length === 0 ? (
                            <span className="text-slate-400">Matches Golden Baseline</span>
                          ) : (
                            <>
                              {m.deltas.map((d, idx) => (
                                <div key={idx} className="font-mono">
                                  <span className="font-semibold text-slate-700 dark:text-slate-200">
                                    {d.field}:
                                  </span>{" "}
                                  <span className="text-[#DC2626]">{d.actual}</span>{" "}
                                  <span className="text-slate-400">(expected {d.expected})</span>
                                </div>
                              ))}
                              {m.version_mismatches.slice(0, 4).map((v, idx) => (
                                <div key={`vm-${idx}`} className="font-mono">
                                  <span className="font-semibold">{v.name}:</span>{" "}
                                  <span className="text-[#D97706]">{v.actual}</span>{" "}
                                  <span className="text-slate-400">(expected {v.expected})</span>
                                </div>
                              ))}
                              {m.missing_baseline_software.length > 0 && (
                                <div className="text-[#D97706]">
                                  Missing baseline packages ({m.missing_baseline_software.length}):{" "}
                                  {m.missing_baseline_software
                                    .slice(0, 3)
                                    .map((s) => s.name)
                                    .join(", ")}
                                </div>
                              )}
                              {m.extra_ports.length > 0 && (
                                <div className="font-mono text-slate-500">
                                  Outlier open ports: {m.extra_ports.join(", ")}
                                </div>
                              )}
                            </>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          {m.status !== "golden_reference" && (
                            <button
                              type="button"
                              disabled={pinBusy}
                              onClick={() => void onPinGolden(activeCohort.cohort_key, m.asset_id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium border border-[#E2E8F0] dark:border-[#334155] rounded hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                            >
                              <Pin className="w-3 h-3" />
                              <span>Pin Master</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
