import React from "react";
import { GitCompare, Info, Pin, PinOff } from "lucide-react";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { GoldenTwinCohort, WorkspaceTab } from "../../shared/types/netvolt";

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
  isViewer?: boolean;
  onPinGolden: (cohortKey: string, assetId: string) => Promise<void>;
  onUnpinGolden: (cohortKey: string) => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

export const GoldenTwinDriftPanel: React.FC<GoldenTwinDriftPanelProps> = ({
  totalAssetsFallback,
  twinData,
  selectedCohortKey,
  onSelectCohort,
  pinBusy,
  isViewer = false,
  onPinGolden,
  onUnpinGolden,
  onNavigate,
  onOpenAssetDrawer,
}) => {
  const activeCohort = twinData?.cohorts.length
    ? twinData.cohorts.find((c) => c.cohort_key === selectedCohortKey) || twinData.cohorts[0]
    : null;

  const clustered = twinData?.clustered_assets ?? 0;
  const drifted = twinData?.drifted_assets ?? 0;
  const aligned = Math.max(0, clustered - drifted);
  const alignedPct = clustered > 0 ? Math.round((aligned / clustered) * 100) : 0;

  return (
    <div className="space-y-5">
      {/* Why this matters + parity distribution bar */}
      <div className="rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-[#94A3B8] max-w-2xl">
          <Info className="w-4 h-4 text-violet-600 dark:text-[#A78BFA] shrink-0 mt-0.5" />
          <span>
            <strong className="text-slate-900 dark:text-[#F8FAFC]">Why this matters:</strong>{" "}
            Peer hosts running the same hardware or OS role should converge on identical BIOS, kernel, and baseline packages. Outliers signal unpatched vulnerabilities or undocumented configuration changes.
          </span>
        </div>
        {clustered > 0 && (
          <div className="w-full lg:w-72 shrink-0 space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
              <span className="text-emerald-600 dark:text-[#34D399]">{aligned} aligned ({alignedPct}%)</span>
              <span className="text-amber-600 dark:text-[#FBBF24]">{drifted} drifted</span>
            </div>
            <div className="h-2 rounded-full bg-amber-500/25 overflow-hidden flex">
              <div
                className="h-full bg-emerald-500 dark:bg-[#34D399]"
                style={{ width: `${alignedPct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Peer Cohorts (2+ Hosts)</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {twinData?.cohorts.length ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Clustered Endpoints</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {clustered}{" "}
            <span className="text-xs font-normal text-slate-400">
              / {twinData?.total_assets ?? totalAssetsFallback}
            </span>
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Aligned Twins</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-emerald-600 dark:text-[#34D399] mt-1">
            {aligned}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Drifted Outliers</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-amber-600 dark:text-[#FBBF24] mt-1">
            {drifted}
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
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl divide-y divide-slate-200 dark:divide-white/[0.06] self-start overflow-hidden">
            <div className="px-4 py-3 text-xs font-semibold text-slate-800 dark:text-[#F8FAFC]">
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
                      ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                      : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                      {cohort.label}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-[#94A3B8] shrink-0">
                      {cohort.member_count} hosts
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-[#94A3B8] mt-1">
                    <span>{cohort.grouping_basis === "hardware_model" ? "Hardware Model" : "Role & OS"}</span>
                    <span aria-hidden="true">·</span>
                    <span>{cohort.reference_source === "pinned" ? "Pinned Master" : "Consensus"}</span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={
                        cohort.drifted_count > 0
                          ? "text-amber-600 dark:text-[#FBBF24] font-medium"
                          : "text-emerald-600 dark:text-[#34D399]"
                      }
                    >
                      {cohort.drifted_count} drifted
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          {activeCohort && (
            <div className="lg:col-span-2 space-y-5">
              <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
                <div className="flex items-center justify-between gap-4 flex-wrap">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.label} · Golden Baseline
                    </h2>
                    <div className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
                      Reference mode:{" "}
                      <span className="font-medium text-slate-800 dark:text-[#E2E8F0]">
                        {activeCohort.reference_source === "pinned"
                          ? "Pinned Golden Master Endpoint"
                          : "Automated Fleet Consensus"}
                      </span>
                    </div>
                  </div>
                  {activeCohort.pinned_golden_asset_id && !isViewer && (
                    <button
                      type="button"
                      disabled={pinBusy}
                      onClick={() => void onUnpinGolden(activeCohort.cohort_key)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.05] cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <PinOff className="w-3.5 h-3.5" />
                      <span>Reset to Fleet Consensus</span>
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">OS Target</div>
                    <div className="font-mono mt-0.5 truncate text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.os_version || "N/A"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">Kernel / Build</div>
                    <div className="font-mono mt-0.5 truncate text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.kernel_version || "N/A"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">BIOS / Firmware</div>
                    <div className="font-mono mt-0.5 truncate text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.firmware_version || "N/A"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">Architecture</div>
                    <div className="font-mono mt-0.5 text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.architecture || "N/A"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">Domain / Workgroup</div>
                    <div className="font-mono mt-0.5 truncate text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.domain_workgroup || "N/A"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-[#64748B]">Standard Open Ports</div>
                    <div className="font-mono tabular-nums mt-0.5 truncate text-slate-900 dark:text-[#F8FAFC]">
                      {activeCohort.golden_baseline.common_ports.join(", ") || "N/A"}
                    </div>
                  </div>
                </div>
              </div>

              {/* Side-by-Side Comparison Matrix */}
              {activeCohort.members.length > 0 && (() => {
                const matrixMembers = activeCohort.members.slice(0, 6);
                const getDeltaValue = (m: (typeof matrixMembers)[number], fieldPattern: RegExp, fallback: string) => {
                  const found = m.deltas.find((d) => fieldPattern.test(d.field));
                  return found ? { value: found.actual || "N/A", drifted: true } : { value: fallback || "N/A", drifted: false };
                };

                const rows: Array<{
                  label: string;
                  baseline: string;
                  cells: Array<{ value: string; drifted: boolean }>;
                }> = [
                  {
                    label: "OS Version",
                    baseline: activeCohort.golden_baseline.os_version || "N/A",
                    cells: matrixMembers.map((m) =>
                      getDeltaValue(m, /^os/i, activeCohort.golden_baseline.os_version)
                    ),
                  },
                  {
                    label: "Kernel / Build",
                    baseline: activeCohort.golden_baseline.kernel_version || "N/A",
                    cells: matrixMembers.map((m) =>
                      getDeltaValue(m, /kernel/i, activeCohort.golden_baseline.kernel_version)
                    ),
                  },
                  {
                    label: "BIOS / Firmware",
                    baseline: activeCohort.golden_baseline.firmware_version || "N/A",
                    cells: matrixMembers.map((m) =>
                      getDeltaValue(m, /firmware|bios/i, activeCohort.golden_baseline.firmware_version)
                    ),
                  },
                  {
                    label: "Architecture",
                    baseline: activeCohort.golden_baseline.architecture || "N/A",
                    cells: matrixMembers.map((m) =>
                      getDeltaValue(m, /arch/i, activeCohort.golden_baseline.architecture)
                    ),
                  },
                  {
                    label: "Open Ports",
                    baseline: activeCohort.golden_baseline.common_ports.join(", ") || "N/A",
                    cells: matrixMembers.map((m) => {
                      const base = activeCohort.golden_baseline.common_ports;
                      if (m.extra_ports.length > 0) {
                        const combined = Array.from(new Set([...base, ...m.extra_ports])).sort((a, b) => a - b);
                        return { value: combined.join(", "), drifted: true };
                      }
                      return { value: base.join(", ") || "N/A", drifted: false };
                    }),
                  },
                  {
                    label: "Software Parity",
                    baseline: `${activeCohort.golden_baseline.baseline_software.length} pkg(s)`,
                    cells: matrixMembers.map((m) => {
                      const issues = m.missing_baseline_software.length + m.version_mismatches.length;
                      return issues > 0
                        ? {
                            value: `${m.missing_baseline_software.length} missing, ${m.version_mismatches.length} mismatch`,
                            drifted: true,
                          }
                        : { value: "Aligned", drifted: false };
                    }),
                  },
                ];

                return (
                  <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
                    <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Side-by-Side Comparison Matrix
                      </span>
                      <span className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                        Showing {matrixMembers.length} of {activeCohort.members.length} cohort endpoints · ! marks outliers
                      </span>
                    </div>
                    <table className="w-full text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                          <th className="px-4 py-2.5">Attribute</th>
                          <th className="px-4 py-2.5 text-cyan-700 dark:text-[#38BDF8]">Baseline</th>
                          {matrixMembers.map((m) => (
                            <th key={m.asset_id} className="px-4 py-2.5 font-mono">
                              <button
                                type="button"
                                onClick={() => onOpenAssetDrawer?.(m.ip)}
                                className="hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer text-left"
                              >
                                <div className="text-slate-900 dark:text-[#F8FAFC] font-semibold">
                                  {m.hostname || m.ip}
                                </div>
                                <div className="text-[10px] font-normal text-slate-400">{m.ip}</div>
                              </button>
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono">
                        {rows.map((row) => (
                          <tr key={row.label} className="hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                            <td className="px-4 py-2 font-sans font-medium text-slate-600 dark:text-[#94A3B8] whitespace-nowrap">
                              {row.label}
                            </td>
                            <td className="px-4 py-2 text-cyan-800 dark:text-[#38BDF8] max-w-[160px] truncate" title={row.baseline}>
                              {row.baseline}
                            </td>
                            {row.cells.map((cell, idx) => (
                              <td
                                key={idx}
                                title={cell.value}
                                className={`px-4 py-2 max-w-[160px] truncate ${
                                  cell.drifted
                                    ? "text-amber-700 dark:text-[#FBBF24] bg-amber-500/8 font-semibold"
                                    : "text-slate-700 dark:text-[#E2E8F0]"
                                }`}
                              >
                                {cell.value}
                                {cell.drifted && (
                                  <span className="ml-1.5 text-rose-600 dark:text-[#FB7185] font-bold">
                                    !
                                  </span>
                                )}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                );
              })()}

              <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                      <th className="px-4 py-3">Endpoint</th>
                      <th className="px-4 py-3">Alignment</th>
                      <th className="px-4 py-3">Checks</th>
                      <th className="px-4 py-3">Exact Drift Findings</th>
                      <th className="px-4 py-3 text-right">Reference</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                    {activeCohort.members.map((m) => (
                      <tr key={m.asset_id} className="align-top hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                        <td className="px-4 py-3">
                          <button
                            type="button"
                            onClick={() => onOpenAssetDrawer?.(m.ip)}
                            className="text-left group cursor-pointer"
                          >
                            <div className="font-mono font-medium text-cyan-700 dark:text-[#38BDF8] group-hover:underline">
                              {m.ip}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">{m.hostname}</div>
                          </button>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <StatusLabel
                            tone={
                              m.status === "golden_reference"
                                ? "info"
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
                        <td className="px-4 py-3 font-mono tabular-nums whitespace-nowrap text-slate-700 dark:text-[#E2E8F0]">
                          {m.matched_checks}/{m.total_checks}
                        </td>
                        <td className="px-4 py-3 space-y-1 text-[11px]">
                          {m.deltas.length === 0 &&
                          m.missing_baseline_software.length === 0 &&
                          m.version_mismatches.length === 0 &&
                          m.extra_ports.length === 0 ? (
                            <span className="text-slate-400 dark:text-[#64748B]">Matches Golden Baseline</span>
                          ) : (
                            <>
                              {m.deltas.map((d, idx) => (
                                <div key={idx} className="font-mono">
                                  <span className="font-semibold text-slate-700 dark:text-[#E2E8F0]">
                                    {d.field}:
                                  </span>{" "}
                                  <span className="text-rose-600 dark:text-[#FB7185]">{d.actual}</span>{" "}
                                  <span className="text-slate-400">(expected {d.expected})</span>
                                </div>
                              ))}
                              {m.version_mismatches.slice(0, 4).map((v, idx) => (
                                <div key={`vm-${idx}`} className="font-mono">
                                  <span className="font-semibold">{v.name}:</span>{" "}
                                  <span className="text-amber-600 dark:text-[#FBBF24]">{v.actual}</span>{" "}
                                  <span className="text-slate-400">(expected {v.expected})</span>
                                </div>
                              ))}
                              {m.missing_baseline_software.length > 0 && (
                                <div className="text-amber-600 dark:text-[#FBBF24]">
                                  Missing baseline packages ({m.missing_baseline_software.length}):{" "}
                                  {m.missing_baseline_software
                                    .slice(0, 3)
                                    .map((s) => s.name)
                                    .join(", ")}
                                </div>
                              )}
                              {m.extra_ports.length > 0 && (
                                <div className="font-mono text-slate-500 dark:text-[#94A3B8]">
                                  Outlier open ports: {m.extra_ports.join(", ")}
                                </div>
                              )}
                            </>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          {m.status !== "golden_reference" && !isViewer && (
                            <button
                              type="button"
                              disabled={pinBusy}
                              onClick={() => void onPinGolden(activeCohort.cohort_key, m.asset_id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.05] cursor-pointer"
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
