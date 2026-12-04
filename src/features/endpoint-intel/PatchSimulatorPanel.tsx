import React, { useState } from "react";
import { Info, Play } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { DeviceRole, PatchSimulationResult } from "../../shared/types/netvolt";

interface PatchSimulatorPanelProps {
  totalAssetCount: number;
  onError: (msg: string | null) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

export const PatchSimulatorPanel: React.FC<PatchSimulatorPanelProps> = ({
  totalAssetCount,
  onError,
  onOpenAssetDrawer,
}) => {
  const [patchName, setPatchName] = useState("Security & Runtime Readiness Check");
  const [targetScope, setTargetScope] = useState<"all" | "linux" | "windows" | "role">("all");
  const [targetRole, setTargetRole] = useState<DeviceRole>("server");
  const [minRamGb, setMinRamGb] = useState<string>("4");
  const [minDiskGb, setMinDiskGb] = useState<string>("10");
  const [requiredArch, setRequiredArch] = useState("");
  const [requiredOs, setRequiredOs] = useState("");
  const [minKernel, setMinKernel] = useState("");
  const [reqSwName, setReqSwName] = useState("");
  const [reqSwMinVer, setReqSwMinVer] = useState("");
  const [blockSwName, setBlockSwName] = useState("");
  const [flagGhosts, setFlagGhosts] = useState(true);
  const [simRunning, setSimRunning] = useState(false);
  const [simResult, setSimResult] = useState<PatchSimulationResult | null>(null);

  const handleRunSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setSimRunning(true);
    onError(null);
    try {
      const res = await apiFetch("/api/endpoints/patch-simulate", {
        method: "POST",
        body: JSON.stringify({
          patch_name: patchName,
          target_scope: targetScope,
          target_role: targetScope === "role" ? targetRole : undefined,
          min_ram_gb: minRamGb.trim() ? Number(minRamGb) : null,
          min_free_disk_gb: minDiskGb.trim() ? Number(minDiskGb) : null,
          required_arch: requiredArch.trim() || undefined,
          required_os_contains: requiredOs.trim() || undefined,
          min_kernel_prefix: minKernel.trim() || undefined,
          required_software: reqSwName.trim()
            ? [{ name: reqSwName.trim(), min_version: reqSwMinVer.trim() || undefined }]
            : [],
          blocking_software: blockSwName
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          flag_unmanaged_ghosts: flagGhosts,
        }),
      });
      setSimResult(res);
    } catch (err: any) {
      onError(err?.message || "Failed to execute simulation");
    } finally {
      setSimRunning(false);
    }
  };

  const evalCount = simResult?.summary.evaluated_count || 0;
  const unknownCount = simResult
    ? simResult.hosts.filter(
        (h) =>
          h.verdict !== "blocked" &&
          (!h.os_version || h.os_version === "Unknown" || h.os_version === "N/A") &&
          h.passed_checks.length === 0
      ).length
    : 0;
  const readyCount = Math.max(0, (simResult?.summary.ready_count || 0) - unknownCount);
  const reviewCount = simResult?.summary.warning_count || 0;
  const blockedCount = simResult?.summary.blocked_count || 0;
  const readyPct = evalCount > 0 ? Math.round((readyCount / evalCount) * 100) : 0;
  const reviewPct = evalCount > 0 ? Math.round((reviewCount / evalCount) * 100) : 0;
  const blockedPct = evalCount > 0 ? Math.round((blockedCount / evalCount) * 100) : 0;
  const unknownPct = evalCount > 0 ? Math.max(0, 100 - readyPct - reviewPct - blockedPct) : 0;

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-[#94A3B8] max-w-2xl">
          <Info className="w-4 h-4 text-emerald-600 dark:text-[#34D399] shrink-0 mt-0.5" />
          <span>
            <strong className="text-slate-900 dark:text-[#F8FAFC]">Why this matters:</strong>{" "}
            Validate RAM, disk, kernel, blocking packages, and inbound application blast radius in read-only mode before scheduling a maintenance window.
          </span>
        </div>
        {simResult && evalCount > 0 && (
          <div className="w-full lg:w-80 shrink-0 space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums gap-2 flex-wrap">
              <span className="text-emerald-600 dark:text-[#34D399]">{readyCount} ready</span>
              <span className="text-amber-600 dark:text-[#FBBF24]">{reviewCount} review</span>
              <span className="text-rose-600 dark:text-[#FB7185]">{blockedCount} blocked</span>
              {unknownCount > 0 && (
                <span className="text-slate-500 dark:text-[#94A3B8]">{unknownCount} unknown</span>
              )}
            </div>
            <div className="h-2.5 rounded-full bg-slate-200 dark:bg-[#112654] overflow-hidden flex">
              <div className="h-full bg-emerald-500 dark:bg-[#34D399]" style={{ width: `${readyPct}%` }} />
              <div className="h-full bg-amber-400 dark:bg-[#FBBF24]" style={{ width: `${reviewPct}%` }} />
              <div className="h-full bg-rose-500 dark:bg-[#FB7185]" style={{ width: `${blockedPct}%` }} />
              {unknownPct > 0 && (
                <div className="h-full bg-slate-400 dark:bg-[#64748B]" style={{ width: `${unknownPct}%` }} />
              )}
            </div>
          </div>
        )}
      </div>

      <form
        onSubmit={handleRunSimulation}
        className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Simulate Upgrade / Patch Compatibility &amp; Blast Radius
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
              Evaluates live SQLite hardware specs, OS/kernel builds, prerequisite/conflicting packages, ghost runtimes, and inbound app dependencies.
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={() => {
                setPatchName("Windows 11 24H2 / Server 2025 Upgrade");
                setTargetScope("windows");
                setMinRamGb("8");
                setMinDiskGb("25");
                setRequiredArch("64-bit");
                setRequiredOs("Windows");
                setMinKernel("");
                setReqSwName("");
                setBlockSwName("");
              }}
              className="px-2.5 py-1 text-[11px] border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.05] cursor-pointer whitespace-nowrap"
            >
              Preset: Windows Upgrade
            </button>
            <button
              type="button"
              onClick={() => {
                setPatchName("Linux Kernel 6.8 + OpenSSL 3.x Rollout");
                setTargetScope("linux");
                setMinRamGb("4");
                setMinDiskGb("10");
                setRequiredArch("x86_64");
                setRequiredOs("Linux");
                setMinKernel("6.6");
                setReqSwName("openssl");
                setReqSwMinVer("3.0");
                setBlockSwName("");
              }}
              className="px-2.5 py-1 text-[11px] border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-50 dark:hover:bg-white/[0.05] cursor-pointer whitespace-nowrap"
            >
              Preset: Linux Kernel + OpenSSL
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Simulation / Patch Name</label>
            <input
              type="text"
              value={patchName}
              onChange={(e) => setPatchName(e.target.value)}
              className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Target Scope</label>
            <select
              aria-label="Simulation target scope"
              value={targetScope}
              onChange={(e) => setTargetScope(e.target.value as any)}
              className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            >
              <option value="all">All Endpoints ({totalAssetCount})</option>
              <option value="linux">Linux Hosts</option>
              <option value="windows">Windows Hosts</option>
              <option value="role">Specific Device Role</option>
            </select>
          </div>
          {targetScope === "role" ? (
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Device Role</label>
              <select
                aria-label="Target device role"
                value={targetRole}
                onChange={(e) => setTargetRole(e.target.value as DeviceRole)}
                className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              >
                <option value="server">server</option>
                <option value="workstation">workstation</option>
                <option value="mobile">mobile</option>
                <option value="scada">scada</option>
                <option value="plc">plc</option>
              </select>
            </div>
          ) : (
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">OS Name Contains (Optional)</label>
              <input
                type="text"
                value={requiredOs}
                onChange={(e) => setRequiredOs(e.target.value)}
                placeholder="e.g. Ubuntu, Windows Server"
                className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          )}

          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Min RAM (GB)</label>
            <input
              type="number"
              min={0}
              step="0.5"
              value={minRamGb}
              onChange={(e) => setMinRamGb(e.target.value)}
              className="w-full px-3 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Min Free Disk (GB)</label>
            <input
              type="number"
              min={0}
              step="1"
              value={minDiskGb}
              onChange={(e) => setMinDiskGb(e.target.value)}
              className="w-full px-3 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Required Arch / Min Kernel</label>
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={requiredArch}
                onChange={(e) => setRequiredArch(e.target.value)}
                placeholder="x86_64"
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <input
                type="text"
                value={minKernel}
                onChange={(e) => setMinKernel(e.target.value)}
                placeholder="Min kernel/build"
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          </div>

          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Required Package / Hotfix</label>
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={reqSwName}
                onChange={(e) => setReqSwName(e.target.value)}
                placeholder="e.g. openssl, KB..."
                className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
              <input
                type="text"
                value={reqSwMinVer}
                onChange={(e) => setReqSwMinVer(e.target.value)}
                placeholder="Min ver (3.0)"
                className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          </div>

          <div>
            <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Blocking / Conflicting Software</label>
            <input
              type="text"
              value={blockSwName}
              onChange={(e) => setBlockSwName(e.target.value)}
              placeholder="e.g. legacy-agent, python2"
              className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>

          <div className="flex items-end justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-[#94A3B8] cursor-pointer pb-1.5">
              <input
                type="checkbox"
                checked={flagGhosts}
                onChange={(e) => setFlagGhosts(e.target.checked)}
                className="accent-[#22D3EE]"
              />
              <span>Flag Ghost Runtimes</span>
            </label>
            <button
              type="submit"
              disabled={simRunning}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{simRunning ? "Simulating..." : "Run Simulation"}</span>
            </button>
          </div>
        </div>
      </form>

      {simResult && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
              <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Evaluated Hosts</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
                {simResult.summary.evaluated_count}
              </div>
            </div>
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
              <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Ready to Patch</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-emerald-600 dark:text-[#34D399] mt-1">
                {simResult.summary.ready_count}
              </div>
            </div>
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
              <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Warnings / Blast Impact</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-amber-600 dark:text-[#FBBF24] mt-1">
                {simResult.summary.warning_count}
              </div>
            </div>
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
              <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Blocked Endpoints</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-rose-600 dark:text-[#FB7185] mt-1">
                {simResult.summary.blocked_count}
              </div>
            </div>
          </div>

          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                  <th className="px-4 py-3">Endpoint &amp; OS</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Blockers &amp; Warnings</th>
                  <th className="px-4 py-3">Inbound App Blast Radius</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {simResult.hosts.map((h) => {
                  const isUnknownTelemetry =
                    h.verdict !== "blocked" &&
                    (!h.os_version || h.os_version === "Unknown" || h.os_version === "N/A") &&
                    h.passed_checks.length === 0;
                  return (
                  <tr key={h.asset_id} className="align-top hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => onOpenAssetDrawer?.(h.ip)}
                        className="text-left group cursor-pointer"
                      >
                        <div className="font-mono font-medium text-cyan-700 dark:text-[#38BDF8] group-hover:underline">
                          {h.ip}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                          {h.hostname} · {h.os_version}
                        </div>
                      </button>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <StatusLabel
                        tone={
                          h.verdict === "blocked"
                            ? "critical"
                            : h.verdict === "warning"
                            ? "warning"
                            : isUnknownTelemetry
                            ? "neutral"
                            : "nominal"
                        }
                        label={
                          h.verdict === "blocked"
                            ? "Blocked"
                            : h.verdict === "warning"
                            ? "Review Required"
                            : isUnknownTelemetry
                            ? "N/A"
                            : "Ready"
                        }
                      />
                    </td>
                    <td className="px-4 py-3 space-y-1 text-[11px]">
                      {isUnknownTelemetry && h.blockers.length === 0 && h.warnings.length === 0 && (
                        <div className="text-slate-500 dark:text-[#94A3B8]">
                          Insufficient OS, RAM, or disk telemetry collected yet. Run an SSH or WinRM endpoint audit.
                        </div>
                      )}
                      {h.blockers.map((b, idx) => (
                        <div key={`blk-${idx}`} className="text-rose-600 dark:text-[#FB7185] font-medium">
                          Blocker: {b}
                        </div>
                      ))}
                      {h.warnings.map((w, idx) => (
                        <div key={`wrn-${idx}`} className="text-amber-600 dark:text-[#FBBF24]">
                          Review: {w}
                        </div>
                      ))}
                      {h.passed_checks.slice(0, 3).map((p, idx) => (
                        <div key={`ok-${idx}`} className="text-emerald-600 dark:text-[#34D399]">
                          Passed: {p}
                        </div>
                      ))}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-700 dark:text-[#E2E8F0]">
                      {h.inbound_dependents.length === 0 && h.topology_downstream_count === 0 ? (
                        <span className="text-slate-400 dark:text-[#64748B]">No dependent peers detected</span>
                      ) : (
                        <div className="space-y-0.5">
                          {h.inbound_dependents.map((dep, idx) => (
                            <div key={idx}>
                              {dep.source_hostname} ({dep.process_name}) -&gt; TCP/{dep.target_port ?? "?"}
                            </div>
                          ))}
                          {h.topology_downstream_count > 0 && (
                            <div className="text-slate-500 dark:text-[#94A3B8]">
                              Topology downstream nodes: {h.topology_downstream_count}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                );})}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
