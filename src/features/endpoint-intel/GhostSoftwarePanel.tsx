import React, { useMemo, useState } from "react";
import { Ghost, Info } from "lucide-react";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { GhostArtifactsResponse, WorkspaceTab } from "../../shared/types/netvolt";

interface GhostSoftwarePanelProps {
  ghostData: GhostArtifactsResponse | null;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

export const GhostSoftwarePanel: React.FC<GhostSoftwarePanelProps> = ({
  ghostData,
  onNavigate,
  onOpenAssetDrawer,
}) => {
  const [ghostSearch, setGhostSearch] = useState("");
  const [ghostKindFilter, setGhostKindFilter] = useState("all");
  const [ghostOnlyUnmanaged, setGhostOnlyUnmanaged] = useState(true);

  const filteredGhosts = useMemo(() => {
    if (!ghostData) return [];
    const q = ghostSearch.trim().toLowerCase();
    return ghostData.artifacts.filter((item) => {
      if (ghostOnlyUnmanaged && !item.is_unmanaged) return false;
      if (ghostKindFilter !== "all" && item.artifact_kind !== ghostKindFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.path.toLowerCase().includes(q) ||
        item.asset_ip.toLowerCase().includes(q) ||
        item.asset_hostname.toLowerCase().includes(q) ||
        item.version.toLowerCase().includes(q)
      );
    });
  }, [ghostData, ghostSearch, ghostKindFilter, ghostOnlyUnmanaged]);

  const totalArtifacts = ghostData?.summary.total_artifacts ?? 0;
  const unmanaged = ghostData?.summary.unmanaged_count ?? 0;
  const unmanagedPct = totalArtifacts > 0 ? Math.round((unmanaged / totalArtifacts) * 100) : 0;

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-[#94A3B8] max-w-2xl">
          <Info className="w-4 h-4 text-amber-500 dark:text-[#FBBF24] shrink-0 mt-0.5" />
          <span>
            <strong className="text-slate-900 dark:text-[#F8FAFC]">Why this matters:</strong>{" "}
            Portable binaries, standalone runtimes, and custom scheduled tasks bypass OS package managers and stay invisible to standard software inventory checks.
          </span>
        </div>
        {totalArtifacts > 0 && (
          <div className="w-full lg:w-72 shrink-0 space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
              <span className="text-amber-600 dark:text-[#FBBF24]">{unmanaged} unmanaged ({unmanagedPct}%)</span>
              <span className="text-emerald-600 dark:text-[#34D399]">{totalArtifacts - unmanaged} OS-tracked</span>
            </div>
            <div className="h-2 rounded-full bg-emerald-500/25 overflow-hidden">
              <div
                className="h-full bg-amber-500 dark:bg-[#FBBF24]"
                style={{ width: `${unmanagedPct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Total Discovered Artifacts</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {totalArtifacts}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Unmanaged Ghost Binaries</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-amber-600 dark:text-[#FBBF24] mt-1">
            {unmanaged}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Hosts With Ghosts</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {ghostData?.summary.hosts_with_ghosts ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Timers &amp; Scheduled Tasks</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {(ghostData?.summary.by_kind?.scheduled_task ?? 0) +
              (ghostData?.summary.by_kind?.systemd_timer ?? 0)}
          </div>
        </div>
      </div>

      {!ghostData || ghostData.artifacts.length === 0 ? (
        <EmptyState
          icon={Ghost}
          title="No shadow runtimes or non-installer artifacts captured yet"
          description="Run an SSH or WinRM scan to uncover standalone Java/Python/Node/Go runtimes outside package managers, portable executables running out of /opt, /tmp, or user folders, and non-OS scheduled tasks or cron timers."
          actionLabel="Launch Endpoint Scan"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Non-Installer Runtimes, Portable Executables &amp; Tasks ({filteredGhosts.length})
            </h2>
            <div className="flex items-center gap-3 flex-wrap">
              <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-[#94A3B8] cursor-pointer">
                <input
                  type="checkbox"
                  checked={ghostOnlyUnmanaged}
                  onChange={(e) => setGhostOnlyUnmanaged(e.target.checked)}
                  className="accent-[#22D3EE]"
                />
                <span>Unmanaged / Ghost only</span>
              </label>
              <select
                aria-label="Filter ghost artifact kind"
                value={ghostKindFilter}
                onChange={(e) => setGhostKindFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              >
                <option value="all">All Kinds</option>
                <option value="runtime">Runtimes</option>
                <option value="portable_binary">Portable Binaries</option>
                <option value="scheduled_task">Scheduled Tasks</option>
                <option value="systemd_timer">Systemd Timers</option>
                <option value="startup_script">Startup Scripts</option>
                <option value="share">SMB / NFS Shares</option>
                <option value="security_control">Security Posture</option>
                <option value="local_admin">Local Admins</option>
              </select>
              <input
                type="text"
                value={ghostSearch}
                onChange={(e) => setGhostSearch(e.target.value)}
                placeholder="Filter binary, path, host..."
                className="px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg w-56 text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          </div>

          <div className="overflow-x-auto max-h-[440px]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                  <th className="py-2.5 pr-4">Endpoint</th>
                  <th className="py-2.5 pr-4">Artifact &amp; Version</th>
                  <th className="py-2.5 pr-4">Kind</th>
                  <th className="py-2.5 pr-4">Executable / Task Path</th>
                  <th className="py-2.5 pr-4">Schedule / PID</th>
                  <th className="py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {filteredGhosts.map((g) => (
                  <tr key={g.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                    <td className="py-2.5 pr-4">
                      <button
                        type="button"
                        onClick={() => onOpenAssetDrawer?.(g.asset_ip)}
                        className="text-left group cursor-pointer"
                      >
                        <div className="font-mono font-medium text-cyan-700 dark:text-[#38BDF8] group-hover:underline">
                          {g.asset_ip}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                          {g.asset_hostname}
                        </div>
                      </button>
                    </td>
                    <td className="py-2.5 pr-4">
                      <div className="font-medium text-slate-900 dark:text-[#F8FAFC]">{g.name}</div>
                      {g.version && (
                        <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">
                          {g.version}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-700 dark:text-[#E2E8F0]">
                      {g.artifact_kind}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] max-w-[260px] truncate text-slate-700 dark:text-[#94A3B8]" title={g.path}>
                      {g.path || "N/A"}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500 dark:text-[#94A3B8]">
                      {g.trigger_schedule || g.publisher || "N/A"}
                    </td>
                    <td className="py-2.5 whitespace-nowrap">
                      <StatusLabel
                        tone={g.is_unmanaged ? "warning" : "nominal"}
                        label={g.is_unmanaged ? "Unmanaged Ghost" : "OS Tracked"}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
