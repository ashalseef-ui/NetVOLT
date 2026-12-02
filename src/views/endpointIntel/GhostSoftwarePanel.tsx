import React, { useMemo, useState } from "react";
import { Ghost } from "lucide-react";
import { EmptyState } from "../../components/common/EmptyState";
import { StatusLabel } from "../../components/common/StatusLabel";
import { GhostArtifactsResponse, WorkspaceTab } from "../../types/netvolt";

interface GhostSoftwarePanelProps {
  ghostData: GhostArtifactsResponse | null;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const GhostSoftwarePanel: React.FC<GhostSoftwarePanelProps> = ({
  ghostData,
  onNavigate,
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

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Discovered Artifacts</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {ghostData?.summary.total_artifacts ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Unmanaged Ghost Binaries</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-[#D97706] mt-1">
            {ghostData?.summary.unmanaged_count ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Hosts With Ghosts</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {ghostData?.summary.hosts_with_ghosts ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Timers &amp; Scheduled Tasks</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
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
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Non-Installer Runtimes, Portable Executables &amp; Tasks ({filteredGhosts.length})
            </h2>
            <div className="flex items-center gap-3 flex-wrap">
              <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ghostOnlyUnmanaged}
                  onChange={(e) => setGhostOnlyUnmanaged(e.target.checked)}
                />
                <span>Unmanaged / Ghost only</span>
              </label>
              <select
                aria-label="Filter ghost artifact kind"
                value={ghostKindFilter}
                onChange={(e) => setGhostKindFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
              >
                <option value="all">All Kinds</option>
                <option value="runtime">Runtimes</option>
                <option value="portable_binary">Portable Binaries</option>
                <option value="scheduled_task">Scheduled Tasks</option>
                <option value="systemd_timer">Systemd Timers</option>
              </select>
              <input
                type="text"
                value={ghostSearch}
                onChange={(e) => setGhostSearch(e.target.value)}
                placeholder="Filter binary, path, host..."
                className="px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md w-56"
              />
            </div>
          </div>

          <div className="overflow-x-auto max-h-[440px]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Endpoint</th>
                  <th className="py-2.5 pr-4">Artifact &amp; Version</th>
                  <th className="py-2.5 pr-4">Kind</th>
                  <th className="py-2.5 pr-4">Executable / Task Path</th>
                  <th className="py-2.5 pr-4">Schedule / PID</th>
                  <th className="py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                {filteredGhosts.map((g) => (
                  <tr key={g.id}>
                    <td className="py-2.5 pr-4">
                      <div className="font-mono font-medium">{g.asset_ip}</div>
                      <div className="text-[11px] text-slate-500">{g.asset_hostname}</div>
                    </td>
                    <td className="py-2.5 pr-4">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {g.name}
                      </div>
                      {g.version && (
                        <div className="text-[11px] font-mono text-slate-500">{g.version}</div>
                      )}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px]">{g.artifact_kind}</td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] max-w-[260px] truncate" title={g.path}>
                      {g.path || "-"}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500">
                      {g.trigger_schedule || g.publisher || "-"}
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
