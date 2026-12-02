import React, { useMemo, useState } from "react";
import { Radar } from "lucide-react";
import { EmptyState } from "../../components/common/EmptyState";
import { StatusLabel } from "../../components/common/StatusLabel";
import { AppDependencyMapResponse, WorkspaceTab } from "../../types/netvolt";

interface AppDependencyPanelProps {
  depMap: AppDependencyMapResponse | null;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const AppDependencyPanel: React.FC<AppDependencyPanelProps> = ({
  depMap,
  onNavigate,
}) => {
  const [depSearch, setDepSearch] = useState("");
  const [depOnlyResolved, setDepOnlyResolved] = useState(false);

  const filteredEdges = useMemo(() => {
    if (!depMap) return [];
    const q = depSearch.trim().toLowerCase();
    return depMap.edges.filter((edge) => {
      if (depOnlyResolved && !edge.target_asset_id) return false;
      if (!q) return true;
      return (
        edge.source_ip.toLowerCase().includes(q) ||
        edge.source_hostname.toLowerCase().includes(q) ||
        edge.process_name.toLowerCase().includes(q) ||
        edge.remote_ip.toLowerCase().includes(q) ||
        (edge.target_hostname || "").toLowerCase().includes(q) ||
        edge.service_label.toLowerCase().includes(q)
      );
    });
  }, [depMap, depSearch, depOnlyResolved]);

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Active Peer Edges</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {depMap?.summary.total_active_edges ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Resolved Discovered Peers</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-[#2563EB] mt-1">
            {depMap?.summary.resolved_peer_edges ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Distinct Processes</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {depMap?.summary.unique_processes ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Listening Sockets</div>
          <div className="text-2xl font-mono tabular-nums font-semibold mt-1">
            {depMap?.summary.listening_ports_count ?? 0}
          </div>
        </div>
      </div>

      {!depMap || (depMap.edges.length === 0 && depMap.listening_services.length === 0) ? (
        <EmptyState
          icon={Radar}
          title="No live process socket telemetry collected yet"
          description="Run an SSH or WinRM scan with credentials to collect read-only ss/netstat/Get-NetTCPConnection process bindings and correlate which endpoint applications talk to which databases, servers, or PLCs."
          actionLabel="Launch Endpoint Scan"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="space-y-5">
          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Process-to-Peer Connections ({filteredEdges.length})
              </h2>
              <div className="flex items-center gap-3 flex-wrap">
                <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={depOnlyResolved}
                    onChange={(e) => setDepOnlyResolved(e.target.checked)}
                  />
                  <span>Only resolved NetVOLT peers</span>
                </label>
                <input
                  type="text"
                  value={depSearch}
                  onChange={(e) => setDepSearch(e.target.value)}
                  placeholder="Filter process, IP, port, service..."
                  className="px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md w-64"
                />
              </div>
            </div>

            {filteredEdges.length === 0 ? (
              <div className="text-xs text-slate-500 py-6 text-center">
                No active established peer connections match the current filter.
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[380px]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 pr-4">Source Endpoint</th>
                      <th className="py-2.5 pr-4">Process (PID)</th>
                      <th className="py-2.5 pr-4">Target Peer</th>
                      <th className="py-2.5 pr-4">Service / Port</th>
                      <th className="py-2.5">Peer Match</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                    {filteredEdges.map((edge) => (
                      <tr key={edge.id}>
                        <td className="py-2.5 pr-4">
                          <div className="font-mono font-medium">{edge.source_ip}</div>
                          <div className="text-[11px] text-slate-500">{edge.source_hostname}</div>
                        </td>
                        <td className="py-2.5 pr-4 font-mono">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {edge.process_name}
                          </span>
                          {edge.pid ? <span className="text-slate-400"> · PID {edge.pid}</span> : null}
                        </td>
                        <td className="py-2.5 pr-4">
                          <div className="font-mono">{edge.remote_ip}</div>
                          {edge.target_hostname && (
                            <div className="text-[11px] text-[#2563EB]">
                              {edge.target_hostname} ({edge.target_role?.toUpperCase()})
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-4 font-mono tabular-nums">
                          {edge.remote_port ?? "-"} · {edge.service_label}
                        </td>
                        <td className="py-2.5">
                          <StatusLabel
                            tone={edge.target_asset_id ? "nominal" : "neutral"}
                            label={edge.target_asset_id ? "Known Asset" : "External IP"}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-3">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Listening Process Ports &amp; Inbound Dependents ({depMap.listening_services.length})
            </h2>
            <div className="overflow-x-auto max-h-[300px]">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-4">Endpoint</th>
                    <th className="py-2 pr-4">Process (PID)</th>
                    <th className="py-2 pr-4">Listening Socket</th>
                    <th className="py-2 text-right">Inbound Peer Connections</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                  {depMap.listening_services.map((svc, idx) => (
                    <tr key={`${svc.asset_id}-${svc.local_port}-${idx}`}>
                      <td className="py-2 pr-4">
                        <span className="font-mono font-medium">{svc.ip}</span>
                        <span className="text-slate-500 ml-2">{svc.hostname}</span>
                      </td>
                      <td className="py-2 pr-4 font-mono">
                        {svc.process_name}
                        {svc.pid ? ` (${svc.pid})` : ""}
                      </td>
                      <td className="py-2 pr-4 font-mono tabular-nums">
                        {svc.protocol.toUpperCase()} {svc.local_ip}:{svc.local_port}
                      </td>
                      <td className="py-2 text-right font-mono tabular-nums font-semibold">
                        {svc.inbound_peer_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
