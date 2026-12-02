import React, { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { PortTraceResult, SwitchHeatmap, WorkspaceTab } from "../types/netvolt";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";

interface PortTracerViewProps {
  onNavigate: (tab: WorkspaceTab) => void;
}

export const PortTracerView: React.FC<PortTracerViewProps> = ({ onNavigate }) => {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<PortTraceResult[]>([]);
  const [heatmaps, setHeatmaps] = useState<SwitchHeatmap[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    void apiFetch<{ switches: SwitchHeatmap[] }>("/api/tracer/heatmaps")
      .then((d) => setHeatmaps(d.switches || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      setResults([]);
      return;
    }
    const timer = setTimeout(() => {
      setLoading(true);
      void apiFetch<{ results: PortTraceResult[] }>(
        `/api/tracer/search?q=${encodeURIComponent(trimmed)}`
      )
        .then((d) => setResults(d.results || []))
        .finally(() => setLoading(false));
    }, 240);
    return () => clearTimeout(timer);
  }, [query]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Port & MAC Tracer
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Trace any IP, MAC, hostname, vendor, or VLAN to its access switchport while automatically excluding trunk uplinks.
        </p>
      </div>

      {/* Search Bar */}
      <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by MAC (e.g. 00:1E:67), IP (10.10.102.42), Hostname, Vendor, or VLAN..."
            className="w-full pl-10 pr-4 py-2.5 text-sm font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
          />
        </div>

        {query.trim() && (
          <div className="mt-4">
            {loading ? (
              <div className="text-xs text-slate-500 py-3">Tracing switch FDB and ARP tables...</div>
            ) : results.length === 0 ? (
              <div className="text-xs text-slate-500 py-3">
                No switchport entries matched "{query}". Poll switches with SNMP (BRIDGE-MIB / Q-BRIDGE-MIB) to populate MAC tables.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 pr-4">Endpoint MAC / IP</th>
                      <th className="py-2.5 pr-4">Switch & Access Port</th>
                      <th className="py-2.5 pr-4">VLAN</th>
                      <th className="py-2.5 pr-4">Link / Speed</th>
                      <th className="py-2.5 pr-4">Uplink Path</th>
                      <th className="py-2.5">State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                    {results.map((r, i) => (
                      <tr key={`${r.matched_mac}-${i}`}>
                        <td className="py-3 pr-4">
                          <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                            {r.matched_mac}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500">
                            {r.matched_ip || "No ARP IP"} · {r.matched_hostname || r.vendor}
                          </div>
                        </td>
                        <td className="py-3 pr-4">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {r.switch_name}
                          </div>
                          <div className="font-mono text-[#2563EB]">{r.port_name}</div>
                        </td>
                        <td className="py-3 pr-4 font-mono tabular-nums">
                          {r.vlan_id ?? "-"}
                        </td>
                        <td className="py-3 pr-4 font-mono tabular-nums">
                          {r.oper_status} {r.speed_mbps ? `· ${r.speed_mbps} Mbps` : ""}
                        </td>
                        <td className="py-3 pr-4 text-slate-600 dark:text-slate-300">
                          {r.uplink_path.length ? r.uplink_path.join(" -> ") : "Direct / Edge"}
                        </td>
                        <td className="py-3">
                          <StatusLabel
                            tone={r.stale ? "warning" : "nominal"}
                            label={r.stale ? "Stale FDB" : "Observed"}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Per-Switch Port Utilization Heatmaps */}
      {heatmaps.length === 0 ? (
        <EmptyState
          icon={Search}
          title="No switch interfaces polled yet"
          description="Enable SNMP v1/v2c/v3 scanning on your managed switches to inspect per-port utilization heatmaps, VLAN assignments, and learned MAC addresses."
          actionLabel="Open Discovery"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="space-y-4">
          {heatmaps.map((sw) => (
            <div
              key={sw.switch_asset_id}
              className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-3"
            >
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {sw.switch_name}
                  </h2>
                  <div className="text-xs font-mono text-slate-500">{sw.switch_ip} · {sw.ports.length} interfaces</div>
                </div>
                <div className="text-xs text-slate-500 flex items-center gap-4">
                  <span>Active Up: {sw.ports.filter((p) => p.oper_status === "up").length}</span>
                  <span>Uplinks: {sw.ports.filter((p) => p.is_uplink).length}</span>
                </div>
              </div>

              <div className="grid grid-cols-4 sm:grid-cols-6 md:grid-cols-8 lg:grid-cols-12 gap-2">
                {sw.ports.map((p) => {
                  const bg =
                    p.oper_status !== "up"
                      ? "bg-slate-100 dark:bg-slate-800/70 border-[#E2E8F0] dark:border-[#334155] text-slate-400"
                      : p.is_uplink
                      ? "bg-blue-50 dark:bg-blue-950/50 border-[#2563EB]/60 text-[#2563EB] dark:text-blue-300"
                      : "bg-emerald-50 dark:bg-emerald-950/40 border-[#16A34A]/60 text-[#16A34A] dark:text-emerald-300";

                  return (
                    <div
                      key={p.interface_id}
                      title={`${p.name} | Status: ${p.oper_status} | VLAN: ${p.vlan_id ?? "-"} | MACs: ${p.mac_count}`}
                      className={`p-2 rounded border text-center font-mono text-[11px] ${bg}`}
                    >
                      <div className="truncate font-semibold">{p.name}</div>
                      <div className="text-[10px] opacity-80 tabular-nums">
                        {p.is_uplink ? "UPL" : `V${p.vlan_id ?? 1}`} · {p.mac_count}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
