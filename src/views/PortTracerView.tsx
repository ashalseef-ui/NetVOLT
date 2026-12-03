import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Clock,
  Info,
  Network,
  Search,
  Server,
} from "lucide-react";
import { PortTraceResult, SwitchHeatmap, WorkspaceTab } from "../types/netvolt";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";

interface PortTracerViewProps {
  initialQuery?: string | null;
  onClearInitialQuery?: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

const RECENT_STORAGE_KEY = "netvolt_recent_traces";

function normalizeMacInput(raw: string): string {
  const trimmed = raw.trim();
  const hexOnly = trimmed.replace(/[^a-fA-F0-9]/g, "");
  if (/^[a-fA-F0-9]{12}$/.test(hexOnly) && /[-:.]/.test(trimmed)) {
    return hexOnly.match(/.{2}/g)!.join(":").toLowerCase();
  }
  return trimmed;
}

export const PortTracerView: React.FC<PortTracerViewProps> = ({
  initialQuery,
  onClearInitialQuery,
  onNavigate,
  onOpenAssetDrawer,
}) => {
  const [query, setQuery] = useState(initialQuery || "");
  const [results, setResults] = useState<PortTraceResult[]>([]);
  const [heatmaps, setHeatmaps] = useState<SwitchHeatmap[]>([]);
  const [loading, setLoading] = useState(false);
  const [recentQueries, setRecentQueries] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem(RECENT_STORAGE_KEY);
      return raw ? (JSON.parse(raw) as string[]) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
      onClearInitialQuery?.();
    }
  }, [initialQuery, onClearInitialQuery]);

  useEffect(() => {
    void apiFetch<{ switches: SwitchHeatmap[] }>("/api/tracer/heatmaps")
      .then((d) => setHeatmaps(d.switches || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    const normalized = normalizeMacInput(query);
    if (!normalized) {
      setResults([]);
      return;
    }
    const timer = setTimeout(() => {
      setLoading(true);
      void apiFetch<{ results: PortTraceResult[] }>(
        `/api/tracer/search?q=${encodeURIComponent(normalized)}`
      )
        .then((d) => {
          const rows = d.results || [];
          setResults(rows);
          if (rows.length > 0 && normalized.length >= 3) {
            setRecentQueries((prev) => {
              const next = [normalized, ...prev.filter((x) => x !== normalized)].slice(0, 6);
              try {
                localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(next));
              } catch {
                // ignore storage errors
              }
              return next;
            });
          }
        })
        .finally(() => setLoading(false));
    }, 240);
    return () => clearTimeout(timer);
  }, [query]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
          Visual Network Trace
        </h1>
        <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
          Follow any MAC, IP, hostname, serial number, asset tag, or switch port along its live L2/L3 path from access edge to core uplink.
        </p>
      </div>

      {/* Search Bar & Recent Searches */}
      <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-4">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 dark:text-[#64748B] absolute left-3.5 top-3.5" />
          <input
            type="text"
            aria-label="Trace MAC address, IP, hostname, serial number, asset tag, or switch port"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onPaste={(e) => {
              const pasted = e.clipboardData.getData("text");
              const normalized = normalizeMacInput(pasted);
              if (normalized !== pasted) {
                e.preventDefault();
                setQuery(normalized);
              }
            }}
            placeholder="Search by MAC (00:1E:67:...), IP, Hostname, Serial Number, Asset Tag, VLAN, or Switch Port (Gi1/0/12)..."
            className="w-full pl-10 pr-4 py-2.5 text-sm font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl text-slate-900 dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#22D3EE]"
          />
        </div>

        {recentQueries.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap text-xs">
            <span className="inline-flex items-center gap-1 text-slate-500 dark:text-[#64748B]">
              <Clock className="w-3.5 h-3.5" />
              <span>Recent:</span>
            </span>
            {recentQueries.map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setQuery(item)}
                className="px-2.5 py-1 text-[11px] font-mono rounded-lg border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#12263A] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
              >
                {item}
              </button>
            ))}
          </div>
        )}

        {/* Horizontal Visual Path Trace Cards */}
        {query.trim() && (
          <div className="space-y-3 pt-2">
            {loading ? (
              <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-4">
                Tracing switch FDB, Q-BRIDGE VLANs, LLDP trunks, and ARP tables...
              </div>
            ) : results.length === 0 ? (
              <div className="p-4 rounded-xl border border-dashed border-slate-200 dark:border-white/[0.08] text-xs text-slate-500 dark:text-[#94A3B8]">
                No switchport entries matched <span className="font-mono text-slate-900 dark:text-[#F8FAFC]">{query}</span>. Poll switches with SNMP (BRIDGE-MIB / Q-BRIDGE-MIB) to populate MAC tables.
              </div>
            ) : (
              <div className="space-y-3">
                {results.map((r, i) => {
                  const confidenceScore = r.confidence ?? (r.stale ? 55 : 90);
                  const coreHop = r.uplink_path[0] || null;
                  return (
                    <div
                      key={`${r.matched_mac}-${r.switch_asset_id}-${r.port_name}-${i}`}
                      className="p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-slate-50/70 dark:bg-[#12263A]/65 space-y-3"
                    >
                      <div className="flex items-center justify-between gap-3 flex-wrap">
                        <div className="flex items-center gap-2.5 text-xs text-slate-500 dark:text-[#94A3B8] flex-wrap">
                          <Activity className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE]" />
                          <span>SNMP BRIDGE-MIB / Q-BRIDGE / LLDP</span>
                          <span>·</span>
                          <span className="font-mono tabular-nums">
                            Confidence {confidenceScore}%
                          </span>
                          <span>·</span>
                          <span className="font-mono">{new Date(r.last_seen).toLocaleString()}</span>
                        </div>
                        <StatusLabel
                          tone={r.stale ? "warning" : "nominal"}
                          label={r.stale ? "Stale FDB Entry" : "Verified Live Path"}
                        />
                      </div>

                      {/* Horizontal L2 -> Uplink -> Core -> Endpoint Path */}
                      <div className="overflow-x-auto pb-1">
                        <div className="flex items-stretch gap-2 min-w-[780px]">
                          {/* 1. MAC Address */}
                          <div className="flex-1 min-w-[130px] p-3 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#07111F]">
                            <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#64748B]">
                              MAC Address
                            </div>
                            <div className="mt-1 text-xs font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {r.matched_mac || "Unknown"}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                              {r.vendor || "Unknown OUI"}
                            </div>
                          </div>

                          <div className="flex items-center text-cyan-600 dark:text-[#22D3EE]">
                            <ArrowRight className="w-4 h-4" />
                          </div>

                          {/* 2. Access Switch */}
                          <button
                            type="button"
                            onClick={() => onOpenAssetDrawer?.(r.switch_ip)}
                            className="flex-1 min-w-[135px] text-left p-3 rounded-xl border border-cyan-500/30 dark:border-[#22D3EE]/35 bg-white dark:bg-[#07111F] hover:border-cyan-500 dark:hover:border-[#22D3EE] cursor-pointer"
                          >
                            <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-cyan-700 dark:text-[#22D3EE]">
                              <Network className="w-3 h-3" />
                              <span>Access Switch</span>
                            </div>
                            <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {r.switch_name}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                              {r.switch_ip}
                            </div>
                          </button>

                          <div className="flex items-center text-cyan-600 dark:text-[#22D3EE]">
                            <ArrowRight className="w-4 h-4" />
                          </div>

                          {/* 3. Access Port & VLAN */}
                          <div className="flex-1 min-w-[140px] p-3 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#07111F]">
                            <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#64748B]">
                              Access Port · VLAN
                            </div>
                            <div className="mt-1 text-xs font-mono font-semibold text-cyan-700 dark:text-[#22D3EE] truncate">
                              {r.port_name} · VLAN {r.vlan_id ?? 1}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums truncate">
                              {r.oper_status}
                              {r.speed_mbps ? ` · ${r.speed_mbps} Mbps` : ""}
                            </div>
                          </div>

                          <div className="flex items-center text-slate-400">
                            <ArrowRight className="w-4 h-4" />
                          </div>

                          {/* 4. Uplink & Core Switch */}
                          <div className="flex-1 min-w-[155px] p-3 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#07111F]">
                            <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#64748B]">
                              Uplink &amp; Core Switch
                            </div>
                            {coreHop ? (
                              <>
                                <div className="mt-1 text-xs font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                                  {coreHop}
                                </div>
                                {r.uplink_path.length > 1 && (
                                  <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                                    +{r.uplink_path.length - 1} redundant trunk(s)
                                  </div>
                                )}
                              </>
                            ) : (
                              <div className="mt-1 text-[11px] text-slate-500 dark:text-[#94A3B8] flex items-start gap-1">
                                <Info className="w-3.5 h-3.5 text-amber-500 dark:text-[#FBBF24] shrink-0 mt-0.5" />
                                <span>No LLDP/CDP uplink mapped yet</span>
                              </div>
                            )}
                          </div>

                          <div className="flex items-center text-emerald-500 dark:text-[#34D399]">
                            <ArrowRight className="w-4 h-4" />
                          </div>

                          {/* 5. Resolved Endpoint */}
                          <button
                            type="button"
                            onClick={() => r.matched_ip && onOpenAssetDrawer?.(r.matched_ip)}
                            className="flex-1 min-w-[150px] text-left p-3 rounded-xl border border-emerald-500/30 dark:border-[#34D399]/35 bg-white dark:bg-[#07111F] hover:border-emerald-500 dark:hover:border-[#34D399] cursor-pointer"
                          >
                            <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-emerald-600 dark:text-[#34D399]">
                              <Server className="w-3 h-3" />
                              <span>Endpoint</span>
                            </div>
                            <div className="mt-1 text-xs font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {r.matched_hostname || r.matched_ip || "Unresolved IP"}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                              {[
                                r.matched_ip || "ARP pending",
                                r.matched_asset_tag || r.matched_serial,
                              ]
                                .filter(Boolean)
                                .join(" · ")}
                            </div>
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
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
          steps={["Add SNMP credentials", "Scan switch subnet", "Inspect port matrix"]}
          actionLabel="Open Discovery"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="space-y-4">
          {heatmaps.map((sw) => (
            <div
              key={sw.switch_asset_id}
              className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-3"
            >
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenAssetDrawer?.(sw.switch_ip)}
                    className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] hover:text-cyan-600 dark:hover:text-[#22D3EE] cursor-pointer"
                  >
                    {sw.switch_name}
                  </button>
                  <div className="text-xs font-mono text-slate-500 dark:text-[#94A3B8]">
                    {sw.switch_ip} · {sw.ports.length} interfaces
                  </div>
                </div>
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] flex items-center gap-4 tabular-nums">
                  <span>Active Up: {sw.ports.filter((p) => p.oper_status === "up").length}</span>
                  <span>Uplinks: {sw.ports.filter((p) => p.is_uplink).length}</span>
                </div>
              </div>

              <div className="grid grid-cols-4 sm:grid-cols-6 md:grid-cols-8 lg:grid-cols-12 gap-2">
                {sw.ports.map((p) => {
                  const firstHost = p.connected_hosts[0];
                  const bg =
                    p.oper_status !== "up"
                      ? "bg-slate-100 dark:bg-[#07111F] border-slate-200 dark:border-white/[0.06] text-slate-400 dark:text-[#64748B]"
                      : p.is_uplink
                      ? "bg-cyan-50 dark:bg-[#22D3EE]/12 border-cyan-400/50 dark:border-[#22D3EE]/45 text-cyan-800 dark:text-[#22D3EE]"
                      : "bg-emerald-50 dark:bg-[#34D399]/10 border-emerald-400/50 dark:border-[#34D399]/40 text-emerald-800 dark:text-[#34D399]";

                  return (
                    <button
                      key={p.interface_id}
                      type="button"
                      onClick={() => {
                        if (firstHost?.ip && onOpenAssetDrawer) {
                          onOpenAssetDrawer(firstHost.ip);
                        } else if (firstHost?.mac) {
                          setQuery(firstHost.mac);
                        }
                      }}
                      title={`${p.name} | ${p.oper_status} | VLAN: ${p.vlan_id ?? "-"} | MACs: ${p.mac_count}${
                        firstHost ? ` (${firstHost.hostname || firstHost.ip || firstHost.mac})` : ""
                      }`}
                      className={`p-2 rounded-xl border text-center font-mono text-[11px] cursor-pointer transition-colors hover:brightness-110 ${bg}`}
                    >
                      <div className="truncate font-semibold">{p.name}</div>
                      <div className="text-[10px] opacity-85 tabular-nums">
                        {p.is_uplink ? "UPL" : `V${p.vlan_id ?? 1}`} · {p.mac_count}
                      </div>
                    </button>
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
