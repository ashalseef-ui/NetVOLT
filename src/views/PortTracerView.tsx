import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Clock,
  Info,
  Network,
  Route,
  Search,
  Server,
} from "lucide-react";
import {
  Asset,
  L3PathTraceResult,
  PortTraceResult,
  SwitchHeatmap,
  WorkspaceTab,
} from "../types/netvolt";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { formatHumanError } from "../utils/cockpit";

interface PortTracerViewProps {
  assets?: Asset[];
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
  assets = [],
  initialQuery,
  onClearInitialQuery,
  onNavigate,
  onOpenAssetDrawer,
}) => {
  const [traceMode, setTraceMode] = useState<"l2" | "l3">("l2");
  const [query, setQuery] = useState(initialQuery || "");
  const [results, setResults] = useState<PortTraceResult[]>([]);
  const [heatmaps, setHeatmaps] = useState<SwitchHeatmap[]>([]);
  const [loading, setLoading] = useState(false);

  const [l3SourceIp, setL3SourceIp] = useState("");
  const [l3DestIp, setL3DestIp] = useState("");
  const [runLiveTraceroute, setRunLiveTraceroute] = useState(false);
  const [l3Loading, setL3Loading] = useState(false);
  const [l3Error, setL3Error] = useState<string | null>(null);
  const [l3Result, setL3Result] = useState<L3PathTraceResult | null>(null);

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
      setTraceMode("l2");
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
    if (traceMode !== "l2") return;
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
  }, [query, traceMode]);

  const handleTraceL3Path = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = l3DestIp.trim();
    if (!target || l3Loading) return;
    setL3Loading(true);
    setL3Error(null);
    try {
      const res = await apiFetch<L3PathTraceResult>("/api/tracer/l3-path", {
        method: "POST",
        body: JSON.stringify({
          source_ip: l3SourceIp || undefined,
          destination_ip: target,
          run_live_traceroute: runLiveTraceroute,
        }),
      });
      setL3Result(res);
    } catch (err: unknown) {
      setL3Error(formatHumanError(err, "Failed to compute L3 path"));
      setL3Result(null);
    } finally {
      setL3Loading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Visual Network Trace
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
            Follow any MAC, IP, hostname, or switchport along its live L1/L2 switching path and hop-by-hop L3 routing table trace.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A]">
          <button
            type="button"
            onClick={() => setTraceMode("l2")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              traceMode === "l2"
                ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            <span>L2 Switchport &amp; MAC</span>
          </button>
          <button
            type="button"
            onClick={() => setTraceMode("l3")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              traceMode === "l3"
                ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F]"
                : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
            }`}
          >
            <Route className="w-3.5 h-3.5" />
            <span>L3 Route Path</span>
          </button>
        </div>
      </div>

      {traceMode === "l2" ? (
        <>
          {/* L2 Search Bar & Recent Searches */}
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
                      const portErrs = (r.in_errors || 0) + (r.out_errors || 0);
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
                                  {r.matched_mac && r.matched_mac !== "Unknown" ? r.matched_mac : "N/A"}
                                </div>
                                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                                  {r.vendor && r.vendor !== "Unknown" && r.vendor !== "Unknown Vendor"
                                    ? r.vendor
                                    : "N/A"}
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

                              {/* 3. Access Port, L1 & STP/VLAN */}
                              <div className="flex-1 min-w-[165px] p-3 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#07111F]">
                                <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#64748B]">
                                  Access Port · L1 / L2
                                </div>
                                <div className="mt-1 text-xs font-mono font-semibold text-cyan-700 dark:text-[#22D3EE] truncate">
                                  {r.port_name} · VLAN {r.vlan_id ?? 1}
                                  {r.lag_group ? ` · ${r.lag_group}` : ""}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums truncate">
                                  {[
                                    r.oper_status,
                                    r.speed_mbps ? `${r.speed_mbps}M` : null,
                                    r.duplex && r.duplex !== "unknown" ? r.duplex : null,
                                    r.mtu ? `MTU ${r.mtu}` : null,
                                    r.stp_state ? `STP:${r.stp_state}` : null,
                                    portErrs > 0 ? `${portErrs} err` : null,
                                    r.poe_power_mw ? `${(r.poe_power_mw / 1000).toFixed(1)}W` : null,
                                  ]
                                    .filter(Boolean)
                                    .join(" · ")}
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
                                  {r.matched_hostname || r.matched_ip || "N/A"}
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

          {/* Per-Switch Port Utilization & L1/L2 Heatmaps */}
          {heatmaps.length === 0 ? (
            <EmptyState
              icon={Search}
              title="No switch interfaces polled yet"
              description="Enable SNMP v1/v2c/v3 scanning on your managed switches to inspect per-port L1 health, STP state, VLAN assignments, and learned MAC addresses."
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
                      <div className="flex items-center gap-2 flex-wrap">
                        <button
                          type="button"
                          onClick={() => onOpenAssetDrawer?.(sw.switch_ip)}
                          className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] hover:text-cyan-600 dark:hover:text-[#22D3EE] cursor-pointer"
                        >
                          {sw.switch_name}
                        </button>
                        {sw.stp_is_root && (
                          <span className="text-[11px] font-mono font-medium text-cyan-700 dark:text-[#22D3EE]">
                            · STP Root
                          </span>
                        )}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-[#94A3B8]">
                        {sw.switch_ip} · {sw.ports.length} interfaces
                        {sw.stp_root_bridge_id ? ` · Root ${sw.stp_root_bridge_id}` : ""}
                      </div>
                    </div>
                    <div className="text-xs text-slate-500 dark:text-[#94A3B8] flex items-center gap-4 tabular-nums">
                      <span>Active Up: {sw.ports.filter((p) => p.oper_status === "up").length}</span>
                      <span>Uplinks: {sw.ports.filter((p) => p.is_uplink).length}</span>
                      <span>
                        Errors: {sw.ports.filter((p) => (p.in_errors || 0) + (p.out_errors || 0) > 0).length}
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-4 sm:grid-cols-6 md:grid-cols-8 lg:grid-cols-12 gap-2">
                    {sw.ports.map((p) => {
                      const firstHost = p.connected_hosts[0];
                      const portErrors = (p.in_errors || 0) + (p.out_errors || 0);
                      const hasErr = portErrors > 0;
                      const isBlocking = p.stp_state === "blocking";

                      const bg =
                        p.oper_status !== "up"
                          ? "bg-slate-100 dark:bg-[#07111F] border-slate-200 dark:border-white/[0.06] text-slate-400 dark:text-[#64748B]"
                          : hasErr
                          ? "bg-amber-50 dark:bg-amber-500/12 border-amber-400/60 dark:border-[#FBBF24]/55 text-amber-800 dark:text-[#FBBF24]"
                          : isBlocking
                          ? "bg-violet-50 dark:bg-violet-500/12 border-violet-400/60 dark:border-[#A78BFA]/55 text-violet-800 dark:text-[#A78BFA]"
                          : p.is_uplink
                          ? "bg-cyan-50 dark:bg-[#22D3EE]/12 border-cyan-400/50 dark:border-[#22D3EE]/45 text-cyan-800 dark:text-[#22D3EE]"
                          : "bg-emerald-50 dark:bg-[#34D399]/10 border-emerald-400/50 dark:border-[#34D399]/40 text-emerald-800 dark:text-[#34D399]";

                      const tooltip = [
                        `${p.name} (${p.oper_status})`,
                        p.speed_mbps ? `${p.speed_mbps} Mbps` : null,
                        p.duplex && p.duplex !== "unknown" ? p.duplex : null,
                        p.mtu ? `MTU ${p.mtu}` : null,
                        `VLAN ${p.vlan_id ?? "-"}`,
                        p.tagged_vlans && p.tagged_vlans.length > 0 ? `Tagged [${p.tagged_vlans.join(",")}]` : null,
                        p.stp_state ? `STP ${p.stp_state}` : null,
                        p.lag_group ? `LAG ${p.lag_group}` : null,
                        hasErr ? `Errors ${portErrors}` : null,
                        p.poe_power_mw ? `PoE ${(p.poe_power_mw / 1000).toFixed(1)}W` : null,
                        p.optical_rx_dbm !== null && p.optical_rx_dbm !== undefined
                          ? `Rx ${p.optical_rx_dbm.toFixed(1)} dBm`
                          : null,
                        `MACs ${p.mac_count}`,
                        firstHost ? `Host: ${firstHost.hostname || firstHost.ip || firstHost.mac}` : null,
                      ]
                        .filter(Boolean)
                        .join(" | ");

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
                          title={tooltip}
                          className={`p-2 rounded-xl border text-center font-mono text-[11px] cursor-pointer transition-colors hover:brightness-110 ${bg}`}
                        >
                          <div className="truncate font-semibold">{p.name}</div>
                          <div className="text-[10px] opacity-85 tabular-nums truncate">
                            {isBlocking ? "STP:BLK" : p.is_uplink ? "UPL" : `V${p.vlan_id ?? 1}`} · {p.mac_count}
                            {p.poe_power_mw ? ` · ${(p.poe_power_mw / 1000).toFixed(0)}W` : ""}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      ) : (
        /* L3 Route Path & Live OS Traceroute Mode */
        <div className="space-y-5">
          <form
            onSubmit={(e) => void handleTraceL3Path(e)}
            className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-4"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label
                  htmlFor="l3-source-select"
                  className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8] mb-1"
                >
                  Source Host / Router (RIB Trace Origin)
                </label>
                <select
                  id="l3-source-select"
                  value={l3SourceIp}
                  onChange={(e) => setL3SourceIp(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
                >
                  <option value="">Auto-select default router / host</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.ip}>
                      {a.hostname || a.ip} ({a.ip} · {a.role})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="l3-dest-input"
                  className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8] mb-1"
                >
                  Destination IP or Hostname
                </label>
                <input
                  id="l3-dest-input"
                  type="text"
                  required
                  value={l3DestIp}
                  onChange={(e) => setL3DestIp(e.target.value)}
                  placeholder="Enter destination IPv4 or hostname"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
                />
              </div>

              <div className="flex items-end gap-3">
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-[#94A3B8] pb-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={runLiveTraceroute}
                    onChange={(e) => setRunLiveTraceroute(e.target.checked)}
                    className="rounded border-slate-300 dark:border-white/20"
                  />
                  <span>Run Live OS Traceroute (ICMP/UDP)</span>
                </label>
                <button
                  type="submit"
                  disabled={l3Loading || !l3DestIp.trim()}
                  className="ml-auto px-4 py-2 text-xs font-semibold rounded-xl bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  {l3Loading ? "Tracing L3..." : "Trace L3 Path"}
                </button>
              </div>
            </div>

            {l3Error && (
              <div className="p-3 rounded-xl border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 text-xs text-rose-700 dark:text-[#FB7185]">
                {l3Error}
              </div>
            )}
          </form>

          {l3Result ? (
            <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-3 flex-wrap pb-3 border-b border-slate-200 dark:border-white/[0.08]">
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    {l3Result.source_ip} → {l3Result.destination_ip}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
                    Mode: <span className="font-mono">{l3Result.mode}</span> · {l3Result.summary}
                  </div>
                </div>
                <StatusLabel
                  tone={l3Result.reachable ? "nominal" : "warning"}
                  label={l3Result.reachable ? "Destination Resolved" : "Partial / Unreachable"}
                />
              </div>

              {l3Result.hops.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-4">
                  No routing hops computed. Collect device routing tables (SNMP, SSH, or WinRM) or enable Live OS Traceroute.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-white/[0.08] text-slate-500 dark:text-[#94A3B8]">
                        <th className="px-3 py-2.5">Hop</th>
                        <th className="px-3 py-2.5">Router / Node</th>
                        <th className="px-3 py-2.5">Matched Route CIDR</th>
                        <th className="px-3 py-2.5">Protocol</th>
                        <th className="px-3 py-2.5">Egress Interface</th>
                        <th className="px-3 py-2.5">Next Hop · ARP MAC</th>
                        <th className="px-3 py-2.5">RTT</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
                      {l3Result.hops.map((hop) => (
                        <tr key={`${hop.hop_number}-${hop.ip}`} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                          <td className="px-3 py-2.5 text-cyan-700 dark:text-[#22D3EE] font-semibold">
                            #{hop.hop_number}
                          </td>
                          <td className="px-3 py-2.5">
                            {hop.asset_id && onOpenAssetDrawer ? (
                              <button
                                type="button"
                                onClick={() => onOpenAssetDrawer(hop.ip)}
                                className="text-slate-900 dark:text-[#F8FAFC] hover:text-cyan-600 dark:hover:text-[#22D3EE] hover:underline cursor-pointer"
                              >
                                {hop.hostname || hop.ip}
                              </button>
                            ) : (
                              <span className="text-slate-800 dark:text-[#E2E8F0]">
                                {hop.hostname || hop.ip}
                              </span>
                            )}
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">{hop.ip}</div>
                          </td>
                          <td className="px-3 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                            {hop.matched_route_cidr || "N/A"}
                          </td>
                          <td className="px-3 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                            {hop.route_protocol || "N/A"}
                          </td>
                          <td className="px-3 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                            {hop.egress_interface || "N/A"}
                          </td>
                          <td className="px-3 py-2.5 text-slate-600 dark:text-[#94A3B8]">
                            {hop.next_hop_ip || "direct"}
                            {hop.arp_mac ? ` · ${hop.arp_mac}` : ""}
                          </td>
                          <td className="px-3 py-2.5 text-slate-600 dark:text-[#94A3B8]">
                            {hop.rtt_ms !== null && hop.rtt_ms !== undefined ? `${hop.rtt_ms.toFixed(1)} ms` : "N/A"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {l3Result.l2_destination_port && (
                <div className="p-3.5 rounded-xl border border-emerald-500/35 dark:border-[#34D399]/35 bg-emerald-50/60 dark:bg-[#34D399]/10 text-xs flex items-center justify-between gap-3 flex-wrap">
                  <div>
                    <div className="font-semibold text-emerald-800 dark:text-[#34D399]">
                      Final L2 Switchport Termination
                    </div>
                    <div className="font-mono text-slate-700 dark:text-[#E2E8F0] mt-0.5">
                      {l3Result.l2_destination_port.switch_name} · Port {l3Result.l2_destination_port.port_name} · VLAN{" "}
                      {l3Result.l2_destination_port.vlan_id ?? 1} · MAC{" "}
                      {l3Result.l2_destination_port.matched_mac &&
                      l3Result.l2_destination_port.matched_mac !== "Unknown"
                        ? l3Result.l2_destination_port.matched_mac
                        : "N/A"}
                    </div>
                  </div>
                  {onOpenAssetDrawer && (
                    <button
                      type="button"
                      onClick={() => onOpenAssetDrawer(l3Result.l2_destination_port!.switch_ip)}
                      className="px-3 py-1.5 text-[11px] font-medium rounded-lg border border-emerald-500/40 text-emerald-700 dark:text-[#34D399] cursor-pointer"
                    >
                      Inspect Switch
                    </button>
                  )}
                </div>
              )}
            </div>
          ) : (
            <EmptyState
              icon={Route}
              title="Hop-by-Hop L3 Path & Live Traceroute"
              description="Resolve the longest-prefix match forwarding path across discovered router/switch RIB tables, ARP neighbor caches, and L2 switchport FDB tables, or execute a live ICMP/UDP traceroute."
              steps={["Select source router or auto-match", "Enter destination IP or hostname", "Inspect hop RIB, ARP, and L2 exit port"]}
            />
          )}
        </div>
      )}
    </div>
  );
};

