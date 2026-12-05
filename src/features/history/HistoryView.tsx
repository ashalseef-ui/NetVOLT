import React, { useEffect, useMemo, useState } from "react";
import { Activity, GitCompare, History, Radar } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { Asset, ChangeEvent, ScanTask, WorkspaceTab } from "../../shared/types/netvolt";

interface SnapshotRecord {
  id: string;
  asset_id: string;
  scan_id: string | null;
  captured_at: string;
  open_ports: Array<{ port: number; service?: string }>;
  hardware: Array<{ component_type: string; name: string }>;
  software: Array<{ name: string; version: string }>;
}

interface HistoryViewProps {
  assets: Asset[];
  changes: ChangeEvent[];
  scans: ScanTask[];
  onOpenAssetDrawer: (ipOrId: string) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  assets,
  changes,
  scans,
  onOpenAssetDrawer,
  onNavigate,
}) => {
  const [subTab, setSubTab] = useState<"timeline" | "scans" | "diff">("timeline");
  const [severityFilter, setSeverityFilter] = useState<"all" | "critical" | "warning" | "info">("all");

  // Snapshot comparison state
  const [selectedAssetId, setSelectedAssetId] = useState<string>(assets[0]?.id || "");
  const [snapshots, setSnapshots] = useState<SnapshotRecord[]>([]);
  const [baseSnapId, setBaseSnapId] = useState<string>("");
  const [targetSnapId, setTargetSnapId] = useState<string>("");
  const [loadingSnaps, setLoadingSnaps] = useState(false);

  useEffect(() => {
    if (!selectedAssetId && assets.length > 0) {
      setSelectedAssetId(assets[0].id);
    }
  }, [assets, selectedAssetId]);

  useEffect(() => {
    if (subTab !== "diff" || !selectedAssetId) return;
    setLoadingSnaps(true);
    void apiFetch<{ snapshots: SnapshotRecord[] }>(
      `/api/assets/${encodeURIComponent(selectedAssetId)}/dossier`
    )
      .then((res) => {
        const list = res.snapshots || [];
        setSnapshots(list);
        if (list.length >= 2) {
          setTargetSnapId(list[0].id);
          setBaseSnapId(list[1].id);
        } else if (list.length === 1) {
          setTargetSnapId(list[0].id);
          setBaseSnapId(list[0].id);
        } else {
          setTargetSnapId("");
          setBaseSnapId("");
        }
      })
      .catch(() => setSnapshots([]))
      .finally(() => setLoadingSnaps(false));
  }, [subTab, selectedAssetId]);

  const filteredChanges = useMemo(() => {
    if (severityFilter === "all") return changes;
    return changes.filter((c) => c.severity === severityFilter);
  }, [changes, severityFilter]);

  const diffResult = useMemo(() => {
    const base = snapshots.find((s) => s.id === baseSnapId);
    const target = snapshots.find((s) => s.id === targetSnapId);
    if (!base || !target) return null;

    const basePorts = new Set(base.open_ports.map((p) => `${p.port}/${p.service || "tcp"}`));
    const targetPorts = new Set(target.open_ports.map((p) => `${p.port}/${p.service || "tcp"}`));
    const portsAdded = Array.from(targetPorts).filter((p) => !basePorts.has(p));
    const portsRemoved = Array.from(basePorts).filter((p) => !targetPorts.has(p));

    const baseSw = new Map(base.software.map((s) => [s.name, s.version]));
    const targetSw = new Map(target.software.map((s) => [s.name, s.version]));
    const swAdded: string[] = [];
    const swRemoved: string[] = [];
    const swChanged: string[] = [];

    for (const [name, ver] of targetSw.entries()) {
      if (!baseSw.has(name)) swAdded.push(`${name} (${ver || "?"})`);
      else if (baseSw.get(name) !== ver) swChanged.push(`${name}: ${baseSw.get(name)} → ${ver}`);
    }
    for (const [name, ver] of baseSw.entries()) {
      if (!targetSw.has(name)) swRemoved.push(`${name} (${ver || "?"})`);
    }

    return { portsAdded, portsRemoved, swAdded, swRemoved, swChanged };
  }, [snapshots, baseSnapId, targetSnapId]);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Change History &amp; Snapshot Comparison
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Track configuration drift, review historical scan runs, and compare saved asset state snapshots side by side.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
          <button
            type="button"
            onClick={() => setSubTab("timeline")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 ${
              subTab === "timeline"
                ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm font-semibold"
                : "text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <Activity className="w-3.5 h-3.5 shrink-0" />
            <span>Change Timeline ({changes.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab("scans")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 ${
              subTab === "scans"
                ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm font-semibold"
                : "text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <Radar className="w-3.5 h-3.5 shrink-0" />
            <span>Scan Runs ({scans.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab("diff")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 ${
              subTab === "diff"
                ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm font-semibold"
                : "text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <GitCompare className="w-3.5 h-3.5 shrink-0" />
            <span>Snapshot Diff</span>
          </button>
        </div>
      </div>

      {subTab === "timeline" && (
        <div className="space-y-4">
          <div className="flex items-center gap-1.5 flex-wrap">
            {(["all", "critical", "warning", "info"] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1 text-xs rounded-lg border capitalize cursor-pointer whitespace-nowrap ${
                  severityFilter === sev
                    ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8] font-semibold"
                    : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          {filteredChanges.length === 0 ? (
            <EmptyState
              icon={History}
              title="No infrastructure change events recorded"
              description="As scans run over time, NetVOLT captures asset state diffs for new hosts, port changes, hardware swaps, and software updates."
              actionLabel="Run Scan"
              onAction={() => onNavigate("discovery")}
            />
          ) : (
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Device</th>
                    <th className="px-4 py-3">Event Type</th>
                    <th className="px-4 py-3">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                  {filteredChanges.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                      <td className="px-4 py-3 font-mono text-slate-500 dark:text-[#94A3B8] whitespace-nowrap">
                        {new Date(ev.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <StatusLabel
                          tone={ev.severity === "critical" ? "critical" : ev.severity === "warning" ? "warning" : "nominal"}
                          label={ev.severity}
                        />
                      </td>
                      <td className="px-4 py-3 font-mono whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onOpenAssetDrawer(ev.asset_ip || ev.asset_id)}
                          className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                        >
                          {ev.asset_hostname || ev.asset_ip}
                        </button>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-600 dark:text-[#CBD5E1]">
                        {ev.event_type}
                      </td>
                      <td className="px-4 py-3 text-slate-900 dark:text-[#F8FAFC]">{ev.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subTab === "scans" && (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                <th className="px-4 py-3">Started</th>
                <th className="px-4 py-3">Targets</th>
                <th className="px-4 py-3">Methods</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Results</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                  <td className="px-4 py-3 text-slate-500 dark:text-[#94A3B8] whitespace-nowrap">
                    {new Date(s.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-slate-900 dark:text-[#F8FAFC]">
                    {s.targets.join(", ")}
                  </td>
                  <td className="px-4 py-3 text-slate-600 dark:text-[#94A3B8]">
                    {s.methods.join(", ")}
                  </td>
                  <td className="px-4 py-3 font-sans">
                    <StatusLabel
                      tone={
                        s.status === "completed"
                          ? "nominal"
                          : s.status === "failed"
                          ? "critical"
                          : "warning"
                      }
                      label={s.status}
                    />
                  </td>
                  <td className="px-4 py-3 text-slate-800 dark:text-[#E2E8F0]">
                    {s.devices_found} found / {s.hosts_scanned} probed ({s.progress}%)
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === "diff" && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Device</label>
              <select
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
              >
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname || a.ip} ({a.ip})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Baseline Snapshot</label>
              <select
                value={baseSnapId}
                onChange={(e) => setBaseSnapId(e.target.value)}
                disabled={snapshots.length === 0}
                className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
              >
                {snapshots.map((s, idx) => (
                  <option key={s.id} value={s.id}>
                    #{snapshots.length - idx} · {new Date(s.captured_at).toLocaleString()}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Compare Snapshot</label>
              <select
                value={targetSnapId}
                onChange={(e) => setTargetSnapId(e.target.value)}
                disabled={snapshots.length === 0}
                className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
              >
                {snapshots.map((s, idx) => (
                  <option key={s.id} value={s.id}>
                    #{snapshots.length - idx} · {new Date(s.captured_at).toLocaleString()}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {loadingSnaps ? (
            <div className="p-6 text-xs text-slate-500 dark:text-[#94A3B8]">Loading device snapshots...</div>
          ) : snapshots.length < 2 ? (
            <EmptyState
              icon={GitCompare}
              title="Need at least 2 snapshots for comparison"
              description="Re-scan this asset to capture a second point-in-time snapshot of open ports, hardware, and installed software."
              actionLabel="Open Discovery"
              onAction={() => onNavigate("discovery")}
            />
          ) : diffResult ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-xs">
              <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Open Port Changes
                </h2>
                {diffResult.portsAdded.length === 0 && diffResult.portsRemoved.length === 0 ? (
                  <p className="text-slate-500 dark:text-[#94A3B8]">No open port changes between selected snapshots.</p>
                ) : (
                  <div className="space-y-1.5 font-mono">
                    {diffResult.portsAdded.map((p) => (
                      <div key={`add-${p}`} className="text-emerald-600 dark:text-[#34D399]">
                        + Opened {p}
                      </div>
                    ))}
                    {diffResult.portsRemoved.map((p) => (
                      <div key={`rem-${p}`} className="text-rose-600 dark:text-[#FB7185]">
                        - Closed {p}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Software &amp; Package Drift
                </h2>
                {diffResult.swAdded.length === 0 &&
                diffResult.swRemoved.length === 0 &&
                diffResult.swChanged.length === 0 ? (
                  <p className="text-slate-500 dark:text-[#94A3B8]">No software changes detected between selected snapshots.</p>
                ) : (
                  <div className="space-y-1.5 font-mono max-h-60 overflow-y-auto">
                    {diffResult.swChanged.map((s) => (
                      <div key={`chg-${s}`} className="text-amber-600 dark:text-[#FBBF24]">
                        ~ {s}
                      </div>
                    ))}
                    {diffResult.swAdded.map((s) => (
                      <div key={`swa-${s}`} className="text-emerald-600 dark:text-[#34D399]">
                        + {s}
                      </div>
                    ))}
                    {diffResult.swRemoved.map((s) => (
                      <div key={`swr-${s}`} className="text-rose-600 dark:text-[#FB7185]">
                        - {s}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
};
