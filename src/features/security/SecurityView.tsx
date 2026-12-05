import React, { useMemo, useState } from "react";
import { AlertTriangle, Ghost, Share2, ShieldAlert, ShieldCheck } from "lucide-react";
import { SecurityFindingsRingChart } from "../../shared/components/charts/NetworkCharts";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { Asset, ChangeEvent, WorkspaceTab } from "../../shared/types/netvolt";
import { SecurityFinding, computeSecurityFindings } from "../../shared/utils/networkInsights";
import { EndpointIntelView } from "../endpoint-intel/EndpointIntelView";

interface SecurityViewProps {
  assets: Asset[];
  changes: ChangeEvent[];
  vaultUnlocked: boolean;
  userRole?: "admin" | "viewer" | null;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onHighlightOnTopology: (assetIds: string[]) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const SecurityView: React.FC<SecurityViewProps> = ({
  assets,
  changes,
  vaultUnlocked,
  userRole = "admin",
  onOpenAssetDrawer,
  onHighlightOnTopology,
  onNavigate,
}) => {
  const [section, setSection] = useState<"findings" | "drift_ghosts">("findings");
  const [severityFilter, setSeverityFilter] = useState<"all" | SecurityFinding["severity"]>("all");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [search, setSearch] = useState("");

  const findings = useMemo(
    () => computeSecurityFindings(assets, changes, vaultUnlocked),
    [assets, changes, vaultUnlocked]
  );

  const counts = useMemo(() => {
    let critical = 0;
    let warning = 0;
    let exposure = 0;
    let unknownDevices = 0;
    for (const f of findings) {
      if (f.severity === "critical") critical += 1;
      else if (f.severity === "warning") warning += 1;
      else exposure += 1;
      if (f.category === "Unknown Device") unknownDevices += 1;
    }
    return { critical, warning, exposure, unknownDevices };
  }, [findings]);

  const categories = useMemo(
    () => Array.from(new Set(findings.map((f) => f.category))).sort(),
    [findings]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (categoryFilter !== "all" && f.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.detail.toLowerCase().includes(q) ||
        f.asset_ip.toLowerCase().includes(q) ||
        f.asset_hostname.toLowerCase().includes(q)
      );
    });
  }, [findings, severityFilter, categoryFilter, search]);

  const affectedAssetIds = useMemo(
    () => Array.from(new Set(filtered.map((f) => f.asset_id).filter(Boolean))),
    [filtered]
  );

  if (section === "drift_ghosts") {
    return (
      <div className="space-y-5">
        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
          <button
            type="button"
            onClick={() => setSection("findings")}
            className="px-3.5 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0"
          >
            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
            <span>Security Findings ({findings.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setSection("drift_ghosts")}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer whitespace-nowrap shrink-0"
          >
            <Ghost className="w-3.5 h-3.5 shrink-0" />
            <span>Ghost Software &amp; Drift</span>
          </button>
        </div>

        <EndpointIntelView
          assets={assets}
          userRole={userRole}
          onNavigate={onNavigate}
          onOpenAssetDrawer={onOpenAssetDrawer}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="space-y-2 min-w-0">
          <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
            <button
              type="button"
              onClick={() => setSection("findings")}
              className="px-3 py-1 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              <span>Posture Findings ({findings.length})</span>
            </button>
            <button
              type="button"
              onClick={() => setSection("drift_ghosts")}
              className="px-3 py-1 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0"
            >
              <Ghost className="w-3.5 h-3.5 shrink-0" />
              <span>Ghost Software &amp; Drift</span>
            </button>
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
              Security Posture &amp; Risk Findings
            </h1>
            <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
              Real-time exposure audit of open cleartext services, expiring TLS certificates, unknown devices, SSH trust changes, and infrastructure outages.
            </p>
          </div>
        </div>

        {affectedAssetIds.length > 0 && (
          <button
            type="button"
            onClick={() => onHighlightOnTopology(affectedAssetIds)}
            className="px-3.5 py-2 text-xs font-semibold rounded-xl border border-cyan-500/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Share2 className="w-3.5 h-3.5 shrink-0" />
            <span>Highlight {affectedAssetIds.length} on Topology</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <button
          type="button"
          onClick={() => setSeverityFilter((s) => (s === "critical" ? "all" : "critical"))}
          className={`p-4 rounded-2xl border text-left cursor-pointer transition-colors ${
            severityFilter === "critical"
              ? "border-rose-500 bg-rose-50/70 dark:bg-rose-500/10"
              : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16]"
          }`}
        >
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Critical Risks</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-rose-600 dark:text-[#FB7185]">
            {counts.critical}
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSeverityFilter((s) => (s === "warning" ? "all" : "warning"))}
          className={`p-4 rounded-2xl border text-left cursor-pointer transition-colors ${
            severityFilter === "warning"
              ? "border-amber-500 bg-amber-50/70 dark:bg-amber-500/10"
              : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16]"
          }`}
        >
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Warnings</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-[#FBBF24]">
            {counts.warning}
          </div>
        </button>

        <button
          type="button"
          onClick={() => setSeverityFilter((s) => (s === "exposure" ? "all" : "exposure"))}
          className={`p-4 rounded-2xl border text-left cursor-pointer transition-colors ${
            severityFilter === "exposure"
              ? "border-cyan-500 bg-cyan-50/70 dark:bg-[#38BDF8]/10"
              : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16]"
          }`}
        >
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Service Exposures</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-cyan-700 dark:text-[#38BDF8]">
            {counts.exposure}
          </div>
        </button>

        <button
          type="button"
          onClick={() => setCategoryFilter((c) => (c === "Unknown Device" ? "all" : "Unknown Device"))}
          className={`p-4 rounded-2xl border text-left cursor-pointer transition-colors ${
            categoryFilter === "Unknown Device"
              ? "border-amber-500 bg-amber-50/70 dark:bg-amber-500/10"
              : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16]"
          }`}
        >
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Unknown Devices</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {counts.unknownDevices}
          </div>
        </button>

        <div className="p-3 rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] flex items-center justify-center">
          <SecurityFindingsRingChart
            critical={counts.critical}
            warning={counts.warning}
            exposure={counts.exposure}
            onClick={() => {
              setSeverityFilter("all");
              setCategoryFilter("all");
            }}
          />
        </div>
      </div>

      <div className="flex items-center gap-3 flex-wrap">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by IP, hostname, port, or issue..."
          className="px-3 py-2 text-xs font-mono bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl w-full sm:w-64 text-slate-900 dark:text-[#F8FAFC]"
        />
        <select
          aria-label="Filter findings by category"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 text-xs bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
        >
          <option value="all">All Categories</option>
          {categories.map((cat) => (
            <option key={cat} value={cat}>
              {cat}
            </option>
          ))}
        </select>
        {(severityFilter !== "all" || categoryFilter !== "all" || search) && (
          <button
            type="button"
            onClick={() => {
              setSeverityFilter("all");
              setCategoryFilter("all");
              setSearch("");
            }}
            className="text-xs text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
          >
            Reset filters
          </button>
        )}
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={assets.length === 0 ? AlertTriangle : ShieldCheck}
          title={assets.length === 0 ? "No endpoints scanned yet" : "Zero active findings matching filter"}
          description={
            assets.length === 0
              ? "Run a discovery scan with port probing and TLS inspection to evaluate your network exposure posture."
              : "All discovered devices satisfy the active security checks for this filter."
          }
          actionLabel={assets.length === 0 ? "Launch Scan" : undefined}
          onAction={assets.length === 0 ? () => onNavigate("discovery") : undefined}
        />
      ) : (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Host</th>
                <th className="px-4 py-3">Finding &amp; Evidence</th>
                <th className="px-4 py-3">Recommended Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {filtered.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                  <td className="px-4 py-3 whitespace-nowrap">
                    <StatusLabel
                      tone={f.severity === "critical" ? "critical" : f.severity === "warning" ? "warning" : "accent"}
                      label={f.severity}
                    />
                  </td>
                  <td className="px-4 py-3 text-slate-700 dark:text-[#E2E8F0] whitespace-nowrap">
                    {f.category}
                  </td>
                  <td className="px-4 py-3 font-mono whitespace-nowrap">
                    {f.asset_id ? (
                      <button
                        type="button"
                        onClick={() => onOpenAssetDrawer(f.asset_ip)}
                        className="text-cyan-700 dark:text-[#38BDF8] hover:underline font-medium cursor-pointer text-left"
                      >
                        <div>{f.asset_hostname}</div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">{f.asset_ip}</div>
                      </button>
                    ) : (
                      <span className="text-slate-700 dark:text-[#E2E8F0]">{f.asset_hostname}</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">{f.title}</div>
                    <div className="text-slate-500 dark:text-[#94A3B8] mt-0.5">{f.detail}</div>
                  </td>
                  <td className="px-4 py-3 text-slate-600 dark:text-[#CBD5E1] max-w-xs">
                    {f.remediation}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
