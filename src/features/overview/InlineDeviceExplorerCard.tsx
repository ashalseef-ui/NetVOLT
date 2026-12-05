import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Layers,
  LayoutGrid,
  List,
  Radar,
  Search,
  Server,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { Asset, ScanTask, WorkspaceTab } from "../../shared/types/netvolt";
import { formatHumanError } from "../../shared/utils/cockpit";

interface InlineDeviceExplorerCardProps {
  assets: Asset[];
  userRole?: "admin" | "viewer" | null;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onNavigateDevices: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onFocusTopologyAsset?: (asset: Asset) => void;
  onRefreshAll?: () => Promise<void>;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

const PAGE_SIZE_OPTIONS = [5, 10, 20] as const;

function formatRelativeSeen(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export const InlineDeviceExplorerCard: React.FC<InlineDeviceExplorerCardProps> = ({
  assets,
  userRole = "admin",
  onOpenAssetDrawer,
  onNavigateDevices,
  onFocusTopologyAsset,
  onRefreshAll,
  onNotify,
}) => {
  const isViewer = userRole === "viewer";
  const [search, setSearch] = useState("");
  const [viewMode, setViewMode] = useState<"table" | "cards">("table");
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [groupByRole, setGroupByRole] = useState(false);
  const [pageSize, setPageSize] = useState<number>(5);
  const [page, setPage] = useState(1);
  const [scanningIp, setScanningIp] = useState<string | null>(null);

  const handleQuickScan = async (asset: Asset) => {
    if (isViewer || scanningIp) return;
    setScanningIp(asset.ip);
    try {
      const startRes = await apiFetch<{ scan: ScanTask; credential_profile_name: string | null }>(
        `/api/devices/${encodeURIComponent(asset.id)}/audit`,
        { method: "POST", body: JSON.stringify({}) }
      );
      onNotify?.(
        "info",
        `Scanning ${asset.ip}`,
        startRes.credential_profile_name || "Auto-matching Vault credentials"
      );
      const startedAt = Date.now();
      const poll = async () => {
        try {
          const latest = await apiFetch<ScanTask>(`/api/scan/${encodeURIComponent(startRes.scan.id)}`);
          if (latest.status === "running" && Date.now() - startedAt < 120_000) {
            window.setTimeout(() => void poll(), 950);
            return;
          }
          if (onRefreshAll) await onRefreshAll();
          onNotify?.(
            latest.status === "completed" ? "success" : "warning",
            latest.status === "completed" ? `Scan complete (${asset.ip})` : `Scan ${latest.status}`,
            latest.stage
          );
          setScanningIp(null);
        } catch {
          setScanningIp(null);
        }
      };
      window.setTimeout(() => void poll(), 950);
    } catch (err: unknown) {
      onNotify?.("error", "Scan failed", formatHumanError(err, `Failed to scan ${asset.ip}`));
      setScanningIp(null);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const base = assets.filter((a) => {
      if (issuesOnly) {
        const isIssue =
          a.state === "down" ||
          a.role === "unknown" ||
          !a.vendor ||
          a.vendor === "Unknown" ||
          a.vendor === "Unknown Vendor" ||
          a.vendor === "N/A";
        if (!isIssue) return false;
      }
      if (!q) return true;
      return (
        (a.hostname || "").toLowerCase().includes(q) ||
        a.ip.toLowerCase().includes(q) ||
        (a.vendor || "").toLowerCase().includes(q) ||
        (a.os_family || "").toLowerCase().includes(q) ||
        a.role.toLowerCase().includes(q)
      );
    });

    if (groupByRole) {
      return [...base].sort(
        (a, b) => a.role.localeCompare(b.role) || (a.hostname || a.ip).localeCompare(b.hostname || b.ip)
      );
    }
    return base;
  }, [assets, search, issuesOnly, groupByRole]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));

  useEffect(() => {
    setPage(1);
  }, [search, issuesOnly, groupByRole, assets.length, pageSize]);

  const safePage = Math.min(page, totalPages);
  const startIdx = (safePage - 1) * pageSize;
  const pageItems = filtered.slice(startIdx, startIdx + pageSize);

  const pageNumbers = useMemo(() => {
    const nums: number[] = [];
    const maxButtons = Math.min(3, totalPages);
    let start = Math.max(1, safePage - 1);
    if (start + maxButtons - 1 > totalPages) {
      start = Math.max(1, totalPages - maxButtons + 1);
    }
    for (let i = start; i < start + maxButtons; i++) nums.push(i);
    return nums;
  }, [safePage, totalPages]);

  return (
    <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3 h-full">
      <div className="space-y-3">
        {/* Header Row: Title + Search + 5 Interactive Controls */}
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2 shrink-0">
            <Server className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Device Explorer
            </h2>
          </div>

          <div className="flex-1 min-w-[180px] max-w-sm relative">
            <Search className="w-3.5 h-3.5 text-slate-400 dark:text-[#7B93B8] absolute left-2.5 top-2" />
            <input
              type="text"
              aria-label="Search devices in explorer"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search devices..."
              className="w-full pl-8 pr-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-slate-50 dark:bg-[#050E22] text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => setViewMode("table")}
              title="Table View"
              aria-label="Table View"
              className={`p-1.5 rounded-lg border cursor-pointer transition-colors ${
                viewMode === "table"
                  ? "bg-blue-600 dark:bg-[#2563EB] border-blue-500 text-white"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <List className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode("cards")}
              title="Card Grid View"
              aria-label="Card Grid View"
              className={`p-1.5 rounded-lg border cursor-pointer transition-colors ${
                viewMode === "cards"
                  ? "bg-blue-600 dark:bg-[#2563EB] border-blue-500 text-white"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setIssuesOnly((v) => !v)}
              title="Filter offline or unclassified devices"
              aria-label="Filter offline or unknown devices"
              className={`p-1.5 rounded-lg border cursor-pointer transition-colors ${
                issuesOnly
                  ? "border-amber-400/60 bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-[#F59E0B]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <AlertTriangle className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setGroupByRole((v) => !v)}
              title="Sort & group by device role"
              aria-label="Sort by role"
              className={`p-1.5 rounded-lg border cursor-pointer transition-colors ${
                groupByRole
                  ? "border-blue-500/50 bg-blue-50 dark:bg-[#38BDF8]/15 text-blue-700 dark:text-[#38BDF8]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#93A8C8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() =>
                onNavigateDevices({ state: issuesOnly ? "down" : "all", role: "all" })
              }
              title="Open Full Device Inventory"
              aria-label="Open Full Device Inventory"
              className="p-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#93A8C8] hover:text-blue-600 dark:hover:text-[#38BDF8] cursor-pointer transition-colors"
            >
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Body: Table or Cards */}
        {pageItems.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-[#94A3B8] border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl">
            No devices match the active filter.
          </div>
        ) : viewMode === "table" ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                  <th className="py-2 pr-2 font-medium">Status</th>
                  <th className="py-2 px-2 font-medium">Hostname</th>
                  <th className="py-2 px-2 font-medium">IP Address</th>
                  <th className="py-2 px-2 font-medium">Vendor</th>
                  <th className="py-2 px-2 font-medium">OS</th>
                  <th className="py-2 pl-2 text-right font-medium">Last Seen</th>
                  {!isViewer && <th className="py-2 pl-2 text-right font-medium">Scan</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                {pageItems.map((a) => {
                  const isUp = a.state === "up";
                  const isUnknown =
                    a.role === "unknown" ||
                    !a.vendor ||
                    a.vendor === "Unknown" ||
                    a.vendor === "Unknown Vendor" ||
                    a.vendor === "N/A";
                  return (
                    <tr
                      key={a.id}
                      onClick={() => onOpenAssetDrawer(a.ip)}
                      onMouseEnter={() => onFocusTopologyAsset?.(a)}
                      className="hover:bg-slate-50 dark:hover:bg-white/[0.04] cursor-pointer transition-colors"
                    >
                      <td className="py-2 pr-2 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className={`w-2 h-2 rounded-full ${
                              !isUp
                                ? "bg-[#FB7185]"
                                : isUnknown
                                ? "bg-[#FBBF24]"
                                : "bg-[#34D399]"
                            }`}
                          />
                          <span className="sr-only">
                            {!isUp ? "Offline" : isUnknown ? "Attention" : "Online"}
                          </span>
                        </span>
                      </td>
                      <td className="py-2 px-2 font-medium text-slate-900 dark:text-[#F8FAFC] truncate max-w-[160px]">
                        {a.hostname && a.hostname !== a.ip ? a.hostname : "N/A"}
                        {groupByRole && (
                          <span className="ml-1.5 text-[10px] font-mono text-cyan-600 dark:text-[#38BDF8]">
                            ({a.role})
                          </span>
                        )}
                      </td>
                      <td className="py-2 px-2 font-mono tabular-nums text-slate-700 dark:text-[#E2E8F0]">
                        {a.ip}
                      </td>
                      <td className="py-2 px-2 text-slate-600 dark:text-[#94A3B8] truncate max-w-[120px]">
                        {a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" ? a.vendor : "N/A"}
                      </td>
                      <td className="py-2 px-2 text-slate-600 dark:text-[#94A3B8] truncate max-w-[120px]">
                        {a.os_family || a.os_version || "N/A"}
                      </td>
                      <td className="py-2 pl-2 text-right font-mono tabular-nums text-slate-500 dark:text-[#64748B] whitespace-nowrap">
                        {formatRelativeSeen(a.last_seen)}
                      </td>
                      {!isViewer && (
                        <td className="py-2 pl-2 text-right whitespace-nowrap">
                          <button
                            type="button"
                            disabled={Boolean(scanningIp)}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleQuickScan(a);
                            }}
                            title="Deep scan endpoint using saved Vault credentials"
                            aria-label={`Scan ${a.ip}`}
                            className="p-1 rounded-md text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] hover:bg-slate-100 dark:hover:bg-white/[0.06] cursor-pointer disabled:opacity-40"
                          >
                            <Radar className={`w-3.5 h-3.5 ${scanningIp === a.ip ? "animate-spin text-cyan-500" : ""}`} />
                          </button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {pageItems.map((a) => (
              <button
                key={a.id}
                type="button"
                onClick={() => onOpenAssetDrawer(a.ip)}
                className="text-left p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#050E22] hover:border-cyan-500/45 cursor-pointer space-y-1 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-xs text-slate-900 dark:text-[#F8FAFC] truncate">
                    {a.hostname && a.hostname !== a.ip ? a.hostname : "N/A"}
                  </span>
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      a.state === "up" ? "bg-[#34D399]" : "bg-[#FB7185]"
                    }`}
                  />
                </div>
                <div className="text-[11px] font-mono text-cyan-700 dark:text-[#38BDF8] tabular-nums">
                  {a.ip} · {a.role}
                </div>
                <div className="text-[10px] text-slate-500 dark:text-[#94A3B8] truncate">
                  {a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" ? a.vendor : "N/A"} ·{" "}
                  {a.os_family || a.os_version || "N/A"}
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Pagination Footer */}
      <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-white/[0.06] text-[11px] flex-wrap">
        <div className="flex items-center gap-2">
          <span className="text-slate-500 dark:text-[#94A3B8] font-mono tabular-nums whitespace-nowrap">
            {filtered.length === 0
              ? "Showing 0 devices"
              : `Showing ${startIdx + 1}–${Math.min(startIdx + pageSize, filtered.length)} of ${filtered.length} device${filtered.length === 1 ? "" : "s"}`}
          </span>
          <select
            aria-label="Rows per page"
            value={pageSize}
            onChange={(e) => setPageSize(Number(e.target.value))}
            className="px-1.5 py-0.5 rounded border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#050E22] text-slate-600 dark:text-[#94A3B8] font-mono text-[10px]"
          >
            {PAGE_SIZE_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt} / page
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            disabled={safePage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous page"
            className="w-6 h-6 rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-center text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
          {pageNumbers.map((n) => (
            <button
              key={n}
              type="button"
              onClick={() => setPage(n)}
              className={`w-6 h-6 rounded-md font-mono tabular-nums text-[11px] flex items-center justify-center cursor-pointer transition-colors ${
                n === safePage
                  ? "bg-blue-600 dark:bg-[#2563EB] text-white font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
              }`}
            >
              {n}
            </button>
          ))}
          {totalPages > pageNumbers[pageNumbers.length - 1] && (
            <span className="px-1 text-slate-400">...</span>
          )}
          <button
            type="button"
            disabled={safePage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            aria-label="Next page"
            className="w-6 h-6 rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-center text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
};
