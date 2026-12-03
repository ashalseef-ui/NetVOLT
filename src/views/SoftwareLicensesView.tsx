import React, { useEffect, useState } from "react";
import { Package, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "../api/client";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { ToastMessage } from "../components/common/ToastContainer";
import { WorkspaceTab } from "../types/netvolt";
import { formatHumanError } from "../utils/cockpit";

interface SoftwareLicensesViewProps {
  userRole?: "admin" | "viewer" | null;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
}

export const SoftwareLicensesView: React.FC<SoftwareLicensesViewProps> = ({
  userRole = "admin",
  onNavigate,
  onOpenAssetDrawer,
  onNotify,
}) => {
  const [data, setData] = useState<{
    catalog: Array<{
      name: string;
      version: string;
      publisher: string;
      source_type: string;
      install_count: number;
      hosts: Array<{ id: string; ip: string; hostname: string }>;
    }>;
    licenses: Array<{
      id: string;
      software_pattern: string;
      vendor: string;
      purchased_seats: number;
      installed_seats: number;
      status: "Compliant" | "Warning" | "Shortage";
      license_key_masked: string;
      notes: string;
    }>;
  }>({ catalog: [], licenses: [] });

  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [pattern, setPattern] = useState("");
  const [vendor, setVendor] = useState("");
  const [seats, setSeats] = useState(10);
  const [keyMask, setKeyMask] = useState("");
  const [licError, setLicError] = useState<string | null>(null);
  const [pendingDeleteLic, setPendingDeleteLic] = useState<{
    id: string;
    software_pattern: string;
  } | null>(null);

  const isViewer = userRole === "viewer";

  const loadData = async () => {
    try {
      const res = await apiFetch("/api/software");
      setData(res);
    } catch (err: unknown) {
      setLicError(formatHumanError(err, "Failed to load software inventory"));
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleAddLicense = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !pattern.trim()) return;
    setLicError(null);
    try {
      await apiFetch("/api/licenses", {
        method: "POST",
        body: JSON.stringify({
          software_pattern: pattern,
          vendor,
          purchased_seats: seats,
          license_key_masked: keyMask,
        }),
      });
      const addedPattern = pattern.trim();
      setPattern("");
      setVendor("");
      setKeyMask("");
      await loadData();
      onNotify?.({
        tone: "success",
        title: "License pool tracked",
        detail: `Monitoring ${seats} seat(s) for "${addedPattern}".`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to save license pool");
      setLicError(msg);
      onNotify?.({ tone: "error", title: "License save failed", detail: msg });
    }
  };

  const confirmDeleteLicense = async () => {
    if (!pendingDeleteLic || isViewer) return;
    const target = pendingDeleteLic;
    setPendingDeleteLic(null);
    setLicError(null);
    try {
      await apiFetch(`/api/licenses/${encodeURIComponent(target.id)}`, { method: "DELETE" });
      await loadData();
      onNotify?.({
        tone: "info",
        title: "License pool deleted",
        detail: `Stopped tracking "${target.software_pattern}".`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to delete license pool");
      setLicError(msg);
      onNotify?.({ tone: "error", title: "Delete failed", detail: msg });
    }
  };

  const filteredCatalog = data.catalog.filter((c) => {
    if (sourceFilter !== "all" && c.source_type !== sourceFilter) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      c.name.toLowerCase().includes(q) ||
      c.version.toLowerCase().includes(q) ||
      c.publisher.toLowerCase().includes(q) ||
      c.hosts.some((h) => h.ip.toLowerCase().includes(q) || h.hostname.toLowerCase().includes(q))
    );
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
          Software Catalog &amp; License Compliance
        </h1>
        <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
          Aggregated endpoint packages, registry software, hotfixes, and running services matched against purchased entitlements.
        </p>
      </div>

      {licError && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {licError}
        </div>
      )}

      <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
          License Pools &amp; Seat Allocation
        </h2>
        {!isViewer && (
          <form onSubmit={handleAddLicense} className="grid grid-cols-1 md:grid-cols-5 gap-3">
            <input
              type="text"
              placeholder="Software pattern (e.g. nginx, Office)"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <input
              type="text"
              placeholder="Vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <input
              type="number"
              min={1}
              value={seats}
              onChange={(e) => setSeats(Number(e.target.value))}
              placeholder="Seats"
              className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <input
              type="text"
              placeholder="Masked Key (XXXX-****-1234)"
              value={keyMask}
              onChange={(e) => setKeyMask(e.target.value)}
              className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <button
              type="submit"
              className="px-4 py-2 text-xs font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl inline-flex items-center justify-center gap-1 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Track License</span>
            </button>
          </form>
        )}

        {data.licenses.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-t border-slate-200 dark:border-white/[0.08]">
              <thead>
                <tr className="border-b border-slate-200 dark:border-white/[0.08] text-slate-500 dark:text-[#94A3B8]">
                  <th className="py-2.5 pr-4">Software Pattern</th>
                  <th className="py-2.5 pr-4">Vendor</th>
                  <th className="py-2.5 pr-4">Purchased / Detected</th>
                  <th className="py-2.5 pr-4">Compliance</th>
                  <th className="py-2.5 pr-4">Key Mask</th>
                  <th className="py-2.5"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {data.licenses.map((lic) => (
                  <tr key={lic.id}>
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-[#F8FAFC]">{lic.software_pattern}</td>
                    <td className="py-2.5 pr-4 text-slate-600 dark:text-[#94A3B8]">{lic.vendor || "-"}</td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums">
                      {lic.purchased_seats} / {lic.installed_seats}
                    </td>
                    <td className="py-2.5 pr-4">
                      <StatusLabel
                        tone={
                          lic.status === "Shortage"
                            ? "critical"
                            : lic.status === "Warning"
                            ? "warning"
                            : "nominal"
                        }
                        label={lic.status}
                      />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-600 dark:text-[#94A3B8]">{lic.license_key_masked || "-"}</td>
                    <td className="py-2.5 text-right">
                      {!isViewer && (
                        <button
                          type="button"
                          aria-label={`Delete license pool ${lic.software_pattern}`}
                          onClick={() =>
                            setPendingDeleteLic({ id: lic.id, software_pattern: lic.software_pattern })
                          }
                          className="text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingDeleteLic)}
        title="Delete license pool?"
        description={`Removing "${pendingDeleteLic?.software_pattern || "this license pool"}" stops tracking seat compliance for this entitlement.`}
        confirmLabel="Delete Pool"
        onConfirm={() => void confirmDeleteLicense()}
        onCancel={() => setPendingDeleteLic(null)}
      />

      {data.catalog.length === 0 ? (
        <EmptyState
          icon={Package}
          title="No installed software cataloged yet"
          description="Run an SSH, WinRM, or SNMP Host-Resources scan with saved credentials to collect packages, Windows hotfixes, and running services."
          actionLabel="Open Discovery"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Aggregated Software &amp; Version Inventory ({filteredCatalog.length})
            </h2>
            <div className="flex items-center gap-2 flex-wrap">
              <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg">
                {[
                  { id: "all", label: "All" },
                  { id: "package", label: "Packages" },
                  { id: "registry", label: "Registry" },
                  { id: "hotfix", label: "Hotfixes" },
                  { id: "service", label: "Services" },
                ].map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setSourceFilter(opt.id)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md cursor-pointer whitespace-nowrap ${
                      sourceFilter === opt.id
                        ? "bg-white dark:bg-[#12263A] text-cyan-700 dark:text-[#22D3EE]"
                        : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search app, version, publisher, host..."
                className="px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg w-64 text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          </div>
          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-white/[0.08] text-slate-500 dark:text-[#94A3B8]">
                  <th className="py-2.5 pr-4">Application / Package</th>
                  <th className="py-2.5 pr-4">Version</th>
                  <th className="py-2.5 pr-4">Publisher</th>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Installs</th>
                  <th className="py-2.5">Endpoints</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {filteredCatalog.slice(0, 200).map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-[#F8FAFC]">{item.name}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-700 dark:text-[#E2E8F0]">{item.version || "-"}</td>
                    <td className="py-2.5 pr-4 text-slate-500 dark:text-[#94A3B8]">{item.publisher || "-"}</td>
                    <td className="py-2.5 pr-4 font-mono text-[11px]">{item.source_type}</td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums">{item.install_count}</td>
                    <td className="py-2.5 font-mono text-slate-500 dark:text-[#94A3B8]">
                      {item.hosts.slice(0, 4).map((h, hIdx) => (
                        <React.Fragment key={h.id}>
                          {hIdx > 0 && ", "}
                          <button
                            type="button"
                            onClick={() => onOpenAssetDrawer?.(h.ip)}
                            className="text-cyan-700 dark:text-[#22D3EE] hover:underline cursor-pointer"
                          >
                            {h.hostname || h.ip}
                          </button>
                        </React.Fragment>
                      ))}
                      {item.hosts.length > 4 ? ` +${item.hosts.length - 4}` : ""}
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
