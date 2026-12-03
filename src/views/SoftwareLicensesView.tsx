import React, { useEffect, useState } from "react";
import { Package, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { WorkspaceTab } from "../types/netvolt";

interface SoftwareLicensesViewProps {
  onNavigate: (tab: WorkspaceTab) => void;
}

export const SoftwareLicensesView: React.FC<SoftwareLicensesViewProps> = ({
  onNavigate,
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

  const loadData = async () => {
    try {
      const res = await apiFetch("/api/software");
      setData(res);
    } catch (err: any) {
      setLicError(err?.message || "Failed to load software inventory");
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleAddLicense = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pattern.trim()) return;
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
      setPattern("");
      setVendor("");
      setKeyMask("");
      await loadData();
    } catch (err: any) {
      setLicError(err?.message || "Failed to save license pool");
    }
  };

  const handleDeleteLicense = async (id: string) => {
    setLicError(null);
    try {
      await apiFetch(`/api/licenses/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadData();
    } catch (err: any) {
      setLicError(err?.message || "Failed to delete license pool");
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
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Software Catalog & License Compliance
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          TNI & Spiceworks aggregated application inventory matched against purchased license entitlements.
        </p>
      </div>

      {licError && (
        <div className="p-3 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md">
          {licError}
        </div>
      )}

      {/* License Pool Compliance */}
      <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          License Pools & Seat Allocation
        </h2>
        <form onSubmit={handleAddLicense} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            type="text"
            placeholder="Software pattern (e.g. nginx, Office)"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="text"
            placeholder="Vendor"
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="number"
            min={1}
            value={seats}
            onChange={(e) => setSeats(Number(e.target.value))}
            placeholder="Seats"
            className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="text"
            placeholder="Masked Key (XXXX-****-1234)"
            value={keyMask}
            onChange={(e) => setKeyMask(e.target.value)}
            className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <button
            type="submit"
            className="px-4 py-2 text-xs font-medium bg-[#2563EB] text-white rounded-md inline-flex items-center justify-center gap-1 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Track License</span>
          </button>
        </form>

        {data.licenses.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-t border-[#E2E8F0] dark:border-[#334155]">
              <thead>
                <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Software Pattern</th>
                  <th className="py-2.5 pr-4">Vendor</th>
                  <th className="py-2.5 pr-4">Purchased / Detected</th>
                  <th className="py-2.5 pr-4">Compliance</th>
                  <th className="py-2.5 pr-4">Key Mask</th>
                  <th className="py-2.5"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                {data.licenses.map((lic) => (
                  <tr key={lic.id}>
                    <td className="py-2.5 pr-4 font-medium">{lic.software_pattern}</td>
                    <td className="py-2.5 pr-4">{lic.vendor || "-"}</td>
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
                    <td className="py-2.5 pr-4 font-mono">{lic.license_key_masked || "-"}</td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDeleteLicense(lic.id)}
                        className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Software Catalog */}
      {data.catalog.length === 0 ? (
        <EmptyState
          icon={Package}
          title="No installed software cataloged yet"
          description="Run an SSH, WinRM, or SNMP Host-Resources scan with saved credentials to collect packages, Windows hotfixes, and running services."
          actionLabel="Open Discovery"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Aggregated Software & Version Inventory ({filteredCatalog.length})
            </h2>
            <div className="flex items-center gap-2 flex-wrap">
              <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-[#0F172A] rounded-md">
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
                    className={`px-2.5 py-1 text-[11px] font-medium rounded cursor-pointer whitespace-nowrap ${
                      sourceFilter === opt.id
                        ? "bg-white dark:bg-[#1E293B] text-slate-900 dark:text-slate-100 shadow-xs"
                        : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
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
                className="px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md w-64"
              />
            </div>
          </div>
          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Application / Package</th>
                  <th className="py-2.5 pr-4">Version</th>
                  <th className="py-2.5 pr-4">Publisher</th>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Installs</th>
                  <th className="py-2.5">Endpoints</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                {filteredCatalog.slice(0, 200).map((item, idx) => (
                  <tr key={idx}>
                    <td className="py-2.5 pr-4 font-medium">{item.name}</td>
                    <td className="py-2.5 pr-4 font-mono">{item.version || "-"}</td>
                    <td className="py-2.5 pr-4 text-slate-500 dark:text-slate-400">{item.publisher || "-"}</td>
                    <td className="py-2.5 pr-4">{item.source_type}</td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums">{item.install_count}</td>
                    <td className="py-2.5 font-mono text-slate-500">
                      {item.hosts.map((h) => h.hostname || h.ip).join(", ")}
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
