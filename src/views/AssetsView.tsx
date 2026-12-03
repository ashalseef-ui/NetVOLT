import React, { useEffect, useMemo, useState } from "react";
import { Server, Trash2 } from "lucide-react";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { Asset, CredentialSummary, DeviceRole, WorkspaceTab } from "../types/netvolt";
import { AssetDossierData, AssetDossierPanel } from "./assets/AssetDossierPanel";

interface AssetsViewProps {
  assets: Asset[];
  credentials?: CredentialSummary[];
  initialSelectedIp?: string | null;
  onClearInitialSelectedIp?: () => void;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const AssetsView: React.FC<AssetsViewProps> = ({
  assets,
  credentials = [],
  initialSelectedIp,
  onClearInitialSelectedIp,
  onRefresh,
  onNavigate,
}) => {
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [sortBy, setSortBy] = useState<"ip" | "hostname" | "role">("ip");
  const [selectedIp, setSelectedIp] = useState<string | null>(initialSelectedIp || null);
  const [dossier, setDossier] = useState<AssetDossierData | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [editHostname, setEditHostname] = useState("");
  const [editRole, setEditRole] = useState<DeviceRole>("unknown");
  const [editAssetTag, setEditAssetTag] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editTags, setEditTags] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (initialSelectedIp) {
      setSelectedIp(initialSelectedIp);
      onClearInitialSelectedIp?.();
    }
  }, [initialSelectedIp, onClearInitialSelectedIp]);

  const parseIpNumeric = (ipStr: string): number => {
    const parts = ipStr.split(".").map(Number);
    if (parts.length !== 4 || parts.some(isNaN)) return 0;
    return (parts[0] * 16777216) + (parts[1] * 65536) + (parts[2] * 256) + parts[3];
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const res = assets.filter((a) => {
      if (roleFilter !== "all" && a.role !== roleFilter) return false;
      if (!q) return true;
      const indText = (a.industrial_info || [])
        .map((r) => `${r.protocol} ${r.vendor || ""} ${r.productName || ""}`)
        .join(" ")
        .toLowerCase();
      return (
        a.ip.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.mac.toLowerCase().includes(q) ||
        a.vendor.toLowerCase().includes(q) ||
        a.manufacturer.toLowerCase().includes(q) ||
        a.model.toLowerCase().includes(q) ||
        a.os_version.toLowerCase().includes(q) ||
        (a.kernel_version || "").toLowerCase().includes(q) ||
        (a.firmware_version || "").toLowerCase().includes(q) ||
        (a.serial_number || "").toLowerCase().includes(q) ||
        a.asset_tag.toLowerCase().includes(q) ||
        indText.includes(q)
      );
    });

    return res.sort((a, b) => {
      if (sortBy === "ip") {
        return parseIpNumeric(a.ip) - parseIpNumeric(b.ip);
      } else if (sortBy === "hostname") {
        return a.hostname.localeCompare(b.hostname, undefined, { numeric: true, sensitivity: "base" });
      } else {
        return a.role.localeCompare(b.role);
      }
    });
  }, [assets, search, roleFilter, sortBy]);

  useEffect(() => {
    if (!selectedIp) {
      setDossier(null);
      return;
    }
    void apiFetch(`/api/assets/${encodeURIComponent(selectedIp)}/dossier`)
      .then((d) => {
        setDossier(d);
        setEditHostname(d.asset.hostname);
        setEditRole(d.asset.role);
        setEditAssetTag(d.asset.asset_tag || "");
        setEditNotes(d.asset.notes || "");
        setEditTags((d.asset.tags || []).join(", "));
      })
      .catch(() => setDossier(null));
  }, [selectedIp]);

  const handleSaveUserEdits = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dossier) return;
    setActionError(null);
    setSaving(true);
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(dossier.asset.ip)}/tags`, {
        method: "POST",
        body: JSON.stringify({
          hostname: editHostname,
          role: editRole,
          asset_tag: editAssetTag,
          notes: editNotes,
          tags: editTags.split(",").map((t) => t.trim()).filter(Boolean),
        }),
      });
      await onRefresh();
      const updated = await apiFetch<AssetDossierData>(
        `/api/assets/${encodeURIComponent(dossier.asset.ip)}/dossier`
      );
      setDossier(updated);
    } catch (err: any) {
      setActionError(err?.message || "Failed to save device edits");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteAsset = async (ip: string) => {
    setActionError(null);
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(ip)}`, { method: "DELETE" });
      if (selectedIp === ip) setSelectedIp(null);
      await onRefresh();
    } catch (err: any) {
      setActionError(err?.message || `Failed to delete asset ${ip}`);
    }
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={Server}
        title="No assets discovered yet"
        description="Run a discovery scan with SNMP, SSH, WinRM, Industrial/OT, or TCP/ICMP probes to populate endpoint hardware, OS details, and software inventory."
        actionLabel="Launch Discovery Scan"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Devices, Hardware & Endpoint Inventory
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Agentless OS, kernel, firmware, hardware components, software versions, and industrial/OT telemetry.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter IP, host, MAC, OS, firmware, OT..."
            className="px-3 py-1.5 text-xs font-mono bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-md w-56"
          />
          <select
            aria-label="Sort assets"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as any)}
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          >
            <option value="ip">Sort by IP Address</option>
            <option value="hostname">Sort by Hostname</option>
            <option value="role">Sort by Role</option>
          </select>
          <select
            aria-label="Filter assets by role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          >
            <option value="all">All Roles</option>
            <option value="server">Server</option>
            <option value="workstation">Workstation</option>
            <option value="switch">Switch</option>
            <option value="router">Router</option>
            <option value="firewall">Firewall</option>
            <option value="ap">Access Point</option>
            <option value="storage">Storage</option>
            <option value="printer">Printer</option>
            <option value="plc">PLC / RTU</option>
            <option value="scada">SCADA / HMI</option>
            <option value="bmc">BMC / iDRAC / iLO</option>
            <option value="ups">UPS / Power</option>
            <option value="camera">IP Camera / NVR</option>
            <option value="iot">Industrial IoT / BMS</option>
          </select>
        </div>
      </div>

      {actionError && (
        <div className="p-3 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md">
          {actionError}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                <th className="px-4 py-3">IP & Hostname</th>
                <th className="px-4 py-3">Role & OS / Firmware</th>
                <th className="px-4 py-3">Hardware & MAC</th>
                <th className="px-4 py-3">Ports / Protocols</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
              {filtered.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => setSelectedIp(a.ip)}
                  className={`cursor-pointer transition-colors ${
                    selectedIp === a.ip
                      ? "bg-blue-50/70 dark:bg-blue-950/30"
                      : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                      {a.ip}
                    </div>
                    <div className="text-[11px] text-slate-500 truncate max-w-[170px]">
                      {a.hostname}
                      {a.domain_workgroup ? ` · ${a.domain_workgroup}` : ""}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium uppercase text-[11px] tracking-wide text-slate-800 dark:text-slate-200">
                      {a.role}
                    </div>
                    <div className="text-[11px] text-slate-500 truncate max-w-[180px]">
                      {a.os_version || a.os_family || "-"}
                      {a.architecture ? ` · ${a.architecture}` : ""}
                    </div>
                    {(a.kernel_version || a.firmware_version) && (
                      <div className="text-[11px] font-mono text-slate-400 truncate max-w-[180px]">
                        {a.kernel_version || `FW ${a.firmware_version}`}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="truncate max-w-[160px] text-slate-800 dark:text-slate-200">
                      {[a.manufacturer, a.model].filter(Boolean).join(" ") || a.vendor}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500">{a.mac}</div>
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums">
                    <div>
                      {a.open_ports.slice(0, 4).map((p) => p.port).join(", ") || "-"}
                      {a.open_ports.length > 4 ? ` +${a.open_ports.length - 4}` : ""}
                    </div>
                    {a.industrial_info && a.industrial_info.length > 0 && (
                      <div className="text-[11px] text-[#2563EB] truncate max-w-[140px]">
                        {a.industrial_info.map((r) => r.protocol.toUpperCase()).join(", ")}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <StatusLabel
                      tone={a.state === "down" ? "critical" : a.lifecycle_state === "stale" ? "warning" : "nominal"}
                      label={a.state === "down" ? "Down" : a.lifecycle_state === "stale" ? "Stale" : "Up"}
                    />
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleDeleteAsset(a.ip);
                      }}
                      aria-label={`Delete ${a.ip}`}
                      className="p-1 text-slate-400 hover:text-[#DC2626] cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <AssetDossierPanel
          dossier={dossier}
          credentials={credentials}
          editHostname={editHostname}
          setEditHostname={setEditHostname}
          editRole={editRole}
          setEditRole={setEditRole}
          editAssetTag={editAssetTag}
          setEditAssetTag={setEditAssetTag}
          editNotes={editNotes}
          setEditNotes={setEditNotes}
          editTags={editTags}
          setEditTags={setEditTags}
          saving={saving}
          onSaveUserEdits={handleSaveUserEdits}
          onNavigate={onNavigate}
          onRefresh={onRefresh}
          onDossierUpdated={(d) => setDossier(d)}
        />
      </div>
    </div>
  );
};
