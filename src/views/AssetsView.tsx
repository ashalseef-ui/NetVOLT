import React, { useEffect, useMemo, useState } from "react";
import { Server, Trash2 } from "lucide-react";
import {
  Asset,
  AssetInterface,
  ChangeEvent,
  DeviceRole,
  HardwareComponent,
  SoftwareItem,
  WorkspaceTab,
} from "../types/netvolt";
import { apiFetch } from "../api/client";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";

interface AssetsViewProps {
  assets: Asset[];
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const AssetsView: React.FC<AssetsViewProps> = ({
  assets,
  onRefresh,
  onNavigate,
}) => {
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [dossierTab, setDossierTab] = useState<"profile" | "hardware" | "software" | "ports" | "changes">("profile");
  const [dossier, setDossier] = useState<{
    asset: Asset;
    interfaces: AssetInterface[];
    hardware: HardwareComponent[];
    software: SoftwareItem[];
    changes: ChangeEvent[];
  } | null>(null);

  // User editable metadata
  const [editHostname, setEditHostname] = useState("");
  const [editRole, setEditRole] = useState<DeviceRole>("unknown");
  const [editAssetTag, setEditAssetTag] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editTags, setEditTags] = useState("");
  const [saving, setSaving] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assets.filter((a) => {
      if (roleFilter !== "all" && a.role !== roleFilter) return false;
      if (!q) return true;
      return (
        a.ip.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.mac.toLowerCase().includes(q) ||
        a.vendor.toLowerCase().includes(q) ||
        a.os_version.toLowerCase().includes(q) ||
        a.asset_tag.toLowerCase().includes(q)
      );
    });
  }, [assets, search, roleFilter]);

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
      const updated = await apiFetch(`/api/assets/${encodeURIComponent(dossier.asset.ip)}/dossier`);
      setDossier(updated);
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteAsset = async (ip: string) => {
    await apiFetch(`/api/devices/${encodeURIComponent(ip)}`, { method: "DELETE" });
    if (selectedIp === ip) setSelectedIp(null);
    await onRefresh();
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={Server}
        title="No assets discovered yet"
        description="Run a discovery scan with SNMP, SSH, WinRM, or TCP/ICMP probes to populate endpoint hardware, interfaces, and software inventory."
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
            Asset Inventory & Dossiers
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Agentless hardware, OS, services, and snapshot change timeline with merge-safe manual annotations.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter IP, host, MAC, OS, tag..."
            className="px-3 py-1.5 text-xs font-mono bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-md w-60"
          />
          <select
            aria-label="Filter assets by role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          >
            <option value="all">All Roles</option>
            <option value="router">Router</option>
            <option value="switch">Switch</option>
            <option value="firewall">Firewall</option>
            <option value="server">Server</option>
            <option value="workstation">Workstation</option>
            <option value="printer">Printer</option>
            <option value="storage">Storage</option>
            <option value="ap">Access Point</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* Table */}
        <div className="xl:col-span-2 bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                <th className="px-4 py-3">IP & Hostname</th>
                <th className="px-4 py-3">Role & OS</th>
                <th className="px-4 py-3">MAC & Vendor</th>
                <th className="px-4 py-3">Open Ports</th>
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
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium capitalize">{a.role}</div>
                    <div className="text-[11px] text-slate-500 truncate max-w-[160px]">
                      {a.os_version || a.os_family || "-"}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono">{a.mac}</div>
                    <div className="text-[11px] text-slate-500 truncate max-w-[150px]">
                      {a.vendor}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums">
                    {a.open_ports.slice(0, 4).map((p) => p.port).join(", ") || "-"}
                    {a.open_ports.length > 4 ? ` +${a.open_ports.length - 4}` : ""}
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

        {/* Multi-Tab Asset Dossier */}
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
          {!dossier ? (
            <div className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
              Select an asset row to inspect its CPU/RAM/disk hardware, installed software, hotfixes, interfaces, and snapshot change log.
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {dossier.asset.hostname}
                </h2>
                <div className="text-xs font-mono text-slate-500">
                  {dossier.asset.ip} · {dossier.asset.mac}
                </div>
              </div>

              <div className="flex items-center gap-1 border-b border-[#E2E8F0] dark:border-[#334155] pb-2 overflow-x-auto">
                {(["profile", "hardware", "software", "ports", "changes"] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setDossierTab(t)}
                    className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                      dossierTab === t
                        ? "bg-[#2563EB] text-white"
                        : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    }`}
                  >
                    {t === "profile"
                      ? "Profile"
                      : t === "hardware"
                      ? `HW (${dossier.hardware.length})`
                      : t === "software"
                      ? `SW (${dossier.software.length})`
                      : t === "ports"
                      ? `Ports (${dossier.asset.open_ports.length})`
                      : `Diff (${dossier.changes.length})`}
                  </button>
                ))}
              </div>

              {dossierTab === "profile" && (
                <form onSubmit={handleSaveUserEdits} className="space-y-3 text-xs">
                  <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-500">
                    <div>Model: {dossier.asset.manufacturer} {dossier.asset.model || "-"}</div>
                    <div className="font-mono">Serial: {dossier.asset.serial_number || "-"}</div>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">Hostname (User override)</label>
                    <input
                      type="text"
                      value={editHostname}
                      onChange={(e) => setEditHostname(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-slate-500 mb-1">Role</label>
                      <select
                        value={editRole}
                        onChange={(e) => setEditRole(e.target.value as DeviceRole)}
                        className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                      >
                        <option value="unknown">unknown</option>
                        <option value="router">router</option>
                        <option value="switch">switch</option>
                        <option value="firewall">firewall</option>
                        <option value="server">server</option>
                        <option value="workstation">workstation</option>
                        <option value="printer">printer</option>
                        <option value="storage">storage</option>
                        <option value="ap">ap</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-500 mb-1">Asset Tag</label>
                      <input
                        type="text"
                        value={editAssetTag}
                        onChange={(e) => setEditAssetTag(e.target.value)}
                        className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">Tags (comma separated)</label>
                    <input
                      type="text"
                      value={editTags}
                      onChange={(e) => setEditTags(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">Notes</label>
                    <textarea
                      rows={3}
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={saving}
                    className="w-full py-2 font-medium bg-[#2563EB] text-white rounded-md cursor-pointer"
                  >
                    {saving ? "Saving..." : "Save Provenance-Locked Edits"}
                  </button>
                </form>
              )}

              {dossierTab === "hardware" && (
                <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
                  {dossier.hardware.length === 0 ? (
                    <div className="text-slate-500">
                      No hardware components collected yet. Run an SSH, WinRM, or SNMP Host-Resources scan.
                    </div>
                  ) : (
                    dossier.hardware.map((h) => (
                      <div key={h.id} className="p-2.5 border border-[#E2E8F0] dark:border-[#334155] rounded">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {h.component_type.toUpperCase()} · {h.name}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                          {h.capacity_bytes ? `${(h.capacity_bytes / 1024 ** 3).toFixed(2)} GB` : h.model || "-"}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {dossierTab === "software" && (
                <div className="space-y-1.5 max-h-96 overflow-y-auto text-xs">
                  {dossier.software.length === 0 ? (
                    <div className="text-slate-500">
                      No packages, hotfixes, or services audited yet.
                    </div>
                  ) : (
                    dossier.software.map((s) => (
                      <div key={s.id} className="py-1.5 border-b border-[#E2E8F0] dark:border-[#334155] flex justify-between gap-2">
                        <span className="truncate font-medium">{s.name}</span>
                        <span className="font-mono text-slate-500 shrink-0">
                          {s.version || s.source_type}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              )}

              {dossierTab === "ports" && (
                <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
                  {dossier.asset.open_ports.map((p) => (
                    <div key={`${p.protocol}:${p.port}`} className="p-2.5 border border-[#E2E8F0] dark:border-[#334155] rounded">
                      <div className="font-mono font-semibold">
                        {p.port}/{p.protocol} ({p.name})
                      </div>
                      {p.product && <div className="text-[11px] text-slate-500">{p.product}</div>}
                      {p.tlsSubject && (
                        <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                          TLS CN={p.tlsSubject} · Exp: {p.tlsExpiresAt}
                        </div>
                      )}
                    </div>
                  ))}
                  {dossier.interfaces.length > 0 && (
                    <div className="pt-2 border-t border-[#E2E8F0] dark:border-[#334155]">
                      <div className="font-semibold mb-1">SNMP Interfaces ({dossier.interfaces.length})</div>
                      {dossier.interfaces.slice(0, 15).map((i) => (
                        <div key={i.id} className="flex justify-between font-mono text-[11px] py-0.5">
                          <span>{i.name}</span>
                          <span>{i.oper_status} {i.vlan_id ? `V${i.vlan_id}` : ""}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {dossierTab === "changes" && (
                <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
                  {dossier.changes.length === 0 ? (
                    <div className="text-slate-500">No changes detected across snapshots yet.</div>
                  ) : (
                    dossier.changes.map((c) => (
                      <div key={c.id} className="py-2 border-b border-[#E2E8F0] dark:border-[#334155]">
                        <div className="font-medium">{c.summary}</div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {c.event_type} · {new Date(c.created_at).toLocaleString()}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
