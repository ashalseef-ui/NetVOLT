import React, { useEffect, useMemo, useState } from "react";
import {
  BookmarkPlus,
  Clock,
  Cpu,
  LayoutGrid,
  Network,
  PanelRightOpen,
  Radar,
  Server,
  Table2,
  Trash2,
  X,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { ConfirmDialog } from "../../shared/components/ConfirmDialog";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { ToastMessage } from "../../shared/components/ToastContainer";
import { Asset, CredentialSummary, DeviceRole, ScanTask, WorkspaceTab } from "../../shared/types/netvolt";
import {
  SavedFilterPreset,
  deleteSavedFilterPreset,
  formatHumanError,
  getRecentAssets,
  getSavedFilters,
  recordRecentAsset,
  saveFilterPreset,
} from "../../shared/utils/cockpit";
import { EndpointIntelView } from "../endpoint-intel/EndpointIntelView";
import { AssetDossierData, AssetDossierPanel } from "./AssetDossierPanel";

export interface AssetsInitialFilter {
  state?: "all" | "up" | "down";
  role?: string;
}

interface AssetsViewProps {
  assets: Asset[];
  credentials?: CredentialSummary[];
  initialSelectedIp?: string | null;
  initialFilter?: AssetsInitialFilter | null;
  initialSubTab?: "inventory" | "endpoint_intel" | null;
  highlightAssetIds?: Set<string>;
  userRole?: "admin" | "viewer" | null;
  onClearInitialSelectedIp?: () => void;
  onClearInitialFilter?: () => void;
  onClearInitialSubTab?: () => void;
  onClearHighlight?: () => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const AssetsView: React.FC<AssetsViewProps> = ({
  assets,
  credentials = [],
  initialSelectedIp,
  initialFilter,
  initialSubTab = null,
  highlightAssetIds,
  userRole = "admin",
  onClearInitialSelectedIp,
  onClearInitialFilter,
  onClearInitialSubTab,
  onClearHighlight,
  onOpenAssetDrawer,
  onNotify,
  onRefresh,
  onNavigate,
}) => {
  const [sectionTab, setSectionTab] = useState<"inventory" | "endpoint_intel">(
    initialSubTab || "inventory"
  );
  const [layoutView, setLayoutView] = useState<"table" | "cards" | "subnets">("table");
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [stateFilter, setStateFilter] = useState<"all" | "up" | "down">("all");
  const [sortBy, setSortBy] = useState<"ip" | "hostname" | "role">("ip");
  const [selectedIp, setSelectedIp] = useState<string | null>(initialSelectedIp || null);
  const [dossier, setDossier] = useState<AssetDossierData | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [savedPresets, setSavedPresets] = useState<SavedFilterPreset[]>(() =>
    getSavedFilters("assets")
  );
  const [presetName, setPresetName] = useState("");
  const [showPresetForm, setShowPresetForm] = useState(false);
  const [pendingDeleteIp, setPendingDeleteIp] = useState<string | null>(null);

  const [editHostname, setEditHostname] = useState("");
  const [editRole, setEditRole] = useState<DeviceRole>("unknown");
  const [editAssetTag, setEditAssetTag] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editTags, setEditTags] = useState("");
  const [saving, setSaving] = useState(false);
  const [quickScanningIp, setQuickScanningIp] = useState<string | null>(null);

  const isViewer = userRole === "viewer";
  const recentAssets = useMemo(() => getRecentAssets(), [selectedIp, assets.length]);

  useEffect(() => {
    if (initialSelectedIp) {
      setSelectedIp(initialSelectedIp);
      onClearInitialSelectedIp?.();
    }
  }, [initialSelectedIp, onClearInitialSelectedIp]);

  useEffect(() => {
    if (initialFilter) {
      if (initialFilter.state) setStateFilter(initialFilter.state);
      if (initialFilter.role) setRoleFilter(initialFilter.role);
      onClearInitialFilter?.();
    }
  }, [initialFilter, onClearInitialFilter]);

  useEffect(() => {
    if (initialSubTab) {
      setSectionTab(initialSubTab);
      onClearInitialSubTab?.();
    }
  }, [initialSubTab, onClearInitialSubTab]);

  const parseIpNumeric = (ipStr: string): number => {
    const parts = ipStr.split(".").map(Number);
    if (parts.length !== 4 || parts.some(isNaN)) return 0;
    return parts[0] * 16777216 + parts[1] * 65536 + parts[2] * 256 + parts[3];
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const res = assets.filter((a) => {
      if (highlightAssetIds && highlightAssetIds.size > 0 && !highlightAssetIds.has(a.id)) {
        return false;
      }
      if (roleFilter !== "all" && a.role !== roleFilter) return false;
      if (stateFilter === "up" && a.state !== "up") return false;
      if (stateFilter === "down" && a.state !== "down") return false;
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
  }, [assets, search, roleFilter, stateFilter, sortBy, highlightAssetIds]);

  const subnetGroups = useMemo(() => {
    const map = new Map<string, Asset[]>();
    for (const a of filtered) {
      const parts = a.ip.split(".");
      const prefix = parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : "Other";
      if (!map.has(prefix)) map.set(prefix, []);
      map.get(prefix)!.push(a);
    }
    return Array.from(map.entries()).sort((a, b) => b[1].length - a[1].length);
  }, [filtered]);

  useEffect(() => {
    if (!selectedIp) {
      setDossier(null);
      return;
    }
    void apiFetch<AssetDossierData>(`/api/assets/${encodeURIComponent(selectedIp)}/dossier`)
      .then((d) => {
        setDossier(d);
        recordRecentAsset(d.asset);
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
    if (!dossier || isViewer) return;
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
      onNotify?.({
        tone: "success",
        title: "Asset metadata updated",
        detail: `${dossier.asset.hostname || dossier.asset.ip} edits saved.`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to save device edits");
      setActionError(msg);
      onNotify?.({ tone: "error", title: "Save failed", detail: msg });
    } finally {
      setSaving(false);
    }
  };

  const confirmDeleteAsset = async () => {
    if (!pendingDeleteIp || isViewer) return;
    const ip = pendingDeleteIp;
    setPendingDeleteIp(null);
    setActionError(null);
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(ip)}`, { method: "DELETE" });
      if (selectedIp === ip) setSelectedIp(null);
      await onRefresh();
      onNotify?.({ tone: "info", title: "Asset removed", detail: `${ip} removed from inventory.` });
    } catch (err: unknown) {
      const msg = formatHumanError(err, `Failed to remove asset ${ip}`);
      setActionError(msg);
      onNotify?.({ tone: "error", title: "Remove failed", detail: msg });
    }
  };

  const handleQuickAudit = async (asset: Asset) => {
    if (isViewer || quickScanningIp) return;
    setQuickScanningIp(asset.ip);
    setSelectedIp(asset.ip);
    try {
      const startRes = await apiFetch<{ scan: ScanTask; credential_profile_name: string | null }>(
        `/api/devices/${encodeURIComponent(asset.id)}/audit`,
        { method: "POST", body: JSON.stringify({}) }
      );
      onNotify?.({
        tone: "info",
        title: `Endpoint scan started (${asset.ip})`,
        detail: startRes.credential_profile_name || "Using saved Vault profiles",
      });
      const startedAt = Date.now();
      const poll = async () => {
        try {
          const latest = await apiFetch<ScanTask>(`/api/scan/${encodeURIComponent(startRes.scan.id)}`);
          if (latest.status === "running" && Date.now() - startedAt < 120_000) {
            window.setTimeout(() => void poll(), 950);
            return;
          }
          await onRefresh();
          const freshDossier = await apiFetch<AssetDossierData>(
            `/api/assets/${encodeURIComponent(asset.ip)}/dossier`
          ).catch(() => null);
          if (freshDossier) setDossier(freshDossier);
          onNotify?.({
            tone: latest.status === "completed" ? "success" : "warning",
            title: latest.status === "completed" ? `Scan complete (${asset.ip})` : `Scan ${latest.status}`,
            detail: latest.stage,
          });
          setQuickScanningIp(null);
        } catch {
          setQuickScanningIp(null);
        }
      };
      window.setTimeout(() => void poll(), 950);
    } catch (err: unknown) {
      const msg = formatHumanError(err, `Failed to scan ${asset.ip}`);
      onNotify?.({ tone: "error", title: "Scan failed", detail: msg });
      setQuickScanningIp(null);
    }
  };

  const handleSavePreset = (e: React.FormEvent) => {
    e.preventDefault();
    if (!presetName.trim()) return;
    const next = saveFilterPreset({
      id: `asset-filter-${Date.now()}`,
      scope: "assets",
      name: presetName.trim(),
      payload: {
        role: roleFilter,
        state: stateFilter,
        search: search.trim(),
      },
    });
    setSavedPresets(next);
    setPresetName("");
    setShowPresetForm(false);
    onNotify?.({ tone: "success", title: "Asset filter saved", detail: "Available in bar & Ctrl+K palette." });
  };

  const applyPreset = (preset: SavedFilterPreset) => {
    setRoleFilter(typeof preset.payload.role === "string" ? preset.payload.role : "all");
    const st = preset.payload.state;
    setStateFilter(st === "up" || st === "down" ? st : "all");
    setSearch(typeof preset.payload.search === "string" ? preset.payload.search : "");
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={Server}
        title="No assets discovered yet"
        description="Run a discovery scan with SNMP, SSH, WinRM, Industrial/OT, or TCP/ICMP probes to populate endpoint hardware, OS details, and software inventory."
        steps={["Detect subnet", "Run SNMP or endpoint audit", "Inspect asset dossier"]}
        actionLabel="Launch Discovery Scan"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  if (sectionTab === "endpoint_intel") {
    return (
      <div className="space-y-5">
        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
          <button
            type="button"
            onClick={() => setSectionTab("inventory")}
            className="px-3.5 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0"
          >
            <Server className="w-3.5 h-3.5 shrink-0" />
            <span>Device Inventory ({assets.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setSectionTab("endpoint_intel")}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer whitespace-nowrap shrink-0"
          >
            <Cpu className="w-3.5 h-3.5 shrink-0" />
            <span>Endpoint Intelligence &amp; Drift</span>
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
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="space-y-2 min-w-0">
          <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
            <button
              type="button"
              onClick={() => setSectionTab("inventory")}
              className="px-3 py-1 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer whitespace-nowrap shrink-0"
            >
              <Server className="w-3.5 h-3.5 shrink-0" />
              <span>Device Inventory ({assets.length})</span>
            </button>
            <button
              type="button"
              onClick={() => setSectionTab("endpoint_intel")}
              className="px-3 py-1 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0"
            >
              <Cpu className="w-3.5 h-3.5 shrink-0" />
              <span>Endpoint Intelligence</span>
            </button>
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
              Devices &amp; Endpoint Dossiers
            </h1>
            <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
              Showing <span className="font-mono tabular-nums font-semibold">{filtered.length}</span> of{" "}
              <span className="font-mono tabular-nums">{assets.length}</span> discovered device(s) · agentless OS, firmware, and OT telemetry.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {highlightAssetIds && highlightAssetIds.size > 0 && (
            <button
              type="button"
              onClick={onClearHighlight}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8] inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
            >
              <span>AI Match ({highlightAssetIds.size})</span>
              <X className="w-3 h-3 shrink-0" />
            </button>
          )}
          <div className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-[11px] shrink-0">
            <button
              type="button"
              onClick={() => setLayoutView("table")}
              className={`px-2.5 py-1 rounded-md inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                layoutView === "table"
                  ? "bg-white dark:bg-[#112654] text-cyan-700 dark:text-[#38BDF8] font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Table2 className="w-3 h-3 shrink-0" />
              <span>Table</span>
            </button>
            <button
              type="button"
              onClick={() => setLayoutView("cards")}
              className={`px-2.5 py-1 rounded-md inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                layoutView === "cards"
                  ? "bg-white dark:bg-[#112654] text-cyan-700 dark:text-[#38BDF8] font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <LayoutGrid className="w-3 h-3 shrink-0" />
              <span>Cards</span>
            </button>
            <button
              type="button"
              onClick={() => setLayoutView("subnets")}
              className={`px-2.5 py-1 rounded-md inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                layoutView === "subnets"
                  ? "bg-white dark:bg-[#112654] text-cyan-700 dark:text-[#38BDF8] font-semibold"
                  : "text-slate-600 dark:text-[#94A3B8]"
              }`}
            >
              <Network className="w-3 h-3 shrink-0" />
              <span>By Subnet</span>
            </button>
          </div>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter IP, host, MAC, OS, firmware, OT..."
            className="px-3 py-1.5 text-xs font-mono bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg w-full sm:w-56 text-slate-900 dark:text-[#F8FAFC]"
          />
          <div className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-[11px]">
            {(
              [
                { id: "all", label: "All" },
                { id: "up", label: "Online" },
                { id: "down", label: "Offline" },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setStateFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md font-medium cursor-pointer whitespace-nowrap ${
                  stateFilter === opt.id
                    ? "bg-white dark:bg-[#112654] text-cyan-700 dark:text-[#38BDF8]"
                    : "text-slate-600 dark:text-[#94A3B8]"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
          <select
            aria-label="Sort assets"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as "ip" | "hostname" | "role")}
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="ip">Sort by IP Address</option>
            <option value="hostname">Sort by Hostname</option>
            <option value="role">Sort by Role</option>
          </select>
          <select
            aria-label="Filter assets by role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="all">All Roles</option>
            <option value="server">Server</option>
            <option value="workstation">Workstation</option>
            <option value="mobile">Mobile (iOS / Android)</option>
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
          <button
            type="button"
            onClick={() => setShowPresetForm((v) => !v)}
            className="px-2.5 py-1.5 text-xs font-medium bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] hover:border-cyan-500/40 rounded-lg inline-flex items-center gap-1 cursor-pointer whitespace-nowrap text-slate-700 dark:text-[#E2E8F0]"
          >
            <BookmarkPlus className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
            <span>Save Filter</span>
          </button>
        </div>
      </div>

      {showPresetForm && (
        <form
          onSubmit={handleSavePreset}
          className="flex items-center gap-2 flex-wrap p-3 bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-xs"
        >
          <input
            type="text"
            value={presetName}
            onChange={(e) => setPresetName(e.target.value)}
            placeholder="Preset name (e.g. Offline Switches)"
            className="px-3 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg w-60"
          />
          <button
            type="submit"
            className="px-3 py-1.5 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-lg cursor-pointer whitespace-nowrap"
          >
            Save Preset
          </button>
          <button
            type="button"
            onClick={() => setShowPresetForm(false)}
            className="px-2.5 py-1.5 text-slate-500 hover:text-slate-800 dark:hover:text-[#F8FAFC] cursor-pointer"
          >
            Cancel
          </button>
        </form>
      )}

      {(savedPresets.length > 0 || recentAssets.length > 0) && (
        <div className="flex items-center justify-between gap-3 flex-wrap text-[11px]">
          {savedPresets.length > 0 && (
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-slate-500 dark:text-[#94A3B8] font-medium">Saved:</span>
              {savedPresets.map((preset) => (
                <span
                  key={preset.id}
                  className="inline-flex items-center gap-1 bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg overflow-hidden"
                >
                  <button
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className="px-2.5 py-1 font-medium text-slate-700 dark:text-[#E2E8F0] hover:text-cyan-700 dark:hover:text-[#38BDF8] cursor-pointer whitespace-nowrap"
                  >
                    {preset.name}
                  </button>
                  <button
                    type="button"
                    aria-label={`Delete preset ${preset.name}`}
                    onClick={() => setSavedPresets(deleteSavedFilterPreset(preset.id, "assets"))}
                    className="px-1.5 py-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
            </div>
          )}

          {recentAssets.length > 0 && (
            <div className="flex items-center gap-1.5 flex-wrap">
              <Clock className="w-3 h-3 text-slate-400" />
              <span className="text-slate-500 dark:text-[#94A3B8] font-medium">Recent:</span>
              {recentAssets.slice(0, 4).map((r) => (
                <button
                  key={r.ip}
                  type="button"
                  onClick={() => setSelectedIp(r.ip)}
                  className="px-2 py-1 font-mono bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] hover:border-cyan-500/40 rounded-lg text-slate-700 dark:text-[#E2E8F0] cursor-pointer whitespace-nowrap"
                >
                  {r.hostname !== r.ip ? `${r.hostname} (${r.ip})` : r.ip}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {actionError && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {actionError}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 min-w-0">
          {layoutView === "table" ? (
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                    <th className="px-4 py-3">IP &amp; Hostname</th>
                    <th className="px-4 py-3">Role &amp; OS / Firmware</th>
                    <th className="px-4 py-3">Hardware &amp; MAC</th>
                    <th className="px-4 py-3">Ports / Protocols</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                  {filtered.map((a) => (
                    <tr
                      key={a.id}
                      onClick={() => setSelectedIp(a.ip)}
                      className={`cursor-pointer transition-colors ${
                        selectedIp === a.ip
                          ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                          : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC]">
                          {a.ip}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate max-w-[170px]">
                          {a.hostname && a.hostname !== a.ip ? a.hostname : "N/A"}
                          {a.domain_workgroup ? ` · ${a.domain_workgroup}` : ""}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-medium uppercase text-[11px] tracking-wide text-slate-800 dark:text-[#E2E8F0]">
                          {a.role}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate max-w-[180px]">
                          {a.os_version || a.os_family || "N/A"}
                          {a.architecture ? ` · ${a.architecture}` : ""}
                        </div>
                        {(a.kernel_version || a.firmware_version) && (
                          <div className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] truncate max-w-[180px]">
                            {a.kernel_version || `FW ${a.firmware_version}`}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="truncate max-w-[160px] text-slate-800 dark:text-[#E2E8F0]">
                          {[a.manufacturer, a.model].filter(Boolean).join(" ") ||
                            (a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor"
                              ? a.vendor
                              : "N/A")}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8]">{a.mac}</div>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-[#E2E8F0]">
                        <div>
                          {a.open_ports.slice(0, 4).map((p) => p.port).join(", ") || "N/A"}
                          {a.open_ports.length > 4 ? ` +${a.open_ports.length - 4}` : ""}
                        </div>
                        {a.industrial_info && a.industrial_info.length > 0 && (
                          <div className="text-[11px] text-violet-600 dark:text-[#A78BFA] truncate max-w-[140px]">
                            {a.industrial_info.map((r) => r.protocol.toUpperCase()).join(", ")}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <StatusLabel
                          tone={
                            a.state === "down"
                              ? "critical"
                              : a.lifecycle_state === "stale"
                              ? "warning"
                              : "nominal"
                          }
                          label={a.state === "down" ? "Down" : a.lifecycle_state === "stale" ? "Stale" : "Up"}
                        />
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {!isViewer && (
                            <button
                              type="button"
                              disabled={Boolean(quickScanningIp)}
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleQuickAudit(a);
                              }}
                              title="Scan endpoint using saved Vault credentials"
                              aria-label={`Scan ${a.ip}`}
                              className="p-1.5 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer disabled:opacity-40"
                            >
                              <Radar className={`w-3.5 h-3.5 ${quickScanningIp === a.ip ? "animate-spin text-cyan-500" : ""}`} />
                            </button>
                          )}
                          {onOpenAssetDrawer && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenAssetDrawer(a.ip);
                              }}
                              title="Open slide-over drawer"
                              aria-label={`Inspect ${a.ip} in drawer`}
                              className="p-1.5 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer"
                            >
                              <PanelRightOpen className="w-3.5 h-3.5" />
                            </button>
                          )}
                          {!isViewer && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setPendingDeleteIp(a.ip);
                              }}
                              aria-label={`Delete ${a.ip}`}
                              className="p-1.5 text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : layoutView === "cards" ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {filtered.map((a) => (
                <div
                  key={a.id}
                  onClick={() => setSelectedIp(a.ip)}
                  className={`p-4 rounded-2xl border cursor-pointer transition-colors space-y-2.5 ${
                    selectedIp === a.ip
                      ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10 border-cyan-500/45 dark:border-[#38BDF8]/45"
                      : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16] hover:border-cyan-500/35"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        {a.hostname || a.ip}
                      </div>
                      <div className="text-xs font-mono text-cyan-700 dark:text-[#38BDF8]">{a.ip}</div>
                    </div>
                    <StatusLabel
                      tone={a.state === "down" ? "critical" : "nominal"}
                      label={a.state === "down" ? "Down" : "Up"}
                    />
                  </div>
                  <div className="text-xs text-slate-600 dark:text-[#94A3B8] space-y-1">
                    <div className="flex justify-between gap-2">
                      <span className="uppercase font-medium text-[11px]">{a.role}</span>
                      <span className="font-mono text-[11px] truncate">{a.mac}</span>
                    </div>
                    <div className="truncate">{a.os_version || a.os_family || "N/A"}</div>
                    <div className="truncate text-[11px] text-slate-500">
                      {[
                        a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor"
                          ? a.vendor
                          : "",
                        a.model,
                      ]
                        .filter(Boolean)
                        .join(" · ") || "N/A"}
                    </div>
                  </div>
                  <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-white/[0.06] text-[11px] font-mono">
                    <span className="text-slate-500 dark:text-[#94A3B8]">
                      {a.open_ports.length} open port(s)
                    </span>
                    <div className="inline-flex items-center gap-2.5">
                      {!isViewer && (
                        <button
                          type="button"
                          disabled={Boolean(quickScanningIp)}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleQuickAudit(a);
                          }}
                          className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer disabled:opacity-40"
                        >
                          {quickScanningIp === a.ip ? "Scanning..." : "Scan"}
                        </button>
                      )}
                      {onOpenAssetDrawer && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenAssetDrawer(a.ip);
                          }}
                          className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                        >
                          Drawer →
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="space-y-4">
              {subnetGroups.map(([cidr, members]) => (
                <div
                  key={cidr}
                  className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-hidden"
                >
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-between">
                    <div className="font-mono text-xs font-semibold text-cyan-700 dark:text-[#38BDF8]">
                      {cidr}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums">
                      {members.filter((m) => m.state === "up").length}/{members.length} Online
                    </div>
                  </div>
                  <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                    {members.map((m) => (
                      <div
                        key={m.id}
                        onClick={() => setSelectedIp(m.ip)}
                        className={`px-4 py-2.5 flex items-center justify-between gap-3 text-xs cursor-pointer ${
                          selectedIp === m.ip
                            ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                            : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                        }`}
                      >
                        <div className="min-w-0">
                          <span className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC]">
                            {m.ip}
                          </span>{" "}
                          <span className="text-slate-600 dark:text-[#94A3B8]">
                            · {m.hostname || m.role} ({m.role})
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <StatusLabel
                            tone={m.state === "down" ? "critical" : "nominal"}
                            label={m.state === "down" ? "Down" : "Up"}
                          />
                          {onOpenAssetDrawer && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenAssetDrawer(m.ip);
                              }}
                              className="p-1 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer"
                            >
                              <PanelRightOpen className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <AssetDossierPanel
          dossier={dossier}
          credentials={credentials}
          isViewer={isViewer}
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

      <ConfirmDialog
        open={Boolean(pendingDeleteIp)}
        title="Remove asset from inventory?"
        description={`Removing ${pendingDeleteIp || "this asset"} deletes its collected ports, interfaces, software snapshots, and configuration snapshots until discovered again.`}
        confirmLabel="Remove Asset"
        onConfirm={() => void confirmDeleteAsset()}
        onCancel={() => setPendingDeleteIp(null)}
      />
    </div>
  );
};
