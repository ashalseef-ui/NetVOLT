import React, { useEffect, useMemo, useRef, useState } from "react";
import { apiFetch } from "../../shared/api/client";
import {
  ArpEntry,
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  DeviceRole,
  EndpointArtifact,
  EndpointConnection,
  HardwareComponent,
  IpRouteEntry,
  RoutingPeer,
  ScanTask,
  SoftwareItem,
  StpBridgeInfo,
  VlanDefinition,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { EndpointTelemetrySummary } from "./EndpointTelemetrySummary";

export interface AssetDossierData {
  asset: Asset;
  interfaces: AssetInterface[];
  hardware: HardwareComponent[];
  software: SoftwareItem[];
  connections?: EndpointConnection[];
  artifacts?: EndpointArtifact[];
  vlans?: VlanDefinition[];
  stpBridge?: StpBridgeInfo | null;
  routes?: IpRouteEntry[];
  routingPeers?: RoutingPeer[];
  arp?: ArpEntry[];
  changes: ChangeEvent[];
}

interface AssetDossierPanelProps {
  dossier: AssetDossierData | null;
  credentials?: CredentialSummary[];
  isViewer?: boolean;
  editHostname: string;
  setEditHostname: (v: string) => void;
  editRole: DeviceRole;
  setEditRole: (v: DeviceRole) => void;
  editAssetTag: string;
  setEditAssetTag: (v: string) => void;
  editNotes: string;
  setEditNotes: (v: string) => void;
  editTags: string;
  setEditTags: (v: string) => void;
  saving: boolean;
  onSaveUserEdits: (e: React.FormEvent) => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onRefresh?: () => Promise<void>;
  onDossierUpdated?: (d: AssetDossierData) => void;
}

export const AssetDossierPanel: React.FC<AssetDossierPanelProps> = ({
  dossier,
  credentials = [],
  isViewer = false,
  editHostname,
  setEditHostname,
  editRole,
  setEditRole,
  editAssetTag,
  setEditAssetTag,
  editNotes,
  setEditNotes,
  editTags,
  setEditTags,
  saving,
  onSaveUserEdits,
  onNavigate,
  onRefresh,
  onDossierUpdated,
}) => {
  const [dossierTab, setDossierTab] = useState<
    "profile" | "hardware" | "software" | "sockets" | "industrial" | "ports" | "changes"
  >("profile");
  const [swFilter, setSwFilter] = useState("");
  const [swTypeFilter, setSwTypeFilter] = useState<string>("all");
  const [selectedCredId, setSelectedCredId] = useState<string>("");
  const [scanningDevice, setScanningDevice] = useState(false);
  const [auditScan, setAuditScan] = useState<ScanTask | null>(null);
  const [scanMessage, setScanMessage] = useState<string | null>(null);
  const [scanTone, setScanTone] = useState<"info" | "error">("info");
  const pollTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pollTimerRef.current !== null) {
        window.clearTimeout(pollTimerRef.current);
      }
    };
  }, [dossier?.asset.id]);

  const handleScanDevice = async () => {
    if (!dossier || isViewer) return;
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }

    const targetAssetId = dossier.asset.id;
    const targetAssetIp = dossier.asset.ip;
    setScanningDevice(true);
    setAuditScan(null);
    setScanTone("info");
    setScanMessage("Dispatching live SNMP/SSH/WinRM/port audit...");

    try {
      const startRes = await apiFetch<{
        scan: ScanTask;
        credential_profile_name: string | null;
      }>(`/api/devices/${encodeURIComponent(targetAssetId)}/audit`, {
        method: "POST",
        body: JSON.stringify({
          credential_profile_id: selectedCredId || null,
        }),
      });

      setAuditScan(startRes.scan);
      setScanMessage(
        `${startRes.scan.stage}${
          startRes.credential_profile_name ? ` (Profile: ${startRes.credential_profile_name})` : ""
        }`
      );

      const startedAt = Date.now();
      const pollStatus = async () => {
        try {
          const latest = await apiFetch<ScanTask>(`/api/scan/${encodeURIComponent(startRes.scan.id)}`);
          setAuditScan(latest);
          if (latest.status === "running" && Date.now() - startedAt < 120_000) {
            setScanMessage(`${latest.stage} (${latest.progress}%)`);
            pollTimerRef.current = window.setTimeout(() => {
              void pollStatus();
            }, 900);
            return;
          }

          if (latest.status === "completed") {
            const refreshedDossier = await apiFetch<AssetDossierData>(
              `/api/assets/${encodeURIComponent(targetAssetIp)}/dossier`
            );
            if (onRefresh) await onRefresh();
            if (onDossierUpdated) onDossierUpdated(refreshedDossier);
            setScanTone("info");
            setScanMessage(latest.stage || "Live host audit finished.");
          } else {
            setScanTone("error");
            setScanMessage(latest.stage || `Audit ended with status: ${latest.status}`);
          }
          setScanningDevice(false);
        } catch (err: any) {
          setScanTone("error");
          setScanMessage(err?.message || "Failed while polling live audit status");
          setScanningDevice(false);
        }
      };

      pollTimerRef.current = window.setTimeout(() => {
        void pollStatus();
      }, 900);
    } catch (err: any) {
      setScanTone("error");
      setScanMessage(err?.message || "Failed to launch single-host audit");
      setScanningDevice(false);
    }
  };

  const filteredSoftware = useMemo(() => {
    if (!dossier) return [];
    const q = swFilter.trim().toLowerCase();
    return dossier.software.filter((s) => {
      if (swTypeFilter !== "all" && s.source_type !== swTypeFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.version.toLowerCase().includes(q) ||
        s.publisher.toLowerCase().includes(q)
      );
    });
  }, [dossier, swFilter, swTypeFilter]);

  if (!dossier) {
    return (
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5">
        <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-10 text-center">
          Select a device row to inspect its OS details, BIOS/firmware, hardware components, installed software versions, and industrial protocols.
        </div>
      </div>
    );
  }

  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5">
      <div className="space-y-4">
        <div className="space-y-2 bg-slate-50 dark:bg-[#112654]/80 p-3.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                {dossier.asset.hostname && dossier.asset.hostname !== dossier.asset.ip
                  ? dossier.asset.hostname
                  : "N/A"}
              </h2>
              <div className="text-xs font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                {dossier.asset.ip} · {dossier.asset.mac && dossier.asset.mac !== "Unknown" ? dossier.asset.mac : "N/A"} ·{" "}
                {dossier.asset.role.toUpperCase()}
              </div>
            </div>
            {!isViewer && (
              <button
                type="button"
                disabled={scanningDevice}
                onClick={() => void handleScanDevice()}
                className="px-3 py-1.5 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-lg cursor-pointer disabled:opacity-60 whitespace-nowrap"
              >
                {scanningDevice ? "Auditing..." : "Run Live Audit"}
              </button>
            )}
          </div>
          {credentials.length > 0 && !isViewer && (
            <select
              aria-label="Audit credential profile"
              value={selectedCredId}
              onChange={(e) => setSelectedCredId(e.target.value)}
              className="w-full px-2.5 py-1.5 text-[11px] bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            >
              <option value="">Auto-match all saved Vault profiles ({credentials.length})</option>
              <option value="__none__">None (Unauthenticated only)</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.kind})
                </option>
              ))}
            </select>
          )}
        </div>
        {scanMessage && (
          <div
            className={`p-2.5 text-[11px] rounded-xl border space-y-1 ${
              scanTone === "error"
                ? "bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-[#FB7185] border-rose-300 dark:border-rose-500/30"
                : "bg-cyan-50 dark:bg-[#38BDF8]/10 text-cyan-800 dark:text-[#38BDF8] border-cyan-200 dark:border-[#38BDF8]/25"
            }`}
          >
            <div>{scanMessage}</div>
            {auditScan && auditScan.logs.length > 0 && (
              <div className="max-h-24 overflow-y-auto font-mono text-[10px] opacity-90 space-y-0.5 pt-1 border-t border-current/15">
                {auditScan.logs.slice(-6).map((entry, idx) => (
                  <div key={idx}>
                    [{entry.level.toUpperCase()}] {entry.message}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="flex items-center gap-1 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] pb-2 overflow-x-auto">
          {(["profile", "hardware", "software", "sockets", "industrial", "ports", "changes"] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setDossierTab(t)}
              className={`px-2.5 py-1 text-xs font-medium rounded-lg whitespace-nowrap cursor-pointer ${
                dossierTab === t
                  ? "bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8]"
                  : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-white/[0.04]"
              }`}
            >
              {t === "profile"
                ? "OS & Profile"
                : t === "hardware"
                ? `HW (${dossier.hardware.length})`
                : t === "software"
                ? `SW (${dossier.software.length})`
                : t === "sockets"
                ? `Sockets (${(dossier.connections?.length || 0) + (dossier.artifacts?.length || 0)})`
                : t === "industrial"
                ? `OT (${(dossier.asset.industrial_info || []).length})`
                : t === "ports"
                ? `L1-L3 (${dossier.interfaces.length || dossier.asset.open_ports.length})`
                : `Diff (${dossier.changes.length})`}
            </button>
          ))}
        </div>

        {dossierTab === "profile" && (
          <form onSubmit={onSaveUserEdits} className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px] py-2 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]">
              <div>OS: {dossier.asset.os_version || dossier.asset.os_family || "N/A"}</div>
              <div className="font-mono">Arch: {dossier.asset.architecture || "N/A"}</div>
              <div className="font-mono">Kernel: {dossier.asset.kernel_version || "N/A"}</div>
              <div className="font-mono">FW/BIOS: {dossier.asset.firmware_version || "N/A"}</div>
              <div>
                Mfg/Model:{" "}
                {[dossier.asset.manufacturer, dossier.asset.model].filter(Boolean).join(" ") || "N/A"}
              </div>
              <div className="font-mono">Serial: {dossier.asset.serial_number || "N/A"}</div>
              <div>Domain/WG: {dossier.asset.domain_workgroup || "N/A"}</div>
              <div className="font-mono">Uptime: {dossier.asset.uptime || dossier.asset.snmp?.sysUpTime || "N/A"}</div>
            </div>
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Hostname (User override)</label>
              <input
                type="text"
                disabled={isViewer}
                value={editHostname}
                onChange={(e) => setEditHostname(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Role</label>
                <select
                  aria-label="Edit device role"
                  disabled={isViewer}
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value as DeviceRole)}
                  className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
                >
                  <option value="unknown">unknown</option>
                  <option value="server">server</option>
                  <option value="workstation">workstation</option>
                  <option value="mobile">mobile</option>
                  <option value="switch">switch</option>
                  <option value="router">router</option>
                  <option value="firewall">firewall</option>
                  <option value="ap">ap</option>
                  <option value="storage">storage</option>
                  <option value="printer">printer</option>
                  <option value="plc">plc</option>
                  <option value="scada">scada</option>
                  <option value="bmc">bmc</option>
                  <option value="ups">ups</option>
                  <option value="camera">camera</option>
                  <option value="iot">iot</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Asset Tag</label>
                <input
                  type="text"
                  disabled={isViewer}
                  value={editAssetTag}
                  onChange={(e) => setEditAssetTag(e.target.value)}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
                />
              </div>
            </div>
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Tags (comma separated)</label>
              <input
                type="text"
                disabled={isViewer}
                value={editTags}
                onChange={(e) => setEditTags(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
              />
            </div>
            <div>
              <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Notes</label>
              <textarea
                rows={3}
                disabled={isViewer}
                value={editNotes}
                onChange={(e) => setEditNotes(e.target.value)}
                className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
              />
            </div>
            {!isViewer && (
              <button
                type="submit"
                disabled={saving}
                className="w-full py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer"
              >
                {saving ? "Saving..." : "Save Provenance-Locked Edits"}
              </button>
            )}
          </form>
        )}

        {dossierTab === "hardware" && (
          <div className="space-y-3 max-h-[28rem] overflow-y-auto text-xs pr-0.5">
            {dossier.hardware.length === 0 && (!dossier.artifacts || dossier.artifacts.length === 0) ? (
              <div className="p-3.5 rounded-xl border border-dashed border-slate-200 dark:border-white/[0.12] bg-slate-50/50 dark:bg-[#112654]/40 space-y-2">
                <div className="font-semibold text-slate-800 dark:text-[#F8FAFC]">
                  {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                    ? "Mobile Hardware Protected by OS Sandbox"
                    : "No hardware components collected yet"}
                </div>
                <p className="text-[11px] text-slate-600 dark:text-[#94A3B8] leading-relaxed">
                  {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                    ? "Consumer iOS/Android phones do not expose internal CPU, RAM, or storage over Wi-Fi (no unauthenticated SSH/WinRM/SNMP). NetVOLT captures MAC/OUI vendor, mDNS/Cast model hints, and open ports passively; full mobile hardware requires MDM or authorized ADB."
                    : "Run an authenticated Live Audit with SSH, WinRM HTTPS, SNMP ENTITY/Host-Resources, or OT/BMC probes."}
                </p>
                {!isViewer && dossier.asset.role !== "mobile" && !/ios|ipados|android/i.test(dossier.asset.os_family || "") && (
                  <div className="flex items-center gap-2 flex-wrap pt-0.5">
                    <button
                      type="button"
                      disabled={scanningDevice}
                      onClick={() => void handleScanDevice()}
                      className="px-2.5 py-1 text-[11px] font-medium rounded-md bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8] cursor-pointer disabled:opacity-50"
                    >
                      {scanningDevice ? "Auditing..." : "Run Live Audit"}
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate("settings")}
                      className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.18] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                    >
                      Configure Vault Credentials
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <>
                <EndpointTelemetrySummary hardware={dossier.hardware} artifacts={dossier.artifacts} />
                {dossier.hardware.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-[#94A3B8]">
                      Raw Hardware Records ({dossier.hardware.length})
                    </div>
                    {dossier.hardware.map((h) => {
                      const detailParts = Object.entries(h.details || {})
                        .filter(([, v]) => v !== null && v !== "" && v !== undefined && !Array.isArray(v))
                        .map(([k, v]) => `${k}: ${v}`);
                      return (
                        <div key={h.id} className="p-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl">
                          <div className="font-medium text-slate-900 dark:text-[#F8FAFC]">
                            {h.component_type.toUpperCase()} · {h.name}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] mt-0.5">
                            {h.capacity_bytes ? `${(h.capacity_bytes / 1024 ** 3).toFixed(2)} GB` : h.model || "N/A"}
                            {h.manufacturer ? ` · ${h.manufacturer}` : ""}
                            {h.serial_number ? ` · SN: ${h.serial_number}` : ""}
                          </div>
                          {detailParts.length > 0 && (
                            <div className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] mt-0.5 truncate">
                              {detailParts.join(" · ")}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {dossierTab === "software" && (
          <div className="space-y-2 text-xs">
            {dossier.software.length === 0 ? (
              <div className="p-3.5 rounded-xl border border-dashed border-slate-200 dark:border-white/[0.12] bg-slate-50/50 dark:bg-[#112654]/40 space-y-2">
                <div className="font-semibold text-slate-800 dark:text-[#F8FAFC]">
                  {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                    ? "Mobile App Inventory Blocked Without MDM / ADB"
                    : "No packages, hotfixes, or services audited yet"}
                </div>
                <p className="text-[11px] text-slate-600 dark:text-[#94A3B8] leading-relaxed">
                  {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                    ? "Mobile OSes do not allow unauthenticated Wi-Fi scanners to query installed applications. Manage mobile apps through an MDM integration or authorized developer ADB."
                    : "Select a matching SSH, WinRM HTTPS, or SNMP hrSWInstalled Vault profile and click Run Live Audit to enumerate installed packages and services."}
                </p>
                {!isViewer && dossier.asset.role !== "mobile" && !/ios|ipados|android/i.test(dossier.asset.os_family || "") && (
                  <div className="flex items-center gap-2 flex-wrap pt-0.5">
                    <button
                      type="button"
                      disabled={scanningDevice}
                      onClick={() => void handleScanDevice()}
                      className="px-2.5 py-1 text-[11px] font-medium rounded-md bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8] cursor-pointer disabled:opacity-50"
                    >
                      {scanningDevice ? "Auditing..." : "Run Live Audit"}
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate("settings")}
                      className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.18] text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                    >
                      Open Credential Vault
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={swFilter}
                    onChange={(e) => setSwFilter(e.target.value)}
                    placeholder="Filter software or version..."
                    className="flex-1 px-2.5 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                  <select
                    aria-label="Filter dossier software type"
                    value={swTypeFilter}
                    onChange={(e) => setSwTypeFilter(e.target.value)}
                    className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  >
                    <option value="all">All ({dossier.software.length})</option>
                    <option value="package">Packages</option>
                    <option value="registry">Registry</option>
                    <option value="appx">Store / AppX</option>
                    <option value="snap">Snap / Flatpak</option>
                    <option value="hotfix">Hotfixes</option>
                    <option value="service">Services</option>
                  </select>
                </div>
                <div className="space-y-1 max-h-80 overflow-y-auto">
                  {filteredSoftware.map((s) => {
                    const isSvc = s.source_type === "service";
                    const isRunning = isSvc && /running/i.test(s.version);
                    return (
                      <div
                        key={s.id}
                        className="py-1.5 border-b border-slate-200 dark:border-white/[0.06] flex justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium text-slate-900 dark:text-[#F8FAFC]">{s.name}</div>
                          {(s.publisher || s.install_date) && (
                            <div className="text-[11px] text-slate-400 dark:text-[#64748B] truncate">
                              {[s.publisher, s.install_date].filter(Boolean).join(" · ")}
                            </div>
                          )}
                        </div>
                        <span
                          className={`font-mono shrink-0 ${
                            isSvc
                              ? isRunning
                                ? "text-emerald-600 dark:text-[#34D399]"
                                : "text-amber-600 dark:text-[#FBBF24]"
                              : "text-slate-500 dark:text-[#94A3B8]"
                          }`}
                        >
                          {s.version || s.source_type}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        )}

        {dossierTab === "sockets" && (
          <div className="space-y-3 max-h-96 overflow-y-auto text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-800 dark:text-[#F8FAFC]">
                Process Sockets ({dossier.connections?.length || 0})
              </span>
              <button
                type="button"
                onClick={() => onNavigate("devices")}
                className="text-[11px] font-medium text-cyan-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
              >
                Open Endpoint Intel
              </button>
            </div>
            {(dossier.connections || []).length === 0 ? (
              <div className="text-slate-500 dark:text-[#94A3B8]">No live socket telemetry collected yet.</div>
            ) : (
              <div className="space-y-1">
                {(dossier.connections || []).slice(0, 40).map((c) => (
                  <div
                    key={c.id}
                    className="p-2 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg font-mono text-[11px]"
                  >
                    <div className="flex justify-between gap-2">
                      <span className="font-semibold text-slate-800 dark:text-[#F8FAFC]">
                        {c.process_name || "process"} {c.pid ? `(${c.pid})` : ""}
                      </span>
                      <span className="text-slate-500 dark:text-[#94A3B8]">{c.state}</span>
                    </div>
                    <div className="text-slate-500 dark:text-[#94A3B8] mt-0.5">
                      {c.protocol.toUpperCase()} :{c.local_port}{" "}
                      {c.remote_ip ? `-> ${c.remote_ip}:${c.remote_port ?? "*"}` : ""}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
              <div className="font-semibold text-slate-800 dark:text-[#F8FAFC] mb-1.5">
                Runtimes, Portable Binaries &amp; Scheduled Tasks ({dossier.artifacts?.length || 0})
              </div>
              {(dossier.artifacts || []).length === 0 ? (
                <div className="text-slate-500 dark:text-[#94A3B8]">
                  No shadow/non-installer artifacts captured yet.
                </div>
              ) : (
                <div className="space-y-1">
                  {(dossier.artifacts || []).map((art) => (
                    <div key={art.id} className="p-2 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-[11px]">
                      <div className="flex justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-[#F8FAFC]">
                          {art.name} {art.version ? `(${art.version})` : ""}
                        </span>
                        <span
                          className={
                            art.is_unmanaged
                              ? "text-amber-600 dark:text-[#FBBF24] font-medium"
                              : "text-emerald-600 dark:text-[#34D399]"
                          }
                        >
                          {art.is_unmanaged ? "Unmanaged" : "Tracked"}
                        </span>
                      </div>
                      <div className="font-mono text-slate-500 dark:text-[#94A3B8] truncate mt-0.5">
                        {art.path || art.trigger_schedule}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {dossierTab === "industrial" && (
          <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
            {!dossier.asset.industrial_info || dossier.asset.industrial_info.length === 0 ? (
              <div className="text-slate-500 dark:text-[#94A3B8]">
                No industrial/OT or out-of-band BMC telemetry collected on this host.
              </div>
            ) : (
              dossier.asset.industrial_info.map((ind, idx) => (
                <div
                  key={`${ind.protocol}-${ind.port}-${idx}`}
                  className="p-3 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl space-y-1"
                >
                  <div className="font-mono font-semibold text-violet-700 dark:text-[#A78BFA]">
                    {ind.protocol.toUpperCase()} · {ind.transport.toUpperCase()}/{ind.port}
                  </div>
                  {ind.deviceType && (
                    <div className="text-[11px] text-slate-600 dark:text-[#94A3B8]">{ind.deviceType}</div>
                  )}
                  <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] space-y-0.5">
                    {ind.vendor && <div>Vendor: {ind.vendor}</div>}
                    {ind.productName && <div>Product: {ind.productName}</div>}
                    {ind.productCode && <div>Product Code: {ind.productCode}</div>}
                    {(ind.firmwareVersion || ind.revision) && (
                      <div>Firmware / Rev: {ind.firmwareVersion || ind.revision}</div>
                    )}
                    {ind.serialNumber && <div>Serial: {ind.serialNumber}</div>}
                    {ind.deviceId && <div>Device ID: {ind.deviceId}</div>}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {dossierTab === "ports" && (
          <div className="space-y-3 max-h-96 overflow-y-auto text-xs">
            {dossier.asset.open_ports.map((p) => (
              <div key={`${p.protocol}:${p.port}`} className="p-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl">
                <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {p.port}/{p.protocol} ({p.name})
                </div>
                {p.product && <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">{p.product}</div>}
                {p.tlsSubject && (
                  <div className="text-[11px] font-mono text-amber-700 dark:text-[#FBBF24] mt-0.5">
                    Unauthenticated TLS Probe · CN={p.tlsSubject} · Exp: {p.tlsExpiresAt}
                  </div>
                )}
              </div>
            ))}

            {dossier.stpBridge && (
              <div className="p-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl bg-slate-50/70 dark:bg-[#112654]/60 space-y-0.5">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  STP Bridge {dossier.stpBridge.is_root ? "· Root" : `(Pri ${dossier.stpBridge.priority ?? "N/A"})`}
                </div>
                <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8]">
                  ID: {dossier.stpBridge.bridge_id} · Root: {dossier.stpBridge.root_bridge_id}
                </div>
              </div>
            )}

            {dossier.interfaces.length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  L1/L2/L3 Interfaces ({dossier.interfaces.length})
                </div>
                {dossier.interfaces.slice(0, 20).map((i) => {
                  const errs = (i.in_errors || 0) + (i.out_errors || 0);
                  return (
                    <div
                      key={i.id}
                      className="p-2 rounded-lg border border-slate-200/80 dark:border-white/[0.06] font-mono text-[11px] space-y-0.5"
                    >
                      <div className="flex justify-between gap-2">
                        <span className="font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                          {i.name}
                          {i.cidr ? ` · ${i.cidr}` : i.ip_address ? ` · ${i.ip_address}` : ""}
                        </span>
                        <span
                          className={
                            i.oper_status === "up"
                              ? "text-emerald-600 dark:text-[#34D399]"
                              : "text-slate-400"
                          }
                        >
                          {i.oper_status} {i.speed_mbps ? `${i.speed_mbps}M` : ""}
                        </span>
                      </div>
                      <div className="text-slate-500 dark:text-[#94A3B8] truncate tabular-nums">
                        {[
                          i.vlan_id ? `V${i.vlan_id}` : null,
                          i.duplex && i.duplex !== "unknown" ? i.duplex : null,
                          i.mtu ? `MTU ${i.mtu}` : null,
                          i.stp_state ? `STP:${i.stp_state}` : null,
                          i.lag_group ? `LAG:${i.lag_group}` : null,
                          errs > 0 ? `${errs} err` : null,
                          i.poe_power_mw ? `${(i.poe_power_mw / 1000).toFixed(1)}W` : null,
                          i.optical_rx_dbm !== null && i.optical_rx_dbm !== undefined
                            ? `Rx ${i.optical_rx_dbm.toFixed(1)}dBm`
                            : null,
                        ]
                          .filter(Boolean)
                          .join(" · ") || "Standard port"}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {(dossier.vlans || []).length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  VLANs ({dossier.vlans!.length})
                </div>
                {dossier.vlans!.slice(0, 12).map((v) => (
                  <div key={v.vlan_id} className="flex justify-between font-mono text-[11px] text-slate-600 dark:text-[#94A3B8]">
                    <span>VLAN {v.vlan_id} ({v.name || `VLAN${v.vlan_id}`})</span>
                    <span className="truncate max-w-[140px]">
                      {[...v.untagged_ports, ...v.tagged_ports].join(", ") || "N/A"}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {(dossier.routes || []).length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  IP Routes ({dossier.routes!.length})
                </div>
                {dossier.routes!.slice(0, 12).map((r) => (
                  <div key={r.id} className="flex justify-between font-mono text-[11px] text-slate-600 dark:text-[#94A3B8]">
                    <span>{r.cidr} → {r.next_hop || "direct"}</span>
                    <span>{r.protocol}</span>
                  </div>
                ))}
              </div>
            )}

            {(dossier.routingPeers || []).length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Routing Peers ({dossier.routingPeers!.length})
                </div>
                {dossier.routingPeers!.map((p) => (
                  <div key={p.id} className="flex justify-between font-mono text-[11px] text-slate-600 dark:text-[#94A3B8]">
                    <span>{p.protocol} {p.neighbor_ip || p.neighbor_id}</span>
                    <span>{p.state}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {dossierTab === "changes" && (
          <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
            {dossier.changes.length === 0 ? (
              <div className="text-slate-500 dark:text-[#94A3B8]">No changes detected across snapshots yet.</div>
            ) : (
              dossier.changes.map((c) => (
                <div key={c.id} className="py-2 border-b border-slate-200 dark:border-white/[0.06]">
                  <div className="font-medium text-slate-900 dark:text-[#F8FAFC]">{c.summary}</div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">
                    {c.event_type} · {new Date(c.created_at).toLocaleString()}
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
};
