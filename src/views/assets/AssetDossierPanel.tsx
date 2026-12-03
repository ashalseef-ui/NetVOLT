import React, { useEffect, useMemo, useRef, useState } from "react";
import { apiFetch } from "../../api/client";
import {
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  DeviceRole,
  EndpointArtifact,
  EndpointConnection,
  HardwareComponent,
  ScanTask,
  SoftwareItem,
  WorkspaceTab,
} from "../../types/netvolt";

export interface AssetDossierData {
  asset: Asset;
  interfaces: AssetInterface[];
  hardware: HardwareComponent[];
  software: SoftwareItem[];
  connections?: EndpointConnection[];
  artifacts?: EndpointArtifact[];
  changes: ChangeEvent[];
}

interface AssetDossierPanelProps {
  dossier: AssetDossierData | null;
  credentials?: CredentialSummary[];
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
    if (!dossier) return;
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
      <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
        <div className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
          Select a device row to inspect its OS details, BIOS/firmware, hardware components, installed software versions, and industrial protocols.
        </div>
      </div>
    );
  }

  return (
    <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
      <div className="space-y-4">
        <div className="space-y-2 bg-slate-50 dark:bg-slate-800/60 p-3 rounded-md border border-[#E2E8F0] dark:border-[#334155]">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                {dossier.asset.hostname}
              </h2>
              <div className="text-xs font-mono text-slate-500 truncate">
                {dossier.asset.ip} · {dossier.asset.mac} · {dossier.asset.role.toUpperCase()}
              </div>
            </div>
            <button
              type="button"
              disabled={scanningDevice}
              onClick={() => void handleScanDevice()}
              className="px-3 py-1.5 text-xs font-medium bg-[#2563EB] hover:bg-blue-700 text-white rounded cursor-pointer disabled:opacity-60 whitespace-nowrap"
            >
              {scanningDevice ? "Auditing..." : "Run Live Audit"}
            </button>
          </div>
          {credentials.length > 0 && (
            <select
              aria-label="Audit credential profile"
              value={selectedCredId}
              onChange={(e) => setSelectedCredId(e.target.value)}
              className="w-full px-2 py-1 text-[11px] bg-white dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            >
              <option value="">Auto-match Vault Credential</option>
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
            className={`p-2 text-[11px] rounded border space-y-1 ${
              scanTone === "error"
                ? "bg-red-50 dark:bg-red-950/30 text-[#DC2626] dark:text-red-300 border-[#DC2626]/40"
                : "bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 border-blue-200 dark:border-blue-900"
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

        <div className="flex items-center gap-1 border-b border-[#E2E8F0] dark:border-[#334155] pb-2 overflow-x-auto">
          {(["profile", "hardware", "software", "sockets", "industrial", "ports", "changes"] as const).map((t) => (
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
                ? "OS & Profile"
                : t === "hardware"
                ? `HW (${dossier.hardware.length})`
                : t === "software"
                ? `SW (${dossier.software.length})`
                : t === "sockets"
                ? `Sockets & Ghost (${(dossier.connections?.length || 0) + (dossier.artifacts?.length || 0)})`
                : t === "industrial"
                ? `OT (${(dossier.asset.industrial_info || []).length})`
                : t === "ports"
                ? `Ports (${dossier.asset.open_ports.length})`
                : `Diff (${dossier.changes.length})`}
            </button>
          ))}
        </div>

        {dossierTab === "profile" && (
          <form onSubmit={onSaveUserEdits} className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px] py-2 border-b border-[#E2E8F0] dark:border-[#334155] text-slate-600 dark:text-slate-300">
              <div>OS: {dossier.asset.os_version || dossier.asset.os_family || "-"}</div>
              <div className="font-mono">Arch: {dossier.asset.architecture || "-"}</div>
              <div className="font-mono">Kernel: {dossier.asset.kernel_version || "-"}</div>
              <div className="font-mono">FW/BIOS: {dossier.asset.firmware_version || "-"}</div>
              <div>Mfg/Model: {[dossier.asset.manufacturer, dossier.asset.model].filter(Boolean).join(" ") || "-"}</div>
              <div className="font-mono">Serial: {dossier.asset.serial_number || "-"}</div>
              <div>Domain/WG: {dossier.asset.domain_workgroup || "-"}</div>
              <div className="font-mono">Uptime: {dossier.asset.uptime || dossier.asset.snmp?.sysUpTime || "-"}</div>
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
                  aria-label="Edit device role"
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value as DeviceRole)}
                  className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                >
                  <option value="unknown">unknown</option>
                  <option value="server">server</option>
                  <option value="workstation">workstation</option>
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
                No hardware components collected yet. Run an SSH, WinRM, SNMP ENTITY/Host-Resources, or OT/BMC scan.
              </div>
            ) : (
              dossier.hardware.map((h) => {
                const detailParts = Object.entries(h.details || {})
                  .filter(([, v]) => v !== null && v !== "" && v !== undefined)
                  .map(([k, v]) => `${k}: ${v}`);
                return (
                  <div key={h.id} className="p-2.5 border border-[#E2E8F0] dark:border-[#334155] rounded">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {h.component_type.toUpperCase()} · {h.name}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                      {h.capacity_bytes ? `${(h.capacity_bytes / 1024 ** 3).toFixed(2)} GB` : h.model || "-"}
                      {h.manufacturer ? ` · ${h.manufacturer}` : ""}
                      {h.serial_number ? ` · SN: ${h.serial_number}` : ""}
                    </div>
                    {detailParts.length > 0 && (
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                        {detailParts.join(" · ")}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        )}

        {dossierTab === "software" && (
          <div className="space-y-2 text-xs">
            {dossier.software.length === 0 ? (
              <div className="text-slate-500">
                No packages, hotfixes, or services audited yet.
              </div>
            ) : (
              <>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={swFilter}
                    onChange={(e) => setSwFilter(e.target.value)}
                    placeholder="Filter software or version..."
                    className="flex-1 px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                  />
                  <select
                    aria-label="Filter dossier software type"
                    value={swTypeFilter}
                    onChange={(e) => setSwTypeFilter(e.target.value)}
                    className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                  >
                    <option value="all">All</option>
                    <option value="package">Packages</option>
                    <option value="registry">Registry</option>
                    <option value="hotfix">Hotfixes</option>
                    <option value="service">Services</option>
                  </select>
                </div>
                <div className="space-y-1 max-h-80 overflow-y-auto">
                  {filteredSoftware.map((s) => (
                    <div
                      key={s.id}
                      className="py-1.5 border-b border-[#E2E8F0] dark:border-[#334155] flex justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium">{s.name}</div>
                        {(s.publisher || s.install_date) && (
                          <div className="text-[11px] text-slate-400 truncate">
                            {[s.publisher, s.install_date].filter(Boolean).join(" · ")}
                          </div>
                        )}
                      </div>
                      <span className="font-mono text-slate-500 shrink-0">
                        {s.version || s.source_type}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {dossierTab === "sockets" && (
          <div className="space-y-3 max-h-96 overflow-y-auto text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Process Sockets ({dossier.connections?.length || 0})
              </span>
              <button
                type="button"
                onClick={() => onNavigate("endpoints")}
                className="text-[11px] font-medium text-[#2563EB] hover:underline cursor-pointer"
              >
                Open Endpoint Intel
              </button>
            </div>
            {(dossier.connections || []).length === 0 ? (
              <div className="text-slate-500">No live socket telemetry collected yet.</div>
            ) : (
              <div className="space-y-1">
                {(dossier.connections || []).slice(0, 40).map((c) => (
                  <div key={c.id} className="p-2 border border-[#E2E8F0] dark:border-[#334155] rounded font-mono text-[11px]">
                    <div className="flex justify-between gap-2">
                      <span className="font-semibold text-slate-800 dark:text-slate-200">
                        {c.process_name || "process"} {c.pid ? `(${c.pid})` : ""}
                      </span>
                      <span className="text-slate-500">{c.state}</span>
                    </div>
                    <div className="text-slate-500 mt-0.5">
                      {c.protocol.toUpperCase()} :{c.local_port}{" "}
                      {c.remote_ip ? `-> ${c.remote_ip}:${c.remote_port ?? "*"}` : ""}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="pt-2 border-t border-[#E2E8F0] dark:border-[#334155]">
              <div className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
                Runtimes, Portable Binaries &amp; Scheduled Tasks ({dossier.artifacts?.length || 0})
              </div>
              {(dossier.artifacts || []).length === 0 ? (
                <div className="text-slate-500">No shadow/non-installer artifacts captured yet.</div>
              ) : (
                <div className="space-y-1">
                  {(dossier.artifacts || []).map((art) => (
                    <div key={art.id} className="p-2 border border-[#E2E8F0] dark:border-[#334155] rounded text-[11px]">
                      <div className="flex justify-between gap-2">
                        <span className="font-medium">
                          {art.name} {art.version ? `(${art.version})` : ""}
                        </span>
                        <span className={art.is_unmanaged ? "text-[#D97706] font-medium" : "text-[#16A34A]"}>
                          {art.is_unmanaged ? "Unmanaged" : "Tracked"}
                        </span>
                      </div>
                      <div className="font-mono text-slate-500 truncate mt-0.5">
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
              <div className="text-slate-500">
                No industrial/OT or out-of-band BMC telemetry collected on this host. Scan with the Industrial / OT port preset or UDP probes enabled.
              </div>
            ) : (
              dossier.asset.industrial_info.map((ind, idx) => (
                <div
                  key={`${ind.protocol}-${ind.port}-${idx}`}
                  className="p-3 border border-[#E2E8F0] dark:border-[#334155] rounded space-y-1"
                >
                  <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {ind.protocol.toUpperCase()} · {ind.transport.toUpperCase()}/{ind.port}
                  </div>
                  {ind.deviceType && (
                    <div className="text-[11px] text-slate-600 dark:text-slate-300">
                      {ind.deviceType}
                    </div>
                  )}
                  <div className="text-[11px] font-mono text-slate-500 space-y-0.5">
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
                    <span>
                      {i.oper_status} {i.vlan_id ? `V${i.vlan_id}` : ""}
                    </span>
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
    </div>
  );
};
