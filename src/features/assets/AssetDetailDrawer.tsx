import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Download,
  ExternalLink,
  GitCompare,
  HardDrive,
  Network,
  RefreshCw,
  Router,
  Server,
  Shield,
  ShieldCheck,
  Smartphone,
  Wifi,
  X,
} from "lucide-react";
import { apiFetch, downloadTextFile } from "../../shared/api/client";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { ToastMessage } from "../../shared/components/ToastContainer";
import {
  AppDependencyEdge,
  AppDependencyMapResponse,
  ArpEntry,
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  DeviceRole,
  EndpointArtifact,
  EndpointConnection,
  GoldenTwinCohort,
  HardwareComponent,
  IpRouteEntry,
  RoutingPeer,
  ScanTask,
  SoftwareItem,
  StpBridgeInfo,
  VlanDefinition,
} from "../../shared/types/netvolt";
import { formatHumanError, recordRecentAsset } from "../../shared/utils/cockpit";
import { EndpointTelemetrySummary } from "./EndpointTelemetrySummary";

interface AssetDossierPayload {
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

export type DrawerTab =
  | "summary"
  | "interfaces"
  | "services"
  | "changes"
  | "dependencies";

interface AssetDetailDrawerProps {
  assetIpOrId: string | null;
  onClose: () => void;
  credentials?: CredentialSummary[];
  userRole?: "admin" | "viewer" | null;
  onTraceDevice: (query: string) => void;
  onOpenFullAsset: (ip: string) => void;
  onOpenEndpointIntel?: () => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefreshAll: () => Promise<void>;
}

function getRoleIcon(role: DeviceRole) {
  switch (role) {
    case "router":
    case "firewall":
      return Router;
    case "switch":
      return Network;
    case "ap":
      return Wifi;
    case "storage":
      return HardDrive;
    case "plc":
    case "scada":
      return Cpu;
    case "mobile":
      return Smartphone;
    default:
      return Server;
  }
}

function formatLastSeen(value: string): string {
  if (!value) return "N/A";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const diffMin = Math.round((Date.now() - date.getTime()) / 60000);
  if (diffMin < 1) return "Just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return date.toLocaleDateString();
}

export const AssetDetailDrawer: React.FC<AssetDetailDrawerProps> = ({
  assetIpOrId,
  onClose,
  credentials = [],
  userRole = "admin",
  onTraceDevice,
  onOpenFullAsset,
  onOpenEndpointIntel,
  onNotify,
  onRefreshAll,
}) => {
  const [dossier, setDossier] = useState<AssetDossierPayload | null>(null);
  const [depEdges, setDepEdges] = useState<AppDependencyEdge[]>([]);
  const [twinMatch, setTwinMatch] = useState<{
    cohortLabel: string;
    status: "aligned" | "drifted" | "golden_reference";
    deltaCount: number;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<DrawerTab>("summary");
  const [noteDraft, setNoteDraft] = useState("");
  const [tagsDraft, setTagsDraft] = useState("");
  const [savingNote, setSavingNote] = useState(false);
  const [togglingTrust, setTogglingTrust] = useState(false);
  const [noteFeedback, setNoteFeedback] = useState<string | null>(null);
  const [selectedCredId, setSelectedCredId] = useState("");
  const [swQuery, setSwQuery] = useState("");
  const [swKindFilter, setSwKindFilter] = useState("all");
  const [scanning, setScanning] = useState(false);
  const [scanStatus, setScanStatus] = useState<string | null>(null);
  const [scanTone, setScanTone] = useState<"info" | "error">("info");

  const pollTimerRef = useRef<number | null>(null);
  const isViewer = userRole === "viewer";

  const clearPoll = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => clearPoll();
  }, [clearPoll]);

  const loadDossier = useCallback(async (target: string) => {
    setLoading(true);
    setError(null);
    try {
      const [dossierRes, depRes, twinRes] = await Promise.all([
        apiFetch<AssetDossierPayload>(`/api/assets/${encodeURIComponent(target)}/dossier`),
        apiFetch<AppDependencyMapResponse>("/api/endpoints/dependency-map").catch(() => null),
        apiFetch<{ cohorts: GoldenTwinCohort[] }>("/api/endpoints/golden-twins").catch(() => null),
      ]);
      setDossier(dossierRes);
      recordRecentAsset(dossierRes.asset);
      setNoteDraft(dossierRes.asset.notes || "");
      setTagsDraft((dossierRes.asset.tags || []).join(", "));
      setDepEdges(depRes?.edges || []);

      let matched: typeof twinMatch = null;
      for (const cohort of twinRes?.cohorts || []) {
        const member = cohort.members.find((m) => m.asset_id === dossierRes.asset.id);
        if (member) {
          matched = {
            cohortLabel: cohort.label,
            status: member.status,
            deltaCount:
              member.deltas.length +
              member.missing_baseline_software.length +
              member.version_mismatches.length +
              member.extra_ports.length,
          };
          break;
        }
      }
      setTwinMatch(matched);
    } catch (err: unknown) {
      setError(formatHumanError(err, "Failed to load asset dossier"));
      setDossier(null);
      setTwinMatch(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    clearPoll();
    setScanStatus(null);
    setNoteFeedback(null);
    if (!assetIpOrId) {
      setDossier(null);
      setError(null);
      setTwinMatch(null);
      return;
    }
    setTab("summary");
    void loadDossier(assetIpOrId);
  }, [assetIpOrId, loadDossier, clearPoll]);

  useEffect(() => {
    if (!assetIpOrId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [assetIpOrId, onClose]);

  const assetDependencies = useMemo(() => {
    if (!dossier) return { outbound: [] as AppDependencyEdge[], inbound: [] as AppDependencyEdge[] };
    const id = dossier.asset.id;
    return {
      outbound: depEdges.filter((e) => e.source_asset_id === id),
      inbound: depEdges.filter((e) => e.target_asset_id === id),
    };
  }, [depEdges, dossier]);

  const filteredDrawerSoftware = useMemo(() => {
    if (!dossier) return [];
    const q = swQuery.trim().toLowerCase();
    return dossier.software.filter((sw) => {
      if (swKindFilter !== "all") {
        if (swKindFilter === "apps") {
          if (!["registry", "package", "appx", "snap"].includes(sw.source_type)) return false;
        } else if (sw.source_type !== swKindFilter) {
          return false;
        }
      }
      if (!q) return true;
      return (
        sw.name.toLowerCase().includes(q) ||
        sw.version.toLowerCase().includes(q) ||
        sw.publisher.toLowerCase().includes(q)
      );
    });
  }, [dossier, swQuery, swKindFilter]);

  if (!assetIpOrId) return null;

  const isTrusted = Boolean(dossier?.asset.tags?.includes("trusted"));

  const handleSaveNoteAndTags = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dossier || isViewer) return;
    setSavingNote(true);
    setNoteFeedback(null);
    const parsedTags = tagsDraft
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(dossier.asset.ip)}/tags`, {
        method: "POST",
        body: JSON.stringify({
          hostname: dossier.asset.hostname,
          role: dossier.asset.role,
          asset_tag: dossier.asset.asset_tag,
          notes: noteDraft,
          tags: parsedTags,
        }),
      });
      setNoteFeedback("Saved notes and tags to SQLite");
      onNotify?.({ tone: "success", title: "Asset metadata saved", detail: dossier.asset.ip });
      await loadDossier(dossier.asset.ip);
      await onRefreshAll();
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to save note");
      setNoteFeedback(msg);
      onNotify?.({ tone: "error", title: "Save failed", detail: msg });
    } finally {
      setSavingNote(false);
    }
  };

  const handleToggleTrusted = async () => {
    if (!dossier || isViewer || togglingTrust) return;
    setTogglingTrust(true);
    const currentTags = dossier.asset.tags || [];
    const nextTags = isTrusted
      ? currentTags.filter((t) => t !== "trusted")
      : Array.from(new Set([...currentTags, "trusted"]));
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(dossier.asset.ip)}/tags`, {
        method: "POST",
        body: JSON.stringify({
          hostname: dossier.asset.hostname,
          role: dossier.asset.role,
          asset_tag: dossier.asset.asset_tag,
          notes: dossier.asset.notes,
          tags: nextTags,
        }),
      });
      onNotify?.({
        tone: "success",
        title: isTrusted ? "Removed trusted tag" : "Marked asset as trusted",
        detail: dossier.asset.hostname || dossier.asset.ip,
      });
      await loadDossier(dossier.asset.ip);
      await onRefreshAll();
    } catch (err: unknown) {
      onNotify?.({
        tone: "error",
        title: "Failed updating trust state",
        detail: formatHumanError(err),
      });
    } finally {
      setTogglingTrust(false);
    }
  };

  const handleExportDossier = () => {
    if (!dossier) return;
    downloadTextFile(
      `${dossier.asset.ip}-dossier.json`,
      JSON.stringify(dossier, null, 2),
      "application/json;charset=utf-8"
    );
    onNotify?.({
      tone: "success",
      title: "Exported asset dossier",
      detail: `${dossier.asset.ip}-dossier.json`,
    });
  };

  const handleScanAgain = async () => {
    if (!dossier || isViewer || scanning) return;
    clearPoll();
    const targetId = dossier.asset.id;
    const targetIp = dossier.asset.ip;
    setScanning(true);
    setScanTone("info");
    setScanStatus("Starting live SNMP / SSH / WinRM / port audit...");
    try {
      const startRes = await apiFetch<{ scan: ScanTask; credential_profile_name: string | null }>(
        `/api/devices/${encodeURIComponent(targetId)}/audit`,
        {
          method: "POST",
          body: JSON.stringify({ credential_profile_id: selectedCredId || null }),
        }
      );
      setScanStatus(
        `${startRes.scan.stage}${startRes.credential_profile_name ? ` · ${startRes.credential_profile_name}` : ""}`
      );
      const startedAt = Date.now();
      const poll = async () => {
        try {
          const latest = await apiFetch<ScanTask>(`/api/scan/${encodeURIComponent(startRes.scan.id)}`);
          if (latest.status === "running" && Date.now() - startedAt < 120_000) {
            setScanStatus(`${latest.stage} (${latest.progress}%)`);
            pollTimerRef.current = window.setTimeout(() => void poll(), 900);
            return;
          }
          if (latest.status === "completed") {
            setScanTone("info");
            setScanStatus(latest.stage || "Audit completed");
            onNotify?.({ tone: "success", title: "Host audit complete", detail: targetIp });
            await loadDossier(targetIp);
            await onRefreshAll();
          } else {
            setScanTone("error");
            setScanStatus(latest.stage || `Ended with status ${latest.status}`);
          }
          setScanning(false);
        } catch (err: unknown) {
          setScanTone("error");
          setScanStatus(formatHumanError(err, "Failed polling audit status"));
          setScanning(false);
        }
      };
      pollTimerRef.current = window.setTimeout(() => void poll(), 900);
    } catch (err: unknown) {
      setScanTone("error");
      setScanStatus(formatHumanError(err, "Failed to start host audit"));
      setScanning(false);
    }
  };

  const RoleIcon = dossier ? getRoleIcon(dossier.asset.role) : Server;
  const displayName =
    dossier?.asset.hostname && dossier.asset.hostname !== dossier.asset.ip
      ? dossier.asset.hostname
      : dossier?.asset.ip || assetIpOrId;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/45 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label={`Asset details for ${displayName}`}
      onClick={onClose}
    >
      <aside
        className="w-full md:max-w-[540px] h-full bg-white dark:bg-[#0A1838] border-l border-slate-200 dark:border-[#38BDF8]/[0.16] shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/85 space-y-3 shrink-0">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3 min-w-0">
              <div className="w-10 h-10 rounded-xl bg-cyan-500/12 dark:bg-[#38BDF8]/12 border border-cyan-500/25 dark:border-[#38BDF8]/25 flex items-center justify-center shrink-0 text-cyan-600 dark:text-[#38BDF8]">
                <RoleIcon className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {displayName}
                  </h2>
                  {dossier && (
                    <StatusLabel
                      tone={dossier.asset.state === "up" ? "nominal" : "critical"}
                      label={dossier.asset.state === "up" ? "Reachable" : "Offline"}
                    />
                  )}
                </div>
                {dossier && (
                  <div className="text-xs font-mono text-slate-600 dark:text-[#94A3B8] mt-1 truncate">
                    {dossier.asset.ip}
                    {dossier.asset.mac && dossier.asset.mac !== "Unknown" && dossier.asset.mac !== "N/A"
                      ? ` · ${dossier.asset.mac}`
                      : ""}
                    {dossier.asset.asset_tag ? ` · ${dossier.asset.asset_tag}` : ""}
                  </div>
                )}
                {dossier && (
                  <div className="text-[11px] text-slate-500 dark:text-[#64748B] mt-0.5 flex items-center gap-2 flex-wrap">
                    <span>Role: {dossier.asset.role}</span>
                    <span>·</span>
                    <span>Last seen {formatLastSeen(dossier.asset.last_seen)}</span>
                    <span>·</span>
                    <span className="font-mono">{dossier.asset.source}</span>
                  </div>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close asset detail drawer"
              title="Close (Esc)"
              className="p-1.5 rounded-lg text-slate-500 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] hover:bg-slate-200/70 dark:hover:bg-white/[0.08] cursor-pointer shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {dossier && (
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                type="button"
                onClick={() => {
                  const query =
                    dossier.asset.mac && dossier.asset.mac !== "Unknown" && dossier.asset.mac !== "N/A"
                      ? dossier.asset.mac
                      : dossier.asset.ip;
                  onClose();
                  onTraceDevice(query);
                }}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Activity className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
                <span>Trace MAC</span>
              </button>

              <button
                type="button"
                disabled={scanning || isViewer}
                onClick={() => void handleScanAgain()}
                title={isViewer ? "Admin role required to launch host scans" : "Run targeted host audit"}
                className="px-2.5 py-1.5 text-[11px] font-semibold rounded-lg bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm hover:opacity-95 disabled:opacity-50 inline-flex items-center gap-1 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
                <span>{scanning ? "Auditing..." : "Scan Again"}</span>
              </button>

              {!isViewer && (
                <button
                  type="button"
                  disabled={togglingTrust}
                  onClick={() => void handleToggleTrusted()}
                  className={`px-2.5 py-1.5 text-[11px] font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0 ${
                    isTrusted
                      ? "border-emerald-500/40 bg-emerald-50 dark:bg-[#34D399]/12 text-emerald-700 dark:text-[#34D399]"
                      : "border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0]"
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>{isTrusted ? "Trusted" : "Mark Trusted"}</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => {
                  if (onOpenEndpointIntel) {
                    onClose();
                    onOpenEndpointIntel();
                  } else {
                    setTab("dependencies");
                  }
                }}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
              >
                <GitCompare className="w-3.5 h-3.5 text-violet-600 dark:text-[#A78BFA]" />
                <span>Baseline &amp; Map</span>
              </button>

              <button
                type="button"
                onClick={handleExportDossier}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Dossier</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  const ip = dossier.asset.ip;
                  onClose();
                  onOpenFullAsset(ip);
                }}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0 ml-auto"
              >
                <span>Full Asset</span>
                <ExternalLink className="w-3 h-3" />
              </button>
            </div>
          )}

          {dossier && credentials.length > 0 && !isViewer && (
            <div className="flex items-center gap-2">
              <label htmlFor="drawer-cred-select" className="text-[11px] text-slate-500 dark:text-[#94A3B8] shrink-0">
                Audit Profile:
              </label>
              <select
                id="drawer-cred-select"
                value={selectedCredId}
                onChange={(e) => setSelectedCredId(e.target.value)}
                className="flex-1 min-w-0 px-2.5 py-1 text-[11px] bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-md text-slate-800 dark:text-[#E2E8F0]"
              >
                <option value="">Auto-match all saved Vault profiles ({credentials.length})</option>
                <option value="__none__">None (Unauthenticated only)</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.kind})
                  </option>
                ))}
              </select>
            </div>
          )}

          {scanStatus && (
            <div
              className={`px-3 py-2 text-xs rounded-lg border ${
                scanTone === "error"
                  ? "bg-rose-50 dark:bg-rose-500/10 border-rose-300 dark:border-rose-500/30 text-rose-700 dark:text-[#FB7185]"
                  : "bg-cyan-50 dark:bg-[#38BDF8]/10 border-cyan-200 dark:border-[#38BDF8]/25 text-cyan-800 dark:text-[#38BDF8]"
              }`}
            >
              {scanStatus}
            </div>
          )}
        </div>

        {dossier && (
          <div className="px-5 py-2 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center gap-1 overflow-x-auto shrink-0 bg-white dark:bg-[#0A1838]">
            {(
              [
                { id: "summary", label: "Summary" },
                { id: "interfaces", label: `Interfaces (${dossier.interfaces.length})` },
                { id: "services", label: `Services (${dossier.asset.open_ports.length})` },
                { id: "changes", label: `Changes (${dossier.changes.length})` },
                {
                  id: "dependencies",
                  label: `Dependencies (${assetDependencies.outbound.length + assetDependencies.inbound.length})`,
                },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                  tab === item.id
                    ? "bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8]"
                    : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] hover:bg-slate-100 dark:hover:bg-white/[0.04]"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        )}

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {loading && (
            <div className="py-12 text-center text-sm text-slate-500 dark:text-[#94A3B8]">
              Loading live SQLite dossier...
            </div>
          )}

          {error && !loading && (
            <div className="p-4 rounded-xl border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 text-xs text-rose-700 dark:text-[#FB7185]">
              {error}
            </div>
          )}

          {!loading && dossier && tab === "summary" && (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-2.5">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Latency</div>
                  <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                    {dossier.asset.latency_ms !== null && dossier.asset.latency_ms !== undefined
                      ? `${dossier.asset.latency_ms} ms`
                      : "N/A"}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Open Ports</div>
                  <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                    {dossier.asset.open_ports.length}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Software Items</div>
                  <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                    {dossier.software.length}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 p-4 space-y-2.5 text-xs">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">Hardware &amp; OS Identity</div>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Operating System</dt>
                    <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {dossier.asset.os_version || dossier.asset.os_family || "N/A"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Kernel / Arch</dt>
                    <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {[dossier.asset.kernel_version, dossier.asset.architecture].filter(Boolean).join(" · ") || "N/A"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Vendor &amp; Model</dt>
                    <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {[
                        dossier.asset.manufacturer ||
                          (dossier.asset.vendor &&
                          dossier.asset.vendor !== "Unknown" &&
                          dossier.asset.vendor !== "Unknown Vendor" &&
                          dossier.asset.vendor !== "N/A"
                            ? dossier.asset.vendor
                            : null),
                        dossier.asset.model,
                      ]
                        .filter(Boolean)
                        .join(" · ") || "N/A"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Serial / Firmware</dt>
                    <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {[dossier.asset.serial_number, dossier.asset.firmware_version].filter(Boolean).join(" · ") || "N/A"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Domain / Workgroup</dt>
                    <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {dossier.asset.domain_workgroup || "N/A"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Uptime</dt>
                    <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
                      {dossier.asset.uptime || dossier.asset.snmp?.sysUpTime || "N/A"}
                    </dd>
                  </div>
                </dl>
              </div>

              {dossier.hardware.length > 0 || (dossier.artifacts && dossier.artifacts.length > 0) ? (
                <div className="space-y-3">
                  <EndpointTelemetrySummary
                    hardware={dossier.hardware}
                    artifacts={dossier.artifacts}
                    compact
                  />
                  {dossier.hardware.length > 0 && (
                    <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 p-4 space-y-2 text-xs">
                      <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        All Hardware Inventory ({dossier.hardware.length})
                      </div>
                      <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                        {dossier.hardware.map((hw) => (
                          <div key={hw.id} className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="font-medium text-slate-800 dark:text-[#E2E8F0] truncate">
                              [{hw.component_type.toUpperCase()}] {hw.name || hw.model}
                            </span>
                            <span className="font-mono text-slate-500 dark:text-[#94A3B8] shrink-0">
                              {hw.capacity_bytes
                                ? `${(hw.capacity_bytes / 1024 ** 3).toFixed(1)} GB`
                                : hw.serial_number || hw.manufacturer || "N/A"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.12] bg-slate-50/50 dark:bg-[#112654]/40 p-3.5 text-xs space-y-1.5">
                  <div className="font-semibold text-slate-800 dark:text-[#F8FAFC]">
                    {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                      ? "Mobile Endpoint Security Boundary"
                      : "Hardware & Software Telemetry Not Yet Collected"}
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-[#94A3B8] leading-relaxed">
                    {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                      ? "iOS, iPadOS, and Android phones block unauthenticated network enumeration (SSH, WinRM, SNMP) by design. NetVOLT passively captures MAC/vendor, randomized Wi-Fi MAC status, mDNS/Bonjour/Cast model hints, and open ports; full installed app & hardware inventory on consumer mobile devices requires MDM enrollment or authorized ADB."
                      : "Passive network discovery identifies IP, MAC/OUI vendor, mDNS/NetBIOS names, and open ports. To collect CPU, RAM, storage, BIOS/serial, and installed software packages, run a Live Audit using a matching SSH, WinRM HTTPS, or SNMP Vault credential profile."}
                  </p>
                  {!isViewer && dossier.asset.role !== "mobile" && !/ios|ipados|android/i.test(dossier.asset.os_family || "") && (
                    <div className="pt-1 flex items-center gap-2 flex-wrap">
                      <button
                        type="button"
                        disabled={scanning}
                        onClick={() => void handleScanAgain()}
                        className="px-2.5 py-1 text-[11px] font-medium rounded-md bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8] hover:bg-cyan-600/20 cursor-pointer disabled:opacity-50"
                      >
                        {scanning ? "Auditing..." : "Run Live Audit Now"}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          const ip = dossier.asset.ip;
                          onClose();
                          onOpenFullAsset(ip);
                        }}
                        className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.18] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 cursor-pointer"
                      >
                        Open Full Asset View
                      </button>
                    </div>
                  )}
                </div>
              )}

              {twinMatch && (
                <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 p-3.5 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                      Golden Twin · {twinMatch.cohortLabel}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-0.5">
                      {twinMatch.status === "golden_reference"
                        ? "Designated cohort baseline reference host"
                        : twinMatch.deltaCount === 0
                        ? "Zero configuration drift from baseline"
                        : `${twinMatch.deltaCount} attribute or package delta(s) detected`}
                    </div>
                  </div>
                  <StatusLabel
                    tone={
                      twinMatch.status === "drifted"
                        ? "warning"
                        : twinMatch.status === "golden_reference"
                        ? "accent"
                        : "nominal"
                    }
                    label={
                      twinMatch.status === "golden_reference"
                        ? "Baseline Ref"
                        : twinMatch.status === "drifted"
                        ? "Drifted"
                        : "Aligned"
                    }
                  />
                </div>
              )}

              <form onSubmit={handleSaveNoteAndTags} className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="drawer-quick-tags" className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Tags &amp; Operator Notes
                  </label>
                  {isViewer && (
                    <span className="text-[11px] text-slate-500 dark:text-[#64748B]">
                      Read-only in viewer mode
                    </span>
                  )}
                </div>
                <input
                  id="drawer-quick-tags"
                  type="text"
                  disabled={isViewer}
                  value={tagsDraft}
                  onChange={(e) => setTagsDraft(e.target.value)}
                  placeholder="trusted, core-switch, rack-a1"
                  className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
                />
                <textarea
                  id="drawer-quick-note"
                  rows={3}
                  disabled={isViewer}
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  placeholder="Document maintenance owner, switch cabinet details, or escalation contacts..."
                  className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
                />
                <div className="flex items-center justify-between gap-3">
                  <span className="text-[11px] text-emerald-600 dark:text-[#34D399] inline-flex items-center gap-1">
                    {noteFeedback && (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>{noteFeedback}</span>
                      </>
                    )}
                  </span>
                  <button
                    type="submit"
                    disabled={savingNote || isViewer}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-[#112654] border border-slate-200 dark:border-white/[0.12] text-white dark:text-[#F8FAFC] hover:opacity-90 disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                  >
                    {savingNote ? "Saving..." : "Save Tags & Note"}
                  </button>
                </div>
              </form>
            </div>
          )}

          {!loading && dossier && tab === "interfaces" && (
            <div className="space-y-3">
              {dossier.stpBridge && (
                <div className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/70 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Spanning Tree Bridge (STP)
                    </span>
                    <StatusLabel
                      tone={dossier.stpBridge.is_root ? "accent" : "nominal"}
                      label={dossier.stpBridge.is_root ? "STP Root Bridge" : `Priority ${dossier.stpBridge.priority ?? "N/A"}`}
                    />
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] tabular-nums">
                    Bridge: {dossier.stpBridge.bridge_id} · Root: {dossier.stpBridge.root_bridge_id} · Cost{" "}
                    {dossier.stpBridge.root_cost}
                  </div>
                </div>
              )}

              {dossier.interfaces.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  No L1/L2/L3 interfaces collected yet. Run an audit with SNMP, SSH, or WinRM enabled.
                </div>
              ) : (
                dossier.interfaces.map((iface) => {
                  const errs = (iface.in_errors || 0) + (iface.out_errors || 0);
                  const drops = (iface.in_discards || 0) + (iface.out_discards || 0);
                  return (
                    <div
                      key={iface.id}
                      className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {iface.name}
                            </span>
                            {iface.is_uplink && <StatusLabel tone="accent" label="Uplink" />}
                            {iface.lag_group && (
                              <span className="text-[11px] font-mono text-cyan-700 dark:text-[#38BDF8]">
                                · LAG {iface.lag_group}
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate mt-0.5 font-mono">
                            {[
                              iface.cidr || iface.ip_address || null,
                              iface.mac || null,
                              iface.vlan_id ? `VLAN ${iface.vlan_id}` : null,
                              iface.tagged_vlans && iface.tagged_vlans.length > 0
                                ? `Tagged [${iface.tagged_vlans.join(",")}]`
                                : null,
                              iface.description || null,
                            ]
                              .filter(Boolean)
                              .join(" · ") || "No L2/L3 description"}
                          </div>
                        </div>
                        <div className="text-right shrink-0 space-y-0.5">
                          <StatusLabel
                            tone={iface.oper_status === "up" ? "nominal" : "critical"}
                            label={iface.oper_status}
                          />
                          <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#64748B]">
                            {iface.speed_mbps ? `${iface.speed_mbps} Mbps` : `ifIndex ${iface.if_index}`}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 flex-wrap text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#94A3B8] pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
                        <span>
                          {[
                            iface.duplex && iface.duplex !== "unknown" ? iface.duplex : null,
                            iface.mtu ? `MTU ${iface.mtu}` : null,
                            iface.media_type || null,
                            iface.stp_state ? `STP:${iface.stp_state}` : null,
                          ]
                            .filter(Boolean)
                            .join(" · ") || "L1/L2 standard"}
                        </span>
                        <span
                          className={
                            errs > 0
                              ? "text-rose-600 dark:text-[#FB7185] font-semibold"
                              : drops > 0
                              ? "text-amber-600 dark:text-[#FBBF24]"
                              : ""
                          }
                        >
                          {[
                            errs > 0 || drops > 0 ? `${errs} err / ${drops} drop` : null,
                            iface.poe_power_mw !== null && iface.poe_power_mw !== undefined
                              ? `PoE ${(iface.poe_power_mw / 1000).toFixed(1)}W`
                              : iface.poe_status || null,
                            iface.optical_rx_dbm !== null && iface.optical_rx_dbm !== undefined
                              ? `Rx ${iface.optical_rx_dbm.toFixed(1)} / Tx ${iface.optical_tx_dbm?.toFixed(1) ?? "N/A"} dBm`
                              : null,
                          ]
                            .filter(Boolean)
                            .join(" · ") || "0 err"}
                        </span>
                      </div>
                    </div>
                  );
                })
              )}

              {(dossier.vlans || []).length > 0 && (
                <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    VLAN Database ({dossier.vlans!.length})
                  </div>
                  {dossier.vlans!.slice(0, 15).map((v) => (
                    <div
                      key={v.vlan_id}
                      className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2"
                    >
                      <span className="text-cyan-700 dark:text-[#38BDF8] font-semibold">
                        VLAN {v.vlan_id} ({v.name || `VLAN${v.vlan_id}`})
                      </span>
                      <span className="text-slate-500 dark:text-[#94A3B8] truncate">
                        {[...v.untagged_ports, ...v.tagged_ports].join(", ") || "no ports"}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {(dossier.routes || []).length > 0 && (
                <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    IP Routing Table ({dossier.routes!.length})
                  </div>
                  {dossier.routes!.slice(0, 18).map((r) => (
                    <div
                      key={r.id}
                      className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2 tabular-nums"
                    >
                      <span className="text-slate-900 dark:text-[#F8FAFC] font-semibold">
                        {r.cidr} → {r.next_hop || "direct"}
                      </span>
                      <span className="text-slate-500 dark:text-[#94A3B8] shrink-0">
                        {r.interface_name || "N/A"} · {r.protocol}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {(dossier.routingPeers || []).length > 0 && (
                <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Dynamic Routing &amp; Redundancy Peers ({dossier.routingPeers!.length})
                  </div>
                  {dossier.routingPeers!.map((p) => (
                    <div
                      key={p.id}
                      className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2"
                    >
                      <span className="text-slate-900 dark:text-[#F8FAFC]">
                        {p.protocol} · {p.neighbor_ip || p.neighbor_id}
                        {p.remote_as ? ` (AS${p.remote_as})` : p.vrid ? ` (VRID ${p.vrid})` : p.area_id ? ` (${p.area_id})` : ""}
                      </span>
                      <span className="text-emerald-600 dark:text-[#34D399]">{p.state}</span>
                    </div>
                  ))}
                </div>
              )}

              {(dossier.arp || []).length > 0 && (
                <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    ARP / Neighbor Cache ({dossier.arp!.length})
                  </div>
                  {dossier.arp!.slice(0, 15).map((entry) => (
                    <div
                      key={`${entry.ip_address}-${entry.mac_address}`}
                      className="px-3 py-1 rounded-lg border border-slate-200 dark:border-white/[0.06] font-mono text-[11px] flex justify-between gap-2"
                    >
                      <span className="text-slate-800 dark:text-[#E2E8F0]">{entry.ip_address}</span>
                      <span className="text-slate-500 dark:text-[#94A3B8]">{entry.mac_address}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {!loading && dossier && tab === "services" && (
            <div className="space-y-4">
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Open Services &amp; TLS Banners ({dossier.asset.open_ports.length})
                </div>
                {dossier.asset.open_ports.length === 0 ? (
                  <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-6 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
                    No open ports detected on last probe.
                  </div>
                ) : (
                  dossier.asset.open_ports.map((p) => (
                    <div
                      key={`${p.protocol}:${p.port}`}
                      className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] tabular-nums">
                          {p.port}/{p.protocol.toUpperCase()} · {p.name}
                        </span>
                        {p.product && (
                          <span className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">{p.product}</span>
                        )}
                      </div>
                      {p.tlsSubject && (
                        <div className="text-[11px] font-mono text-amber-700 dark:text-[#FBBF24] flex items-center gap-1.5 flex-wrap">
                          <Shield className="w-3 h-3 shrink-0" />
                          <span>Unauthenticated TLS Probe · CN={p.tlsSubject}</span>
                          {p.tlsExpiresAt && <span>· Exp {p.tlsExpiresAt}</span>}
                        </div>
                      )}
                      {p.banner && (
                        <div className="text-[11px] font-mono text-slate-500 dark:text-[#64748B] truncate">
                          {p.banner}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>

              {dossier.software.length > 0 ? (
                <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Software, Hotfixes &amp; Services ({filteredDrawerSoftware.length} / {dossier.software.length})
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={swQuery}
                      onChange={(e) => setSwQuery(e.target.value)}
                      placeholder="Filter name, version, publisher..."
                      className="flex-1 min-w-0 px-2.5 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
                    />
                    <select
                      aria-label="Filter drawer software category"
                      value={swKindFilter}
                      onChange={(e) => setSwKindFilter(e.target.value)}
                      className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
                    >
                      <option value="all">All</option>
                      <option value="apps">Apps &amp; Packages</option>
                      <option value="appx">Store / AppX</option>
                      <option value="snap">Snap / Flatpak</option>
                      <option value="service">Services</option>
                      <option value="hotfix">Hotfixes / KBs</option>
                    </select>
                  </div>
                  <div className="space-y-1.5 max-h-80 overflow-y-auto pr-1">
                    {filteredDrawerSoftware.slice(0, 150).map((sw) => {
                      const isSvc = sw.source_type === "service";
                      const isRunning = isSvc && /running/i.test(sw.version);
                      return (
                        <div
                          key={sw.id}
                          className="px-3 py-2 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 flex items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-medium text-slate-800 dark:text-[#E2E8F0] truncate">
                              {sw.name}
                            </div>
                            {(sw.publisher || sw.install_date) && (
                              <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
                                {[sw.publisher, sw.install_date].filter(Boolean).join(" · ")}
                              </div>
                            )}
                          </div>
                          <span
                            className={`font-mono text-[11px] shrink-0 ${
                              isSvc
                                ? isRunning
                                  ? "text-emerald-600 dark:text-[#34D399]"
                                  : "text-amber-600 dark:text-[#FBBF24]"
                                : "text-slate-500 dark:text-[#94A3B8]"
                            }`}
                          >
                            {sw.version || sw.source_type}
                          </span>
                        </div>
                      );
                    })}
                    {filteredDrawerSoftware.length > 150 && (
                      <div className="text-[11px] text-center text-slate-500 dark:text-[#64748B] pt-1">
                        Showing first 150 matches. Refine filter or open Full Asset view to inspect all {filteredDrawerSoftware.length}.
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="p-3 rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.18] text-[11px] text-slate-500 dark:text-[#94A3B8]">
                    {dossier.asset.role === "mobile" || /ios|ipados|android/i.test(dossier.asset.os_family || "")
                      ? "Installed apps are not exposed by mobile OSes over Wi-Fi without MDM or authorized ADB."
                      : "No installed software audited yet. Run a Live Audit with an SSH, WinRM HTTPS, or SNMP hrSWInstalled Vault profile."}
                  </div>
                </div>
              )}

              {(dossier.asset.industrial_info || []).length > 0 && (
                <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    OT / Industrial &amp; BMC Protocols ({dossier.asset.industrial_info.length})
                  </div>
                  {dossier.asset.industrial_info.map((ind, idx) => (
                    <div
                      key={`${ind.protocol}-${ind.port}-${idx}`}
                      className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs space-y-1"
                    >
                      <div className="font-mono font-semibold text-violet-700 dark:text-[#A78BFA]">
                        {ind.protocol.toUpperCase()} · {ind.transport.toUpperCase()}/{ind.port}
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-[#94A3B8]">
                        {[ind.vendor, ind.productName, ind.deviceType, ind.firmwareVersion]
                          .filter(Boolean)
                          .join(" · ") || "Protocol response captured"}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {!loading && dossier && tab === "changes" && (
            <div className="space-y-2.5">
              {dossier.changes.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  No configuration, port, or software drift recorded across snapshots yet.
                </div>
              ) : (
                dossier.changes.map((c) => (
                  <div
                    key={c.id}
                    className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StatusLabel
                        tone={
                          c.severity === "critical"
                            ? "critical"
                            : c.severity === "warning"
                            ? "warning"
                            : "info"
                        }
                        label={c.severity}
                      />
                      <span className="text-[11px] font-mono text-slate-500 dark:text-[#64748B]">
                        {new Date(c.created_at).toLocaleString()}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC]">{c.summary}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">{c.event_type}</div>
                  </div>
                ))
              )}
            </div>
          )}

          {!loading && dossier && tab === "dependencies" && (
            <div className="space-y-4">
              {assetDependencies.outbound.length === 0 &&
              assetDependencies.inbound.length === 0 &&
              (dossier.artifacts || []).length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
                  No live socket dependencies or endpoint artifacts captured for this host yet. Audit endpoints with SSH or WinRM enabled.
                </div>
              ) : (
                <>
                  {assetDependencies.outbound.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Outbound Connections ({assetDependencies.outbound.length})
                      </div>
                      {assetDependencies.outbound.slice(0, 25).map((edge) => (
                        <div
                          key={edge.id}
                          className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {edge.process_name || "process"}{" "}
                              <ArrowRight className="w-3 h-3 inline mx-1 text-cyan-500 dark:text-[#38BDF8]" />{" "}
                              {edge.target_hostname || edge.remote_ip}:{edge.remote_port ?? "*"}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                              {edge.service_label} · {edge.protocol.toUpperCase()}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {assetDependencies.inbound.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Inbound Dependents ({assetDependencies.inbound.length})
                      </div>
                      {assetDependencies.inbound.slice(0, 25).map((edge) => (
                        <div
                          key={edge.id}
                          className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs"
                        >
                          <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC]">
                            {edge.source_hostname || edge.source_ip} ({edge.process_name})
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                            Connects to :{edge.remote_port ?? edge.local_port} · {edge.service_label}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {(dossier.artifacts || []).length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        Endpoint Runtimes &amp; Artifacts ({(dossier.artifacts || []).length})
                      </div>
                      {(dossier.artifacts || []).slice(0, 20).map((art) => (
                        <div
                          key={art.id}
                          className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                              {art.name} {art.version}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                              {art.artifact_kind} · {art.path || art.trigger_schedule}
                            </div>
                          </div>
                          {art.is_unmanaged && <StatusLabel tone="warning" label="Unmanaged" />}
                        </div>
                      ))}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      </aside>
    </div>
  );
};
