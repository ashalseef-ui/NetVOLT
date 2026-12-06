import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch, downloadTextFile } from "../../shared/api/client";
import { ToastMessage } from "../../shared/components/ToastContainer";
import {
  AppDependencyEdge,
  AppDependencyMapResponse,
  ArpEntry,
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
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
import { AssetDrawerHeader } from "./AssetDrawerHeader";
import { AssetDrawerSummaryTab } from "./AssetDrawerSummaryTab";
import {
  AssetDrawerChangesTab,
  AssetDrawerDependenciesTab,
  AssetDrawerInterfacesTab,
  AssetDrawerServicesTab,
} from "./AssetDrawerTabs";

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

export type DrawerTab = "summary" | "interfaces" | "services" | "changes" | "dependencies";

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
          if ((latest.status === "running" || latest.status === "queued") && Date.now() - startedAt < 120_000) {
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
        <AssetDrawerHeader
          asset={dossier?.asset || null}
          displayName={displayName}
          isViewer={isViewer}
          isTrusted={isTrusted}
          scanning={scanning}
          togglingTrust={togglingTrust}
          scanStatus={scanStatus}
          scanTone={scanTone}
          credentials={credentials}
          selectedCredId={selectedCredId}
          onSelectCredId={setSelectedCredId}
          onClose={onClose}
          onTrace={onTraceDevice}
          onScanAgain={() => void handleScanAgain()}
          onToggleTrusted={() => void handleToggleTrusted()}
          onOpenBaselineMap={() => {
            if (onOpenEndpointIntel) {
              onClose();
              onOpenEndpointIntel();
            } else {
              setTab("dependencies");
            }
          }}
          onExportDossier={handleExportDossier}
          onOpenFullAsset={onOpenFullAsset}
        />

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
            <AssetDrawerSummaryTab
              asset={dossier.asset}
              hardware={dossier.hardware}
              software={dossier.software}
              artifacts={dossier.artifacts}
              twinMatch={twinMatch}
              isViewer={isViewer}
              scanning={scanning}
              tagsDraft={tagsDraft}
              noteDraft={noteDraft}
              savingNote={savingNote}
              noteFeedback={noteFeedback}
              onTagsChange={setTagsDraft}
              onNoteChange={setNoteDraft}
              onSaveNoteAndTags={handleSaveNoteAndTags}
              onScanAgain={() => void handleScanAgain()}
              onOpenFullAsset={() => {
                const ip = dossier.asset.ip;
                onClose();
                onOpenFullAsset(ip);
              }}
            />
          )}

          {!loading && dossier && tab === "interfaces" && (
            <AssetDrawerInterfacesTab
              interfaces={dossier.interfaces}
              stpBridge={dossier.stpBridge}
              vlans={dossier.vlans}
              routes={dossier.routes}
              routingPeers={dossier.routingPeers}
              arp={dossier.arp}
            />
          )}

          {!loading && dossier && tab === "services" && (
            <AssetDrawerServicesTab
              asset={dossier.asset}
              totalSoftwareCount={dossier.software.length}
              filteredSoftware={filteredDrawerSoftware}
              swQuery={swQuery}
              swKindFilter={swKindFilter}
              onSwQueryChange={setSwQuery}
              onSwKindFilterChange={setSwKindFilter}
            />
          )}

          {!loading && dossier && tab === "changes" && <AssetDrawerChangesTab changes={dossier.changes} />}

          {!loading && dossier && tab === "dependencies" && (
            <AssetDrawerDependenciesTab
              outbound={assetDependencies.outbound}
              inbound={assetDependencies.inbound}
              artifacts={dossier.artifacts || []}
            />
          )}
        </div>
      </aside>
    </div>
  );
};
