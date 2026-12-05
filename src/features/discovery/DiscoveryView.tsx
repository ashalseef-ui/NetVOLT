import React, { useEffect, useMemo, useState } from "react";
import { CalendarClock, CheckCircle2, ChevronLeft, ChevronRight, Radar, Waypoints } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { ToastMessage } from "../../shared/components/ToastContainer";
import {
  CredentialSummary,
  LocalInterfaceInfo,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  Subnet,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { formatHumanError } from "../../shared/utils/cockpit";
import { LocalAgentCard } from "./LocalAgentCard";
import { SavedSubnetsPanel } from "./SavedSubnetsPanel";
import { ScanSchedulesPanel } from "./ScanSchedulesPanel";
import {
  CredentialsStep,
  DEPTH_PRESETS,
  DepthPreset,
  DepthStep,
  DiscoveryDepthId,
  LiveScanStep,
  ReviewStep,
  ScopeModeId,
  ScopeStep,
  estimateTargetHostCount,
} from "./DiscoveryWizardSteps";

interface DiscoveryViewProps {
  subnets: Subnet[];
  scans: ScanTask[];
  capabilities: ScannerCapability[];
  credentials: CredentialSummary[];
  schedules: ScanSchedule[];
  interfaces: LocalInterfaceInfo[];
  suggestedTargets: string[];
  isCloudContainer: boolean;
  initialTarget?: string;
  userRole?: "admin" | "viewer" | null;
  vaultStatus?: { protection_mode?: string; master_unlocked?: boolean };
  onNavigate?: (tab: WorkspaceTab) => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefreshAll: () => Promise<void>;
}

const WIZARD_STEPS = [
  { id: 1, label: "Scope" },
  { id: 2, label: "Depth" },
  { id: 3, label: "Credentials" },
  { id: 4, label: "Review" },
  { id: 5, label: "Live Scan" },
] as const;

export const DiscoveryView: React.FC<DiscoveryViewProps> = ({
  subnets,
  scans,
  capabilities,
  credentials,
  schedules,
  interfaces,
  suggestedTargets,
  isCloudContainer,
  initialTarget,
  userRole = "admin",
  vaultStatus,
  onNavigate,
  onNotify,
  onRefreshAll,
}) => {
  const localLanInterfaces = interfaces.filter(
    (i) => !i.internal && i.address && !i.address.startsWith("169.254.") && i.cidr
  );

  const computePreferredTarget = (
    autoCidrs: string[],
    ifaces: LocalInterfaceInfo[],
    saved: Subnet[]
  ): string => {
    if (autoCidrs.length > 0) return autoCidrs.join(", ");
    const firstLan = ifaces.find(
      (i) => !i.internal && i.address && !i.address.startsWith("169.254.") && i.cidr
    );
    if (firstLan?.cidr) return firstLan.cidr;
    if (saved[0]?.cidr) return saved[0].cidr;
    return "";
  };

  const activeScan = scans.find((s) => s.status === "running" || s.status === "paused") || scans[0] || null;

  const [discoveryMode, setDiscoveryMode] = useState<"wizard" | "manage">("wizard");
  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(() => {
    if (initialTarget) return 2;
    if (scans.some((s) => s.status === "running" || s.status === "paused")) return 5;
    return 1;
  });
  const [scopeMode, setScopeMode] = useState<ScopeModeId>(() =>
    initialTarget
      ? initialTarget.includes("/")
        ? "cidr"
        : initialTarget.includes("-")
        ? "ip_range"
        : "single_device"
      : "local_net"
  );
  const [selectedDepth, setSelectedDepth] = useState<DiscoveryDepthId>("standard_inventory");
  const [targetInput, setTargetInput] = useState(
    () => initialTarget || computePreferredTarget(suggestedTargets, interfaces, subnets)
  );
  const [userEditedTarget, setUserEditedTarget] = useState(Boolean(initialTarget));
  const [detectingNics, setDetectingNics] = useState(false);
  const [portsInput, setPortsInput] = useState("22,80,443,161,445,3389,5985,8080");
  const [snmpCommunity, setSnmpCommunity] = useState("public");
  const [selectedCredId, setSelectedCredId] = useState<string>("");
  const [selectedMethods, setSelectedMethods] = useState<ScanMethod[]>([
    "icmp",
    "ports",
    "arp",
    "udp_discovery",
    "snmp",
  ]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [largeScanCount, setLargeScanCount] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isViewer = userRole === "viewer";

  useEffect(() => {
    if (initialTarget) {
      setDiscoveryMode("wizard");
      setTargetInput(initialTarget);
      setUserEditedTarget(true);
      setScopeMode(
        initialTarget.includes("/")
          ? "cidr"
          : initialTarget.includes("-")
          ? "ip_range"
          : "single_device"
      );
      setStep(2);
    }
  }, [initialTarget]);

  useEffect(() => {
    if (userEditedTarget) return;
    const preferred = computePreferredTarget(suggestedTargets, interfaces, subnets);
    if (preferred && !targetInput.trim()) {
      setTargetInput(preferred);
    }
  }, [suggestedTargets, interfaces, subnets, userEditedTarget, targetInput]);

  const estimatedHosts = useMemo(() => estimateTargetHostCount(targetInput), [targetInput]);
  const activeDepthPreset = useMemo(
    () => DEPTH_PRESETS.find((p) => p.id === selectedDepth) || DEPTH_PRESETS[1],
    [selectedDepth]
  );

  const handleSelectDepth = (preset: DepthPreset) => {
    setSelectedDepth(preset.id);
    setSelectedMethods(preset.methods);
    setPortsInput(preset.ports);
  };

  const handleAutoDetectNics = async () => {
    setDetectingNics(true);
    setScanError(null);
    try {
      const ctx = await apiFetch("/api/network-context");
      const freshTargets: string[] = ctx.suggestedTargets || [];
      const freshIfaces: LocalInterfaceInfo[] = ctx.interfaces || [];
      setTargetInput(computePreferredTarget(freshTargets, freshIfaces, subnets));
      setUserEditedTarget(false);
      setScopeMode("local_net");
      await onRefreshAll();
    } catch (err: unknown) {
      setScanError(formatHumanError(err, "Failed to detect host NICs"));
    } finally {
      setDetectingNics(false);
    }
  };

  const toggleMethod = (m: ScanMethod) => {
    setSelectedMethods((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const handleLaunchScan = async (confirmLarge = false) => {
    if (isViewer) return;
    setScanError(null);
    setLargeScanCount(null);
    setSubmitting(true);
    try {
      const targets = targetInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await apiFetch("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          targets,
          methods: selectedMethods,
          ports: portsInput,
          snmp_community: snmpCommunity,
          credential_profile_id: selectedCredId || null,
          confirm_large_scan: confirmLarge,
        }),
      });
      await onRefreshAll();
      setStep(5);
      onNotify?.({
        tone: "info",
        title: "Discovery scan launched",
        detail: `${targets.join(", ")} (${estimatedHosts} host address${estimatedHosts === 1 ? "" : "es"})`,
      });
    } catch (err: any) {
      if (err?.status === 409 && err?.payload?.requires_confirmation) {
        setLargeScanCount(err.payload.host_count);
      } else {
        const msg = formatHumanError(err, "Failed to start scan");
        setScanError(msg);
        onNotify?.({ tone: "error", title: "Scan dispatch blocked", detail: msg });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveScheduleFromWizard = async (name: string, intervalMinutes: number) => {
    if (isViewer) return;
    const targets = targetInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!name.trim() || targets.length === 0) return;
    await apiFetch("/api/schedules", {
      method: "POST",
      body: JSON.stringify({
        name: name.trim(),
        targets,
        methods: selectedMethods,
        ports: portsInput,
        credential_profile_id: selectedCredId || null,
        interval_minutes: Math.max(5, Number(intervalMinutes) || 60),
        enabled: true,
      }),
    });
    await onRefreshAll();
    onNotify?.({
      tone: "success",
      title: "Recurring schedule saved",
      detail: `${name.trim()} every ${intervalMinutes} min`,
    });
  };

  const handlePauseScan = async (id: string) => {
    if (isViewer) return;
    setScanError(null);
    try {
      await apiFetch(`/api/scan/${encodeURIComponent(id)}/pause`, { method: "POST" });
      await onRefreshAll();
      onNotify?.({ tone: "info", title: "Scan paused", detail: `Paused sweep ${id}` });
    } catch (err: unknown) {
      setScanError(formatHumanError(err, "Failed to pause scan"));
    }
  };

  const handleResumeScan = async (id: string) => {
    if (isViewer) return;
    setScanError(null);
    try {
      await apiFetch(`/api/scan/${encodeURIComponent(id)}/resume`, { method: "POST" });
      await onRefreshAll();
      onNotify?.({ tone: "info", title: "Scan resumed", detail: `Resumed sweep ${id}` });
    } catch (err: unknown) {
      setScanError(formatHumanError(err, "Failed to resume scan"));
    }
  };

  const handleCancelScan = async (id: string) => {
    if (isViewer) return;
    setScanError(null);
    try {
      await apiFetch(`/api/scan/${encodeURIComponent(id)}/cancel`, { method: "POST" });
      await onRefreshAll();
      onNotify?.({ tone: "warning", title: "Scan cancelled", detail: `Stopped sweep ${id}` });
    } catch (err: unknown) {
      setScanError(formatHumanError(err, "Failed to cancel running scan"));
    }
  };

  const selectedCredential = credentials.find((c) => c.id === selectedCredId);

  return (
    <div className="max-w-4xl mx-auto space-y-5 pb-12">
      {/* Focused Header + Mode Switcher (keeps wizard clutter-free above the fold) */}
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Guided Network Discovery
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Select your target scope, discovery depth, and credentials in one focused flow.
          </p>
        </div>

        <div className="inline-flex p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] shrink-0">
          <button
            type="button"
            onClick={() => setDiscoveryMode("wizard")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors ${
              discoveryMode === "wizard"
                ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] text-white shadow-sm"
                : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
            }`}
          >
            <Radar className="w-3.5 h-3.5" />
            <span>Scan Wizard</span>
          </button>
          <button
            type="button"
            onClick={() => setDiscoveryMode("manage")}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors ${
              discoveryMode === "manage"
                ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] text-white shadow-sm"
                : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
            }`}
          >
            <CalendarClock className="w-3.5 h-3.5" />
            <span>Subnets &amp; Schedules ({subnets.length + schedules.length})</span>
          </button>
        </div>
      </div>

      {discoveryMode === "manage" ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-start">
          <SavedSubnetsPanel
            subnets={subnets}
            onSelectCidr={(cidr) => {
              setTargetInput(cidr);
              setUserEditedTarget(true);
              setScopeMode("saved_subnet");
              setDiscoveryMode("wizard");
              setStep(2);
            }}
            onRefreshAll={onRefreshAll}
          />
          <ScanSchedulesPanel
            schedules={schedules}
            selectedMethods={selectedMethods}
            portsInput={portsInput}
            selectedCredId={selectedCredId}
            onRefreshAll={onRefreshAll}
          />
        </div>
      ) : (
        <>
          {isCloudContainer && (
            <LocalAgentCard
              targetInput={targetInput}
              portsInput={portsInput}
              snmpCommunity={snmpCommunity}
              onSuggestedTarget={(cidr) => {
                setTargetInput(cidr);
                setUserEditedTarget(true);
              }}
              onError={setScanError}
              onRefreshAll={onRefreshAll}
            />
          )}

          {/* Main Wizard Card */}
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 md:p-6 space-y-5 shadow-xl">
            {/* Step Progress Rail (scrollable row on narrow mobile, 5-col grid on sm+) */}
            <nav
              aria-label="Discovery wizard steps"
              className="flex overflow-x-auto sm:grid sm:grid-cols-5 gap-2 pb-1 sm:pb-0"
            >
              {WIZARD_STEPS.map((s) => {
                const isCurrent = step === s.id;
                const isPast = step > s.id;
                const isLiveRunning =
                  s.id === 5 && (activeScan?.status === "running" || activeScan?.status === "paused");
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setStep(s.id)}
                    className={`min-w-[116px] sm:min-w-0 shrink-0 px-3 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                      isCurrent
                        ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/80 dark:bg-[#38BDF8]/15 shadow-sm"
                        : isPast
                        ? "border-emerald-500/40 dark:border-[#34D399]/40 bg-emerald-50/50 dark:bg-[#34D399]/10"
                        : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/55 hover:border-cyan-500/40"
                    }`}
                  >
                    <div className="text-[10px] font-mono text-slate-600 dark:text-[#CBD5E1] flex items-center justify-between gap-1">
                      <span className="inline-flex items-center gap-1 whitespace-nowrap">
                        {isPast ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-[#34D399] shrink-0" />
                        ) : null}
                        <span>STEP {s.id}</span>
                      </span>
                      {isLiveRunning && (
                        <span className="text-cyan-600 dark:text-[#38BDF8] font-semibold tabular-nums">
                          {activeScan.progress}%
                        </span>
                      )}
                    </div>
                    <div
                      className={`text-xs font-semibold mt-0.5 truncate ${
                        isCurrent
                          ? "text-cyan-800 dark:text-[#38BDF8]"
                          : isPast
                          ? "text-slate-900 dark:text-[#F8FAFC]"
                          : "text-slate-700 dark:text-[#E2E8F0]"
                      }`}
                    >
                      {s.label}
                    </div>
                  </button>
                );
              })}
            </nav>

            {scanError && (
              <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/15 rounded-xl">
                {scanError}
              </div>
            )}

            <div className="min-h-[290px]">
              {step === 1 && (
                <ScopeStep
                  scopeMode={scopeMode}
                  onScopeModeChange={setScopeMode}
                  targetInput={targetInput}
                  onTargetChange={(val) => {
                    setTargetInput(val);
                    setUserEditedTarget(true);
                  }}
                  detectingNics={detectingNics}
                  onAutoDetectNics={() => void handleAutoDetectNics()}
                  localLanInterfaces={localLanInterfaces}
                  subnets={subnets}
                  estimatedHosts={estimatedHosts}
                  onManageSubnets={() => setDiscoveryMode("manage")}
                />
              )}

              {step === 2 && (
                <DepthStep
                  selectedDepth={selectedDepth}
                  onSelectDepth={handleSelectDepth}
                  capabilities={capabilities}
                  selectedMethods={selectedMethods}
                  onToggleMethod={toggleMethod}
                  showAdvanced={showAdvanced}
                  onToggleAdvanced={() => setShowAdvanced((v) => !v)}
                  portsInput={portsInput}
                  onPortsChange={setPortsInput}
                />
              )}

              {step === 3 && (
                <CredentialsStep
                  credentials={credentials}
                  selectedCredId={selectedCredId}
                  onCredChange={setSelectedCredId}
                  snmpCommunity={snmpCommunity}
                  onSnmpCommunityChange={setSnmpCommunity}
                  vaultStatus={vaultStatus}
                  onOpenVault={onNavigate ? () => onNavigate("settings") : undefined}
                />
              )}

              {step === 4 && (
                <ReviewStep
                  depth={activeDepthPreset}
                  targetInput={targetInput}
                  estimatedHosts={estimatedHosts}
                  selectedMethods={selectedMethods}
                  portsInput={portsInput}
                  selectedCredential={selectedCredential}
                  isViewer={isViewer}
                  submitting={submitting}
                  largeScanCount={largeScanCount}
                  onLaunch={(confirmLarge) => void handleLaunchScan(confirmLarge)}
                  onSaveSchedule={handleSaveScheduleFromWizard}
                />
              )}

              {step === 5 && (
                <LiveScanStep
                  activeScan={activeScan}
                  isViewer={isViewer}
                  onPauseScan={(id) => void handlePauseScan(id)}
                  onResumeScan={(id) => void handleResumeScan(id)}
                  onCancelScan={(id) => void handleCancelScan(id)}
                  onNavigate={onNavigate}
                />
              )}
            </div>

            {/* Sticky Wizard Action Bar */}
            <div className="sticky bottom-2 sm:static pt-4 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white/95 dark:bg-[#0A1838]/95 backdrop-blur-sm flex items-center justify-between gap-3">
              <button
                type="button"
                disabled={step === 1}
                onClick={() => setStep((s) => (s > 1 ? ((s - 1) as 1 | 2 | 3 | 4 | 5) : s))}
                className="px-4 py-2 text-xs font-medium rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] text-slate-700 dark:text-[#E2E8F0] disabled:opacity-40 inline-flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap"
              >
                <ChevronLeft className="w-4 h-4" />
                <span>Previous</span>
              </button>

              <div className="flex items-center gap-2">
                {step < 4 ? (
                  <button
                    type="button"
                    onClick={() => setStep((s) => (s < 5 ? ((s + 1) as 1 | 2 | 3 | 4 | 5) : s))}
                    className="px-5 py-2 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Continue to Step {step + 1}</span>
                    <ChevronRight className="w-4 h-4 text-white" />
                  </button>
                ) : step === 4 && activeScan ? (
                  <button
                    type="button"
                    onClick={() => setStep(5)}
                    className="px-4 py-2 text-xs font-semibold rounded-xl bg-cyan-500/20 dark:bg-[#38BDF8]/20 border border-cyan-500/40 dark:border-[#38BDF8]/40 text-cyan-700 dark:text-[#38BDF8] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>View Live Scan ({activeScan.progress}%)</span>
                    <ChevronRight className="w-4 h-4" />
                  </button>
                ) : step === 5 ? (
                  <button
                    type="button"
                    onClick={() => setDiscoveryMode("manage")}
                    className="px-3.5 py-2 text-xs font-medium rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] text-slate-700 dark:text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <Waypoints className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
                    <span>Subnets &amp; Schedules</span>
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
