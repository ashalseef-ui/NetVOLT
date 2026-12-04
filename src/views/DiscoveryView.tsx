import React, { useEffect, useMemo, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { apiFetch } from "../api/client";
import { ToastMessage } from "../components/common/ToastContainer";
import {
  CredentialSummary,
  LocalInterfaceInfo,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  Subnet,
  WorkspaceTab,
} from "../types/netvolt";
import { formatHumanError } from "../utils/cockpit";
import { LocalAgentCard } from "./discovery/LocalAgentCard";
import { SavedSubnetsPanel } from "./discovery/SavedSubnetsPanel";
import { ScanSchedulesPanel } from "./discovery/ScanSchedulesPanel";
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
} from "./discovery/DiscoveryWizardSteps";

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
    return "127.0.0.1";
  };

  const activeScan = scans.find((s) => s.status === "running" || s.status === "paused") || scans[0] || null;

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
    "snmp",
  ]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [largeScanCount, setLargeScanCount] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isViewer = userRole === "viewer";

  useEffect(() => {
    if (initialTarget) {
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
    if (preferred && (targetInput === "127.0.0.1" || !targetInput.trim() || preferred !== "127.0.0.1")) {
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
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
          Guided Network Discovery
        </h1>
        <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
          5-step discovery workflow from scope selection and depth tuning to encrypted vault binding and live scan cockpit.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* 5-Step Wizard Panel */}
        <div className="xl:col-span-2 space-y-5">
          <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-5">
            {/* Step Progress Rail */}
            <nav aria-label="Discovery wizard steps" className="grid grid-cols-2 sm:grid-cols-5 gap-2">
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
                    className={`px-3 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                      isCurrent
                        ? "border-cyan-500 dark:border-[#22D3EE] bg-cyan-50/70 dark:bg-[#22D3EE]/12"
                        : isPast
                        ? "border-emerald-400/40 dark:border-[#34D399]/35 bg-emerald-50/40 dark:bg-[#34D399]/8"
                        : "border-slate-200 dark:border-white/[0.08] bg-slate-50/50 dark:bg-[#12263A]/40"
                    }`}
                  >
                    <div className="text-[10px] font-mono text-slate-500 dark:text-[#64748B] flex items-center justify-between gap-1">
                      <span>STEP {s.id}</span>
                      {isLiveRunning && (
                        <span className="text-cyan-600 dark:text-[#22D3EE] font-semibold">
                          {activeScan.progress}%
                        </span>
                      )}
                    </div>
                    <div
                      className={`text-xs font-semibold mt-0.5 truncate ${
                        isCurrent
                          ? "text-cyan-700 dark:text-[#22D3EE]"
                          : "text-slate-800 dark:text-[#E2E8F0]"
                      }`}
                    >
                      {s.label}
                    </div>
                  </button>
                );
              })}
            </nav>

            {scanError && (
              <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
                {scanError}
              </div>
            )}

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

            {/* Wizard Navigation Footer */}
            <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] flex items-center justify-between gap-3">
              <button
                type="button"
                disabled={step === 1}
                onClick={() => setStep((s) => (s > 1 ? ((s - 1) as 1 | 2 | 3 | 4 | 5) : s))}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-white/[0.1] text-slate-700 dark:text-[#E2E8F0] disabled:opacity-40 inline-flex items-center gap-1 cursor-pointer disabled:cursor-not-allowed"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Previous</span>
              </button>
              {step < 4 ? (
                <button
                  type="button"
                  onClick={() => setStep((s) => (s < 5 ? ((s + 1) as 1 | 2 | 3 | 4 | 5) : s))}
                  className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-[#12263A] border border-slate-200 dark:border-white/[0.12] text-white dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 inline-flex items-center gap-1 cursor-pointer"
                >
                  <span>Continue</span>
                  <ChevronRight className="w-3.5 h-3.5 text-[#22D3EE]" />
                </button>
              ) : step === 4 && activeScan ? (
                <button
                  type="button"
                  onClick={() => setStep(5)}
                  className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-white/[0.1] text-cyan-700 dark:text-[#22D3EE] inline-flex items-center gap-1 cursor-pointer"
                >
                  <span>View Live Scan ({activeScan.progress}%)</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              ) : null}
            </div>
          </div>
        </div>

        {/* Right Column: Local Agent Bridge & Saved Subnets */}
        <div className="space-y-5">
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

          <SavedSubnetsPanel
            subnets={subnets}
            onSelectCidr={(cidr) => {
              setTargetInput(cidr);
              setUserEditedTarget(true);
              setScopeMode("saved_subnet");
              setStep(2);
            }}
            onRefreshAll={onRefreshAll}
          />
        </div>
      </div>

      <ScanSchedulesPanel
        schedules={schedules}
        selectedMethods={selectedMethods}
        portsInput={portsInput}
        selectedCredId={selectedCredId}
        onRefreshAll={onRefreshAll}
      />
    </div>
  );
};
