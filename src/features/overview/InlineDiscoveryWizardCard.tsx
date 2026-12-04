import React, { useEffect, useMemo, useState } from "react";
import { Check, ChevronRight, Lock, Play, Radar, Wand2 } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import {
  CredentialSummary,
  LocalInterfaceInfo,
  ScanMethod,
  ScanTask,
  Subnet,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { formatHumanError } from "../../shared/utils/cockpit";
import { estimateTargetHostCount } from "../discovery/DiscoveryWizardSteps";

interface InlineDiscoveryWizardCardProps {
  localInterfaces: LocalInterfaceInfo[];
  subnets: Subnet[];
  scans: ScanTask[];
  credentials?: CredentialSummary[];
  userRole?: "admin" | "viewer" | null;
  onRefreshAll?: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

type ProfileId = "quick" | "balanced" | "deep";

const PROFILE_PRESETS: Record<
  ProfileId,
  { label: string; desc: string; methods: ScanMethod[]; ports: string }
> = {
  quick: {
    label: "Quick Reachability",
    desc: "ICMP + ARP + core ports",
    methods: ["icmp", "arp", "ports"],
    ports: "22,80,443,445,3389",
  },
  balanced: {
    label: "Balanced L2/L3",
    desc: "ICMP, ARP, Ports + SNMP L2/L3",
    methods: ["icmp", "arp", "ports", "snmp"],
    ports: "22,80,443,161,445,3389,5985,8080",
  },
  deep: {
    label: "Deep Audit (SSH/WinRM)",
    desc: "All L1–L3 collectors + endpoint intel",
    methods: ["icmp", "arp", "ports", "snmp", "ssh", "winrm"],
    ports: "21,22,23,80,161,443,445,502,3389,5900,5985,5986,8080,8443",
  },
};

export const InlineDiscoveryWizardCard: React.FC<InlineDiscoveryWizardCardProps> = ({
  localInterfaces,
  subnets,
  scans,
  credentials = [],
  userRole = "admin",
  onRefreshAll,
  onNavigate,
  onNotify,
}) => {
  const isViewer = userRole === "viewer";
  const externalNics = useMemo(
    () =>
      localInterfaces.filter(
        (i) => !i.internal && i.address && !i.address.startsWith("169.254.") && i.cidr
      ),
    [localInterfaces]
  );

  const defaultTarget = useMemo(() => {
    if (externalNics[0]?.cidr) return externalNics[0].cidr;
    if (subnets[0]?.cidr) return subnets[0].cidr;
    return "";
  }, [externalNics, subnets]);

  const [activeStep, setActiveStep] = useState<1 | 2 | 3 | 4>(2);
  const [targetInput, setTargetInput] = useState<string>(defaultTarget);
  const [targetDirty, setTargetDirty] = useState(false);
  const [profile, setProfile] = useState<ProfileId>("balanced");
  const [ports, setPorts] = useState<string>(PROFILE_PRESETS.balanced.ports);
  const [snmpCommunity, setSnmpCommunity] = useState<string>("public");
  const [selectedCredId, setSelectedCredId] = useState<string>("");
  const [submitting, setSubmitting] = useState(false);
  const [confirmLargeCount, setConfirmLargeCount] = useState<number | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!targetDirty && defaultTarget) {
      setTargetInput(defaultTarget);
    }
  }, [defaultTarget, targetDirty]);

  const activeScan = scans.find((s) => s.status === "running" || s.status === "paused") || null;
  const hostEstimate = useMemo(() => estimateTargetHostCount(targetInput), [targetInput]);

  const handleChooseProfile = (id: ProfileId) => {
    setProfile(id);
    setPorts(PROFILE_PRESETS[id].ports);
  };

  const launchScan = async (confirmLarge = false) => {
    if (isViewer || submitting) return;
    const targets = targetInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (targets.length === 0) {
      setErrorMsg("Enter at least one CIDR, IP, or range.");
      setActiveStep(1);
      return;
    }

    setErrorMsg(null);
    setConfirmLargeCount(null);
    setSubmitting(true);
    try {
      await apiFetch("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          targets,
          methods: PROFILE_PRESETS[profile].methods,
          ports,
          snmp_community: snmpCommunity,
          credential_profile_id: selectedCredId || null,
          confirm_large_scan: confirmLarge,
        }),
      });
      if (onRefreshAll) await onRefreshAll();
      setActiveStep(4);
      onNotify?.("info", "Discovery scan started", `${targets.join(", ")} (${hostEstimate} hosts)`);
    } catch (err: any) {
      if (err?.status === 409 && err?.payload?.requires_confirmation) {
        setConfirmLargeCount(err.payload.host_count);
      } else {
        const msg = formatHumanError(err, "Failed to start discovery");
        setErrorMsg(msg);
        onNotify?.("error", "Scan failed", msg);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const steps: Array<{ id: 1 | 2 | 3 | 4; label: string }> = [
    { id: 1, label: "Select Network Range" },
    { id: 2, label: "Choose Profile" },
    { id: 3, label: "Configure Options" },
    { id: 4, label: "Start Discovery" },
  ];

  return (
    <section className="rounded-2xl nv-noc-card p-4 flex flex-col justify-between space-y-3 h-full">
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Wand2 className="w-4 h-4 text-blue-600 dark:text-[#38BDF8]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Discovery Wizard
            </h2>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("discovery")}
            className="text-[11px] font-medium text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
          >
            Full Console
          </button>
        </div>

        {/* 4-Step Interactive Track */}
        <div className="space-y-1">
          {steps.map((st) => {
            const isActive = activeStep === st.id;
            const isCompleted = activeStep > st.id;
            return (
              <button
                key={st.id}
                type="button"
                onClick={() => setActiveStep(st.id)}
                className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs flex items-center gap-2.5 transition-colors cursor-pointer ${
                  isActive
                    ? "bg-gradient-to-r from-[#2563EB]/20 to-[#0EA5E9]/15 dark:from-[#2563EB]/40 dark:to-[#0EA5E9]/25 border border-blue-500/45 text-slate-900 dark:text-[#F8FAFC] font-semibold"
                    : "hover:bg-slate-50 dark:hover:bg-white/[0.04] text-slate-600 dark:text-[#93A8C8] border border-transparent"
                }`}
              >
                <span
                  className={`w-5 h-5 rounded-full text-[11px] font-mono flex items-center justify-center shrink-0 ${
                    isCompleted
                      ? "bg-[#22C55E] text-[#050C1B] font-bold"
                      : isActive
                      ? "bg-[#2563EB] text-white font-bold"
                      : "bg-slate-200 dark:bg-[#11264D] text-slate-600 dark:text-[#93A8C8]"
                  }`}
                >
                  {isCompleted ? <Check className="w-3 h-3" /> : st.id}
                </span>
                <span className="truncate">{st.label}</span>
              </button>
            );
          })}
        </div>

        {/* Step Inline Editor */}
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#050E22]/85 p-2.5 space-y-2 text-xs">
          {activeStep === 1 && (
            <div className="space-y-2">
              <label className="block text-[11px] text-slate-500 dark:text-[#94A3B8]">
                Target CIDR / IP Range ({hostEstimate} hosts)
              </label>
              <input
                type="text"
                value={targetInput}
                onChange={(e) => {
                  setTargetDirty(true);
                  setTargetInput(e.target.value);
                }}
                placeholder="Enter IPv4 CIDR or host range"
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-900 dark:text-[#F8FAFC]"
              />
              {externalNics.length > 0 && (
                <div className="flex items-center gap-1.5 flex-wrap">
                  {externalNics.slice(0, 3).map((nic) => (
                    <button
                      key={`${nic.name}-${nic.cidr}`}
                      type="button"
                      onClick={() => {
                        setTargetDirty(true);
                        setTargetInput(nic.cidr || "");
                      }}
                      className="px-2 py-0.5 text-[10px] font-mono rounded border border-cyan-500/30 text-cyan-700 dark:text-[#38BDF8] hover:bg-cyan-500/10 cursor-pointer"
                    >
                      {nic.cidr}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {activeStep === 2 && (
            <div className="space-y-1.5">
              {(Object.keys(PROFILE_PRESETS) as ProfileId[]).map((pid) => {
                const p = PROFILE_PRESETS[pid];
                const selected = profile === pid;
                return (
                  <button
                    key={pid}
                    type="button"
                    onClick={() => handleChooseProfile(pid)}
                    className={`w-full text-left px-2.5 py-1.5 rounded-lg border text-[11px] flex items-center justify-between gap-2 cursor-pointer transition-colors ${
                      selected
                        ? "border-cyan-500/50 bg-cyan-50 dark:bg-[#38BDF8]/12 text-slate-900 dark:text-[#F8FAFC]"
                        : "border-transparent hover:bg-white dark:hover:bg-white/[0.04] text-slate-600 dark:text-[#94A3B8]"
                    }`}
                  >
                    <span className="font-medium truncate">{p.label}</span>
                    <span className="text-[10px] text-slate-400 dark:text-[#64748B] truncate">{p.desc}</span>
                  </button>
                );
              })}
            </div>
          )}

          {activeStep === 3 && (
            <div className="space-y-2">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[10px] text-slate-500 dark:text-[#94A3B8] mb-0.5">
                    SNMP Community
                  </label>
                  <input
                    type="text"
                    value={snmpCommunity}
                    onChange={(e) => setSnmpCommunity(e.target.value)}
                    className="w-full px-2 py-1 text-[11px] font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-900 dark:text-[#F8FAFC]"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 dark:text-[#94A3B8] mb-0.5">
                    Vault Profile
                  </label>
                  <select
                    aria-label="Vault credential profile"
                    value={selectedCredId}
                    onChange={(e) => setSelectedCredId(e.target.value)}
                    className="w-full px-2 py-1 text-[11px] rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-900 dark:text-[#F8FAFC]"
                  >
                    <option value="">Auto-match ({credentials.length} saved)</option>
                    <option value="__none__">None (Unauth)</option>
                    {credentials.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[10px] text-slate-500 dark:text-[#94A3B8] mb-0.5">
                  TCP Ports
                </label>
                <input
                  type="text"
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                  className="w-full px-2 py-1 text-[11px] font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-900 dark:text-[#F8FAFC]"
                />
              </div>
            </div>
          )}

          {activeStep === 4 && (
            <div className="space-y-1.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500 dark:text-[#94A3B8]">Target:</span>
                <span className="font-mono text-slate-900 dark:text-[#F8FAFC] truncate max-w-[170px]">
                  {targetInput || "N/A"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500 dark:text-[#94A3B8]">Profile:</span>
                <span className="font-medium text-cyan-700 dark:text-[#38BDF8]">
                  {PROFILE_PRESETS[profile].label}
                </span>
              </div>
              {activeScan && (
                <div className="pt-1 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-mono">
                    <span className="text-cyan-600 dark:text-[#38BDF8]">
                      {activeScan.status === "paused" ? "Scan Paused" : "Live Scan Running"}
                    </span>
                    <span className="tabular-nums">{activeScan.progress}% · {activeScan.devices_found} found</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-white/[0.1] overflow-hidden">
                    <div
                      className="h-full bg-[#38BDF8] transition-all"
                      style={{ width: `${Math.max(4, activeScan.progress)}%` }}
                    />
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {errorMsg && (
          <div className="text-[11px] text-rose-600 dark:text-[#FB7185] px-2 py-1 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-300 dark:border-rose-500/30">
            {errorMsg}
          </div>
        )}

        {confirmLargeCount !== null && (
          <div className="p-2 rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-400/40 text-[11px] space-y-1.5">
            <div className="text-amber-800 dark:text-[#FBBF24]">
              Large scope ({confirmLargeCount.toLocaleString()} addresses). Confirm sweep?
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void launchScan(true)}
                className="px-2 py-1 rounded bg-amber-500 text-[#040B1C] font-semibold cursor-pointer"
              >
                Confirm Scan
              </button>
              <button
                type="button"
                onClick={() => setConfirmLargeCount(null)}
                className="px-2 py-1 rounded border border-slate-300 dark:border-white/[0.15] cursor-pointer"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Primary Footer CTA */}
      <button
        type="button"
        disabled={isViewer || submitting}
        onClick={() => void launchScan(false)}
        title={isViewer ? "Viewer role cannot launch scans" : "Launch network discovery scan"}
        className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed transition-colors shadow-[0_4px_14px_rgba(37,99,235,0.35)]"
      >
        {isViewer ? (
          <>
            <Lock className="w-3.5 h-3.5" />
            <span>Read-Only Viewer</span>
          </>
        ) : submitting ? (
          <>
            <Radar className="w-3.5 h-3.5 animate-spin" />
            <span>Starting Scan...</span>
          </>
        ) : (
          <>
            <Play className="w-3.5 h-3.5" />
            <span>Start Discovery</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </>
        )}
      </button>
    </section>
  );
};
