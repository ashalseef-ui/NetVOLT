import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  KeyRound,
  Lock,
  Network,
  Pause,
  Play,
  Radar,
  Server,
  Square,
  Unlock,
} from "lucide-react";
import { HelpTooltip } from "../../shared/components/HelpTooltip";
import { StatusLabel } from "../../shared/components/StatusLabel";
import {
  CredentialKind,
  CredentialSummary,
  ScanMethod,
  ScanTask,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { DepthPreset, estimateScanDurationLabel } from "./discoveryPresets";

const KIND_LABELS: Record<CredentialKind, string> = {
  ssh: "SSH",
  snmp_v1v2: "SNMP v1/v2c",
  snmp_v3: "SNMPv3",
  winrm: "WinRM / CIM",
};

interface CredentialsStepProps {
  credentials: CredentialSummary[];
  selectedCredId: string;
  onCredChange: (id: string) => void;
  snmpCommunity: string;
  onSnmpCommunityChange: (val: string) => void;
  vaultStatus?: { protection_mode?: string; master_unlocked?: boolean };
  onOpenVault?: () => void;
}

export const CredentialsStep: React.FC<CredentialsStepProps> = ({
  credentials,
  selectedCredId,
  onCredChange,
  snmpCommunity,
  onSnmpCommunityChange,
  vaultStatus,
  onOpenVault,
}) => {
  const vaultLocked = vaultStatus?.master_unlocked === false;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Step 3 · Choose Credentials
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
            Bind an encrypted vault profile (SSH, SNMP, SNMPv3, WinRM HTTPS) showing masked previews only.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 text-xs">
          <HelpTooltip
            title="Vault Protection & Collectors"
            body="Secrets remain encrypted in SQLite via AES-256-GCM and are never exposed in plaintext. SNMP unlocks switch FDB/LLDP; SSH/WinRM HTTPS collect installed packages, hardware serials, and live sockets."
          />
          {vaultLocked ? (
            <button
              type="button"
              onClick={onOpenVault}
              className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-amber-400/50 bg-amber-50 dark:bg-amber-500/10 text-amber-800 dark:text-[#FBBF24] inline-flex items-center gap-1 cursor-pointer"
            >
              <Lock className="w-3 h-3" />
              <span>Vault Locked · Unlock</span>
            </button>
          ) : (
            <span className="inline-flex items-center gap-1 text-[11px] text-emerald-600 dark:text-[#34D399]">
              <Unlock className="w-3 h-3" />
              <span>Vault Active</span>
            </span>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <button
          type="button"
          onClick={() => onCredChange("")}
          className={`text-left p-4 rounded-xl border transition-colors cursor-pointer space-y-1.5 ${
            selectedCredId === "" || selectedCredId === "__auto__"
              ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/70 dark:bg-[#38BDF8]/10"
              : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/45"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Auto-match Saved Vault Profiles
            </span>
            <span className="text-[11px] font-mono text-cyan-700 dark:text-[#38BDF8]">Recommended</span>
          </div>
          <p className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
            Automatically match and try saved SNMP, SSH, and WinRM/CIM Vault profiles by host OS and open ports ({credentials.length} saved).
          </p>
        </button>

        <button
          type="button"
          onClick={() => onCredChange("__none__")}
          className={`text-left p-4 rounded-xl border transition-colors cursor-pointer space-y-1.5 ${
            selectedCredId === "__none__"
              ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/70 dark:bg-[#38BDF8]/10"
              : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/45"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              None (Unauthenticated Only)
            </span>
            <span className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">Skip Vault</span>
          </div>
          <p className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
            Skip saved SSH/WinRM/SNMP Vault profiles and only use the fallback SNMP community string below.
          </p>
        </button>

        {credentials.map((cred) => {
          const selected = selectedCredId === cred.id;
          return (
            <button
              key={cred.id}
              type="button"
              onClick={() => onCredChange(cred.id)}
              className={`text-left p-4 rounded-xl border transition-colors cursor-pointer space-y-1.5 ${
                selected
                  ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/45 hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                  <KeyRound className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8] shrink-0" />
                  <span className="truncate">{cred.name}</span>
                </span>
                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] shrink-0">
                  <Lock className="w-3 h-3 text-emerald-500 dark:text-[#34D399]" />
                  <span>{KIND_LABELS[cred.kind] || cred.kind}</span>
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-600 dark:text-[#94A3B8] truncate">
                Preview: {cred.preview || "••••••••"}
              </div>
              <div className="text-[10px] font-mono text-slate-400 dark:text-[#64748B]">
                Cipher: {cred.protection_mode}
              </div>
            </button>
          );
        })}
      </div>

      {credentials.length === 0 && (
        <div className="p-3 rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-between gap-3 text-xs">
          <span className="text-slate-500 dark:text-[#94A3B8]">
            No SSH, SNMPv3, or WinRM HTTPS profiles saved in Vault yet.
          </span>
          {onOpenVault && (
            <button
              type="button"
              onClick={onOpenVault}
              className="text-cyan-700 dark:text-[#38BDF8] font-medium hover:underline cursor-pointer whitespace-nowrap"
            >
              Open Vault
            </button>
          )}
        </div>
      )}

      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
        <div className="flex items-center gap-1.5 mb-1">
          <label htmlFor="wizard-snmp-fallback" className="text-xs font-medium text-slate-700 dark:text-[#E2E8F0]">
            Fallback SNMP v1/v2c Community
          </label>
          <HelpTooltip
            title="SNMP Fallback Community"
            body="Used when no SNMP vault profile is bound. Non-default community strings are masked automatically in scan history APIs and logs."
          />
        </div>
        <input
          id="wizard-snmp-fallback"
          type="password"
          value={snmpCommunity}
          onChange={(e) => onSnmpCommunityChange(e.target.value)}
          placeholder="public"
          className="w-full max-w-sm px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
        />
      </div>
    </div>
  );
};

interface ReviewStepProps {
  depth: DepthPreset;
  targetInput: string;
  estimatedHosts: number;
  selectedMethods: ScanMethod[];
  portsInput: string;
  selectedCredential?: CredentialSummary;
  isViewer: boolean;
  submitting: boolean;
  largeScanCount: number | null;
  onLaunch: (confirmLarge: boolean) => void;
  onSaveSchedule?: (name: string, intervalMinutes: number) => Promise<void>;
}

export const ReviewStep: React.FC<ReviewStepProps> = ({
  depth,
  targetInput,
  estimatedHosts,
  selectedMethods,
  portsInput,
  selectedCredential,
  isViewer,
  submitting,
  largeScanCount,
  onLaunch,
  onSaveSchedule,
}) => {
  const { durationLabel, impact } = estimateScanDurationLabel(estimatedHosts, selectedMethods, portsInput);
  const [showScheduleBox, setShowScheduleBox] = useState(false);
  const [scheduleName, setScheduleName] = useState("");
  const [scheduleInterval, setScheduleInterval] = useState(60);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [scheduleMsg, setScheduleMsg] = useState<string | null>(null);

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onSaveSchedule || !scheduleName.trim()) return;
    setSavingSchedule(true);
    setScheduleMsg(null);
    try {
      await onSaveSchedule(scheduleName, scheduleInterval);
      setScheduleName("");
      setScheduleMsg(`Saved recurring job (Every ${scheduleInterval} min).`);
    } catch (err: any) {
      setScheduleMsg(err?.message || "Failed to save recurring schedule.");
    } finally {
      setSavingSchedule(false);
    }
  };

  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
          Step 4 · Review &amp; Confirm
        </h3>
        <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
          Verify target range, estimated host load, duration, and vault credential bindings before launch.
        </p>
      </div>

      <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 p-4 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/60 text-xs">
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Target Range</dt>
          <dd className="font-mono text-slate-900 dark:text-[#F8FAFC] mt-0.5 truncate">{targetInput || "None"}</dd>
        </div>
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Estimated Host Count</dt>
          <dd className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] mt-0.5 tabular-nums">
            {estimatedHosts} host(s)
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Discovery Depth</dt>
          <dd className="font-semibold text-slate-900 dark:text-[#F8FAFC] mt-0.5">{depth.title}</dd>
        </div>
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Expected Scan Duration</dt>
          <dd className="font-mono text-cyan-700 dark:text-[#38BDF8] mt-0.5 inline-flex items-center gap-1">
            <Clock className="w-3.5 h-3.5" />
            <span>{durationLabel}</span>
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Resource Impact</dt>
          <dd className="mt-1">
            <StatusLabel
              tone={impact === "High" ? "warning" : impact === "Medium" ? "accent" : "nominal"}
              label={`${impact} · bounded worker pool`}
            />
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Credential Selected</dt>
          <dd className="text-slate-900 dark:text-[#F8FAFC] mt-0.5 truncate">
            {selectedCredential
              ? `${selectedCredential.name} (${KIND_LABELS[selectedCredential.kind]})`
              : "Auto-match Saved Vault Profiles"}
          </dd>
        </div>
        <div className="sm:col-span-2 lg:col-span-3">
          <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Ports &amp; Collectors</dt>
          <dd className="font-mono text-[11px] text-slate-700 dark:text-[#94A3B8] mt-0.5 break-all">
            [{selectedMethods.join(", ") || "none"}] · Ports: {portsInput}
          </dd>
        </div>
      </dl>

      {onSaveSchedule && !isViewer && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] overflow-hidden">
          <button
            type="button"
            onClick={() => setShowScheduleBox((v) => !v)}
            className="w-full px-4 py-2.5 bg-slate-50 dark:bg-[#112654]/60 flex items-center justify-between text-xs font-medium text-slate-800 dark:text-[#E2E8F0] cursor-pointer"
          >
            <span>Optional: Save as Recurring Task Schedule</span>
            {showScheduleBox ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </button>
          {showScheduleBox && (
            <form
              onSubmit={handleCreateSchedule}
              className="p-3.5 bg-white dark:bg-[#0A1838] grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
            >
              <div className="sm:col-span-2 space-y-1">
                <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
                  Schedule Name
                </label>
                <input
                  type="text"
                  placeholder="e.g. Hourly Core Poll"
                  value={scheduleName}
                  onChange={(e) => setScheduleName(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
                  Interval (minutes)
                </label>
                <input
                  type="number"
                  min={5}
                  value={scheduleInterval}
                  onChange={(e) => setScheduleInterval(Number(e.target.value))}
                  className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
                />
              </div>
              <button
                type="submit"
                disabled={savingSchedule || !scheduleName.trim() || !targetInput.trim()}
                className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/15 text-cyan-800 dark:text-[#38BDF8] hover:bg-cyan-100 dark:hover:bg-[#38BDF8]/25 cursor-pointer disabled:opacity-45 whitespace-nowrap"
              >
                {savingSchedule ? "Saving..." : `Every ${scheduleInterval}m`}
              </button>
              {scheduleMsg && <div className="sm:col-span-4 text-[11px] text-cyan-700 dark:text-[#38BDF8]">{scheduleMsg}</div>}
            </form>
          )}
        </div>
      )}

      {estimatedHosts > 512 && largeScanCount === null && (
        <div className="p-3.5 rounded-xl border border-amber-400/40 bg-amber-50/70 dark:bg-amber-500/10 flex items-center gap-2.5 text-xs text-amber-800 dark:text-[#FBBF24]">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            Large sweep notice: {estimatedHosts} addresses queued inside bounded concurrency &amp; 4,096 host scan safety limits.
          </span>
        </div>
      )}

      {largeScanCount !== null && (
        <div className="p-4 rounded-xl border border-amber-400/50 bg-amber-50 dark:bg-amber-500/10 flex items-center justify-between gap-4 flex-wrap">
          <div className="text-xs text-amber-900 dark:text-[#FBBF24]">
            This target expands to <span className="font-mono font-semibold">{largeScanCount}</span> hosts. Confirm to authorize this subnet sweep.
          </div>
          <button
            type="button"
            disabled={isViewer || submitting}
            onClick={() => onLaunch(true)}
            className="px-3 py-1.5 text-xs font-semibold bg-amber-500 text-[#040B1C] rounded-lg cursor-pointer whitespace-nowrap"
          >
            Confirm {largeScanCount} Hosts
          </button>
        </div>
      )}

      {isViewer && (
        <div className="p-3 rounded-xl border border-amber-400/40 bg-amber-50/70 dark:bg-amber-500/10 text-xs text-amber-800 dark:text-[#FBBF24]">
          Signed in with read-only <strong>viewer</strong> role. Switch to an admin session to launch discovery sweeps.
        </div>
      )}

      <div className="flex items-center justify-end">
        <button
          type="button"
          disabled={submitting || isViewer || !targetInput.trim() || selectedMethods.length === 0}
          onClick={() => onLaunch(false)}
          className="px-5 py-2.5 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm hover:opacity-95 disabled:opacity-50 inline-flex items-center gap-2 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap"
        >
          {submitting ? <CheckCircle2 className="w-4 h-4 animate-pulse" /> : <Play className="w-4 h-4" />}
          <span>{submitting ? "Dispatching One-Time Scan..." : "Launch Discovery Scan"}</span>
        </button>
      </div>
    </div>
  );
};

interface LiveScanStepProps {
  activeScan: ScanTask | null;
  isViewer: boolean;
  onPauseScan?: (id: string) => void;
  onResumeScan?: (id: string) => void;
  onCancelScan: (id: string) => void;
  onNavigate?: (tab: WorkspaceTab) => void;
}

export const LiveScanStep: React.FC<LiveScanStepProps> = ({
  activeScan,
  isViewer,
  onPauseScan,
  onResumeScan,
  onCancelScan,
  onNavigate,
}) => {
  if (!activeScan) {
    return (
      <div className="py-10 text-center space-y-2 border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl">
        <Radar className="w-7 h-7 mx-auto text-slate-400 dark:text-[#64748B]" />
        <div className="text-sm font-medium text-slate-900 dark:text-[#F8FAFC]">
          No active or recent scan telemetry yet
        </div>
        <div className="text-xs text-slate-500 dark:text-[#94A3B8]">
          Complete Steps 1–4 and dispatch a scan to inspect real-time host telemetry here.
        </div>
      </div>
    );
  }

  const elapsedMs = Math.max(
    1000,
    (activeScan.completed_at ? new Date(activeScan.completed_at).getTime() : Date.now()) -
      new Date(activeScan.created_at).getTime()
  );
  const hostsPerSec = (activeScan.hosts_scanned / (elapsedMs / 1000)).toFixed(1);
  const responseRate =
    activeScan.hosts_scanned > 0
      ? Math.min(100, Math.round((activeScan.devices_found / activeScan.hosts_scanned) * 100))
      : 0;
  const issueLogs = activeScan.logs.filter((l) => l.level === "warn" || l.level === "error");

  const latestTargetLog = [...activeScan.logs]
    .reverse()
    .find((l) => /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(l.message));
  const currentTargetMatch = latestTargetLog?.message.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/);
  const currentTarget = currentTargetMatch ? currentTargetMatch[0] : activeScan.targets[0] || "N/A";

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Step 5 · Live Scan Cockpit
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
            Real-time progress streamed directly from the local discovery engine.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <StatusLabel
            tone={
              activeScan.status === "running"
                ? "accent"
                : activeScan.status === "paused" || activeScan.status === "queued"
                ? "warning"
                : activeScan.status === "completed"
                ? "nominal"
                : "critical"
            }
            label={activeScan.status}
          />
          {activeScan.status === "running" && !isViewer && onPauseScan && (
            <button
              type="button"
              onClick={() => onPauseScan(activeScan.id)}
              className="px-2.5 py-1 text-xs font-medium text-amber-600 dark:text-[#FBBF24] border border-amber-400/40 rounded-lg inline-flex items-center gap-1 cursor-pointer"
            >
              <Pause className="w-3 h-3" />
              <span>Pause</span>
            </button>
          )}
          {activeScan.status === "paused" && !isViewer && onResumeScan && (
            <button
              type="button"
              onClick={() => onResumeScan(activeScan.id)}
              className="px-2.5 py-1 text-xs font-medium text-emerald-600 dark:text-[#34D399] border border-emerald-400/40 rounded-lg inline-flex items-center gap-1 cursor-pointer"
            >
              <Play className="w-3 h-3" />
              <span>Resume</span>
            </button>
          )}
          {(activeScan.status === "running" || activeScan.status === "paused" || activeScan.status === "queued") &&
            !isViewer && (
              <button
                type="button"
                onClick={() => onCancelScan(activeScan.id)}
                className="px-2.5 py-1 text-xs font-medium text-rose-600 dark:text-[#FB7185] border border-rose-400/40 rounded-lg inline-flex items-center gap-1 cursor-pointer"
              >
                <Square className="w-3 h-3" />
                <span>Cancel Scan</span>
              </button>
            )}
        </div>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Current Phase</div>
          <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate" title={activeScan.stage}>
            {activeScan.stage}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Hosts Scanned</div>
          <div className="mt-1 text-sm font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {activeScan.hosts_scanned} / {activeScan.resolved_host_count}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Devices Found</div>
          <div className="mt-1 text-sm font-mono font-semibold tabular-nums text-emerald-600 dark:text-[#34D399]">
            {activeScan.devices_found} ({responseRate}% responsive)
          </div>
        </div>
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Current Target · Speed</div>
          <div className="mt-1 text-xs font-mono font-semibold tabular-nums text-cyan-700 dark:text-[#38BDF8] truncate">
            {currentTarget} · {hostsPerSec}/s
          </div>
        </div>
      </div>

      <div className="space-y-1">
        <div className="flex items-center justify-between text-xs font-mono tabular-nums text-slate-500 dark:text-[#94A3B8]">
          <span>Progress: {activeScan.progress}%</span>
          <span className={issueLogs.length > 0 ? "text-amber-600 dark:text-[#FBBF24]" : ""}>
            {issueLogs.length} warning / error log(s)
          </span>
        </div>
        <div className="w-full h-2.5 bg-slate-100 dark:bg-[#112654] rounded-full overflow-hidden">
          <div
            className="h-full bg-cyan-500 dark:bg-[#38BDF8] transition-all duration-150"
            style={{ width: `${activeScan.progress}%` }}
          />
        </div>
      </div>

      <div className="space-y-1.5">
        <div className="text-xs font-semibold text-slate-800 dark:text-[#E2E8F0]">Live Event Timeline</div>
        <div className="max-h-52 overflow-y-auto bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-white/[0.06] rounded-xl p-3 font-mono text-[11px] space-y-1">
          {activeScan.logs.map((l, i) => (
            <div key={i} className="text-slate-700 dark:text-[#94A3B8]">
              <span className="text-slate-400 dark:text-[#64748B]">[{new Date(l.timestamp).toLocaleTimeString()}]</span>{" "}
              <span
                className={
                  l.level === "warn"
                    ? "text-amber-600 dark:text-[#FBBF24]"
                    : l.level === "error"
                    ? "text-rose-600 dark:text-[#FB7185]"
                    : "text-cyan-700 dark:text-[#38BDF8]"
                }
              >
                {l.level.toUpperCase()}
              </span>{" "}
              {l.message}
            </div>
          ))}
        </div>
      </div>

      {activeScan.status === "completed" && onNavigate && (
        <div className="pt-2 flex items-center justify-between gap-3 flex-wrap">
          <div className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-[#34D399]">
            <CheckCircle2 className="w-4 h-4" />
            <span>Sweep complete · Inspect results directly in:</span>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={() => onNavigate("topology")}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Network className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
              <span>Topology Map</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate("devices")}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Server className="w-3.5 h-3.5 text-emerald-500 dark:text-[#34D399]" />
              <span>Device Explorer</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
