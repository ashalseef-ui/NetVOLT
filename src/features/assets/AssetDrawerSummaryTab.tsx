import React from "react";
import { CheckCircle2 } from "lucide-react";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { Asset, EndpointArtifact, HardwareComponent, SoftwareItem } from "../../shared/types/netvolt";
import { EndpointTelemetrySummary } from "./EndpointTelemetrySummary";

interface AssetDrawerSummaryTabProps {
  asset: Asset;
  hardware: HardwareComponent[];
  software: SoftwareItem[];
  artifacts?: EndpointArtifact[];
  twinMatch: {
    cohortLabel: string;
    status: "aligned" | "drifted" | "golden_reference";
    deltaCount: number;
  } | null;
  isViewer: boolean;
  scanning: boolean;
  tagsDraft: string;
  noteDraft: string;
  savingNote: boolean;
  noteFeedback: string | null;
  onTagsChange: (val: string) => void;
  onNoteChange: (val: string) => void;
  onSaveNoteAndTags: (e: React.FormEvent) => void;
  onScanAgain: () => void;
  onOpenFullAsset: () => void;
}

export const AssetDrawerSummaryTab: React.FC<AssetDrawerSummaryTabProps> = ({
  asset,
  hardware,
  software,
  artifacts,
  twinMatch,
  isViewer,
  scanning,
  tagsDraft,
  noteDraft,
  savingNote,
  noteFeedback,
  onTagsChange,
  onNoteChange,
  onSaveNoteAndTags,
  onScanAgain,
  onOpenFullAsset,
}) => {
  const isMobile = asset.role === "mobile" || /ios|ipados|android/i.test(asset.os_family || "");

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-2.5">
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Latency</div>
          <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {asset.latency_ms !== null && asset.latency_ms !== undefined ? `${asset.latency_ms} ms` : "N/A"}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Open Ports</div>
          <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {asset.open_ports.length}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16]">
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">Software Items</div>
          <div className="mt-1 text-base font-semibold font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {software.length}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 p-4 space-y-2.5 text-xs">
        <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">Hardware &amp; OS Identity</div>
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Operating System</dt>
            <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {asset.os_version || asset.os_family || "N/A"}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Kernel / Arch</dt>
            <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {[asset.kernel_version, asset.architecture].filter(Boolean).join(" · ") || "N/A"}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Vendor &amp; Model</dt>
            <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {[
                asset.manufacturer ||
                  (asset.vendor &&
                  asset.vendor !== "Unknown" &&
                  asset.vendor !== "Unknown Vendor" &&
                  asset.vendor !== "N/A"
                    ? asset.vendor
                    : null),
                asset.model,
              ]
                .filter(Boolean)
                .join(" · ") || "N/A"}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Serial / Firmware</dt>
            <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {[asset.serial_number, asset.firmware_version].filter(Boolean).join(" · ") || "N/A"}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Domain / Workgroup</dt>
            <dd className="text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {asset.domain_workgroup || "N/A"}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500 dark:text-[#64748B]">Uptime</dt>
            <dd className="font-mono text-slate-800 dark:text-[#E2E8F0] mt-0.5 truncate">
              {asset.uptime || asset.snmp?.sysUpTime || "N/A"}
            </dd>
          </div>
        </dl>
      </div>

      {hardware.length > 0 || (artifacts && artifacts.length > 0) ? (
        <div className="space-y-3">
          <EndpointTelemetrySummary hardware={hardware} artifacts={artifacts} compact />
          {hardware.length > 0 && (
            <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 p-4 space-y-2 text-xs">
              <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                All Hardware Inventory ({hardware.length})
              </div>
              <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                {hardware.map((hw) => (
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
            {isMobile ? "Mobile Endpoint Security Boundary" : "Hardware & Software Telemetry Not Yet Collected"}
          </div>
          <p className="text-[11px] text-slate-600 dark:text-[#94A3B8] leading-relaxed">
            {isMobile
              ? "iOS, iPadOS, and Android phones block unauthenticated network enumeration (SSH, WinRM, SNMP) by design. NetVOLT passively captures MAC/vendor, randomized Wi-Fi MAC status, mDNS/Bonjour/Cast model hints, and open ports; full installed app & hardware inventory on consumer mobile devices requires MDM enrollment or authorized ADB."
              : "Passive network discovery identifies IP, MAC/OUI vendor, mDNS/NetBIOS names, and open ports. To collect CPU, RAM, storage, BIOS/serial, and installed software packages, run a Live Audit using a matching SSH, WinRM HTTPS, or SNMP Vault credential profile."}
          </p>
          {!isViewer && !isMobile && (
            <div className="pt-1 flex items-center gap-2 flex-wrap">
              <button
                type="button"
                disabled={scanning}
                onClick={onScanAgain}
                className="px-2.5 py-1 text-[11px] font-medium rounded-md bg-cyan-600/12 dark:bg-[#38BDF8]/15 text-cyan-700 dark:text-[#38BDF8] hover:bg-cyan-600/20 cursor-pointer disabled:opacity-50"
              >
                {scanning ? "Auditing..." : "Run Live Audit Now"}
              </button>
              <button
                type="button"
                onClick={onOpenFullAsset}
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

      <form onSubmit={onSaveNoteAndTags} className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] p-4 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor="drawer-quick-tags" className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Tags &amp; Operator Notes
          </label>
          {isViewer && <span className="text-[11px] text-slate-500 dark:text-[#64748B]">Read-only in viewer mode</span>}
        </div>
        <input
          id="drawer-quick-tags"
          type="text"
          disabled={isViewer}
          value={tagsDraft}
          onChange={(e) => onTagsChange(e.target.value)}
          placeholder="trusted, core-switch, rack-a1"
          className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
        />
        <textarea
          id="drawer-quick-note"
          rows={3}
          disabled={isViewer}
          value={noteDraft}
          onChange={(e) => onNoteChange(e.target.value)}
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
  );
};
