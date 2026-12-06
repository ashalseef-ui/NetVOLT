import React, { useRef, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Cpu,
  Globe,
  HardDriveUpload,
  Network,
  Radar,
  RefreshCw,
  Shield,
} from "lucide-react";
import { HelpTooltip } from "../../shared/components/HelpTooltip";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { LocalInterfaceInfo, ScanMethod, ScannerCapability, Subnet } from "../../shared/types/netvolt";
import {
  DEPTH_PRESETS,
  DepthPreset,
  DiscoveryDepthId,
  PORT_PRESETS,
  ScopeModeId,
} from "./discoveryPresets";

interface ScopeStepProps {
  scopeMode: ScopeModeId;
  onScopeModeChange: (mode: ScopeModeId) => void;
  targetInput: string;
  onTargetChange: (val: string) => void;
  detectingNics: boolean;
  onAutoDetectNics: () => void;
  localLanInterfaces: LocalInterfaceInfo[];
  subnets: Subnet[];
  estimatedHosts: number;
  onManageSubnets?: () => void;
}

const SCOPE_MODES: Array<{ id: ScopeModeId; label: string; desc: string }> = [
  { id: "local_net", label: "Scan local network", desc: "Auto-detected LAN interface CIDRs" },
  { id: "saved_subnet", label: "Scan saved subnet", desc: "Pick an existing subnet record" },
  { id: "cidr", label: "Enter CIDR", desc: "Format: <network>/<prefix>" },
  { id: "ip_range", label: "Enter IP range", desc: "Format: <start-ip>-<end-octet>" },
  { id: "import_targets", label: "Import targets", desc: "Paste multi-line list or upload .txt/.csv" },
  { id: "single_device", label: "Scan a single device", desc: "Target one IP or hostname" },
];

export const ScopeStep: React.FC<ScopeStepProps> = ({
  scopeMode,
  onScopeModeChange,
  targetInput,
  onTargetChange,
  detectingNics,
  onAutoDetectNics,
  localLanInterfaces,
  subnets,
  estimatedHosts,
  onManageSubnets,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importDraft, setImportDraft] = useState("");

  const applyImportedLines = (raw: string) => {
    setImportDraft(raw);
    const parsed = raw
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
    if (parsed.length > 0) {
      onTargetChange(parsed.join(", "));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Step 1 · Choose Scope
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
            Select how targets are sourced before choosing collector depth.
          </p>
        </div>
        <button
          type="button"
          disabled={detectingNics}
          onClick={onAutoDetectNics}
          className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] text-cyan-700 dark:text-[#38BDF8] hover:bg-cyan-50 dark:hover:bg-[#38BDF8]/10 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${detectingNics ? "animate-spin" : ""}`} />
          <span>Detect Local NICs</span>
        </button>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
        {SCOPE_MODES.map((m) => {
          const active = scopeMode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => {
                onScopeModeChange(m.id);
                if (m.id === "local_net" && localLanInterfaces[0]) {
                  onTargetChange(localLanInterfaces[0].cidr || localLanInterfaces[0].address);
                } else if (m.id === "saved_subnet" && subnets[0]) {
                  onTargetChange(subnets[0].cidr);
                }
              }}
              className={`text-left p-3 rounded-xl border transition-colors cursor-pointer ${
                active
                  ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/70 dark:bg-[#38BDF8]/12"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/45 hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40"
              }`}
            >
              <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">{m.label}</div>
              <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-0.5 truncate">{m.desc}</div>
            </button>
          );
        })}
      </div>

      {scopeMode === "local_net" && localLanInterfaces.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium text-slate-500 dark:text-[#64748B]">Detected Host Interfaces</div>
          <div className="flex items-center gap-2 flex-wrap">
            {localLanInterfaces.map((iface) => (
              <button
                key={`${iface.name}-${iface.address}`}
                type="button"
                onClick={() => onTargetChange(iface.cidr || iface.address)}
                className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#112654] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                {iface.name}: {iface.cidr || iface.address}
              </button>
            ))}
          </div>
        </div>
      )}

      {scopeMode === "saved_subnet" && (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-slate-500 dark:text-[#64748B]">Saved Subnets</span>
            {onManageSubnets && (
              <button
                type="button"
                onClick={onManageSubnets}
                className="text-[11px] font-medium text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer whitespace-nowrap"
              >
                Manage Subnets &amp; VLANs
              </button>
            )}
          </div>
          {subnets.length === 0 ? (
            <div className="text-xs text-slate-500 dark:text-[#94A3B8] p-3 rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
              No saved subnets yet. Use Manage Subnets &amp; VLANs or enter a CIDR directly below.
            </div>
          ) : (
            <div className="flex items-center gap-2 flex-wrap">
              {subnets.map((sub) => (
                <button
                  key={sub.id}
                  type="button"
                  onClick={() => onTargetChange(sub.cidr)}
                  className="px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#112654] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
                >
                  {sub.name} ({sub.cidr})
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {scopeMode === "import_targets" && (
        <div className="p-3.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/50 space-y-2.5">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-xs font-medium text-slate-800 dark:text-[#E2E8F0]">
              Paste targets (one IP, CIDR, or range per line) or upload file
            </span>
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.csv"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                const reader = new FileReader();
                reader.onload = () => {
                  if (typeof reader.result === "string") applyImportedLines(reader.result);
                };
                reader.readAsText(file);
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <HardDriveUpload className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
              <span>Upload .txt / .csv</span>
            </button>
          </div>
          <textarea
            rows={3}
            value={importDraft}
            onChange={(e) => applyImportedLines(e.target.value)}
            placeholder={"One CIDR, IP address, or host range per line"}
            className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
        </div>
      )}

      <div className="space-y-2">
        <label htmlFor="wizard-target-input" className="block text-xs font-medium text-slate-700 dark:text-[#E2E8F0]">
          {scopeMode === "single_device"
            ? "Single Device IP or Hostname"
            : scopeMode === "ip_range"
            ? "IP Range (<start-ip>-<end-octet>)"
            : "Resolved Target Scope"}
        </label>
        <input
          id="wizard-target-input"
          type="text"
          value={targetInput}
          onChange={(e) => onTargetChange(e.target.value)}
          placeholder={
            scopeMode === "single_device"
              ? "Enter target IPv4 or hostname"
              : scopeMode === "ip_range"
              ? "Enter IP range (<start-ip>-<end-octet>)"
              : "Enter CIDR, IP range, or comma-separated targets"
          }
          className="w-full px-3.5 py-2.5 text-sm font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
        />
        <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#94A3B8] flex-wrap gap-2">
          <span className="inline-flex items-center gap-1.5 tabular-nums">
            <Globe className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
            <span>Estimated host addresses:</span>
            <strong className="font-mono text-slate-900 dark:text-[#F8FAFC]">{estimatedHosts}</strong>
          </span>
          {estimatedHosts > 4096 && (
            <span className="text-amber-600 dark:text-[#FBBF24]">
              Exceeds 4,096 host scan safety ceiling — narrow target range
            </span>
          )}
        </div>
      </div>
    </div>
  );
};

interface DepthStepProps {
  selectedDepth: DiscoveryDepthId;
  onSelectDepth: (preset: DepthPreset) => void;
  capabilities: ScannerCapability[];
  selectedMethods: ScanMethod[];
  onToggleMethod: (m: ScanMethod) => void;
  showAdvanced: boolean;
  onToggleAdvanced: () => void;
  portsInput: string;
  onPortsChange: (val: string) => void;
}

export const DepthStep: React.FC<DepthStepProps> = ({
  selectedDepth,
  onSelectDepth,
  capabilities,
  selectedMethods,
  onToggleMethod,
  showAdvanced,
  onToggleAdvanced,
  portsInput,
  onPortsChange,
}) => {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Step 2 · Choose Discovery Depth
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
            Select a balanced preset for your sweep goal, or expand advanced protocol collectors.
          </p>
        </div>
        <HelpTooltip
          title="Discovery Presets & Mobile Endpoints"
          body="Quick discovery uses ICMP/TCP fallback, ARP MAC lookup, and mDNS/SSDP to detect laptops, printers, and mobile phones (iPhone/iPad/Android). Standard maps switchports via SNMP; Endpoint intelligence collects hardware & software via SSH/WinRM. Note: iOS/Android phones block unauthenticated hardware/app scans over Wi-Fi unless enrolled in MDM or authorized ADB."
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        {DEPTH_PRESETS.map((preset) => {
          const active = selectedDepth === preset.id;
          const Icon =
            preset.id === "quick_discovery"
              ? Radar
              : preset.id === "standard_inventory"
              ? Network
              : preset.id === "endpoint_intelligence"
              ? Cpu
              : preset.id === "industrial_ot"
              ? Shield
              : Activity;
          const impactTone =
            preset.impact === "High"
              ? "text-amber-700 dark:text-[#FBBF24]"
              : preset.impact === "Medium"
              ? "text-cyan-700 dark:text-[#38BDF8]"
              : "text-emerald-700 dark:text-[#34D399]";

          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onSelectDepth(preset)}
              className={`text-left p-3 rounded-xl border transition-colors cursor-pointer space-y-1.5 ${
                active
                  ? "border-cyan-500 dark:border-[#38BDF8] bg-cyan-50/75 dark:bg-[#38BDF8]/12"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/55 hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2 min-w-0">
                <span className="inline-flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] min-w-0">
                  <Icon className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8] shrink-0" />
                  <span className="truncate">{preset.title}</span>
                </span>
                <span className={`text-[11px] font-mono font-semibold shrink-0 whitespace-nowrap ${impactTone}`}>
                  {preset.impact} Impact
                </span>
              </div>
              <p className="text-[11px] text-slate-600 dark:text-[#CBD5E1] line-clamp-2 leading-snug">
                {preset.subtitle}
              </p>
              <div className="text-[11px] text-cyan-700 dark:text-[#38BDF8] truncate">{preset.credHint}</div>
            </button>
          );
        })}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] overflow-hidden">
        <button
          type="button"
          onClick={onToggleAdvanced}
          className="w-full px-4 py-2.5 bg-slate-50 dark:bg-[#112654]/70 flex items-center justify-between text-xs font-medium text-slate-800 dark:text-[#E2E8F0] cursor-pointer"
        >
          <span>Advanced Discovery Methods &amp; Port Lists ({selectedMethods.length} active)</span>
          {showAdvanced ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showAdvanced && (
          <div className="p-4 space-y-4 bg-white dark:bg-[#0A1838]">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {capabilities.map((cap) => {
                const checked = selectedMethods.includes(cap.id);
                return (
                  <label
                    key={cap.id}
                    className={`flex items-start gap-2.5 p-3 rounded-xl border cursor-pointer transition-colors ${
                      checked
                        ? "border-cyan-500/60 dark:border-[#38BDF8]/60 bg-cyan-50/50 dark:bg-[#38BDF8]/10"
                        : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/40 dark:bg-[#112654]/40"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => onToggleMethod(cap.id)}
                      className="mt-0.5 accent-[#22D3EE]"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">{cap.name}</span>
                        <StatusLabel
                          tone={cap.available ? "nominal" : "warning"}
                          label={cap.available ? "Ready" : cap.requiresElevation ? "Fallback" : "Absent"}
                        />
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-0.5">{cap.details}</p>
                    </div>
                  </label>
                );
              })}
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <label htmlFor="wizard-ports-input" className="text-xs font-medium text-slate-700 dark:text-[#E2E8F0]">
                  TCP/UDP Ports
                </label>
                <div className="flex items-center gap-2 text-[11px] flex-wrap">
                  {PORT_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => onPortsChange(preset.ports)}
                      className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer whitespace-nowrap"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
              <input
                id="wizard-ports-input"
                type="text"
                value={portsInput}
                onChange={(e) => onPortsChange(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
