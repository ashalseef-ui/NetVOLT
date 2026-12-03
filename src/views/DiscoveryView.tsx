import React, { useEffect, useState } from "react";
import { Play, RefreshCw, Square } from "lucide-react";
import { apiFetch } from "../api/client";
import { StatusLabel } from "../components/common/StatusLabel";
import {
  CredentialSummary,
  LocalInterfaceInfo,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  Subnet,
} from "../types/netvolt";
import { LocalAgentCard } from "./discovery/LocalAgentCard";
import { SavedSubnetsPanel } from "./discovery/SavedSubnetsPanel";
import { ScanSchedulesPanel } from "./discovery/ScanSchedulesPanel";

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
  onRefreshAll: () => Promise<void>;
}

const PORT_PRESETS = [
  { label: "IT Core", ports: "22,80,443,161,445,3389,5985,8080" },
  {
    label: "Endpoints",
    ports: "21,22,80,135,139,443,445,1433,3306,3389,5432,5900,5985,5986,8080",
  },
  {
    label: "Industrial / OT",
    ports: "22,80,102,161,443,502,554,623,1883,2222,4840,8883,20000,44818,47808",
  },
  {
    label: "Full Suite",
    ports:
      "21,22,23,80,102,135,139,161,443,445,502,554,623,1433,1883,2222,3306,3389,4840,5432,5900,5985,5986,8080,8443,8883,9100,20000,44818,47808",
  },
];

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
  const [scanError, setScanError] = useState<string | null>(null);
  const [largeScanCount, setLargeScanCount] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (initialTarget) {
      setTargetInput(initialTarget);
      setUserEditedTarget(true);
    }
  }, [initialTarget]);

  useEffect(() => {
    if (userEditedTarget) return;
    const preferred = computePreferredTarget(suggestedTargets, interfaces, subnets);
    if (preferred && (targetInput === "127.0.0.1" || !targetInput.trim() || preferred !== "127.0.0.1")) {
      setTargetInput(preferred);
    }
  }, [suggestedTargets, interfaces, subnets, userEditedTarget]);

  const handleAutoDetectNics = async () => {
    setDetectingNics(true);
    setScanError(null);
    try {
      const ctx = await apiFetch("/api/network-context");
      const freshTargets: string[] = ctx.suggestedTargets || [];
      const freshIfaces: LocalInterfaceInfo[] = ctx.interfaces || [];
      setTargetInput(computePreferredTarget(freshTargets, freshIfaces, subnets));
      setUserEditedTarget(false);
      await onRefreshAll();
    } catch (err: any) {
      setScanError(err?.message || "Failed to detect host NICs");
    } finally {
      setDetectingNics(false);
    }
  };

  const activeScan = scans.find((s) => s.status === "running") || scans[0] || null;

  const toggleMethod = (m: ScanMethod) => {
    setSelectedMethods((prev) =>
      prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]
    );
  };

  const handleLaunchScan = async (confirmLarge = false) => {
    setScanError(null);
    setLargeScanCount(null);
    setSubmitting(true);
    try {
      const targets = targetInput.split(",").map((s) => s.trim()).filter(Boolean);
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
    } catch (err: any) {
      if (err?.status === 409 && err?.payload?.requires_confirmation) {
        setLargeScanCount(err.payload.host_count);
      } else {
        setScanError(err?.message || "Failed to start scan");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelScan = async (id: string) => {
    setScanError(null);
    try {
      await apiFetch(`/api/scan/${encodeURIComponent(id)}/cancel`, { method: "POST" });
      await onRefreshAll();
    } catch (err: any) {
      setScanError(err?.message || "Failed to cancel running scan");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Discovery &amp; Scheduler
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Configure agentless protocol suites, credential bindings, and recurring network audits.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-5">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            On-Demand Network Scan
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <div className="flex items-center justify-between mb-1.5 gap-2">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                  Target IP / CIDR / Range
                </label>
                <button
                  type="button"
                  disabled={detectingNics}
                  onClick={() => void handleAutoDetectNics()}
                  className="text-[11px] text-[#2563EB] hover:underline inline-flex items-center gap-1 cursor-pointer disabled:opacity-60"
                >
                  <RefreshCw className={`w-3 h-3 ${detectingNics ? "animate-spin" : ""}`} />
                  <span>Detect Local NICs</span>
                </button>
              </div>
              <input
                type="text"
                value={targetInput}
                onChange={(e) => {
                  setTargetInput(e.target.value);
                  setUserEditedTarget(true);
                }}
                placeholder="Auto-detected local subnet or e.g. 192.168.1.0/24"
                className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
              />
              {localLanInterfaces.length > 0 && (
                <div className="mt-1.5 flex items-center gap-1.5 flex-wrap">
                  {localLanInterfaces.map((iface) => (
                    <button
                      key={`${iface.name}-${iface.address}`}
                      type="button"
                      onClick={() => {
                        setTargetInput(iface.cidr || iface.address);
                        setUserEditedTarget(true);
                      }}
                      className="px-2 py-0.5 text-[11px] font-mono border border-[#E2E8F0] dark:border-[#334155] rounded bg-slate-50 dark:bg-[#0F172A] text-slate-700 dark:text-slate-300 hover:border-[#2563EB] cursor-pointer"
                      title={`Local NIC ${iface.name} (${iface.address}) MAC ${iface.mac}`}
                    >
                      {iface.name}: {iface.cidr}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                  TCP Ports (Comma or Range)
                </label>
                <div className="flex items-center gap-1.5 text-[11px]">
                  {PORT_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => {
                        setPortsInput(preset.ports);
                        if (!selectedMethods.includes("ports")) {
                          setSelectedMethods((prev) => [...prev, "ports"]);
                        }
                      }}
                      className="text-[#2563EB] hover:underline cursor-pointer whitespace-nowrap"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
              <input
                type="text"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">
                Vault Credential Profile (SNMPv3 / SSH / WinRM)
              </label>
              <select
                aria-label="Vault credential profile"
                value={selectedCredId}
                onChange={(e) => setSelectedCredId(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
              >
                <option value="">None (use SNMP community below)</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.kind})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">
                Default SNMP v1/v2c Community
              </label>
              <input
                type="text"
                value={snmpCommunity}
                onChange={(e) => setSnmpCommunity(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300 mb-2">
              Protocol &amp; Collector Suite
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {capabilities.map((cap) => {
                const checked = selectedMethods.includes(cap.id);
                return (
                  <label
                    key={cap.id}
                    className={`flex items-start gap-2.5 p-3 rounded-md border cursor-pointer transition-colors ${
                      checked
                        ? "border-[#2563EB] bg-blue-50/50 dark:bg-blue-950/20"
                        : "border-[#E2E8F0] dark:border-[#334155]"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleMethod(cap.id)}
                      className="mt-0.5"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {cap.name}
                        </span>
                        <StatusLabel
                          tone={cap.available ? "nominal" : "warning"}
                          label={cap.available ? "Ready" : cap.requiresElevation ? "Fallback" : "Absent"}
                        />
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {cap.details}
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          {largeScanCount !== null && (
            <div className="p-4 border border-[#D97706] bg-amber-50 dark:bg-amber-950/30 rounded-md flex items-center justify-between gap-4">
              <div className="text-xs text-amber-900 dark:text-amber-200">
                Large subnet confirmation: this target expands to <span className="font-mono font-semibold">{largeScanCount}</span> hosts. Confirm to execute?
              </div>
              <button
                type="button"
                onClick={() => void handleLaunchScan(true)}
                className="px-3 py-1.5 text-xs font-medium bg-[#D97706] text-white rounded-md whitespace-nowrap cursor-pointer"
              >
                Confirm {largeScanCount} Hosts
              </button>
            </div>
          )}

          {scanError && (
            <div className="p-3 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md">
              {scanError}
            </div>
          )}

          <div className="flex items-center gap-3 flex-wrap">
            <button
              type="button"
              disabled={submitting}
              onClick={() => void handleLaunchScan(false)}
              className="px-4 py-2 text-xs font-medium text-white bg-[#2563EB] hover:bg-blue-700 rounded-md inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{submitting ? "Starting..." : "Start Host Discovery"}</span>
            </button>

            {activeScan && activeScan.status === "running" && (
              <button
                type="button"
                onClick={() => void handleCancelScan(activeScan.id)}
                className="px-3 py-2 text-xs font-medium text-[#DC2626] border border-[#DC2626]/40 rounded-md inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Square className="w-3.5 h-3.5" />
                <span>Cancel Active Scan</span>
              </button>
            )}
          </div>

          {activeScan && (
            <div className="pt-4 border-t border-[#E2E8F0] dark:border-[#334155] space-y-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-900 dark:text-slate-100">
                  {activeScan.stage}
                </span>
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {activeScan.progress}% · {activeScan.devices_found} found
                </span>
              </div>
              <div className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-[#2563EB] transition-all duration-150"
                  style={{ width: `${activeScan.progress}%` }}
                />
              </div>
              <div className="max-h-40 overflow-y-auto bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md p-3 font-mono text-[11px] space-y-1">
                {activeScan.logs.map((l, i) => (
                  <div key={i} className="text-slate-700 dark:text-slate-300">
                    <span className="text-slate-400">[{new Date(l.timestamp).toLocaleTimeString()}]</span>{" "}
                    <span className={l.level === "warn" ? "text-[#D97706]" : l.level === "error" ? "text-[#DC2626]" : "text-slate-500"}>
                      {l.level.toUpperCase()}
                    </span>{" "}
                    {l.message}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="space-y-6">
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
