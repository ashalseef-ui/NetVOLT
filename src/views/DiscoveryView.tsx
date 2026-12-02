import React, { useEffect, useState } from "react";
import { CalendarClock, Play, Plus, Square, Trash2, UploadCloud } from "lucide-react";
import {
  CredentialSummary,
  LocalInterfaceInfo,
  ScanMethod,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  Subnet,
} from "../types/netvolt";
import { apiFetch, downloadTextFile } from "../api/client";
import { StatusLabel } from "../components/common/StatusLabel";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../shared/agentScript";

interface DiscoveryViewProps {
  subnets: Subnet[];
  scans: ScanTask[];
  capabilities: ScannerCapability[];
  credentials: CredentialSummary[];
  schedules: ScanSchedule[];
  interfaces: LocalInterfaceInfo[];
  isCloudContainer: boolean;
  initialTarget?: string;
  onRefreshAll: () => Promise<void>;
}

export const DiscoveryView: React.FC<DiscoveryViewProps> = ({
  subnets,
  scans,
  capabilities,
  credentials,
  schedules,
  interfaces,
  isCloudContainer,
  initialTarget,
  onRefreshAll,
}) => {
  const defaultCidr =
    initialTarget ||
    subnets[0]?.cidr ||
    interfaces.find((i) => !i.internal && i.cidr)?.cidr ||
    "127.0.0.1";

  const [targetInput, setTargetInput] = useState(defaultCidr);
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

  // Subnet form
  const [subnetName, setSubnetName] = useState("");
  const [subnetCidr, setSubnetCidr] = useState("");
  const [subnetVlan, setSubnetVlan] = useState("");

  // Schedule form
  const [schName, setSchName] = useState("");
  const [schTarget, setSchTarget] = useState("");
  const [schInterval, setSchInterval] = useState(60);

  // Local LAN Agent bridge
  const [agentStatus, setAgentStatus] = useState<any>(null);
  const [agentScan, setAgentScan] = useState<any>(null);

  useEffect(() => {
    if (initialTarget) setTargetInput(initialTarget);
  }, [initialTarget]);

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
    await apiFetch(`/api/scan/${id}/cancel`, { method: "POST" });
    await onRefreshAll();
  };

  const handleCreateSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subnetName.trim() || !subnetCidr.trim()) return;
    await apiFetch("/api/subnets", {
      method: "POST",
      body: JSON.stringify({
        name: subnetName,
        cidr: subnetCidr,
        vlan_id: subnetVlan ? Number(subnetVlan) : null,
      }),
    });
    setSubnetName("");
    setSubnetCidr("");
    setSubnetVlan("");
    await onRefreshAll();
  };

  const handleDeleteSubnet = async (id: string) => {
    await apiFetch(`/api/subnets/${id}`, { method: "DELETE" });
    await onRefreshAll();
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schName.trim() || !schTarget.trim()) return;
    await apiFetch("/api/schedules", {
      method: "POST",
      body: JSON.stringify({
        name: schName,
        targets: schTarget.split(",").map((t) => t.trim()).filter(Boolean),
        methods: selectedMethods,
        ports: portsInput,
        credential_profile_id: selectedCredId || null,
        interval_minutes: Number(schInterval) || 60,
        enabled: true,
      }),
    });
    setSchName("");
    setSchTarget("");
    await onRefreshAll();
  };

  const handleDeleteSchedule = async (id: string) => {
    await apiFetch(`/api/schedules/${id}`, { method: "DELETE" });
    await onRefreshAll();
  };

  const checkLocalAgent = async () => {
    try {
      const r = await fetch("http://127.0.0.1:8765/health");
      const d = await r.json();
      setAgentStatus(d);
      if (d.suggested_cidr) setTargetInput(d.suggested_cidr);
    } catch {
      setAgentStatus({ error: "Local Agent not detected at http://127.0.0.1:8765" });
    }
  };

  const runLocalAgentScan = async () => {
    setScanError(null);
    try {
      const targets = targetInput.split(",").map((s) => s.trim()).filter(Boolean);
      const r = await fetch("http://127.0.0.1:8765/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targets,
          methods: ["icmp", "ports", "snmp", "scapy"],
          ports: portsInput,
          snmp_community: snmpCommunity,
        }),
      });
      const job = await r.json();
      setAgentScan(job);
      const timer = setInterval(async () => {
        const sr = await fetch(`http://127.0.0.1:8765/scan/${job.id}`);
        const sd = await sr.json();
        setAgentScan(sd);
        if (sd.status !== "running") {
          clearInterval(timer);
          if (Array.isArray(sd.devices) && sd.devices.length > 0) {
            await apiFetch("/api/devices/import", {
              method: "POST",
              body: JSON.stringify({ devices: sd.devices, scan: sd }),
            });
            await onRefreshAll();
          }
        }
      }, 900);
    } catch (err: any) {
      setScanError(err?.message || "Failed to contact Local Agent");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Discovery & Scheduler
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Configure agentless protocol suites, credential bindings, and recurring network audits.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Scan Launcher */}
        <div className="xl:col-span-2 bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-5">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            On-Demand Network Scan
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">
                Target IP / CIDR / Range
              </label>
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="10.10.102.0/24 or 192.168.1.1-50"
                className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">
                TCP Ports (Comma or Range)
              </label>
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
              Protocol & Collector Suite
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

          {/* Live Scan Progress & Logs */}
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

        {/* Right column: Local LAN Agent + Saved Subnets */}
        <div className="space-y-6">
          {isCloudContainer && (
            <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Local LAN Agent Bridge
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Run `netvolt_agent.py` on your workstation to scan private RFC1918 LAN IPs and sync results here.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => downloadTextFile("netvolt_agent.py", PYTHON_LOCAL_AGENT_SCRIPT, "text/x-python")}
                  className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Download Agent (.py)
                </button>
                <button
                  type="button"
                  onClick={() => void checkLocalAgent()}
                  className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Check Agent
                </button>
                {agentStatus && !agentStatus.error && (
                  <button
                    type="button"
                    onClick={() => void runLocalAgentScan()}
                    className="px-3 py-1.5 text-xs font-medium bg-[#2563EB] text-white rounded-md cursor-pointer"
                  >
                    Run Via Agent
                  </button>
                )}
              </div>
              {agentStatus && (
                <div className="text-xs font-mono text-slate-600 dark:text-slate-300">
                  {agentStatus.error
                    ? agentStatus.error
                    : `Connected: ${agentStatus.local_ip} (${agentStatus.suggested_cidr})`}
                </div>
              )}
              {agentScan && (
                <div className="text-xs font-mono text-slate-600 dark:text-slate-300">
                  Agent: {agentScan.progress}% — {agentScan.stage}
                </div>
              )}
            </div>
          )}

          {/* Saved Subnets */}
          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Saved Subnets & VLANs
            </h3>
            <form onSubmit={handleCreateSubnet} className="space-y-2.5">
              <input
                type="text"
                placeholder="Subnet Name (e.g. Corp LAN)"
                value={subnetName}
                onChange={(e) => setSubnetName(e.target.value)}
                className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
              />
              <div className="flex gap-2">
                <input
                  type="text"
                  placeholder="10.10.102.0/24"
                  value={subnetCidr}
                  onChange={(e) => setSubnetCidr(e.target.value)}
                  className="flex-1 px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
                />
                <input
                  type="number"
                  placeholder="VLAN"
                  value={subnetVlan}
                  onChange={(e) => setSubnetVlan(e.target.value)}
                  className="w-20 px-2 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
                />
              </div>
              <button
                type="submit"
                className="w-full py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-700 text-white rounded-md inline-flex items-center justify-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Subnet</span>
              </button>
            </form>

            <div className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
              {subnets.map((s) => (
                <div key={s.id} className="py-2.5 flex items-center justify-between gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => setTargetInput(s.cidr)}
                    className="text-left min-w-0 flex-1 cursor-pointer"
                  >
                    <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                      {s.name}
                    </div>
                    <div className="font-mono text-slate-500 dark:text-slate-400">
                      {s.cidr} {s.vlan_id ? `· VLAN ${s.vlan_id}` : ""}
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDeleteSubnet(s.id)}
                    aria-label="Delete subnet"
                    className="p-1 text-slate-400 hover:text-[#DC2626] cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Task Scheduler */}
      <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
        <div className="flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-[#2563EB]" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Recurring Task Scheduler
          </h2>
        </div>

        <form onSubmit={handleCreateSchedule} className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            placeholder="Schedule name (e.g. Hourly Core Poll)"
            value={schName}
            onChange={(e) => setSchName(e.target.value)}
            className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="text"
            placeholder="Target CIDR (10.10.102.0/24)"
            value={schTarget}
            onChange={(e) => setSchTarget(e.target.value)}
            className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="number"
            min={5}
            value={schInterval}
            onChange={(e) => setSchInterval(Number(e.target.value))}
            placeholder="Interval (min)"
            className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <button
            type="submit"
            className="px-4 py-2 text-xs font-medium bg-[#2563EB] text-white rounded-md cursor-pointer"
          >
            Create Schedule
          </button>
        </form>

        {schedules.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-t border-[#E2E8F0] dark:border-[#334155]">
              <thead>
                <tr className="text-slate-500 dark:text-slate-400 border-b border-[#E2E8F0] dark:border-[#334155]">
                  <th className="py-2.5 pr-4">Name</th>
                  <th className="py-2.5 pr-4">Targets</th>
                  <th className="py-2.5 pr-4">Interval</th>
                  <th className="py-2.5 pr-4">Next Run</th>
                  <th className="py-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                {schedules.map((sch) => (
                  <tr key={sch.id}>
                    <td className="py-2.5 pr-4 font-medium">{sch.name}</td>
                    <td className="py-2.5 pr-4 font-mono">{sch.targets.join(", ")}</td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums">{sch.interval_minutes} min</td>
                    <td className="py-2.5 pr-4 font-mono">{new Date(sch.next_run_at).toLocaleString()}</td>
                    <td className="py-2.5">
                      <button
                        type="button"
                        onClick={() => void handleDeleteSchedule(sch.id)}
                        className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
