import React, { useState } from "react";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../../shared/agentScript";
import { apiFetch, downloadTextFile } from "../../api/client";

interface LocalAgentCardProps {
  targetInput: string;
  portsInput: string;
  snmpCommunity: string;
  onSuggestedTarget: (cidr: string) => void;
  onError: (msg: string | null) => void;
  onRefreshAll: () => Promise<void>;
}

export const LocalAgentCard: React.FC<LocalAgentCardProps> = ({
  targetInput,
  portsInput,
  snmpCommunity,
  onSuggestedTarget,
  onError,
  onRefreshAll,
}) => {
  const [agentStatus, setAgentStatus] = useState<any>(null);
  const [agentScan, setAgentScan] = useState<any>(null);

  const checkLocalAgent = async () => {
    try {
      const r = await fetch("http://127.0.0.1:8765/health");
      const d = await r.json();
      setAgentStatus(d);
      if (d.suggested_cidr) onSuggestedTarget(d.suggested_cidr);
    } catch {
      setAgentStatus({ error: "Local Agent not detected at http://127.0.0.1:8765" });
    }
  };

  const runLocalAgentScan = async () => {
    onError(null);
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
      onError(err?.message || "Failed to contact Local Agent");
    }
  };

  return (
    <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-3">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Local LAN Agent Bridge
      </h3>
      <p className="text-xs text-slate-600 dark:text-[#94A3B8]">
        Run <span className="font-mono">netvolt_agent.py</span> on your workstation to scan private RFC1918 LAN IPs and sync telemetry securely.
      </p>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => downloadTextFile("netvolt_agent.py", PYTHON_LOCAL_AGENT_SCRIPT, "text/x-python")}
          className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.05] cursor-pointer"
        >
          Download Agent (.py)
        </button>
        <button
          type="button"
          onClick={() => void checkLocalAgent()}
          className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-white/[0.1] rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.05] cursor-pointer"
        >
          Check Agent
        </button>
        {agentStatus && !agentStatus.error && (
          <button
            type="button"
            onClick={() => void runLocalAgentScan()}
            className="px-3 py-1.5 text-xs font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-lg cursor-pointer"
          >
            Run Via Agent
          </button>
        )}
      </div>
      {agentStatus && (
        <div className="text-xs font-mono text-slate-600 dark:text-[#94A3B8]">
          {agentStatus.error
            ? agentStatus.error
            : `Connected: ${agentStatus.local_ip} (${agentStatus.suggested_cidr})`}
        </div>
      )}
      {agentScan && (
        <div className="text-xs font-mono text-cyan-700 dark:text-[#22D3EE]">
          Agent: {agentScan.progress}% — {agentScan.stage}
        </div>
      )}
    </div>
  );
};
