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
  );
};
