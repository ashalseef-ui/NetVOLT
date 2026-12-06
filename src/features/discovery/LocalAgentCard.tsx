import React, { useEffect, useRef, useState } from "react";
import { PYTHON_LOCAL_AGENT_SCRIPT } from "../../../shared/agentScript";
import { apiFetch, downloadTextFile } from "../../shared/api/client";
import { formatHumanError } from "../../shared/utils/cockpit";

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
  const [agentToken, setAgentToken] = useState("");
  const [agentStatus, setAgentStatus] = useState<any>(null);
  const [agentScan, setAgentScan] = useState<any>(null);
  const [pendingImportResult, setPendingImportResult] = useState<{ devices: any[]; scan: any } | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);

  const clearPollTimer = () => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    pollAbortRef.current?.abort();
    pollAbortRef.current = null;
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearPollTimer();
    };
  }, []);

  const authHeaders = (): Record<string, string> =>
    agentToken.trim() ? { "X-NetVOLT-Token": agentToken.trim() } : {};

  const checkLocalAgent = async () => {
    try {
      const r = await fetch("http://127.0.0.1:8765/health", {
        headers: authHeaders(),
      });
      const d = await r.json().catch(() => ({}));
      if (!mountedRef.current) return;
      if (!r.ok) {
        setAgentStatus({ error: d.error || `Agent rejected request (${r.status})` });
        return;
      }
      setAgentStatus(d);
      if (d.suggested_cidr) onSuggestedTarget(d.suggested_cidr);
    } catch {
      if (!mountedRef.current) return;
      setAgentStatus({
        error: `Local Agent not reachable at http://127.0.0.1:8765 (run with --allow-origin ${window.location.origin})`,
      });
    }
  };

  const runLocalAgentScan = async () => {
    onError(null);
    setPendingImportResult(null);
    clearPollTimer();
    const controller = new AbortController();
    pollAbortRef.current = controller;

    try {
      const targets = targetInput.split(",").map((s) => s.trim()).filter(Boolean);
      const r = await fetch("http://127.0.0.1:8765/scan", {
        method: "POST",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(),
        },
        body: JSON.stringify({
          targets,
          methods: ["icmp", "ports", "snmp", "arp"],
          ports: portsInput,
          snmp_community: snmpCommunity,
        }),
      });
      const job = await r.json().catch(() => ({}));
      if (!mountedRef.current || controller.signal.aborted) return;
      if (!r.ok) {
        onError(job.error || `Local Agent rejected scan (${r.status})`);
        return;
      }
      setAgentScan(job);
      pollTimerRef.current = window.setInterval(async () => {
        if (!mountedRef.current || controller.signal.aborted) {
          clearPollTimer();
          return;
        }
        try {
          const sr = await fetch(`http://127.0.0.1:8765/scan/${encodeURIComponent(job.id)}`, {
            signal: controller.signal,
            headers: authHeaders(),
          });
          const sd = await sr.json().catch(() => ({}));
          if (!mountedRef.current || controller.signal.aborted) return;
          if (!sr.ok) {
            clearPollTimer();
            onError(sd.error || `Local Agent polling failed (${sr.status})`);
            return;
          }
          setAgentScan(sd);
          if (sd.status !== "running") {
            clearPollTimer();
            if (Array.isArray(sd.devices) && sd.devices.length > 0) {
              try {
                await apiFetch("/api/devices/import", {
                  method: "POST",
                  body: JSON.stringify({ devices: sd.devices, scan: sd }),
                });
                if (!mountedRef.current) return;
                await onRefreshAll();
              } catch (importErr: unknown) {
                if (!mountedRef.current) return;
                setPendingImportResult({ devices: sd.devices, scan: sd });
                onError(
                  `${formatHumanError(importErr, "Failed to import local scan results")}. Download the fallback JSON below so your scan data is preserved.`
                );
              }
            }
          }
        } catch (err: any) {
          if (err?.name === "AbortError" || !mountedRef.current) return;
          clearPollTimer();
          onError(err?.message || "Lost connection while polling Local Agent");
        }
      }, 900);
    } catch (err: any) {
      if (err?.name === "AbortError" || !mountedRef.current) return;
      clearPollTimer();
      onError(err?.message || "Failed to contact Local Agent");
    }
  };

  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Local LAN Agent Bridge
      </h3>
      <p className="text-xs text-slate-600 dark:text-[#94A3B8]">
        Run <span className="font-mono">python3 netvolt_agent.py --allow-origin {typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:3000"}</span> on your workstation and paste the startup Agent Token below.
      </p>
      <input
        type="password"
        aria-label="Local Agent startup token"
        value={agentToken}
        onChange={(e) => setAgentToken(e.target.value)}
        placeholder="Paste Agent Auth Token printed at startup..."
        className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
      />
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => downloadTextFile("netvolt_agent.py", PYTHON_LOCAL_AGENT_SCRIPT, "text/x-python")}
          className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.05] cursor-pointer"
        >
          Download Agent (.py)
        </button>
        <button
          type="button"
          onClick={() => void checkLocalAgent()}
          className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-lg hover:bg-slate-100 dark:hover:bg-white/[0.05] cursor-pointer"
        >
          Check Agent
        </button>
        {agentStatus && !agentStatus.error && (
          <button
            type="button"
            onClick={() => void runLocalAgentScan()}
            className="px-3 py-1.5 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-lg cursor-pointer"
          >
            Run Via Agent
          </button>
        )}
        {pendingImportResult && (
          <button
            type="button"
            onClick={() =>
              downloadTextFile(
                `netvolt-agent-scan-${Date.now()}.json`,
                JSON.stringify(pendingImportResult, null, 2),
                "application/json;charset=utf-8"
              )
            }
            className="px-3 py-1.5 text-xs font-semibold border border-amber-400/50 bg-amber-50 dark:bg-amber-500/15 text-amber-800 dark:text-[#FBBF24] rounded-lg cursor-pointer"
          >
            Download Scan JSON Fallback ({pendingImportResult.devices.length})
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
        <div className="text-xs font-mono text-cyan-700 dark:text-[#38BDF8]">
          Agent: {agentScan.progress}% — {agentScan.stage}
        </div>
      )}
    </div>
  );
};
