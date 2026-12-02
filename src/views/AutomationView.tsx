import React, { useEffect, useState } from "react";
import { Terminal, Play, ShieldAlert, CheckCircle2, Clock, FileCode, Cpu, ArrowRight } from "lucide-react";
import { apiFetch } from "../api/client";
import { Asset, CredentialSummary } from "../types/netvolt";

export const AutomationView: React.FC = () => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [backups, setBackups] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [driver, setDriver] = useState<string>("cisco_ios");
  const [credId, setCredId] = useState<string>("");
  const [commandsInput, setCommandsInput] = useState<string>("show version\nshow ip interface brief");
  const [activeJobResult, setActiveJobResult] = useState<any | null>(null);
  const [selectedBackup, setSelectedBackup] = useState<any | null>(null);
  const [napalmFacts, setNapalmFacts] = useState<any | null>(null);
  const [napalmLoading, setNapalmLoading] = useState(false);
  const [selectedAssetForNapalm, setSelectedAssetForNapalm] = useState<string>("");

  const loadData = async () => {
    try {
      const [astRes, credRes, bakRes, jobRes] = await Promise.all([
        apiFetch<Asset[]>("/api/devices"),
        apiFetch<{ profiles: CredentialSummary[] }>("/api/credentials"),
        apiFetch<any[]>("/api/automation/backups"),
        apiFetch<any[]>("/api/automation/jobs"),
      ]);
      setAssets(astRes || []);
      setCredentials(credRes.profiles || []);
      setBackups(bakRes || []);
      setJobs(jobRes || []);
      if (astRes.length > 0 && !selectedAssetForNapalm) {
        setSelectedAssetForNapalm(astRes[0].id);
      }
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRunCli = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedAssetIds.length === 0) {
      alert("Please select at least one target asset.");
      return;
    }
    const cmds = commandsInput
      .split("\n")
      .map((c) => c.trim())
      .filter(Boolean);
    if (cmds.length === 0) {
      alert("Please enter at least one CLI command.");
      return;
    }

    setLoading(true);
    setActiveJobResult(null);
    try {
      const res = await apiFetch("/api/automation/run-cli", {
        method: "POST",
        body: JSON.stringify({
          target_asset_ids: selectedAssetIds,
          commands: cmds,
          driver,
          credential_profile_id: credId || null,
        }),
      });
      setActiveJobResult(res);
      loadData();
    } catch (err: any) {
      alert(err.message || "CLI automation batch failed");
    } finally {
      setLoading(false);
    }
  };

  const handleFetchNapalm = async (assetId: string) => {
    if (!assetId) return;
    setNapalmLoading(true);
    setNapalmFacts(null);
    try {
      const res = await apiFetch(`/api/automation/napalm-facts/${assetId}`);
      setNapalmFacts(res);
    } catch (err: any) {
      alert(err.message || "Failed to fetch NAPALM normalized facts");
    } finally {
      setNapalmLoading(false);
    }
  };

  return (
    <div className="p-6 space-y-6 max-w-[1600px] mx-auto text-slate-900 dark:text-slate-100">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Terminal className="w-7 h-7 text-blue-600 dark:text-blue-400" />
            Network Automation & CLI Engine
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Netmiko & Scrapli multi-vendor CLI automation, NAPALM normalized getters, and config backup vault.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* CLI Batch Runner */}
        <div className="lg:col-span-2 bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-xl p-6 shadow-sm space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Play className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
            Multi-Vendor CLI Batch Runner (Netmiko / Scrapli)
          </h2>

          <form onSubmit={handleRunCli} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                  Device Driver / OS Platform
                </label>
                <select
                  value={driver}
                  onChange={(e) => setDriver(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-sm"
                >
                  <option value="cisco_ios">Cisco IOS / IOS-XE</option>
                  <option value="cisco_nxos">Cisco NX-OS</option>
                  <option value="arista_eos">Arista EOS</option>
                  <option value="juniper_junos">Juniper Junos</option>
                  <option value="linux">Linux Server (Bash SSH)</option>
                  <option value="mikrotik_routeros">MikroTik RouterOS</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                  SSH Credential Profile
                </label>
                <select
                  value={credId}
                  onChange={(e) => setCredId(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-sm"
                >
                  <option value="">Default / Auto-detect SSH</option>
                  {credentials.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.kind})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Target Assets ({selectedAssetIds.length} selected)
                </label>
                <div className="space-x-2">
                  <button
                    type="button"
                    onClick={() => setSelectedAssetIds(assets.map((a) => a.id))}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    Select All
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedAssetIds([])}
                    className="text-xs text-slate-500 hover:underline cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="max-h-36 overflow-y-auto border border-slate-200 dark:border-slate-700 rounded-lg p-2 space-y-1 bg-slate-50 dark:bg-slate-900/50">
                {assets.length === 0 ? (
                  <p className="text-xs text-slate-400 italic p-2">No discovered assets available.</p>
                ) : (
                  assets.map((a) => (
                    <label key={a.id} className="flex items-center gap-2 text-xs p-1 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedAssetIds.includes(a.id)}
                        onChange={(e) => {
                          if (e.target.checked) setSelectedAssetIds([...selectedAssetIds, a.id]);
                          else setSelectedAssetIds(selectedAssetIds.filter((id) => id !== a.id));
                        }}
                        className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                      />
                      <span className="font-mono font-medium">{a.ip}</span>
                      <span className="text-slate-500 dark:text-slate-400">({a.hostname || "Unnamed"})</span>
                      <span className="ml-auto uppercase text-[10px] px-1.5 py-0.5 bg-slate-200 dark:bg-slate-800 rounded font-semibold">
                        {a.role}
                      </span>
                    </label>
                  ))
                )}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  CLI Commands (one per line)
                </label>
                <div className="space-x-2">
                  <button
                    type="button"
                    onClick={() => setCommandsInput("show version\nshow ip interface brief\nshow lldp neighbors")}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Load Info Template
                  </button>
                  <button
                    type="button"
                    onClick={() => setCommandsInput("show running-config")}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Backup Running Config
                  </button>
                </div>
              </div>
              <textarea
                rows={4}
                value={commandsInput}
                onChange={(e) => setCommandsInput(e.target.value)}
                placeholder="Enter CLI commands..."
                className="w-full px-3 py-2 font-mono text-xs bg-slate-900 text-slate-100 border border-slate-700 rounded-lg focus:ring-2 focus:ring-blue-500 outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-700 text-white font-medium rounded-lg text-sm flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-50"
            >
              <Play className="w-4 h-4 fill-current" />
              {loading ? "Executing CLI Automation..." : "Run CLI Batch & Capture Configs"}
            </button>
          </form>

          {activeJobResult && (
            <div className="mt-4 p-4 border border-emerald-200 dark:border-emerald-800 bg-emerald-50/50 dark:bg-emerald-950/20 rounded-xl space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  Job Completed: {activeJobResult.name}
                </span>
                <span className="text-xs font-mono text-slate-500">{activeJobResult.created_at}</span>
              </div>
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {activeJobResult.result?.results?.map((r: any, i: number) => (
                  <div key={i} className="bg-slate-900 text-slate-100 p-3 rounded-lg font-mono text-xs space-y-1">
                    <div className="text-blue-400 font-semibold">
                      [{r.ip}] {r.hostname} {r.success ? "✓ Success" : "✗ Failed"}
                    </div>
                    {r.success ? (
                      r.outputs?.map((o: any, j: number) => (
                        <div key={j} className="text-slate-300 whitespace-pre-wrap border-t border-slate-800 pt-1 mt-1">
                          <span className="text-emerald-400">&gt; {o.command}</span>
                          <div>{o.output}</div>
                        </div>
                      ))
                    ) : (
                      <div className="text-rose-400">{r.error}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* NAPALM Normalized Getters */}
        <div className="bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-xl p-6 shadow-sm space-y-4 flex flex-col">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Cpu className="w-5 h-5 text-indigo-600 dark:text-indigo-400" />
            NAPALM Normalized Getters
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Fetch vendor-agnostic normalized device facts, interface states, and LLDP neighbors.
          </p>

          <div className="space-y-3 flex-1 flex flex-col">
            <div>
              <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                Select Asset for NAPALM Facts
              </label>
              <div className="flex gap-2">
                <select
                  value={selectedAssetForNapalm}
                  onChange={(e) => setSelectedAssetForNapalm(e.target.value)}
                  className="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-sm"
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.ip} ({a.hostname || a.role})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={napalmLoading || !selectedAssetForNapalm}
                  onClick={() => handleFetchNapalm(selectedAssetForNapalm)}
                  className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium rounded-lg transition-colors cursor-pointer disabled:opacity-50"
                >
                  {napalmLoading ? "Fetching..." : "Get Facts"}
                </button>
              </div>
            </div>

            <div className="flex-1 bg-slate-900 text-slate-100 rounded-xl p-4 font-mono text-xs overflow-y-auto max-h-[380px]">
              {napalmFacts ? (
                <pre className="whitespace-pre-wrap">{JSON.stringify(napalmFacts, null, 2)}</pre>
              ) : (
                <span className="text-slate-500 italic">Select an asset and click 'Get Facts' to inspect NAPALM normalized structure.</span>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Config Backup Vault & History */}
      <div className="bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-xl p-6 shadow-sm space-y-4">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <FileCode className="w-5 h-5 text-purple-600 dark:text-purple-400" />
          Configuration Backup Vault ({backups.length})
        </h2>

        {backups.length === 0 ? (
          <p className="text-sm text-slate-500 italic py-4 text-center">
            No automated running-config backups captured yet. Run a CLI batch with <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">show running-config</code> to populate the vault.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-700 text-xs font-semibold uppercase text-slate-500">
                  <th className="py-3 px-4">Device IP / Hostname</th>
                  <th className="py-3 px-4">Config Hash</th>
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {backups.map((bak) => (
                  <tr key={bak.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <td className="py-3 px-4 font-mono font-medium">
                      {bak.asset_ip} <span className="text-slate-400 text-xs">({bak.hostname})</span>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-purple-600 dark:text-purple-400">{bak.config_hash}</td>
                    <td className="py-3 px-4 text-xs text-slate-500">{bak.created_at}</td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedBackup(bak)}
                        className="px-3 py-1 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-medium rounded-md transition-colors cursor-pointer"
                      >
                        View Config
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* View Config Modal */}
      {selectedBackup && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-xl w-full max-w-3xl max-h-[85vh] flex flex-col shadow-2xl">
            <div className="p-4 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between">
              <div>
                <h3 className="font-bold text-base">Running Config: {selectedBackup.hostname || selectedBackup.asset_ip}</h3>
                <p className="text-xs text-slate-500 font-mono">Captured: {selectedBackup.created_at} · SHA256 Hash: {selectedBackup.config_hash}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedBackup(null)}
                className="px-3 py-1 text-xs bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 rounded-md cursor-pointer"
              >
                Close
              </button>
            </div>
            <div className="p-4 flex-1 overflow-y-auto bg-slate-900 text-slate-100 font-mono text-xs whitespace-pre-wrap">
              {selectedBackup.config_text}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
