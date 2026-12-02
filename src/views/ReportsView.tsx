import React, { useEffect, useState } from "react";
import { Database, Download, FileText, Shield, Sparkles, Upload } from "lucide-react";
import { apiFetch, downloadBlobFromApi, downloadTextFile, getAuthToken } from "../api/client";

interface ReportsViewProps {
  onRefreshAll: () => Promise<void>;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ onRefreshAll }) => {
  const [settings, setSettings] = useState<any>(null);
  const [runtimeInfo, setRuntimeInfo] = useState<any>(null);
  const [aiStatus, setAiStatus] = useState<{ enabled: boolean; model: string }>({
    enabled: false,
    model: "gemini-4-hydrogen",
  });
  const [aiOutput, setAiOutput] = useState<string>("");
  const [aiLoading, setAiLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Admin auth & password rotation
  const [adminUser, setAdminUser] = useState("");
  const [adminPass, setAdminPass] = useState("");
  const [curPass, setCurPass] = useState("");
  const [nextPass, setNextPass] = useState("");
  const [authStatus, setAuthStatus] = useState<any>(null);

  const loadMeta = async () => {
    const [sRes, aRes, aiRes] = await Promise.all([
      apiFetch("/api/settings"),
      apiFetch("/api/auth/status"),
      apiFetch("/api/ai/status"),
    ]);
    setSettings(sRes.settings);
    setRuntimeInfo(sRes.runtime);
    setAuthStatus(aRes);
    setAiStatus(aiRes);
  };

  useEffect(() => {
    void loadMeta();
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const updated = await apiFetch("/api/settings", {
      method: "PUT",
      body: JSON.stringify(settings),
    });
    setSettings(updated);
    setStatusMsg("Retention & concurrency settings saved.");
  };

  const handleRestoreBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setStatusMsg(null);
    const arr = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
    const dataBase64 = btoa(binary);
    try {
      const res = await apiFetch("/api/backup/import", {
        method: "POST",
        body: JSON.stringify({ dataBase64 }),
      });
      setStatusMsg(`Database backup restored (${res.size_bytes} bytes).`);
      await onRefreshAll();
    } catch (err: any) {
      setStatusMsg(err?.message || "Restore failed");
    }
  };

  const handleSetupAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    try {
      await apiFetch("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify({ username: adminUser, password: adminPass }),
      });
      await apiFetch("/api/auth/require-auth", {
        method: "POST",
        body: JSON.stringify({ enabled: true }),
      });
      setAdminUser("");
      setAdminPass("");
      setStatusMsg("Admin account initialized and login protection enabled.");
      await loadMeta();
    } catch (err: any) {
      setStatusMsg(err?.message || "Setup failed");
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    try {
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ currentPassword: curPass, newPassword: nextPass }),
      });
      setCurPass("");
      setNextPass("");
      setStatusMsg("Master login password updated.");
      await loadMeta();
    } catch (err: any) {
      setStatusMsg(err?.message || "Password update failed");
    }
  };

  const handleRunAi = async () => {
    setAiLoading(true);
    setAiOutput("");
    try {
      const res = await apiFetch("/api/ai/analyze", { method: "POST" });
      setAiOutput(res.analysis);
    } catch (err: any) {
      setAiOutput(err?.message || "AI analysis failed");
    } finally {
      setAiLoading(false);
    }
  };

  const openReport = async (type: "inventory" | "licenses" | "changes") => {
    const token = getAuthToken();
    const res = await fetch(`/api/export/report?type=${type}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const html = await res.text();
    downloadTextFile(`netvolt-${type}-report.html`, html, "text/html;charset=utf-8");
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Reports, Database Backup & Security
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Export escaped audit reports, manage SQLite backups outside the app bundle, and configure retention limits.
        </p>
      </div>

      {statusMsg && (
        <div className="p-3 text-xs font-medium text-[#2563EB] bg-blue-50 dark:bg-blue-950/30 border border-[#2563EB]/40 rounded-md">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Audit Reports */}
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-[#2563EB]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Audit Exports & Printable HTML Reports
            </h2>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/csv", "netvolt-inventory.csv")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              Inventory CSV (Escaped)
            </button>
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              Full Snapshot JSON
            </button>
            <button
              type="button"
              onClick={() => void openReport("inventory")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              HTML Inventory Report
            </button>
            <button
              type="button"
              onClick={() => void openReport("licenses")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              HTML License Compliance
            </button>
            <button
              type="button"
              onClick={() => void openReport("changes")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              HTML Change Timeline
            </button>
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml")}
              className="px-3 py-2 border border-[#E2E8F0] dark:border-[#334155] rounded-md text-left hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              Topology GraphML
            </button>
          </div>
        </div>

        {/* SQLite Backup & Restore */}
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-[#2563EB]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              SQLite Storage & One-Click Backup
            </h2>
          </div>
          {runtimeInfo && (
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300 space-y-1">
              <div>Engine: {runtimeInfo.engine} · Node v{runtimeInfo.nodeVersion}</div>
              <div className="truncate" title={runtimeInfo.dbPath}>DB Path: {runtimeInfo.dbPath}</div>
            </div>
          )}
          <div className="flex items-center gap-3 flex-wrap text-xs">
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/backup/export", "netvolt-backup.db")}
              className="px-3 py-2 font-medium bg-[#2563EB] text-white rounded-md inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export SQLite Backup (.db)</span>
            </button>

            <label className="px-3 py-2 font-medium border border-[#E2E8F0] dark:border-[#334155] rounded-md inline-flex items-center gap-1.5 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800">
              <Upload className="w-3.5 h-3.5" />
              <span>Restore Backup (.db)</span>
              <input type="file" accept=".db,.sqlite" onChange={(e) => void handleRestoreBackup(e)} className="hidden" />
            </label>
          </div>
        </div>

        {/* Settings */}
        {settings && (
          <form
            onSubmit={handleSaveSettings}
            className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-3 text-xs"
          >
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Retention, Concurrency & Limits
            </h2>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">Stale After N Missed Scans</label>
                <input
                  type="number"
                  min={1}
                  value={settings.stale_after_scans}
                  onChange={(e) => setSettings({ ...settings, stale_after_scans: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Purge Stale After (Days)</label>
                <input
                  type="number"
                  min={1}
                  value={settings.purge_after_days}
                  onChange={(e) => setSettings({ ...settings, purge_after_days: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Snapshots Kept Per Asset</label>
                <input
                  type="number"
                  min={2}
                  value={settings.snapshot_retention}
                  onChange={(e) => setSettings({ ...settings, snapshot_retention: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Max Scan Concurrency (Parallel Hosts)</label>
                <input
                  type="number"
                  min={1}
                  max={1024}
                  value={settings.scan_concurrency}
                  onChange={(e) => setSettings({ ...settings, scan_concurrency: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Max CIDR Hosts Per Scan</label>
                <input
                  type="number"
                  min={16}
                  max={65536}
                  value={settings.max_cidr_hosts}
                  onChange={(e) => setSettings({ ...settings, max_cidr_hosts: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
              </div>
            </div>
            <button
              type="submit"
              className="px-4 py-2 font-medium bg-slate-900 dark:bg-slate-700 text-white rounded-md cursor-pointer"
            >
              Save Settings
            </button>
          </form>
        )}

        {/* Access Control & Optional AI */}
        <div className="space-y-6">
          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#2563EB]" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Master Login &amp; Host Binding
              </h2>
            </div>
            {authStatus && (
              <div className="font-mono text-slate-500 space-y-1">
                <div>
                  Bind: {authStatus.bind_host} · Master Login:{" "}
                  {authStatus.requires_auth ? "Active" : "Disabled"}
                </div>
                {authStatus.using_default_password && (
                  <div className="text-[#D97706]">
                    Default admin/admin password active — change password below.
                  </div>
                )}
              </div>
            )}
            {authStatus?.needs_admin_setup ? (
              <form onSubmit={handleSetupAdmin} className="grid grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="Admin username"
                  value={adminUser}
                  onChange={(e) => setAdminUser(e.target.value)}
                  className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
                <input
                  type="password"
                  placeholder="Password (min 6)"
                  value={adminPass}
                  onChange={(e) => setAdminPass(e.target.value)}
                  className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
                >
                  Enable Auth
                </button>
              </form>
            ) : (
              <form onSubmit={handleChangePassword} className="grid grid-cols-3 gap-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={curPass}
                  onChange={(e) => setCurPass(e.target.value)}
                  className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
                <input
                  type="password"
                  placeholder="New password (min 6)"
                  value={nextPass}
                  onChange={(e) => setNextPass(e.target.value)}
                  className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
                >
                  Update Password
                </button>
              </form>
            )}
          </div>

          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-[#2563EB]" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Optional AI Infrastructure Advisor
                </h2>
              </div>
              <span className="font-mono text-slate-500">
                {aiStatus.enabled ? `Model: ${aiStatus.model}` : "Offline / Disabled"}
              </span>
            </div>
            {!aiStatus.enabled ? (
              <p className="text-slate-500">
                No `GEMINI_API_KEY` configured. All discovery, topology, switchport tracing, and CMDB features run 100% locally offline.
              </p>
            ) : (
              <>
                <button
                  type="button"
                  disabled={aiLoading}
                  onClick={() => void handleRunAi()}
                  className="px-3 py-1.5 font-medium bg-[#2563EB] text-white rounded-md cursor-pointer disabled:opacity-60"
                >
                  {aiLoading ? "Analyzing..." : "Analyze Topology & Security Posture"}
                </button>
                {aiOutput && (
                  <pre className="p-3 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded whitespace-pre-wrap max-h-60 overflow-y-auto">
                    {aiOutput}
                  </pre>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
