import React, { useEffect, useState } from "react";
import { Database, Download, FileText, Shield, Sparkles, Upload } from "lucide-react";
import { apiFetch, downloadBlobFromApi, downloadTextFile, getAuthToken } from "../api/client";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { HelpTooltip } from "../components/common/HelpTooltip";
import { ToastMessage } from "../components/common/ToastContainer";
import { formatHumanError } from "../utils/cockpit";

interface ReportsViewProps {
  userRole?: "admin" | "viewer" | null;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefreshAll: () => Promise<void>;
}

export const ReportsView: React.FC<ReportsViewProps> = ({
  userRole = "admin",
  onNotify,
  onRefreshAll,
}) => {
  const [settings, setSettings] = useState<any>(null);
  const [runtimeInfo, setRuntimeInfo] = useState<any>(null);
  const [aiStatus, setAiStatus] = useState<{ enabled: boolean; model: string }>({
    enabled: false,
    model: "gemini-4-hydrogen",
  });
  const [aiOutput, setAiOutput] = useState<string>("");
  const [aiLoading, setAiLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [adminUser, setAdminUser] = useState("");
  const [adminPass, setAdminPass] = useState("");
  const [curPass, setCurPass] = useState("");
  const [nextPass, setNextPass] = useState("");
  const [authStatus, setAuthStatus] = useState<any>(null);
  const [pendingRestoreFile, setPendingRestoreFile] = useState<File | null>(null);

  const isViewer = userRole === "viewer";

  const loadMeta = async () => {
    const [sRes, aRes, aiRes] = await Promise.all([
      isViewer ? Promise.resolve(null) : apiFetch("/api/settings").catch(() => null),
      apiFetch("/api/auth/status"),
      apiFetch("/api/ai/status"),
    ]);
    if (sRes) {
      setSettings(sRes.settings);
      setRuntimeInfo(sRes.runtime);
    } else {
      setSettings(null);
      setRuntimeInfo(null);
    }
    setAuthStatus(aRes);
    setAiStatus(aiRes);
  };

  useEffect(() => {
    void loadMeta();
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer) return;
    try {
      const updated = await apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify(settings),
      });
      setSettings(updated);
      setStatusMsg("Retention & concurrency settings saved.");
      onNotify?.({ tone: "success", title: "Settings updated", detail: "Retention and scan concurrency limits saved." });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to update settings");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Settings save failed", detail: msg });
    }
  };

  const handleFileChosen = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || isViewer) return;
    setPendingRestoreFile(file);
    e.target.value = "";
  };

  const confirmRestoreBackup = async () => {
    if (!pendingRestoreFile || isViewer) return;
    const file = pendingRestoreFile;
    setPendingRestoreFile(null);
    setStatusMsg(null);
    try {
      const arr = new Uint8Array(await file.arrayBuffer());
      let binary = "";
      for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
      const dataBase64 = btoa(binary);
      const res = await apiFetch<{ size_bytes: number }>("/api/backup/import", {
        method: "POST",
        body: JSON.stringify({ dataBase64 }),
      });
      const msg = `Database backup restored (${res.size_bytes} bytes).`;
      setStatusMsg(msg);
      onNotify?.({ tone: "success", title: "SQLite backup restored", detail: msg });
      await onRefreshAll();
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Restore failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Restore failed", detail: msg });
    }
  };

  const handleSetupAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer) return;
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
      const msg = "Admin account initialized and login protection enabled.";
      setStatusMsg(msg);
      onNotify?.({ tone: "success", title: "Authentication enabled", detail: msg });
      await loadMeta();
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Setup failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Admin setup failed", detail: msg });
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer) return;
    setStatusMsg(null);
    try {
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ currentPassword: curPass, newPassword: nextPass }),
      });
      setCurPass("");
      setNextPass("");
      const msg = "Master login password updated.";
      setStatusMsg(msg);
      onNotify?.({ tone: "success", title: "Password rotated", detail: msg });
      await loadMeta();
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Password update failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Password update failed", detail: msg });
    }
  };

  const handleRunAi = async () => {
    setAiLoading(true);
    setAiOutput("");
    try {
      const res = await apiFetch<{ analysis: string }>("/api/ai/analyze", { method: "POST" });
      setAiOutput(res.analysis);
    } catch (err: unknown) {
      setAiOutput(formatHumanError(err, "AI analysis failed"));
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
    onNotify?.({ tone: "info", title: "Report exported", detail: `Downloaded netvolt-${type}-report.html` });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
          Reports, Database Backup &amp; Security
        </h1>
        <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
          Export escaped audit reports, manage SQLite backups outside the app bundle, and configure retention limits.
        </p>
      </div>

      {statusMsg && (
        <div className="p-3 text-xs font-medium text-cyan-700 dark:text-[#22D3EE] bg-cyan-50 dark:bg-[#22D3EE]/10 border border-cyan-300 dark:border-[#22D3EE]/30 rounded-xl">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Audit Exports &amp; Printable HTML Reports
            </h2>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/csv", "netvolt-inventory.csv")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              Inventory CSV (Escaped)
            </button>
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              Full Snapshot JSON
            </button>
            <button
              type="button"
              onClick={() => void openReport("inventory")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              HTML Inventory Report
            </button>
            <button
              type="button"
              onClick={() => void openReport("licenses")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              HTML License Compliance
            </button>
            <button
              type="button"
              onClick={() => void openReport("changes")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              HTML Change Timeline
            </button>
            <button
              type="button"
              onClick={() => void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml")}
              className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
            >
              Topology GraphML
            </button>
          </div>
        </div>

        <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              SQLite Storage &amp; One-Click Backup
            </h2>
          </div>
          {runtimeInfo && (
            <div className="text-xs font-mono text-slate-600 dark:text-[#94A3B8] space-y-1">
              <div>Engine: {runtimeInfo.engine} · Node v{runtimeInfo.nodeVersion}</div>
              <div className="truncate" title={runtimeInfo.dbPath}>DB Path: {runtimeInfo.dbPath}</div>
            </div>
          )}
          <div className="flex items-center gap-3 flex-wrap text-xs">
            {!isViewer ? (
              <>
                <button
                  type="button"
                  onClick={() => void downloadBlobFromApi("/api/backup/export", "netvolt-backup.db")}
                  className="px-3.5 py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export SQLite Backup (.db)</span>
                </button>

                <label className="px-3.5 py-2 font-medium border border-slate-200 dark:border-white/[0.1] rounded-xl inline-flex items-center gap-1.5 cursor-pointer hover:bg-slate-50 dark:hover:bg-white/[0.04] whitespace-nowrap">
                  <Upload className="w-3.5 h-3.5" />
                  <span>Restore Backup (.db)</span>
                  <input type="file" accept=".db,.sqlite" onChange={handleFileChosen} className="hidden" />
                </label>
              </>
            ) : (
              <p className="text-slate-500 dark:text-[#94A3B8]">
                Database backup export and restore require Administrator access.
              </p>
            )}
          </div>
        </div>

        {settings && (
          <form
            onSubmit={handleSaveSettings}
            className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-3 text-xs"
          >
            <div className="flex items-center gap-1.5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Retention, Concurrency &amp; Limits
              </h2>
              <HelpTooltip
                title="Scanner Safety & Lifecycle Limits"
                body="Lower scan concurrency on older OT/embedded networks or low-memory hosts. Stale thresholds flag missing endpoints before auto-purge."
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Stale After N Missed Scans</label>
                <input
                  type="number"
                  disabled={isViewer}
                  min={1}
                  value={settings.stale_after_scans}
                  onChange={(e) => setSettings({ ...settings, stale_after_scans: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Purge Stale After (Days)</label>
                <input
                  type="number"
                  disabled={isViewer}
                  min={1}
                  value={settings.purge_after_days}
                  onChange={(e) => setSettings({ ...settings, purge_after_days: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Snapshots Kept Per Asset</label>
                <input
                  type="number"
                  disabled={isViewer}
                  min={2}
                  value={settings.snapshot_retention}
                  onChange={(e) => setSettings({ ...settings, snapshot_retention: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Max Scan Concurrency</label>
                <input
                  type="number"
                  disabled={isViewer}
                  min={1}
                  max={1024}
                  value={settings.scan_concurrency}
                  onChange={(e) => setSettings({ ...settings, scan_concurrency: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                />
              </div>
              <div>
                <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">Max CIDR Hosts Per Scan</label>
                <input
                  type="number"
                  disabled={isViewer}
                  min={16}
                  max={65536}
                  value={settings.max_cidr_hosts}
                  onChange={(e) => setSettings({ ...settings, max_cidr_hosts: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                />
              </div>
            </div>
            {!isViewer && (
              <button
                type="submit"
                className="px-4 py-2 font-semibold bg-slate-900 dark:bg-[#12263A] border border-slate-200 dark:border-white/[0.12] text-white dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 rounded-xl cursor-pointer whitespace-nowrap"
              >
                Save Settings
              </button>
            )}
          </form>
        )}

        <div className="space-y-6">
          <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Master Login &amp; Host Binding
              </h2>
            </div>
            {authStatus && (
              <div className="font-mono text-slate-500 dark:text-[#94A3B8] space-y-1">
                <div>
                  Bind: {authStatus.bind_host} · Master Login:{" "}
                  {authStatus.requires_auth ? "Active" : "Disabled"}
                </div>
                {authStatus.using_default_password && (
                  <div className="text-amber-600 dark:text-[#FBBF24]">
                    Default admin/admin password active — change password below.
                  </div>
                )}
              </div>
            )}
            {!isViewer &&
              (authStatus?.needs_admin_setup ? (
                <form onSubmit={handleSetupAdmin} className="grid grid-cols-3 gap-2">
                  <input
                    type="text"
                    placeholder="Admin username"
                    value={adminUser}
                    onChange={(e) => setAdminUser(e.target.value)}
                    className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                  <input
                    type="password"
                    placeholder="Password (min 6)"
                    value={adminPass}
                    onChange={(e) => setAdminPass(e.target.value)}
                    className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-lg cursor-pointer whitespace-nowrap"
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
                    className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                  <input
                    type="password"
                    placeholder="New password (min 6)"
                    value={nextPass}
                    onChange={(e) => setNextPass(e.target.value)}
                    className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-lg cursor-pointer whitespace-nowrap"
                  >
                    Update Password
                  </button>
                </form>
              ))}
          </div>

          <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-violet-600 dark:text-[#A78BFA]" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Optional AI Infrastructure Advisor
                </h2>
              </div>
              <span className="font-mono text-slate-500 dark:text-[#94A3B8]">
                {aiStatus.enabled ? `Model: ${aiStatus.model}` : "Offline / Disabled"}
              </span>
            </div>
            {!aiStatus.enabled ? (
              <p className="text-slate-500 dark:text-[#94A3B8]">
                No <span className="font-mono">GEMINI_API_KEY</span> configured. All discovery, topology, switchport tracing, and CMDB features run 100% locally offline.
              </p>
            ) : (
              <>
                <p className="text-slate-500 dark:text-[#94A3B8]">
                  Core discovery, topology, and CMDB run 100% offline. Clicking Analyze below sends sanitized asset/port/topology metadata (never vault credentials or raw notes) to Google Gemini.
                </p>
                {!isViewer && (
                  <button
                    type="button"
                    disabled={aiLoading}
                    onClick={() => void handleRunAi()}
                    className="px-3.5 py-2 font-semibold bg-violet-600 dark:bg-[#A78BFA] text-white dark:text-[#07111F] rounded-xl cursor-pointer disabled:opacity-60 whitespace-nowrap"
                  >
                    {aiLoading ? "Analyzing..." : "Analyze Topology & Security Posture"}
                  </button>
                )}
                {aiOutput && (
                  <pre className="p-3 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl whitespace-pre-wrap max-h-60 overflow-y-auto">
                    {aiOutput}
                  </pre>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(pendingRestoreFile)}
        title="Overwrite database from backup?"
        description={`Restoring "${pendingRestoreFile?.name || "backup.db"}" replaces the current local SQLite inventory, topology, credentials vault, and CMDB tables.`}
        confirmLabel="Restore Backup"
        onConfirm={() => void confirmRestoreBackup()}
        onCancel={() => setPendingRestoreFile(null)}
      />
    </div>
  );
};
