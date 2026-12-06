import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Database,
  Download,
  FileText,
  KeyRound,
  Settings,
  Shield,
  Trash2,
  Upload,
} from "lucide-react";
import { apiFetch, downloadBlobFromApi } from "../../shared/api/client";
import { ConfirmDialog } from "../../shared/components/ConfirmDialog";
import { HelpTooltip } from "../../shared/components/HelpTooltip";
import { ToastMessage } from "../../shared/components/ToastContainer";
import { CredentialSummary } from "../../shared/types/netvolt";
import { clearCockpitLocalCache, formatHumanError } from "../../shared/utils/cockpit";
import { CredentialsView } from "../credentials/CredentialsView";

interface SettingsViewProps {
  credentials: CredentialSummary[];
  vaultStatus: {
    protection_mode: "master_key" | "device_cipher" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  };
  winrmMatrix: {
    hostOs: string;
    supportedModes: string[];
    notes: string;
  } | null;
  userRole?: "admin" | "viewer" | null;
  initialSubTab?: "general" | "vault" | "auth" | "backup" | null;
  onClearInitialSubTab?: () => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefreshAll: () => Promise<void>;
}

type SettingsTab = "general" | "vault" | "auth" | "backup";

export const SettingsView: React.FC<SettingsViewProps> = ({
  credentials,
  vaultStatus,
  winrmMatrix,
  userRole = "admin",
  initialSubTab = null,
  onClearInitialSubTab,
  onNotify,
  onRefreshAll,
}) => {
  const [subTab, setSubTab] = useState<SettingsTab>(initialSubTab || "general");
  const [settings, setSettings] = useState<any>(null);
  const [runtimeInfo, setRuntimeInfo] = useState<any>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [adminUser, setAdminUser] = useState("");
  const [adminPass, setAdminPass] = useState("");
  const [curPass, setCurPass] = useState("");
  const [nextPass, setNextPass] = useState("");
  const [authStatus, setAuthStatus] = useState<any>(null);
  const [pendingRestoreFile, setPendingRestoreFile] = useState<File | null>(null);
  const [cleanupScope, setCleanupScope] = useState<"telemetry" | "factory">("telemetry");
  const [pendingCleanupOpen, setPendingCleanupOpen] = useState(false);
  const [cleaningUp, setCleaningUp] = useState(false);
  const [deduping, setDeduping] = useState(false);

  const isViewer = userRole === "viewer";

  useEffect(() => {
    if (initialSubTab) {
      setSubTab(initialSubTab);
      onClearInitialSubTab?.();
    }
  }, [initialSubTab, onClearInitialSubTab]);

  const loadMeta = async () => {
    const [sRes, aRes] = await Promise.all([
      isViewer ? Promise.resolve(null) : apiFetch("/api/settings").catch(() => null),
      apiFetch("/api/auth/status"),
    ]);
    if (sRes) {
      setSettings(sRes.settings);
      setRuntimeInfo(sRes.runtime);
    } else {
      setSettings(null);
      setRuntimeInfo(null);
    }
    setAuthStatus(aRes);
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
      onNotify?.({
        tone: "success",
        title: "Settings updated",
        detail: "Retention and scan concurrency limits saved.",
      });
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

  const openReport = async (type: "inventory" | "changes") => {
    try {
      await downloadBlobFromApi(
        `/api/export/report?type=${type}`,
        `netvolt-${type}-report.html`
      );
      onNotify?.({
        tone: "info",
        title: "Report exported",
        detail: `Downloaded netvolt-${type}-report.html`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Report export failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Report export failed", detail: msg });
    }
  };

  const confirmMasterCleanup = async () => {
    if (isViewer || cleaningUp) return;
    setPendingCleanupOpen(false);
    setCleaningUp(true);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{
        success: boolean;
        scope: "telemetry" | "factory";
        activeScansCancelled: number;
        deleted: {
          assets: number;
          topologyLinks: number;
          scans: number;
          credentials: number;
          totalDeleted: number;
        };
      }>("/api/ops/master-cleanup", {
        method: "POST",
        body: JSON.stringify({
          scope: cleanupScope,
          confirm: "CLEANUP",
        }),
      });
      if (cleanupScope === "factory") {
        clearCockpitLocalCache();
      }
      const msg = `Master Cleanup (${res.scope}) completed: purged ${res.deleted.totalDeleted} record(s) (${res.deleted.assets} assets, ${res.deleted.topologyLinks} links, ${res.deleted.scans} scan records${res.deleted.credentials ? `, ${res.deleted.credentials} vault credentials` : ""})${res.activeScansCancelled ? ` and halted ${res.activeScansCancelled} active scan(s)` : ""}.`;
      setStatusMsg(msg);
      onNotify?.({
        tone: "success",
        title: "Master Cleanup completed",
        detail: msg,
      });
      await Promise.all([onRefreshAll(), loadMeta()]);
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Master Cleanup failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Master Cleanup failed", detail: msg });
    } finally {
      setCleaningUp(false);
    }
  };

  const handleDeduplicate = async () => {
    if (isViewer || deduping) return;
    setDeduping(true);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{
        success: boolean;
        mergedAssets: number;
        removedDuplicateSubnets: number;
        normalizedFields: number;
        orphansRemoved: number;
      }>("/api/ops/deduplicate", { method: "POST" });
      const msg = `Deduplication complete: merged ${res.mergedAssets} duplicate asset(s), removed ${res.removedDuplicateSubnets} duplicate subnet(s), normalized ${res.normalizedFields} field(s) to N/A, pruned ${res.orphansRemoved} orphan record(s).`;
      setStatusMsg(msg);
      onNotify?.({ tone: "success", title: "Inventory deduplicated", detail: msg });
      await onRefreshAll();
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Deduplication failed");
      setStatusMsg(msg);
      onNotify?.({ tone: "error", title: "Deduplication failed", detail: msg });
    } finally {
      setDeduping(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Settings, Credential Vault &amp; Backups
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Configure retention &amp; concurrency limits, AES-256-GCM credentials, authentication security, and SQLite database exports.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] overflow-x-auto max-w-full">
          {[
            { id: "general" as SettingsTab, label: "General & Limits", icon: Settings },
            { id: "vault" as SettingsTab, label: `Credential Vault (${credentials.length})`, icon: KeyRound },
            { id: "auth" as SettingsTab, label: "Users & Auth", icon: Shield },
            { id: "backup" as SettingsTab, label: "Backup & Exports", icon: Database },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = subTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSubTab(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                  active
                    ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm font-semibold"
                    : "text-slate-600 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {statusMsg && (
        <div className="p-3 text-xs font-medium text-cyan-700 dark:text-[#38BDF8] bg-cyan-50 dark:bg-[#38BDF8]/10 border border-cyan-300 dark:border-[#38BDF8]/30 rounded-xl">
          {statusMsg}
        </div>
      )}

      {subTab === "vault" && (
        <CredentialsView
          credentials={credentials}
          vaultStatus={vaultStatus}
          winrmMatrix={winrmMatrix}
          userRole={userRole}
          onNotify={onNotify}
          onRefresh={onRefreshAll}
        />
      )}

      {subTab === "general" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {settings ? (
            <form
              onSubmit={handleSaveSettings}
              className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4 text-xs"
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
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="flex flex-col justify-between">
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Stale After N Missed Scans
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={1}
                    value={settings.stale_after_scans}
                    onChange={(e) =>
                      setSettings({ ...settings, stale_after_scans: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Purge Stale After (Days)
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={1}
                    value={settings.purge_after_days}
                    onChange={(e) =>
                      setSettings({ ...settings, purge_after_days: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Snapshots Kept Per Asset
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={2}
                    value={settings.snapshot_retention}
                    onChange={(e) =>
                      setSettings({ ...settings, snapshot_retention: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Max Scan Concurrency (Worker Pool)
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={1}
                    max={512}
                    value={settings.scan_concurrency}
                    onChange={(e) =>
                      setSettings({ ...settings, scan_concurrency: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Max CIDR Hosts Per Scan
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={16}
                    max={65536}
                    value={settings.max_cidr_hosts}
                    onChange={(e) =>
                      setSettings({ ...settings, max_cidr_hosts: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                  />
                </div>
              </div>
              {!isViewer && (
                <button
                  type="submit"
                  className="px-4 py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer whitespace-nowrap"
                >
                  Save Settings
                </button>
              )}
            </form>
          ) : (
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 text-xs text-slate-500 dark:text-[#94A3B8]">
              Administrator role required to view and modify system retention settings.
            </div>
          )}

          {runtimeInfo && (
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-3 text-xs">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Collector Runtime Environment
              </h2>
              <div className="font-mono text-slate-600 dark:text-[#94A3B8] space-y-1.5">
                <div>SQLite Engine: {runtimeInfo.engine}</div>
                <div>Node Runtime: v{runtimeInfo.nodeVersion}</div>
                <div className="truncate" title={runtimeInfo.dataDir}>
                  Data Dir: {runtimeInfo.dataDir}
                </div>
                <div className="truncate" title={runtimeInfo.dbPath}>
                  DB Path: {runtimeInfo.dbPath}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === "auth" && (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4 text-xs max-w-2xl">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8]" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Master Login &amp; Host Binding Security
            </h2>
          </div>
          {authStatus && (
            <div className="font-mono text-slate-500 dark:text-[#94A3B8] space-y-1">
              <div>
                Bind Host: {authStatus.bind_host} · Master Login:{" "}
                {authStatus.requires_auth ? "Active" : "Disabled"}
              </div>
              {authStatus.using_default_password && (
                <div className="text-amber-600 dark:text-[#FBBF24]">
                  Default admin/admin password active — rotate password below immediately.
                </div>
              )}
            </div>
          )}
          {!isViewer &&
            (authStatus?.needs_admin_setup ? (
              <form onSubmit={handleSetupAdmin} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="Admin username"
                  value={adminUser}
                  onChange={(e) => setAdminUser(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
                />
                <input
                  type="password"
                  placeholder="Password (min 6)"
                  value={adminPass}
                  onChange={(e) => setAdminPass(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
                />
                <button
                  type="submit"
                  className="px-3 py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer whitespace-nowrap"
                >
                  Enable Auth
                </button>
              </form>
            ) : (
              <form onSubmit={handleChangePassword} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={curPass}
                  onChange={(e) => setCurPass(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
                />
                <input
                  type="password"
                  placeholder="New password (min 6)"
                  value={nextPass}
                  onChange={(e) => setNextPass(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl"
                />
                <button
                  type="submit"
                  className="px-3 py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer whitespace-nowrap"
                >
                  Update Password
                </button>
              </form>
            ))}
        </div>
      )}

      {subTab === "backup" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8]" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Audit Exports &amp; Printable HTML Reports
              </h2>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              <button
                type="button"
                onClick={() => void downloadBlobFromApi("/api/export/csv", "netvolt-inventory.csv")}
                className="px-3 py-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                Inventory CSV (Escaped)
              </button>
              <button
                type="button"
                onClick={() => void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json")}
                className="px-3 py-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                Full Snapshot JSON
              </button>
              <button
                type="button"
                onClick={() => void openReport("inventory")}
                className="px-3 py-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                HTML Inventory Report
              </button>
              <button
                type="button"
                onClick={() => void openReport("changes")}
                className="px-3 py-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                HTML Change Timeline
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml")
                }
                className="px-3 py-2.5 border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 cursor-pointer"
              >
                Topology GraphML
              </button>
            </div>
          </div>

          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8]" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                SQLite Storage &amp; One-Click Backup
              </h2>
            </div>
            <div className="flex items-center gap-3 flex-wrap text-xs">
              {!isViewer ? (
                <>
                  <button
                    type="button"
                    onClick={() =>
                      void downloadBlobFromApi("/api/backup/export", "netvolt-backup.db")
                    }
                    className="px-3.5 py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export SQLite Backup (.db)</span>
                  </button>

                  <label className="px-3.5 py-2 font-medium border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-xl inline-flex items-center gap-1.5 cursor-pointer hover:bg-slate-50 dark:hover:bg-white/[0.04] whitespace-nowrap">
                    <Upload className="w-3.5 h-3.5" />
                    <span>Restore Backup (.db)</span>
                    <input
                      type="file"
                      accept=".db,.sqlite"
                      onChange={handleFileChosen}
                      className="hidden"
                    />
                  </label>
                </>
              ) : (
                <p className="text-slate-500 dark:text-[#94A3B8]">
                  Database backup export and restore require Administrator access.
                </p>
              )}
            </div>
          </div>
          <div className="lg:col-span-2 bg-white dark:bg-[#0A1838] border border-rose-300/60 dark:border-rose-500/30 rounded-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3 flex-wrap">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-[#FB7185] shrink-0 mt-0.5" />
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                    Master Cleanup &amp; Zero-Residue Reset
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-[#94A3B8] mt-0.5">
                    Cancel active sweeps, purge discovered telemetry and SQLite history, and reclaim database space while keeping your admin account and session active.
                  </p>
                </div>
              </div>
            </div>

            {!isViewer ? (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => setCleanupScope("telemetry")}
                    className={`text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                      cleanupScope === "telemetry"
                        ? "border-rose-500 bg-rose-50/70 dark:bg-rose-500/12"
                        : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#050E22]"
                    }`}
                  >
                    <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Wipe Discovered Data (Keep Vault &amp; Settings)
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-1">
                      Purges all assets, topology links, L1–L3 tables, traffic deltas, snapshots, drift events, scans, schedules, and saved subnets. Preserves encrypted credentials, settings, and admin login.
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setCleanupScope("factory")}
                    className={`text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                      cleanupScope === "factory"
                        ? "border-rose-500 bg-rose-50/70 dark:bg-rose-500/12"
                        : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#050E22]"
                    }`}
                  >
                    <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      Full Factory Reset (Wipe Data + Credentials + Preferences)
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] mt-1">
                      Wipes all discovered telemetry, deletes all stored vault credential profiles, resets scanner limits to unthrottled defaults, and clears local cockpit cache. Preserves active admin login.
                    </div>
                  </button>
                </div>

                <div className="flex items-center justify-between gap-3 flex-wrap pt-1">
                  <span className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">
                    Note: Runs transactional SQLite purge + VACUUM. Zero changes are sent to network targets.
                  </span>
                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      type="button"
                      disabled={deduping || cleaningUp}
                      onClick={() => void handleDeduplicate()}
                      className="px-3.5 py-2 font-semibold border border-slate-300 dark:border-white/[0.14] text-slate-800 dark:text-[#E2E8F0] hover:bg-slate-50 dark:hover:bg-white/[0.05] rounded-xl inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap"
                    >
                      <span>{deduping ? "Deduplicating..." : "Deduplicate & Normalize N/A"}</span>
                    </button>
                    <button
                      type="button"
                      disabled={cleaningUp || deduping}
                      onClick={() => setPendingCleanupOpen(true)}
                      className="px-4 py-2 font-semibold bg-rose-600 hover:bg-rose-500 dark:bg-[#FB7185] dark:hover:bg-rose-400 text-white dark:text-[#040B1C] rounded-xl inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>
                        {cleaningUp
                          ? "Running Master Cleanup..."
                          : cleanupScope === "factory"
                          ? "Run Full Factory Cleanup"
                          : "Run Telemetry Cleanup"}
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-[#94A3B8]">
                Master Cleanup requires Administrator privileges.
              </p>
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(pendingRestoreFile)}
        title="Overwrite database from backup?"
        description={`Restoring "${pendingRestoreFile?.name || "backup.db"}" replaces the current local SQLite inventory, topology, and credentials vault tables.`}
        confirmLabel="Restore Backup"
        onConfirm={() => void confirmRestoreBackup()}
        onCancel={() => setPendingRestoreFile(null)}
      />

      <ConfirmDialog
        open={pendingCleanupOpen}
        title={cleanupScope === "factory" ? "Execute Full Factory Cleanup?" : "Wipe all discovered telemetry?"}
        description={
          cleanupScope === "factory"
            ? "This immediately cancels any running scan and permanently removes all discovered devices, topology links, L1–L3 tables, scan history, saved subnets, encrypted credential profiles, and custom settings. Your admin account remains signed in."
            : "This immediately cancels any running scan and permanently removes all discovered devices, topology links, L1–L3 tables, scan history, schedules, and saved subnets. Your encrypted credentials, settings, and admin account remain untouched."
        }
        confirmLabel={cleanupScope === "factory" ? "Confirm Factory Cleanup" : "Confirm Telemetry Cleanup"}
        onConfirm={() => void confirmMasterCleanup()}
        onCancel={() => setPendingCleanupOpen(false)}
      />
    </div>
  );
};
