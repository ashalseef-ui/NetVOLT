import React, { useEffect, useState } from "react";
import {
  Database,
  Download,
  FileText,
  KeyRound,
  Settings,
  Shield,
  Upload,
} from "lucide-react";
import { apiFetch, downloadBlobFromApi, downloadTextFile, getAuthToken } from "../api/client";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { HelpTooltip } from "../components/common/HelpTooltip";
import { ToastMessage } from "../components/common/ToastContainer";
import { CredentialSummary } from "../types/netvolt";
import { formatHumanError } from "../utils/cockpit";
import { CredentialsView } from "./CredentialsView";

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
    const token = getAuthToken();
    const res = await fetch(`/api/export/report?type=${type}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const html = await res.text();
    downloadTextFile(`netvolt-${type}-report.html`, html, "text/html;charset=utf-8");
    onNotify?.({
      tone: "info",
      title: "Report exported",
      detail: `Downloaded netvolt-${type}-report.html`,
    });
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

        <div className="inline-flex items-center gap-1 p-1 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] overflow-x-auto">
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
                    ? "bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] font-semibold"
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
        <div className="p-3 text-xs font-medium text-cyan-700 dark:text-[#22D3EE] bg-cyan-50 dark:bg-[#22D3EE]/10 border border-cyan-300 dark:border-[#22D3EE]/30 rounded-xl">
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
              className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4 text-xs"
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
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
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
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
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
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-[#94A3B8] mb-1">
                    Max Scan Concurrency
                  </label>
                  <input
                    type="number"
                    disabled={isViewer}
                    min={1}
                    max={1024}
                    value={settings.scan_concurrency}
                    onChange={(e) =>
                      setSettings({ ...settings, scan_concurrency: Number(e.target.value) })
                    }
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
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
                    className="w-full px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg"
                  />
                </div>
              </div>
              {!isViewer && (
                <button
                  type="submit"
                  className="px-4 py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl cursor-pointer whitespace-nowrap"
                >
                  Save Settings
                </button>
              )}
            </form>
          ) : (
            <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 text-xs text-slate-500 dark:text-[#94A3B8]">
              Administrator role required to view and modify system retention settings.
            </div>
          )}

          {runtimeInfo && (
            <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-3 text-xs">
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
        <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4 text-xs max-w-2xl">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE]" />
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
                  className="px-3 py-2 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl"
                />
                <input
                  type="password"
                  placeholder="Password (min 6)"
                  value={adminPass}
                  onChange={(e) => setAdminPass(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl"
                />
                <button
                  type="submit"
                  className="px-3 py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl cursor-pointer whitespace-nowrap"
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
                  className="px-3 py-2 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl"
                />
                <input
                  type="password"
                  placeholder="New password (min 6)"
                  value={nextPass}
                  onChange={(e) => setNextPass(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl"
                />
                <button
                  type="submit"
                  className="px-3 py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl cursor-pointer whitespace-nowrap"
                >
                  Update Password
                </button>
              </form>
            ))}
        </div>
      )}

      {subTab === "backup" && (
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
                onClick={() => void openReport("changes")}
                className="px-3 py-2.5 border border-slate-200 dark:border-white/[0.08] rounded-xl text-left hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 cursor-pointer"
              >
                HTML Change Timeline
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml")
                }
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
            <div className="flex items-center gap-3 flex-wrap text-xs">
              {!isViewer ? (
                <>
                  <button
                    type="button"
                    onClick={() =>
                      void downloadBlobFromApi("/api/backup/export", "netvolt-backup.db")
                    }
                    className="px-3.5 py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export SQLite Backup (.db)</span>
                  </button>

                  <label className="px-3.5 py-2 font-medium border border-slate-200 dark:border-white/[0.1] rounded-xl inline-flex items-center gap-1.5 cursor-pointer hover:bg-slate-50 dark:hover:bg-white/[0.04] whitespace-nowrap">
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
    </div>
  );
};
