import React, { useState } from "react";
import { Lock, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { CredentialSummary } from "../../shared/types/netvolt";
import { apiFetch } from "../../shared/api/client";
import { ConfirmDialog } from "../../shared/components/ConfirmDialog";
import { HelpTooltip } from "../../shared/components/HelpTooltip";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { ToastMessage } from "../../shared/components/ToastContainer";
import { formatHumanError } from "../../shared/utils/cockpit";

interface CredentialsViewProps {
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
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
  onRefresh: () => Promise<void>;
}

export const CredentialsView: React.FC<CredentialsViewProps> = ({
  credentials,
  vaultStatus,
  winrmMatrix,
  userRole = "admin",
  onNotify,
  onRefresh,
}) => {
  const [name, setName] = useState("");
  const [kind, setKind] = useState<CredentialSummary["kind"]>("snmp_v1v2");
  const [community, setCommunity] = useState("public");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [authProtocol, setAuthProtocol] = useState("sha");
  const [authKey, setAuthKey] = useState("");
  const [privProtocol, setPrivProtocol] = useState("aes");
  const [privKey, setPrivKey] = useState("");
  const [domain, setDomain] = useState("");
  const [winrmUseHttps, setWinrmUseHttps] = useState(true);
  const [winrmAllowSelfSigned, setWinrmAllowSelfSigned] = useState(false);

  const [masterPass, setMasterPass] = useState("");
  const [vaultFeedback, setVaultFeedback] = useState<string | null>(null);
  const [credError, setCredError] = useState<string | null>(null);
  const [pendingDeleteCred, setPendingDeleteCred] = useState<CredentialSummary | null>(null);

  const isViewer = userRole === "viewer";

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !name.trim()) return;
    setCredError(null);
    const secret: Record<string, string | boolean> = {};
    if (kind === "snmp_v1v2") {
      secret.community = community;
    } else if (kind === "snmp_v3") {
      secret.username = username;
      secret.authProtocol = authProtocol;
      secret.authKey = authKey;
      secret.privProtocol = privProtocol;
      secret.privKey = privKey;
    } else if (kind === "ssh") {
      secret.username = username;
      secret.password = password;
      secret.privateKey = privateKey;
    } else if (kind === "winrm") {
      secret.domain = domain;
      secret.username = username;
      secret.password = password;
      secret.useHttps = winrmUseHttps;
      secret.allowSelfSigned = winrmAllowSelfSigned;
    }

    try {
      await apiFetch("/api/credentials", {
        method: "POST",
        body: JSON.stringify({ name, kind, secret }),
      });
      const savedName = name.trim();
      setName("");
      setPassword("");
      setPrivateKey("");
      setAuthKey("");
      setPrivKey("");
      await onRefresh();
      onNotify?.({
        tone: "success",
        title: "Credential encrypted in vault",
        detail: `${savedName} stored with AES-256-GCM.`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to save credential profile");
      setCredError(msg);
      onNotify?.({ tone: "error", title: "Credential save failed", detail: msg });
    }
  };

  const confirmDeleteProfile = async () => {
    if (!pendingDeleteCred || isViewer) return;
    const target = pendingDeleteCred;
    setPendingDeleteCred(null);
    setCredError(null);
    try {
      await apiFetch(`/api/credentials/${encodeURIComponent(target.id)}`, { method: "DELETE" });
      await onRefresh();
      onNotify?.({
        tone: "info",
        title: "Credential profile deleted",
        detail: `${target.name} removed from encrypted vault.`,
      });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to delete credential profile");
      setCredError(msg);
      onNotify?.({ tone: "error", title: "Delete failed", detail: msg });
    }
  };

  const handleSetMasterPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer) return;
    setVaultFeedback(null);
    try {
      const res = await apiFetch<{ message: string; reencrypted: number }>("/api/auth/vault-unlock", {
        method: "POST",
        body: JSON.stringify({ passphrase: masterPass, previousPassphrase: "" }),
      });
      const feedback = `${res.message} (${res.reencrypted} profile(s) synchronized.)`;
      setVaultFeedback(feedback);
      setMasterPass("");
      await onRefresh();
      onNotify?.({ tone: "success", title: "Vault unlocked", detail: feedback });
    } catch (err: unknown) {
      const msg = formatHumanError(err, "Failed to update master passphrase");
      setVaultFeedback(msg);
      onNotify?.({ tone: "error", title: "Vault unlock failed", detail: msg });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
          Encrypted Credential Vault
        </h1>
        <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-1">
          AES-256-GCM encrypted credentials for SNMPv1/v2c/v3, Linux SSHv2, and Windows WinRM/CIM. Raw secrets never leave the server.
        </p>
      </div>

      {/* Vault Protection Banner */}
      <div
        className={`p-5 border rounded-2xl flex items-start justify-between gap-4 flex-wrap ${
          vaultStatus.protection_mode !== "obfuscated"
            ? "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16]"
            : "bg-amber-50 dark:bg-amber-500/10 border-amber-400/50"
        }`}
      >
        <div className="flex items-start gap-3">
          {vaultStatus.protection_mode !== "obfuscated" ? (
            <Lock className="w-4 h-4 text-emerald-600 dark:text-[#34D399] mt-0.5 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-[#FBBF24] mt-0.5 shrink-0" />
          )}
          <div className="text-xs space-y-1">
            <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] flex items-center gap-2 flex-wrap">
              <span>Vault Status:</span>
              <StatusLabel
                tone={vaultStatus.protection_mode !== "obfuscated" ? "nominal" : "warning"}
                label={
                  vaultStatus.protection_mode === "master_key"
                    ? "Master Passphrase Active (AES-256-GCM)"
                    : vaultStatus.protection_mode === "device_cipher"
                    ? "AES-256-GCM Cipher Active"
                    : "Legacy Obfuscated Mode"
                }
              />
            </div>
            <p className="text-slate-600 dark:text-[#94A3B8]">{vaultStatus.message}</p>
            {vaultFeedback && <p className="font-mono text-cyan-700 dark:text-[#38BDF8]">{vaultFeedback}</p>}
          </div>
        </div>

        {!isViewer && (
          <form onSubmit={handleSetMasterPassphrase} className="flex items-center gap-2 flex-wrap">
            <input
              type="password"
              placeholder="New/Active Master Passphrase"
              value={masterPass}
              onChange={(e) => setMasterPass(e.target.value)}
              className="px-3 py-1.5 text-xs bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
            <button
              type="submit"
              className="px-3 py-1.5 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-lg cursor-pointer whitespace-nowrap"
            >
              Set / Unlock Key
            </button>
          </form>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form
          onSubmit={handleSaveProfile}
          className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-3 text-xs"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Add Credential Profile
              </h2>
              <HelpTooltip
                title="Credential Storage & Scope"
                body="Secrets are encrypted with AES-256-GCM on the local server. Only masked previews are sent to the cockpit UI."
              />
            </div>
            {isViewer && <span className="text-[11px] text-amber-600 dark:text-[#FBBF24]">Admin required</span>}
          </div>
          {credError && (
            <div className="p-2.5 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
              {credError}
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <input
              type="text"
              disabled={isViewer}
              placeholder="Profile Name (e.g. Core Switch SNMPv3)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
            />
            <select
              disabled={isViewer}
              value={kind}
              onChange={(e) => setKind(e.target.value as CredentialSummary["kind"])}
              className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
            >
              <option value="snmp_v1v2">SNMP v1 / v2c</option>
              <option value="snmp_v3">SNMP v3 (USM)</option>
              <option value="ssh">Linux / Network SSHv2</option>
              <option value="winrm">Windows WinRM / CIM</option>
            </select>
          </div>

          {kind === "snmp_v1v2" && (
            <input
              type="password"
              disabled={isViewer}
              placeholder="Community string"
              value={community}
              onChange={(e) => setCommunity(e.target.value)}
              className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC] disabled:opacity-60"
            />
          )}

          {kind === "snmp_v3" && (
            <div className="space-y-2.5">
              <div className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-[#94A3B8]">
                <span>SNMPv3 USM Authentication &amp; Privacy</span>
                <HelpTooltip
                  title="SNMPv3 AuthPriv"
                  body="Prefer SHA-256 + AES-128 (authPriv) for switches and routers. Keys must match the switch USM user policy."
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  type="text"
                  disabled={isViewer}
                  placeholder="USM Username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="col-span-2 px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
                <select
                  disabled={isViewer}
                  value={authProtocol}
                  onChange={(e) => setAuthProtocol(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                >
                  <option value="sha">Auth: SHA-1</option>
                  <option value="sha256">Auth: SHA-256</option>
                  <option value="md5">Auth: MD5</option>
                  <option value="none">Auth: None</option>
                </select>
                <input
                  type="password"
                  disabled={isViewer}
                  placeholder="Auth Key"
                  value={authKey}
                  onChange={(e) => setAuthKey(e.target.value)}
                  className="px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
                <select
                  disabled={isViewer}
                  value={privProtocol}
                  onChange={(e) => setPrivProtocol(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                >
                  <option value="aes">Priv: AES-128</option>
                  <option value="des">Priv: DES</option>
                  <option value="none">Priv: None</option>
                </select>
                <input
                  type="password"
                  disabled={isViewer}
                  placeholder="Privacy Key"
                  value={privKey}
                  onChange={(e) => setPrivKey(e.target.value)}
                  className="px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
              </div>
            </div>
          )}

          {kind === "ssh" && (
            <div className="space-y-2.5">
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  type="text"
                  disabled={isViewer}
                  placeholder="SSH Username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
                <input
                  type="password"
                  disabled={isViewer}
                  placeholder="Password (optional if key)"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
              </div>
              <textarea
                rows={3}
                disabled={isViewer}
                placeholder="PEM Private Key (optional)"
                value={privateKey}
                onChange={(e) => setPrivateKey(e.target.value)}
                className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
              />
            </div>
          )}

          {kind === "winrm" && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-[#94A3B8]">
                <span>Windows WinRM / CIM HTTPS (5986 / 5985)</span>
                <HelpTooltip
                  title="WinRM HTTPS & Local Accounts"
                  body="Leave Domain blank for local workgroup accounts. For Active Directory endpoints, specify the NetBIOS or FQDN domain name."
                />
              </div>
              <div className="grid grid-cols-3 gap-2.5">
                <input
                  type="text"
                  disabled={isViewer}
                  placeholder="Domain (optional)"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
                <input
                  type="text"
                  disabled={isViewer}
                  placeholder="Username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
                <input
                  type="password"
                  disabled={isViewer}
                  placeholder="Password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg"
                />
              </div>
              <div className="flex items-center gap-4 flex-wrap text-[11px] text-slate-600 dark:text-[#94A3B8]">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={isViewer}
                    checked={winrmUseHttps}
                    onChange={(e) => setWinrmUseHttps(e.target.checked)}
                  />
                  <span>Use HTTPS (port 5986, required for Basic auth)</span>
                </label>
                {winrmUseHttps && (
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={isViewer}
                      checked={winrmAllowSelfSigned}
                      onChange={(e) => setWinrmAllowSelfSigned(e.target.checked)}
                    />
                    <span>Trust self-signed WinRM certificate</span>
                  </label>
                )}
              </div>
            </div>
          )}

          {!isViewer && (
            <button
              type="submit"
              className="px-4 py-2 font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Save Encrypted Profile</span>
            </button>
          )}
        </form>

        <div className="space-y-4">
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Stored Profiles (Masked Previews Only)
            </h2>
            {credentials.length === 0 ? (
              <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-4">
                No credential profiles stored yet.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {credentials.map((c) => (
                  <div key={c.id} className="py-3 flex items-center justify-between gap-3 text-xs">
                    <div>
                      <div className="font-medium text-slate-900 dark:text-[#F8FAFC]">
                        {c.name} <span className="text-slate-500 dark:text-[#94A3B8]">· {c.kind}</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] mt-0.5">
                        {c.preview}
                      </div>
                    </div>
                    <div className="flex items-center gap-3">
                      <StatusLabel
                        tone={c.protection_mode !== "obfuscated" ? "nominal" : "warning"}
                        label={
                          c.protection_mode === "master_key"
                            ? "Master AES-256"
                            : c.protection_mode === "device_cipher"
                            ? "AES-256-GCM"
                            : "Legacy"
                        }
                      />
                      {!isViewer && (
                        <button
                          type="button"
                          aria-label={`Delete credential ${c.name}`}
                          onClick={() => setPendingDeleteCred(c)}
                          className="text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {winrmMatrix && (
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-2 text-xs">
              <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Windows Auditing Transport Support ({winrmMatrix.hostOs})
              </div>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-[#94A3B8]">
                {winrmMatrix.supportedModes.map((m, idx) => (
                  <li key={idx}>{m}</li>
                ))}
              </ul>
              <p className="text-slate-500 dark:text-[#64748B]">{winrmMatrix.notes}</p>
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(pendingDeleteCred)}
        title="Delete credential profile?"
        description={`Deleting "${pendingDeleteCred?.name || "this profile"}" permanently removes its encrypted secret from the vault. Scheduled scans referencing it will lose authenticated access.`}
        confirmLabel="Delete Profile"
        onConfirm={() => void confirmDeleteProfile()}
        onCancel={() => setPendingDeleteCred(null)}
      />
    </div>
  );
};
