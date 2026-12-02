import React, { useCallback, useEffect, useState } from "react";
import { apiFetch, downloadBlobFromApi, getAuthToken, setAuthToken } from "./api/client";
import { useTheme } from "./hooks/useTheme";
import { Sidebar } from "./components/layout/Sidebar";
import { TopBar } from "./components/layout/TopBar";
import { OverviewView } from "./views/OverviewView";
import { DiscoveryView } from "./views/DiscoveryView";
import { TopologyView } from "./views/TopologyView";
import { PortTracerView } from "./views/PortTracerView";
import { AssetsView } from "./views/AssetsView";
import { SoftwareLicensesView } from "./views/SoftwareLicensesView";
import { CmdbView } from "./views/CmdbView";
import { CredentialsView } from "./views/CredentialsView";
import { ReportsView } from "./views/ReportsView";
import { AutomationView } from "./views/AutomationView";
import {
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  LocalInterfaceInfo,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  Subnet,
  TopologyLink,
  WorkspaceTab,
} from "./types/netvolt";

const BREADCRUMBS: Record<WorkspaceTab, string> = {
  overview: "Overview",
  topology: "Topology Map",
  tracer: "Port & MAC Tracer",
  assets: "Asset Inventory",
  software: "Software & Licenses",
  cmdb: "CMDB & Racks",
  discovery: "Discovery & Scheduler",
  credentials: "Credentials Vault",
  reports: "Reports & Backup",
  automation: "Automation & CLI",
};

export default function App() {
  const { theme, toggleTheme } = useTheme();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [quickTarget, setQuickTarget] = useState<string | undefined>(undefined);
  const [downloadingZip, setDownloadingZip] = useState(false);

  // Auth gate state (active when remote bind or require_auth is enabled)
  const [authState, setAuthState] = useState<{
    checked: boolean;
    authenticated: boolean;
    needs_admin_setup: boolean;
    requires_auth: boolean;
  }>({
    checked: false,
    authenticated: true,
    needs_admin_setup: false,
    requires_auth: false,
  });
  const [loginUser, setLoginUser] = useState("");
  const [loginPass, setLoginPass] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  // Shared domain data loaded from SQLite API
  const [assets, setAssets] = useState<Asset[]>([]);
  const [links, setLinks] = useState<TopologyLink[]>([]);
  const [interfaces, setInterfaces] = useState<AssetInterface[]>([]);
  const [subnets, setSubnets] = useState<Subnet[]>([]);
  const [scans, setScans] = useState<ScanTask[]>([]);
  const [changes, setChanges] = useState<ChangeEvent[]>([]);
  const [capabilities, setCapabilities] = useState<ScannerCapability[]>([]);
  const [winrmMatrix, setWinrmMatrix] = useState<any>(null);
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [hostInterfaces, setHostInterfaces] = useState<LocalInterfaceInfo[]>([]);
  const [isCloudContainer, setIsCloudContainer] = useState(false);
  const [vaultStatus, setVaultStatus] = useState<{
    protection_mode: "master_key" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  }>({
    protection_mode: "obfuscated",
    master_unlocked: false,
    message: "Loading vault status...",
  });

  const refreshAll = useCallback(async () => {
    const authRes = await apiFetch("/api/auth/status");
    setAuthState({
      checked: true,
      authenticated: authRes.authenticated,
      needs_admin_setup: authRes.needs_admin_setup,
      requires_auth: authRes.requires_auth,
    });
    if (authRes.vault) setVaultStatus(authRes.vault);
    if (!authRes.authenticated) return;

    const [topo, subs, scns, chg, caps, creds, schs, netCtx] = await Promise.all([
      apiFetch("/api/topology"),
      apiFetch("/api/subnets"),
      apiFetch("/api/scans"),
      apiFetch("/api/changes"),
      apiFetch("/api/capabilities"),
      apiFetch("/api/credentials"),
      apiFetch("/api/schedules"),
      apiFetch("/api/network-context"),
    ]);

    setAssets(topo.assets || []);
    setLinks(topo.links || []);
    setInterfaces(topo.interfaces || []);
    setSubnets(subs || []);
    setScans(scns || []);
    setChanges(chg || []);
    setCapabilities(caps.capabilities || []);
    setWinrmMatrix(caps.winrmMatrix || null);
    setCredentials(creds.profiles || []);
    setSchedules(schs || []);
    setHostInterfaces(netCtx.interfaces || []);
    setIsCloudContainer(Boolean(netCtx.isCloudContainer));
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Real-time SSE live scan updates
  useEffect(() => {
    if (!authState.checked || !authState.authenticated) return;
    const token = getAuthToken();
    const url = token ? `/api/scans/stream?token=${encodeURIComponent(token)}` : "/api/scans/stream";
    const es = new EventSource(url);
    es.addEventListener("scan", (ev) => {
      try {
        const updated = JSON.parse((ev as MessageEvent).data) as ScanTask;
        setScans((prev) => {
          const idx = prev.findIndex((s) => s.id === updated.id);
          if (idx === -1) return [updated, ...prev];
          const copy = [...prev];
          copy[idx] = updated;
          return copy;
        });
        if (updated.status === "completed") {
          void refreshAll();
        }
      } catch {
        // ignore parse errors
      }
    });
    return () => es.close();
  }, [authState.checked, authState.authenticated, refreshAll]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const endpoint = authState.needs_admin_setup ? "/api/auth/setup" : "/api/auth/login";
      const res = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify({ username: loginUser, password: loginPass }),
      });
      setAuthToken(res.token);
      setLoginPass("");
      await refreshAll();
    } catch (err: any) {
      setAuthError(err?.message || "Authentication failed");
    }
  };

  const handleDownloadBundle = async () => {
    setDownloadingZip(true);
    try {
      await downloadBlobFromApi("/api/download-app", "netvolt-local.zip");
    } finally {
      setDownloadingZip(false);
    }
  };

  if (authState.checked && !authState.authenticated) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] dark:bg-[#0F172A] p-6">
        <form
          onSubmit={handleAuthSubmit}
          className="w-full max-w-sm bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4"
        >
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              {authState.needs_admin_setup ? "Initialize NetVOLT Admin" : "Sign in to NetVOLT"}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Authentication is enforced for non-loopback network access.
            </p>
          </div>
          {authError && (
            <div className="p-2.5 text-xs text-[#DC2626] bg-red-50 dark:bg-red-950/30 border border-[#DC2626]/40 rounded">
              {authError}
            </div>
          )}
          <input
            type="text"
            placeholder="Username"
            value={loginUser}
            onChange={(e) => setLoginUser(e.target.value)}
            className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <input
            type="password"
            placeholder="Password (min 8 chars)"
            value={loginPass}
            onChange={(e) => setLoginPass(e.target.value)}
            className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          />
          <button
            type="submit"
            className="w-full py-2 text-sm font-medium bg-[#2563EB] text-white rounded-md cursor-pointer"
          >
            {authState.needs_admin_setup ? "Create Admin & Continue" : "Sign In"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] dark:bg-[#0F172A] text-slate-900 dark:text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        counts={{
          assets: assets.length,
          links: links.length,
          changes: changes.length,
        }}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          breadcrumb={BREADCRUMBS[activeTab]}
          theme={theme}
          onToggleTheme={toggleTheme}
          onQuickScan={() => setActiveTab("discovery")}
          onDownloadBundle={() => void handleDownloadBundle()}
          downloadingZip={downloadingZip}
        />

        <main className="flex-1 p-6 overflow-y-auto max-w-[1440px] w-full mx-auto">
          {activeTab === "overview" && (
            <OverviewView
              assets={assets}
              links={links}
              subnets={subnets}
              changes={changes}
              interfaces={hostInterfaces}
              isCloudContainer={isCloudContainer}
              onNavigate={setActiveTab}
              onQuickTargetScan={(cidr) => {
                setQuickTarget(cidr);
                setActiveTab("discovery");
              }}
            />
          )}

          {activeTab === "topology" && (
            <TopologyView
              assets={assets}
              links={links}
              interfaces={interfaces}
              onRefresh={refreshAll}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === "tracer" && <PortTracerView onNavigate={setActiveTab} />}

          {activeTab === "assets" && (
            <AssetsView
              assets={assets}
              onRefresh={refreshAll}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === "software" && (
            <SoftwareLicensesView onNavigate={setActiveTab} />
          )}

          {activeTab === "cmdb" && <CmdbView />}

          {activeTab === "discovery" && (
            <DiscoveryView
              subnets={subnets}
              scans={scans}
              capabilities={capabilities}
              credentials={credentials}
              schedules={schedules}
              interfaces={hostInterfaces}
              isCloudContainer={isCloudContainer}
              initialTarget={quickTarget}
              onRefreshAll={refreshAll}
            />
          )}

          {activeTab === "credentials" && (
            <CredentialsView
              credentials={credentials}
              vaultStatus={vaultStatus}
              winrmMatrix={winrmMatrix}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === "reports" && <ReportsView onRefreshAll={refreshAll} />}

          {activeTab === "automation" && <AutomationView />}
        </main>
      </div>
    </div>
  );
}
