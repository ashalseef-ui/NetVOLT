import React, { useCallback, useEffect, useState } from "react";
import { apiFetch, downloadBlobFromApi, setAuthToken } from "./api/client";
import { useTheme } from "./hooks/useTheme";
import { Sidebar } from "./components/layout/Sidebar";
import { TopBar } from "./components/layout/TopBar";
import { OverviewView } from "./views/OverviewView";
import { DiscoveryView } from "./views/DiscoveryView";
import { TopologyView } from "./views/TopologyView";
import { PortTracerView } from "./views/PortTracerView";
import { AssetsView } from "./views/AssetsView";
import { EndpointIntelView } from "./views/EndpointIntelView";
import { SoftwareLicensesView } from "./views/SoftwareLicensesView";
import { CmdbView } from "./views/CmdbView";
import { CredentialsView } from "./views/CredentialsView";
import { ReportsView } from "./views/ReportsView";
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
import { CommandPalette } from "./components/common/CommandPalette";

const BREADCRUMBS: Record<WorkspaceTab, string> = {
  overview: "Overview",
  topology: "Topology Map",
  tracer: "Port & MAC Tracer",
  assets: "Asset Inventory",
  endpoints: "Endpoint Intelligence",
  software: "Software & Licenses",
  cmdb: "CMDB & Racks",
  discovery: "Discovery & Scheduler",
  credentials: "Credentials Vault",
  reports: "Reports & Backup",
};

export default function App() {
  const { theme, toggleTheme } = useTheme();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [quickTarget, setQuickTarget] = useState<string | undefined>(undefined);
  const [selectedAssetIp, setSelectedAssetIp] = useState<string | null>(null);
  const [downloadingZip, setDownloadingZip] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  // Master App Login state
  const [authState, setAuthState] = useState<{
    checked: boolean;
    authenticated: boolean;
    needs_admin_setup: boolean;
    requires_auth: boolean;
    using_default_password: boolean;
    username: string | null;
  }>({
    checked: false,
    authenticated: false,
    needs_admin_setup: false,
    requires_auth: true,
    using_default_password: false,
    username: null,
  });
  const [loginUser, setLoginUser] = useState("admin");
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
  const [suggestedTargets, setSuggestedTargets] = useState<string[]>([]);
  const [isCloudContainer, setIsCloudContainer] = useState(false);
  const [vaultStatus, setVaultStatus] = useState<{
    protection_mode: "master_key" | "device_cipher" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  }>({
    protection_mode: "device_cipher",
    master_unlocked: true,
    message: "Loading vault status...",
  });

  const refreshAll = useCallback(async () => {
    const authRes = await apiFetch("/api/auth/status");
    setAuthState({
      checked: true,
      authenticated: authRes.authenticated,
      needs_admin_setup: authRes.needs_admin_setup,
      requires_auth: authRes.requires_auth,
      using_default_password: Boolean(authRes.using_default_password),
      username: authRes.user?.username || null,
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
    setSuggestedTargets(netCtx.suggestedTargets || []);
    setIsCloudContainer(Boolean(netCtx.isCloudContainer));
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Real-time SSE live scan updates via single-use ticket (no token in URL)
  useEffect(() => {
    if (!authState.checked || !authState.authenticated) return;
    let es: EventSource | null = null;
    let cancelled = false;

    const connectSse = async () => {
      try {
        const ticketRes = await apiFetch("/api/auth/sse-ticket", { method: "POST" });
        if (cancelled || !ticketRes?.ticket) return;
        es = new EventSource(`/api/scans/stream?ticket=${encodeURIComponent(ticketRes.ticket)}`);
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
      } catch {
        // ignore sse connection errors
      }
    };

    void connectSse();

    return () => {
      cancelled = true;
      if (es) es.close();
    };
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

  const handleLogout = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    setAuthToken(null);
    await refreshAll();
  };

  const handleDownloadBundle = async () => {
    setDownloadingZip(true);
    try {
      await downloadBlobFromApi("/api/download-app", "netvolt-local.zip");
    } finally {
      setDownloadingZip(false);
    }
  };

  if (!authState.checked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] dark:bg-[#0F172A] text-slate-500 text-sm">
        Initializing NetVOLT...
      </div>
    );
  }

  if (!authState.authenticated) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] dark:bg-[#0F172A] p-6">
        <form
          onSubmit={handleAuthSubmit}
          className="w-full max-w-sm bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4"
        >
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              {authState.needs_admin_setup ? "Initialize NetVOLT Admin" : "NetVOLT Master Login"}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Sign in to access network discovery, encrypted credentials, and CMDB inventory.
            </p>
          </div>
          {authState.using_default_password && !authState.needs_admin_setup && (
            <div className="p-2.5 text-xs text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded">
              Default login: <span className="font-mono font-semibold">admin</span> /{" "}
              <span className="font-mono font-semibold">admin</span>. Update this password under Reports &amp; Security.
            </div>
          )}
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
            autoComplete="username"
            className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
          />
          <input
            type="password"
            placeholder="Password"
            value={loginPass}
            onChange={(e) => setLoginPass(e.target.value)}
            autoComplete="current-password"
            className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md text-slate-900 dark:text-slate-100"
          />
          <button
            type="submit"
            className="w-full py-2 text-sm font-medium bg-[#2563EB] hover:bg-blue-700 text-white rounded-md cursor-pointer"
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
          username={authState.username}
          onLogout={() => void handleLogout()}
          onOpenCommandPalette={() => setCommandPaletteOpen(true)}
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
              credentials={credentials}
              initialSelectedIp={selectedAssetIp}
              onClearInitialSelectedIp={() => setSelectedAssetIp(null)}
              onRefresh={refreshAll}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === "endpoints" && (
            <EndpointIntelView assets={assets} onNavigate={setActiveTab} />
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
              suggestedTargets={suggestedTargets}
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
        </main>
      </div>

      <CommandPalette
        isOpen={commandPaletteOpen}
        onClose={() => setCommandPaletteOpen(false)}
        assets={assets}
        onNavigate={setActiveTab}
        onSelectAsset={(ip) => setSelectedAssetIp(ip)}
      />
    </div>
  );
}
