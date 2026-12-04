import React, { useCallback, useEffect, useMemo, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { apiFetch, downloadBlobFromApi, setAuthToken } from "./api/client";
import { useTheme } from "./hooks/useTheme";
import { Sidebar } from "./components/layout/Sidebar";
import { TopBar } from "./components/layout/TopBar";
import { AiAssistantRail } from "./components/ai/AiAssistantRail";
import { CommandPalette } from "./components/common/CommandPalette";
import { ToastContainer, ToastMessage } from "./components/common/ToastContainer";
import { AssetDetailDrawer } from "./components/assets/AssetDetailDrawer";
import { OverviewView } from "./views/OverviewView";
import { DiscoveryView } from "./views/DiscoveryView";
import { TopologyView } from "./views/TopologyView";
import { AssetsInitialFilter, AssetsView } from "./views/AssetsView";
import { SubnetsView } from "./views/SubnetsView";
import { SecurityView } from "./views/SecurityView";
import { AnalyticsView } from "./views/AnalyticsView";
import { HistoryView } from "./views/HistoryView";
import { AiAssistantView } from "./views/AiAssistantView";
import { SettingsView } from "./views/SettingsView";
import { SavedFilterPreset } from "./utils/cockpit";
import { computeSecurityFindings } from "./utils/networkInsights";
import {
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  IpRouteEntry,
  L3SubnetSummary,
  LocalInterfaceInfo,
  RoutingPeer,
  ScanSchedule,
  ScanTask,
  ScannerCapability,
  StpBridgeInfo,
  Subnet,
  TopologyLink,
  VlanDefinition,
  WorkspaceTab,
} from "./types/netvolt";

const BREADCRUMBS: Record<WorkspaceTab, string> = {
  dashboard: "Dashboard",
  topology: "Network Topology",
  discovery: "Discovery",
  devices: "Devices",
  subnets: "Subnets",
  security: "Security",
  analytics: "Analytics",
  history: "History",
  ai: "AI Assistant",
  settings: "Settings",
};

export default function App() {
  const { theme, setTheme } = useTheme();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("dashboard");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [aiRailCollapsed, setAiRailCollapsed] = useState(false);

  const [quickTarget, setQuickTarget] = useState<string | undefined>(undefined);
  const [selectedAssetIp, setSelectedAssetIp] = useState<string | null>(null);
  const [drawerAssetTarget, setDrawerAssetTarget] = useState<string | null>(null);
  const [traceQueryPrefill, setTraceQueryPrefill] = useState<string | null>(null);
  const [devicesSubTabPrefill, setDevicesSubTabPrefill] = useState<
    "inventory" | "endpoint_intel" | null
  >(null);
  const [assetFilterPrefill, setAssetFilterPrefill] = useState<AssetsInitialFilter | null>(null);
  const [topoHealthFilterPrefill, setTopoHealthFilterPrefill] = useState<
    "all" | "up" | "down" | undefined
  >(undefined);
  const [aiHighlightIds, setAiHighlightIds] = useState<Set<string>>(() => new Set());
  const [aiPendingPrompt, setAiPendingPrompt] = useState<string | null>(null);

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [downloadingZip, setDownloadingZip] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [collectorOnline, setCollectorOnline] = useState(true);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback(
    (toast: Omit<ToastMessage, "id">) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [{ id, ...toast }, ...prev].slice(0, 4));
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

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
    userRole: "admin" | "viewer";
  }>({
    checked: false,
    authenticated: false,
    needs_admin_setup: false,
    requires_auth: true,
    using_default_password: false,
    username: null,
    userRole: "admin",
  });
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState(false);

  // Shared domain data loaded from SQLite API
  const [assets, setAssets] = useState<Asset[]>([]);
  const [links, setLinks] = useState<TopologyLink[]>([]);
  const [interfaces, setInterfaces] = useState<AssetInterface[]>([]);
  const [vlans, setVlans] = useState<VlanDefinition[]>([]);
  const [stpBridges, setStpBridges] = useState<StpBridgeInfo[]>([]);
  const [ipRoutes, setIpRoutes] = useState<IpRouteEntry[]>([]);
  const [routingPeers, setRoutingPeers] = useState<RoutingPeer[]>([]);
  const [l3Subnets, setL3Subnets] = useState<L3SubnetSummary[]>([]);
  const [subnets, setSubnets] = useState<Subnet[]>([]);
  const [scans, setScans] = useState<ScanTask[]>([]);
  const [changes, setChanges] = useState<ChangeEvent[]>([]);
  const [capabilities, setCapabilities] = useState<ScannerCapability[]>([]);
  const [winrmMatrix, setWinrmMatrix] = useState<{
    hostOs: string;
    supportedModes: string[];
    notes: string;
  } | null>(null);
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
    try {
      const authRes = await apiFetch("/api/auth/status");
      const derivedRole: "admin" | "viewer" = !authRes.requires_auth
        ? "admin"
        : authRes.user?.role === "viewer"
        ? "viewer"
        : "admin";
      setAuthState({
        checked: true,
        authenticated: authRes.authenticated,
        needs_admin_setup: authRes.needs_admin_setup,
        requires_auth: authRes.requires_auth,
        using_default_password: Boolean(authRes.using_default_password),
        username: authRes.user?.username || null,
        userRole: derivedRole,
      });
      setCollectorOnline(true);
      if (authRes.vault) setVaultStatus(authRes.vault);
      if (!authRes.authenticated) return;

      const [topo, subs, scns, chg, caps, creds, schs, netCtx] = await Promise.all([
        apiFetch("/api/topology"),
        apiFetch("/api/subnets"),
        apiFetch("/api/scans"),
        apiFetch("/api/changes"),
        apiFetch("/api/capabilities"),
        derivedRole === "admin"
          ? apiFetch("/api/credentials")
          : Promise.resolve({ profiles: [] }),
        apiFetch("/api/schedules"),
        apiFetch("/api/network-context"),
      ]);

      setAssets(topo.assets || []);
      setLinks(topo.links || []);
      setInterfaces(topo.interfaces || []);
      setVlans(topo.vlans || []);
      setStpBridges(topo.stpBridges || []);
      setIpRoutes(topo.ipRoutes || []);
      setRoutingPeers(topo.routingPeers || []);
      setL3Subnets(topo.l3Subnets || []);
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
    } catch {
      setCollectorOnline(false);
    }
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
    setAuthSubmitting(true);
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
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    setAuthToken(null);
    setDrawerAssetTarget(null);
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

  const securityFindings = useMemo(
    () => computeSecurityFindings(assets, changes, vaultStatus.master_unlocked),
    [assets, changes, vaultStatus.master_unlocked]
  );

  const unreadAlerts = useMemo(
    () => changes.filter((c) => c.severity === "critical" || c.severity === "warning"),
    [changes]
  );

  if (!authState.checked) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-3 bg-slate-50 dark:bg-[#07111F] text-slate-600 dark:text-[#94A3B8] text-sm">
        <div className="w-8 h-8 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
          <span className="w-2.5 h-2.5 rounded-sm bg-[#22D3EE] animate-pulse" aria-hidden="true" />
        </div>
        <span>Initializing NetVOLT Collector &amp; SQLite Inventory...</span>
      </div>
    );
  }

  if (!authState.authenticated) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#07111F] p-6 relative overflow-hidden">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-25 dark:opacity-35"
          style={{
            backgroundImage:
              "radial-gradient(circle at 20% 20%, rgba(34, 211, 238, 0.14), transparent 42%), linear-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.08) 1px, transparent 1px)",
            backgroundSize: "100% 100%, 36px 36px, 36px 36px",
          }}
        />
        <form
          onSubmit={handleAuthSubmit}
          className="relative w-full max-w-sm bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-6 space-y-4 shadow-2xl"
        >
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/12 border border-cyan-500/30 flex items-center justify-center text-cyan-600 dark:text-[#22D3EE] shrink-0">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-700 dark:text-[#22D3EE]">
                NetVOLT Infrastructure Cockpit
              </div>
              <h1 className="text-lg font-semibold text-slate-900 dark:text-[#F8FAFC] mt-0.5">
                {authState.needs_admin_setup ? "Initialize NetVOLT Admin" : "Master Authentication"}
              </h1>
              <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-1">
                Sign in to access live network discovery, AES-256-GCM credentials, and endpoint inventory.
              </p>
            </div>
          </div>

          {authState.using_default_password && !authState.needs_admin_setup && (
            <div className="p-3 text-xs text-slate-700 dark:text-[#E2E8F0] bg-slate-50 dark:bg-[#12263A] border border-slate-200 dark:border-white/[0.08] rounded-xl">
              Default credentials: <span className="font-mono font-semibold">admin</span> /{" "}
              <span className="font-mono font-semibold">admin</span>. Rotate immediately under Settings.
            </div>
          )}

          {authError && (
            <div
              role="alert"
              className="p-3 text-xs text-rose-700 dark:text-[#FB7185] bg-rose-50 dark:bg-rose-500/10 border border-rose-300 dark:border-rose-500/30 rounded-xl"
            >
              {authError}
            </div>
          )}

          <div className="space-y-2.5">
            <div>
              <label htmlFor="login-username" className="block text-[11px] font-medium text-slate-600 dark:text-[#94A3B8] mb-1">
                Username
              </label>
              <input
                id="login-username"
                type="text"
                placeholder="Username"
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                autoComplete="username"
                disabled={authSubmitting}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl text-slate-900 dark:text-[#F8FAFC] focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
              />
            </div>
            <div>
              <label htmlFor="login-password" className="block text-[11px] font-medium text-slate-600 dark:text-[#94A3B8] mb-1">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                placeholder="Password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                autoComplete="current-password"
                disabled={authSubmitting}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl text-slate-900 dark:text-[#F8FAFC] focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={authSubmitting}
            className="w-full py-2.5 text-sm font-semibold bg-[#22D3EE] hover:bg-cyan-300 text-[#07111F] rounded-xl cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed transition-colors"
          >
            {authSubmitting
              ? "Authenticating..."
              : authState.needs_admin_setup
              ? "Create Admin & Continue"
              : "Sign In to Cockpit"}
          </button>
        </form>
      </div>
    );
  }

  const hasRunningScan = scans.some((s) => s.status === "running");

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#07111F] text-slate-900 dark:text-[#F8FAFC]">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        theme={theme}
        onSetTheme={setTheme}
        collectorOnline={collectorOnline}
        hasRunningScan={hasRunningScan}
        counts={{
          assets: assets.length,
          subnets: Math.max(l3Subnets.length, subnets.length),
          securityIssues: securityFindings.length,
        }}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          breadcrumb={BREADCRUMBS[activeTab]}
          unreadNotifications={unreadAlerts.length}
          recentAlerts={changes}
          onQuickScan={() => setActiveTab("discovery")}
          onDownloadBundle={() => void handleDownloadBundle()}
          downloadingZip={downloadingZip}
          username={authState.username}
          userRole={authState.userRole}
          onLogout={() => void handleLogout()}
          onNavigate={setActiveTab}
          onOpenAssetDrawer={setDrawerAssetTarget}
          onOpenCommandPalette={() => setCommandPaletteOpen(true)}
        />

        <div className="flex-1 flex min-w-0">
          <main className="flex-1 p-4 md:p-5 pb-20 md:pb-6 overflow-y-auto max-w-[1440px] w-full mx-auto">
            {activeTab === "dashboard" && (
              <OverviewView
                assets={assets}
                links={links}
                interfaces={interfaces}
                stpBridges={stpBridges}
                l3Subnets={l3Subnets}
                subnets={subnets}
                changes={changes}
                scans={scans}
                credentials={credentials}
                localInterfaces={hostInterfaces}
                isCloudContainer={isCloudContainer}
                vaultStatus={vaultStatus}
                userRole={authState.userRole}
                highlightAssetIds={aiHighlightIds}
                onClearHighlight={() => setAiHighlightIds(new Set())}
                onNavigate={setActiveTab}
                onNavigateDevicesFiltered={(opts) => {
                  setAssetFilterPrefill(opts);
                  setDevicesSubTabPrefill("inventory");
                  setActiveTab("devices");
                }}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onTraceAsset={(query) => {
                  setTraceQueryPrefill(query);
                  setActiveTab("topology");
                }}
                onQuickTargetScan={(cidr) => {
                  setQuickTarget(cidr);
                  setActiveTab("discovery");
                }}
                onDownloadBundle={() => void handleDownloadBundle()}
                onAskAiPrompt={(prompt) => {
                  setAiRailCollapsed(false);
                  setAiPendingPrompt(prompt);
                }}
                onRefreshAll={refreshAll}
                onNotify={(tone, title, detail) => addToast({ tone, title, detail })}
              />
            )}

            {activeTab === "topology" && (
              <TopologyView
                assets={assets}
                links={links}
                interfaces={interfaces}
                vlans={vlans}
                stpBridges={stpBridges}
                ipRoutes={ipRoutes}
                routingPeers={routingPeers}
                l3Subnets={l3Subnets}
                initialHealthFilter={topoHealthFilterPrefill}
                initialTraceQuery={traceQueryPrefill}
                highlightAssetIds={aiHighlightIds}
                onClearInitialFilter={() => setTopoHealthFilterPrefill(undefined)}
                onClearInitialTraceQuery={() => setTraceQueryPrefill(null)}
                onClearHighlight={() => setAiHighlightIds(new Set())}
                userRole={authState.userRole}
                onRefresh={refreshAll}
                onNavigate={setActiveTab}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNotify={(tone, title, detail) => addToast({ tone, title, detail })}
              />
            )}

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
                userRole={authState.userRole}
                vaultStatus={vaultStatus}
                onNavigate={setActiveTab}
                onNotify={addToast}
                onRefreshAll={refreshAll}
              />
            )}

            {activeTab === "devices" && (
              <AssetsView
                assets={assets}
                credentials={credentials}
                initialSelectedIp={selectedAssetIp}
                initialFilter={assetFilterPrefill}
                initialSubTab={devicesSubTabPrefill}
                highlightAssetIds={aiHighlightIds}
                userRole={authState.userRole}
                onClearInitialSelectedIp={() => setSelectedAssetIp(null)}
                onClearInitialFilter={() => setAssetFilterPrefill(null)}
                onClearInitialSubTab={() => setDevicesSubTabPrefill(null)}
                onClearHighlight={() => setAiHighlightIds(new Set())}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNotify={addToast}
                onRefresh={refreshAll}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "subnets" && (
              <SubnetsView
                assets={assets}
                subnets={subnets}
                l3Subnets={l3Subnets}
                userRole={authState.userRole}
                onQuickTargetScan={(cidr) => {
                  setQuickTarget(cidr);
                  setActiveTab("discovery");
                }}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onRefresh={refreshAll}
                onNavigate={setActiveTab}
                onNotify={addToast}
              />
            )}

            {activeTab === "security" && (
              <SecurityView
                assets={assets}
                changes={changes}
                vaultUnlocked={vaultStatus.master_unlocked}
                userRole={authState.userRole}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onHighlightOnTopology={(ids) => {
                  setAiHighlightIds(new Set(ids));
                  setActiveTab("topology");
                }}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "analytics" && (
              <AnalyticsView
                assets={assets}
                interfaces={interfaces}
                onNavigate={setActiveTab}
                onNavigateDevicesFiltered={(opts) => {
                  setAssetFilterPrefill(opts);
                  setDevicesSubTabPrefill("inventory");
                  setActiveTab("devices");
                }}
                onOpenAssetDrawer={setDrawerAssetTarget}
              />
            )}

            {activeTab === "history" && (
              <HistoryView
                assets={assets}
                changes={changes}
                scans={scans}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "ai" && (
              <AiAssistantView
                assets={assets}
                userRole={authState.userRole}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onViewOnTopology={(ids, targetTab = "topology") => {
                  setAiHighlightIds(new Set(ids));
                  setActiveTab(targetTab);
                }}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "settings" && (
              <SettingsView
                credentials={credentials}
                vaultStatus={vaultStatus}
                winrmMatrix={winrmMatrix}
                userRole={authState.userRole}
                onNotify={addToast}
                onRefreshAll={refreshAll}
              />
            )}
          </main>

          {activeTab !== "ai" && (
            <AiAssistantRail
              collapsed={aiRailCollapsed}
              onToggleCollapse={() => setAiRailCollapsed((c) => !c)}
              activeTab={activeTab}
              selectedAssetId={drawerAssetTarget}
              pendingPrompt={aiPendingPrompt}
              onConsumePendingPrompt={() => setAiPendingPrompt(null)}
              onOpenAssetDrawer={setDrawerAssetTarget}
              onViewOnTopology={(ids, targetTab = "topology") => {
                setAiHighlightIds(new Set(ids));
                setActiveTab(targetTab);
              }}
            />
          )}
        </div>
      </div>

      <CommandPalette
        isOpen={commandPaletteOpen}
        onClose={() => setCommandPaletteOpen(false)}
        assets={assets}
        subnets={subnets}
        schedules={schedules}
        changes={changes}
        onNavigate={setActiveTab}
        onSelectAsset={(ip) => setDrawerAssetTarget(ip)}
        onSelectSubnetCidr={(cidr) => {
          setQuickTarget(cidr);
          setActiveTab("discovery");
        }}
        onApplySavedFilter={(preset: SavedFilterPreset) => {
          if (preset.scope === "assets") {
            const st = preset.payload.state;
            setAssetFilterPrefill({
              state: st === "up" || st === "down" ? st : "all",
              role: typeof preset.payload.role === "string" ? preset.payload.role : "all",
            });
            setActiveTab("devices");
          } else {
            const h = preset.payload.health;
            setTopoHealthFilterPrefill(h === "up" || h === "down" ? h : undefined);
            setActiveTab("topology");
          }
        }}
      />

      <AssetDetailDrawer
        assetIpOrId={drawerAssetTarget}
        onClose={() => setDrawerAssetTarget(null)}
        credentials={credentials}
        userRole={authState.userRole}
        onTraceDevice={(query) => {
          setTraceQueryPrefill(query);
          setActiveTab("topology");
        }}
        onOpenFullAsset={(ip) => {
          setSelectedAssetIp(ip);
          setDevicesSubTabPrefill("inventory");
          setActiveTab("devices");
        }}
        onOpenEndpointIntel={() => {
          setDevicesSubTabPrefill("endpoint_intel");
          setActiveTab("devices");
        }}
        onNotify={addToast}
        onRefreshAll={refreshAll}
      />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
