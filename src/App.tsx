import React, { useMemo, useState } from "react";
import { downloadBlobFromApi } from "./shared/api/client";
import { ToastContainer } from "./shared/components/ToastContainer";
import { useTheme } from "./shared/hooks/useTheme";
import { useWorkspaceData } from "./shared/hooks/useWorkspaceData";
import { SavedFilterPreset } from "./shared/utils/cockpit";
import { computeSecurityFindings } from "./shared/utils/networkInsights";
import { WorkspaceTab } from "./shared/types/netvolt";
import { LoginGate } from "./features/auth/LoginGate";
import { Sidebar } from "./features/layout/Sidebar";
import { TopBar } from "./features/layout/TopBar";
import { CommandPalette } from "./features/layout/CommandPalette";
import { AiAssistantRail } from "./features/ai-advisor/AiAssistantRail";
import { AiAssistantView } from "./features/ai-advisor/AiAssistantView";
import { AssetDetailDrawer } from "./features/assets/AssetDetailDrawer";
import { AssetsInitialFilter, AssetsView } from "./features/assets/AssetsView";
import { OverviewView } from "./features/overview/OverviewView";
import { DiscoveryView } from "./features/discovery/DiscoveryView";
import { TopologyView } from "./features/topology/TopologyView";
import { SubnetsView } from "./features/subnets/SubnetsView";
import { SecurityView } from "./features/security/SecurityView";
import { AnalyticsView } from "./features/analytics/AnalyticsView";
import { HistoryView } from "./features/history/HistoryView";
import { SettingsView } from "./features/settings/SettingsView";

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
  const workspace = useWorkspaceData();
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("dashboard");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [aiRailCollapsed, setAiRailCollapsed] = useState(true);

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
  const [downloadingZip, setDownloadingZip] = useState(false);

  const securityFindings = useMemo(
    () =>
      computeSecurityFindings(
        workspace.assets,
        workspace.changes,
        workspace.vaultStatus.master_unlocked
      ),
    [workspace.assets, workspace.changes, workspace.vaultStatus.master_unlocked]
  );

  const unreadAlerts = useMemo(
    () => workspace.changes.filter((c) => c.severity === "critical" || c.severity === "warning"),
    [workspace.changes]
  );

  const handleLogout = async () => {
    setDrawerAssetTarget(null);
    await workspace.signOut();
  };

  const handleDownloadBundle = async () => {
    setDownloadingZip(true);
    try {
      await downloadBlobFromApi("/api/download-app", "netvolt-local.zip");
    } finally {
      setDownloadingZip(false);
    }
  };

  if (!workspace.authState.checked || !workspace.authState.authenticated) {
    return <LoginGate authState={workspace.authState} onSignIn={workspace.signIn} />;
  }

  const hasRunningScan = workspace.scans.some((s) => s.status === "running");

  return (
    <div className="min-h-screen flex bg-[#EEF4FC] dark:bg-transparent text-slate-900 dark:text-[#F8FAFC]">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        theme={theme}
        onSetTheme={setTheme}
        collectorOnline={workspace.collectorOnline}
        hasRunningScan={hasRunningScan}
        counts={{
          assets: workspace.assets.length,
          subnets: Math.max(workspace.l3Subnets.length, workspace.subnets.length),
          securityIssues: securityFindings.length,
        }}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          breadcrumb={BREADCRUMBS[activeTab]}
          unreadNotifications={unreadAlerts.length}
          recentAlerts={workspace.changes}
          onQuickScan={() => setActiveTab("discovery")}
          onDownloadBundle={() => void handleDownloadBundle()}
          downloadingZip={downloadingZip}
          username={workspace.authState.username}
          userRole={workspace.authState.userRole}
          onLogout={() => void handleLogout()}
          onNavigate={setActiveTab}
          onOpenAssetDrawer={setDrawerAssetTarget}
          onOpenCommandPalette={() => workspace.setCommandPaletteOpen(true)}
        />

        <div className="flex-1 flex min-w-0">
          <main className="flex-1 min-w-0 p-4 md:p-6 pb-20 md:pb-8 overflow-y-auto max-w-[1680px] w-full mx-auto">
            {activeTab === "dashboard" && (
              <OverviewView
                assets={workspace.assets}
                links={workspace.links}
                interfaces={workspace.interfaces}
                stpBridges={workspace.stpBridges}
                l3Subnets={workspace.l3Subnets}
                subnets={workspace.subnets}
                changes={workspace.changes}
                scans={workspace.scans}
                credentials={workspace.credentials}
                localInterfaces={workspace.hostInterfaces}
                isCloudContainer={workspace.isCloudContainer}
                vaultStatus={workspace.vaultStatus}
                userRole={workspace.authState.userRole}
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
                onRefreshAll={workspace.refreshAll}
                onNotify={(tone, title, detail) => workspace.addToast({ tone, title, detail })}
              />
            )}

            {activeTab === "topology" && (
              <TopologyView
                assets={workspace.assets}
                links={workspace.links}
                interfaces={workspace.interfaces}
                vlans={workspace.vlans}
                stpBridges={workspace.stpBridges}
                ipRoutes={workspace.ipRoutes}
                routingPeers={workspace.routingPeers}
                l3Subnets={workspace.l3Subnets}
                initialHealthFilter={topoHealthFilterPrefill}
                initialTraceQuery={traceQueryPrefill}
                highlightAssetIds={aiHighlightIds}
                onClearInitialFilter={() => setTopoHealthFilterPrefill(undefined)}
                onClearInitialTraceQuery={() => setTraceQueryPrefill(null)}
                onClearHighlight={() => setAiHighlightIds(new Set())}
                userRole={workspace.authState.userRole}
                onRefresh={workspace.refreshAll}
                onNavigate={setActiveTab}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNotify={(tone, title, detail) => workspace.addToast({ tone, title, detail })}
              />
            )}

            {activeTab === "discovery" && (
              <DiscoveryView
                subnets={workspace.subnets}
                scans={workspace.scans}
                capabilities={workspace.capabilities}
                credentials={workspace.credentials}
                schedules={workspace.schedules}
                interfaces={workspace.hostInterfaces}
                suggestedTargets={workspace.suggestedTargets}
                isCloudContainer={workspace.isCloudContainer}
                initialTarget={quickTarget}
                userRole={workspace.authState.userRole}
                vaultStatus={workspace.vaultStatus}
                onNavigate={setActiveTab}
                onNotify={workspace.addToast}
                onRefreshAll={workspace.refreshAll}
              />
            )}

            {activeTab === "devices" && (
              <AssetsView
                assets={workspace.assets}
                credentials={workspace.credentials}
                initialSelectedIp={selectedAssetIp}
                initialFilter={assetFilterPrefill}
                initialSubTab={devicesSubTabPrefill}
                highlightAssetIds={aiHighlightIds}
                userRole={workspace.authState.userRole}
                onClearInitialSelectedIp={() => setSelectedAssetIp(null)}
                onClearInitialFilter={() => setAssetFilterPrefill(null)}
                onClearInitialSubTab={() => setDevicesSubTabPrefill(null)}
                onClearHighlight={() => setAiHighlightIds(new Set())}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNotify={workspace.addToast}
                onRefresh={workspace.refreshAll}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "subnets" && (
              <SubnetsView
                assets={workspace.assets}
                subnets={workspace.subnets}
                l3Subnets={workspace.l3Subnets}
                userRole={workspace.authState.userRole}
                onQuickTargetScan={(cidr) => {
                  setQuickTarget(cidr);
                  setActiveTab("discovery");
                }}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onRefresh={workspace.refreshAll}
                onNavigate={setActiveTab}
                onNotify={workspace.addToast}
              />
            )}

            {activeTab === "security" && (
              <SecurityView
                assets={workspace.assets}
                changes={workspace.changes}
                vaultUnlocked={workspace.vaultStatus.master_unlocked}
                userRole={workspace.authState.userRole}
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
                assets={workspace.assets}
                interfaces={workspace.interfaces}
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
                assets={workspace.assets}
                changes={workspace.changes}
                scans={workspace.scans}
                onOpenAssetDrawer={setDrawerAssetTarget}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === "ai" && (
              <AiAssistantView
                assets={workspace.assets}
                userRole={workspace.authState.userRole}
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
                credentials={workspace.credentials}
                vaultStatus={workspace.vaultStatus}
                winrmMatrix={workspace.winrmMatrix}
                userRole={workspace.authState.userRole}
                onNotify={workspace.addToast}
                onRefreshAll={workspace.refreshAll}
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
        isOpen={workspace.commandPaletteOpen}
        onClose={() => workspace.setCommandPaletteOpen(false)}
        assets={workspace.assets}
        subnets={workspace.subnets}
        schedules={workspace.schedules}
        changes={workspace.changes}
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
        credentials={workspace.credentials}
        userRole={workspace.authState.userRole}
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
        onNotify={workspace.addToast}
        onRefreshAll={workspace.refreshAll}
      />

      <ToastContainer toasts={workspace.toasts} onDismiss={workspace.dismissToast} />
    </div>
  );
}
