import React, { Suspense, lazy, useMemo, useReducer } from "react";
import { downloadBlobFromApi } from "./shared/api/client";
import { ToastContainer } from "./shared/components/ToastContainer";
import { useTheme } from "./shared/hooks/useTheme";
import { useWorkspaceData } from "./shared/hooks/useWorkspaceData";
import {
  initialWorkspaceUiState,
  workspaceUiReducer,
} from "./shared/state/workspaceReducer";
import { SavedFilterPreset } from "./shared/utils/cockpit";
import { computeSecurityFindings } from "./shared/utils/networkInsights";
import { WorkspaceTab } from "./shared/types/netvolt";
import { LoginGate } from "./features/auth/LoginGate";
import { Sidebar } from "./features/layout/Sidebar";
import { TopBar } from "./features/layout/TopBar";
import { CommandPalette } from "./features/layout/CommandPalette";
import { AiAssistantRail } from "./features/ai-advisor/AiAssistantRail";

const OverviewView = lazy(() =>
  import("./features/overview/OverviewView").then((m) => ({ default: m.OverviewView }))
);
const TopologyView = lazy(() =>
  import("./features/topology/TopologyView").then((m) => ({ default: m.TopologyView }))
);
const DiscoveryView = lazy(() =>
  import("./features/discovery/DiscoveryView").then((m) => ({ default: m.DiscoveryView }))
);
const AssetsView = lazy(() =>
  import("./features/assets/AssetsView").then((m) => ({ default: m.AssetsView }))
);
const SubnetsView = lazy(() =>
  import("./features/subnets/SubnetsView").then((m) => ({ default: m.SubnetsView }))
);
const SecurityView = lazy(() =>
  import("./features/security/SecurityView").then((m) => ({ default: m.SecurityView }))
);
const AnalyticsView = lazy(() =>
  import("./features/analytics/AnalyticsView").then((m) => ({ default: m.AnalyticsView }))
);
const HistoryView = lazy(() =>
  import("./features/history/HistoryView").then((m) => ({ default: m.HistoryView }))
);
const AiAssistantView = lazy(() =>
  import("./features/ai-advisor/AiAssistantView").then((m) => ({ default: m.AiAssistantView }))
);
const SettingsView = lazy(() =>
  import("./features/settings/SettingsView").then((m) => ({ default: m.SettingsView }))
);
const AssetDetailDrawer = lazy(() =>
  import("./features/assets/AssetDetailDrawer").then((m) => ({ default: m.AssetDetailDrawer }))
);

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

const ViewLoadingFallback: React.FC = () => (
  <div className="py-16 flex items-center justify-center text-xs font-mono text-slate-500 dark:text-[#94A3B8]">
    Loading workspace module...
  </div>
);

export default function App() {
  const { theme, setTheme } = useTheme();
  const workspace = useWorkspaceData();
  const [ui, dispatch] = useReducer(workspaceUiReducer, initialWorkspaceUiState);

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
    dispatch({ type: "LOGOUT_RESET" });
    await workspace.signOut();
  };

  const handleDownloadBundle = async () => {
    dispatch({ type: "SET_DOWNLOADING_ZIP", value: true });
    try {
      await downloadBlobFromApi("/api/download-app", "netvolt-local.zip");
    } finally {
      dispatch({ type: "SET_DOWNLOADING_ZIP", value: false });
    }
  };

  if (!workspace.authState.checked || !workspace.authState.authenticated) {
    return <LoginGate authState={workspace.authState} onSignIn={workspace.signIn} />;
  }

  const hasRunningScan = workspace.scans.some(
    (s) => s.status === "running" || s.status === "queued"
  );

  return (
    <div className="min-h-screen flex bg-[#EEF4FC] dark:bg-transparent text-slate-900 dark:text-[#F8FAFC]">
      <Sidebar
        activeTab={ui.activeTab}
        onSelect={(tab) => dispatch({ type: "SET_TAB", tab })}
        collapsed={ui.sidebarCollapsed}
        onToggleCollapse={() => dispatch({ type: "TOGGLE_SIDEBAR" })}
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
          breadcrumb={BREADCRUMBS[ui.activeTab]}
          unreadNotifications={unreadAlerts.length}
          recentAlerts={workspace.changes}
          onQuickScan={() => dispatch({ type: "SET_TAB", tab: "discovery" })}
          onDownloadBundle={() => void handleDownloadBundle()}
          downloadingZip={ui.downloadingZip}
          username={workspace.authState.username}
          userRole={workspace.authState.userRole}
          onLogout={() => void handleLogout()}
          onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
          onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
          onOpenCommandPalette={() => workspace.setCommandPaletteOpen(true)}
        />

        <div className="flex-1 flex min-w-0">
          <main className="flex-1 min-w-0 p-4 md:p-6 pb-20 md:pb-8 overflow-y-auto max-w-[1680px] w-full mx-auto">
            {workspace.apiError && workspace.apiError.kind !== "unauthorized" && (
              <div className="mb-4 px-3.5 py-2.5 rounded-xl border border-amber-400/40 bg-amber-50 dark:bg-amber-500/10 text-xs text-amber-800 dark:text-[#FBBF24]">
                {workspace.apiError.message}
              </div>
            )}

            <Suspense fallback={<ViewLoadingFallback />}>
              {ui.activeTab === "dashboard" && (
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
                  highlightAssetIds={ui.aiHighlightIds}
                  onClearHighlight={() => dispatch({ type: "CLEAR_AI_HIGHLIGHTS" })}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                  onNavigateDevicesFiltered={(filter) =>
                    dispatch({ type: "NAVIGATE_DEVICES_FILTERED", filter })
                  }
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onTraceAsset={(query) => dispatch({ type: "TRACE_ASSET", query })}
                  onQuickTargetScan={(cidr) => dispatch({ type: "QUICK_TARGET_SCAN", cidr })}
                  onDownloadBundle={() => void handleDownloadBundle()}
                  onAskAiPrompt={(prompt) => dispatch({ type: "ASK_AI_PROMPT", prompt })}
                  onRefreshAll={workspace.refreshAll}
                  onNotify={(tone, title, detail) => workspace.addToast({ tone, title, detail })}
                />
              )}

              {ui.activeTab === "topology" && (
                <TopologyView
                  assets={workspace.assets}
                  links={workspace.links}
                  interfaces={workspace.interfaces}
                  vlans={workspace.vlans}
                  stpBridges={workspace.stpBridges}
                  ipRoutes={workspace.ipRoutes}
                  routingPeers={workspace.routingPeers}
                  l3Subnets={workspace.l3Subnets}
                  initialHealthFilter={ui.topoHealthFilterPrefill}
                  initialTraceQuery={ui.traceQueryPrefill}
                  highlightAssetIds={ui.aiHighlightIds}
                  onClearInitialFilter={() => dispatch({ type: "CLEAR_TOPO_HEALTH_FILTER" })}
                  onClearInitialTraceQuery={() => dispatch({ type: "CLEAR_TRACE_QUERY" })}
                  onClearHighlight={() => dispatch({ type: "CLEAR_AI_HIGHLIGHTS" })}
                  userRole={workspace.authState.userRole}
                  onRefresh={workspace.refreshAll}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onNotify={(tone, title, detail) => workspace.addToast({ tone, title, detail })}
                />
              )}

              {ui.activeTab === "discovery" && (
                <DiscoveryView
                  subnets={workspace.subnets}
                  scans={workspace.scans}
                  capabilities={workspace.capabilities}
                  credentials={workspace.credentials}
                  schedules={workspace.schedules}
                  interfaces={workspace.hostInterfaces}
                  suggestedTargets={workspace.suggestedTargets}
                  isCloudContainer={workspace.isCloudContainer}
                  initialTarget={ui.quickTarget}
                  userRole={workspace.authState.userRole}
                  vaultStatus={workspace.vaultStatus}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                  onNotify={workspace.addToast}
                  onRefreshAll={workspace.refreshAll}
                />
              )}

              {ui.activeTab === "devices" && (
                <AssetsView
                  assets={workspace.assets}
                  credentials={workspace.credentials}
                  initialSelectedIp={ui.selectedAssetIp}
                  initialFilter={ui.assetFilterPrefill}
                  initialSubTab={ui.devicesSubTabPrefill}
                  highlightAssetIds={ui.aiHighlightIds}
                  userRole={workspace.authState.userRole}
                  onClearInitialSelectedIp={() => dispatch({ type: "CLEAR_SELECTED_ASSET_IP" })}
                  onClearInitialFilter={() => dispatch({ type: "CLEAR_ASSET_FILTER" })}
                  onClearInitialSubTab={() => dispatch({ type: "CLEAR_DEVICES_SUBTAB" })}
                  onClearHighlight={() => dispatch({ type: "CLEAR_AI_HIGHLIGHTS" })}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onNotify={workspace.addToast}
                  onRefresh={workspace.refreshAll}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                />
              )}

              {ui.activeTab === "subnets" && (
                <SubnetsView
                  assets={workspace.assets}
                  subnets={workspace.subnets}
                  l3Subnets={workspace.l3Subnets}
                  userRole={workspace.authState.userRole}
                  onQuickTargetScan={(cidr) => dispatch({ type: "QUICK_TARGET_SCAN", cidr })}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onRefresh={workspace.refreshAll}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                  onNotify={workspace.addToast}
                />
              )}

              {ui.activeTab === "security" && (
                <SecurityView
                  assets={workspace.assets}
                  changes={workspace.changes}
                  vaultUnlocked={workspace.vaultStatus.master_unlocked}
                  userRole={workspace.authState.userRole}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onHighlightOnTopology={(ids) =>
                    dispatch({ type: "SET_AI_HIGHLIGHTS", ids, targetTab: "topology" })
                  }
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                />
              )}

              {ui.activeTab === "analytics" && (
                <AnalyticsView
                  assets={workspace.assets}
                  interfaces={workspace.interfaces}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                  onNavigateDevicesFiltered={(filter) =>
                    dispatch({ type: "NAVIGATE_DEVICES_FILTERED", filter })
                  }
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                />
              )}

              {ui.activeTab === "history" && (
                <HistoryView
                  assets={workspace.assets}
                  changes={workspace.changes}
                  scans={workspace.scans}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                />
              )}

              {ui.activeTab === "ai" && (
                <AiAssistantView
                  assets={workspace.assets}
                  userRole={workspace.authState.userRole}
                  onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
                  onViewOnTopology={(ids, targetTab = "topology") =>
                    dispatch({ type: "SET_AI_HIGHLIGHTS", ids, targetTab })
                  }
                  onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
                />
              )}

              {ui.activeTab === "settings" && (
                <SettingsView
                  credentials={workspace.credentials}
                  vaultStatus={workspace.vaultStatus}
                  winrmMatrix={workspace.winrmMatrix}
                  userRole={workspace.authState.userRole}
                  onNotify={workspace.addToast}
                  onRefreshAll={workspace.refreshAll}
                />
              )}
            </Suspense>
          </main>

          {ui.activeTab !== "ai" && (
            <AiAssistantRail
              collapsed={ui.aiRailCollapsed}
              onToggleCollapse={() => dispatch({ type: "TOGGLE_AI_RAIL" })}
              activeTab={ui.activeTab}
              selectedAssetId={ui.drawerAssetTarget}
              pendingPrompt={ui.aiPendingPrompt}
              onConsumePendingPrompt={() => dispatch({ type: "CONSUME_AI_PROMPT" })}
              onOpenAssetDrawer={(target) => dispatch({ type: "SET_DRAWER_ASSET", target })}
              onViewOnTopology={(ids, targetTab = "topology") =>
                dispatch({ type: "SET_AI_HIGHLIGHTS", ids, targetTab })
              }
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
        onNavigate={(tab) => dispatch({ type: "SET_TAB", tab })}
        onSelectAsset={(ip) => dispatch({ type: "SET_DRAWER_ASSET", target: ip })}
        onSelectSubnetCidr={(cidr) => dispatch({ type: "QUICK_TARGET_SCAN", cidr })}
        onApplySavedFilter={(preset: SavedFilterPreset) =>
          dispatch({ type: "APPLY_SAVED_FILTER", preset })
        }
      />

      {ui.drawerAssetTarget && (
        <Suspense fallback={null}>
          <AssetDetailDrawer
            assetIpOrId={ui.drawerAssetTarget}
            onClose={() => dispatch({ type: "SET_DRAWER_ASSET", target: null })}
            credentials={workspace.credentials}
            userRole={workspace.authState.userRole}
            onTraceDevice={(query) => dispatch({ type: "TRACE_ASSET", query })}
            onOpenFullAsset={(ip) => dispatch({ type: "OPEN_FULL_ASSET", ip })}
            onOpenEndpointIntel={() => dispatch({ type: "OPEN_ENDPOINT_INTEL" })}
            onNotify={workspace.addToast}
            onRefreshAll={workspace.refreshAll}
          />
        </Suspense>
      )}

      <ToastContainer toasts={workspace.toasts} onDismiss={workspace.dismissToast} />
    </div>
  );
}
