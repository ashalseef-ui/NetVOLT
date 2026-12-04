import {
  Asset,
  AssetInterface,
  ChangeEvent,
  CredentialSummary,
  L3SubnetSummary,
  LocalInterfaceInfo,
  ScanTask,
  StpBridgeInfo,
  Subnet,
  TopologyLink,
  WorkspaceTab,
} from "../../shared/types/netvolt";

export const WIDGET_PREFS_KEY = "netvolt_dashboard_widgets_v1";
export const WIDGET_ORDER_KEY = "netvolt_dashboard_order_v1";
export const DASHBOARD_MODE_KEY = "netvolt_dashboard_screen_mode_v1";

export type DashboardScreenMode = "command" | "explorer";
export type ExplorerLayerFilter = "all" | "l3" | "l2" | "l1";
export type CommandSectionKey = "kpiRow" | "mainWorkspace" | "portsAndSubnets" | "moduleStrip";

export const DEFAULT_SECTION_ORDER: CommandSectionKey[] = [
  "kpiRow",
  "mainWorkspace",
  "portsAndSubnets",
  "moduleStrip",
];

export const SECTION_LABELS: Record<CommandSectionKey, string> = {
  kpiRow: "KPI & Health Row",
  mainWorkspace: "Topology, Traffic & Insights",
  portsAndSubnets: "Open Ports & Subnets Charts",
  moduleStrip: "Quick Module Strip",
};

export interface WidgetPrefs {
  topology: boolean;
  activityChart: boolean;
  distribution: boolean;
  security: boolean;
  recentActivity: boolean;
  aiInsights: boolean;
  openPorts: boolean;
  subnetsChart: boolean;
  moduleStrip: boolean;
}

export const DEFAULT_PREFS: WidgetPrefs = {
  topology: true,
  activityChart: true,
  distribution: true,
  security: true,
  recentActivity: true,
  aiInsights: true,
  openPorts: true,
  subnetsChart: true,
  moduleStrip: true,
};

export interface OverviewViewProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces?: AssetInterface[];
  stpBridges?: StpBridgeInfo[];
  l3Subnets?: L3SubnetSummary[];
  subnets: Subnet[];
  changes: ChangeEvent[];
  scans: ScanTask[];
  credentials?: CredentialSummary[];
  localInterfaces: LocalInterfaceInfo[];
  isCloudContainer: boolean;
  vaultStatus: {
    protection_mode: "master_key" | "device_cipher" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  };
  userRole?: "admin" | "viewer" | null;
  highlightAssetIds?: Set<string>;
  onClearHighlight?: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onTraceAsset?: (ipOrQuery: string) => void;
  onQuickTargetScan: (cidr: string) => void;
  onDownloadBundle: () => void;
  onAskAiPrompt: (prompt: string) => void;
  onRefreshAll?: () => Promise<void>;
  onNotify?: (tone: "success" | "info" | "warning" | "error", title: string, detail?: string) => void;
}

export function formatTimeAgo(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}
