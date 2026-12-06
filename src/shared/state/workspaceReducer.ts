import { AssetsInitialFilter } from "../../features/assets/AssetsView";
import { WorkspaceTab } from "../types/netvolt";
import { SavedFilterPreset } from "../utils/cockpit";

export interface WorkspaceUiState {
  activeTab: WorkspaceTab;
  sidebarCollapsed: boolean;
  aiRailCollapsed: boolean;
  quickTarget: string | undefined;
  selectedAssetIp: string | null;
  drawerAssetTarget: string | null;
  traceQueryPrefill: string | null;
  devicesSubTabPrefill: "inventory" | "endpoint_intel" | null;
  assetFilterPrefill: AssetsInitialFilter | null;
  topoHealthFilterPrefill: "all" | "up" | "down" | undefined;
  aiHighlightIds: Set<string>;
  aiPendingPrompt: string | null;
  downloadingZip: boolean;
}

export const initialWorkspaceUiState: WorkspaceUiState = {
  activeTab: "dashboard",
  sidebarCollapsed: false,
  aiRailCollapsed: true,
  quickTarget: undefined,
  selectedAssetIp: null,
  drawerAssetTarget: null,
  traceQueryPrefill: null,
  devicesSubTabPrefill: null,
  assetFilterPrefill: null,
  topoHealthFilterPrefill: undefined,
  aiHighlightIds: new Set<string>(),
  aiPendingPrompt: null,
  downloadingZip: false,
};

export type WorkspaceUiAction =
  | { type: "SET_TAB"; tab: WorkspaceTab }
  | { type: "TOGGLE_SIDEBAR" }
  | { type: "SET_AI_RAIL_COLLAPSED"; collapsed: boolean }
  | { type: "TOGGLE_AI_RAIL" }
  | { type: "SET_DOWNLOADING_ZIP"; value: boolean }
  | { type: "SET_DRAWER_ASSET"; target: string | null }
  | { type: "NAVIGATE_DEVICES_FILTERED"; filter: AssetsInitialFilter }
  | { type: "TRACE_ASSET"; query: string }
  | { type: "QUICK_TARGET_SCAN"; cidr: string }
  | { type: "OPEN_FULL_ASSET"; ip: string }
  | { type: "OPEN_ENDPOINT_INTEL" }
  | { type: "ASK_AI_PROMPT"; prompt: string }
  | { type: "CONSUME_AI_PROMPT" }
  | { type: "SET_AI_HIGHLIGHTS"; ids: string[]; targetTab?: WorkspaceTab }
  | { type: "CLEAR_AI_HIGHLIGHTS" }
  | { type: "CLEAR_SELECTED_ASSET_IP" }
  | { type: "CLEAR_ASSET_FILTER" }
  | { type: "CLEAR_DEVICES_SUBTAB" }
  | { type: "CLEAR_TRACE_QUERY" }
  | { type: "CLEAR_TOPO_HEALTH_FILTER" }
  | { type: "APPLY_SAVED_FILTER"; preset: SavedFilterPreset }
  | { type: "LOGOUT_RESET" };

export function workspaceUiReducer(
  state: WorkspaceUiState,
  action: WorkspaceUiAction
): WorkspaceUiState {
  switch (action.type) {
    case "SET_TAB":
      return { ...state, activeTab: action.tab };
    case "TOGGLE_SIDEBAR":
      return { ...state, sidebarCollapsed: !state.sidebarCollapsed };
    case "SET_AI_RAIL_COLLAPSED":
      return { ...state, aiRailCollapsed: action.collapsed };
    case "TOGGLE_AI_RAIL":
      return { ...state, aiRailCollapsed: !state.aiRailCollapsed };
    case "SET_DOWNLOADING_ZIP":
      return { ...state, downloadingZip: action.value };
    case "SET_DRAWER_ASSET":
      return { ...state, drawerAssetTarget: action.target };
    case "NAVIGATE_DEVICES_FILTERED":
      return {
        ...state,
        assetFilterPrefill: action.filter,
        devicesSubTabPrefill: "inventory",
        activeTab: "devices",
      };
    case "TRACE_ASSET":
      return {
        ...state,
        traceQueryPrefill: action.query,
        activeTab: "topology",
      };
    case "QUICK_TARGET_SCAN":
      return {
        ...state,
        quickTarget: action.cidr,
        activeTab: "discovery",
      };
    case "OPEN_FULL_ASSET":
      return {
        ...state,
        selectedAssetIp: action.ip,
        devicesSubTabPrefill: "inventory",
        activeTab: "devices",
      };
    case "OPEN_ENDPOINT_INTEL":
      return {
        ...state,
        devicesSubTabPrefill: "endpoint_intel",
        activeTab: "devices",
      };
    case "ASK_AI_PROMPT":
      return {
        ...state,
        aiRailCollapsed: false,
        aiPendingPrompt: action.prompt,
      };
    case "CONSUME_AI_PROMPT":
      return { ...state, aiPendingPrompt: null };
    case "SET_AI_HIGHLIGHTS":
      return {
        ...state,
        aiHighlightIds: new Set(action.ids),
        activeTab: action.targetTab ?? state.activeTab,
      };
    case "CLEAR_AI_HIGHLIGHTS":
      return { ...state, aiHighlightIds: new Set<string>() };
    case "CLEAR_SELECTED_ASSET_IP":
      return { ...state, selectedAssetIp: null };
    case "CLEAR_ASSET_FILTER":
      return { ...state, assetFilterPrefill: null };
    case "CLEAR_DEVICES_SUBTAB":
      return { ...state, devicesSubTabPrefill: null };
    case "CLEAR_TRACE_QUERY":
      return { ...state, traceQueryPrefill: null };
    case "CLEAR_TOPO_HEALTH_FILTER":
      return { ...state, topoHealthFilterPrefill: undefined };
    case "APPLY_SAVED_FILTER": {
      if (action.preset.scope === "assets") {
        const st = action.preset.payload.state;
        return {
          ...state,
          assetFilterPrefill: {
            state: st === "up" || st === "down" ? st : "all",
            role: typeof action.preset.payload.role === "string" ? action.preset.payload.role : "all",
          },
          activeTab: "devices",
        };
      }
      const h = action.preset.payload.health;
      return {
        ...state,
        topoHealthFilterPrefill: h === "up" || h === "down" ? h : undefined,
        activeTab: "topology",
      };
    }
    case "LOGOUT_RESET":
      return {
        ...initialWorkspaceUiState,
        sidebarCollapsed: state.sidebarCollapsed,
      };
    default:
      return state;
  }
}
