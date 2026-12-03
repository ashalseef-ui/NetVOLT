import React from "react";
import {
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  FileText,
  KeyRound,
  LayoutDashboard,
  Network,
  Package,
  Radar,
  Search,
  Server,
} from "lucide-react";
import { WorkspaceTab } from "../../types/netvolt";

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelect: (tab: WorkspaceTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  collectorOnline: boolean;
  hasRunningScan?: boolean;
  userRole?: "admin" | "viewer" | null;
  counts: {
    assets: number;
    links: number;
    changes: number;
  };
}

interface NavGroup {
  groupLabel: string;
  items: Array<{ id: WorkspaceTab; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    groupLabel: "Cockpit",
    items: [
      { id: "overview", label: "Command Center", icon: LayoutDashboard },
      { id: "discovery", label: "Discover", icon: Radar },
      { id: "topology", label: "Topology", icon: Network },
      { id: "assets", label: "Assets", icon: Server },
      { id: "tracer", label: "Trace", icon: Search },
    ],
  },
  {
    groupLabel: "Intelligence & Infrastructure",
    items: [
      { id: "endpoints", label: "Endpoint Intel", icon: Cpu },
      { id: "software", label: "Software", icon: Package },
      { id: "cmdb", label: "CMDB", icon: Database },
    ],
  },
  {
    groupLabel: "Operations",
    items: [
      { id: "reports", label: "Reports & Settings", icon: FileText },
      { id: "credentials", label: "Vault", icon: KeyRound },
    ],
  },
];

const MOBILE_PRIMARY_TABS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "overview", label: "Command", icon: LayoutDashboard },
  { id: "topology", label: "Topology", icon: Network },
  { id: "assets", label: "Assets", icon: Server },
  { id: "tracer", label: "Trace", icon: Search },
  { id: "discovery", label: "Discover", icon: Radar },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelect,
  collapsed,
  onToggleCollapse,
  collectorOnline,
  hasRunningScan = false,
  userRole,
  counts,
}) => {
  return (
    <>
      <aside
        aria-label="Workspace Navigation"
        className={`hidden md:flex ${
          collapsed ? "w-16" : "w-[244px]"
        } shrink-0 border-r border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] flex-col transition-all duration-150`}
      >
        <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-white/[0.08]">
          {!collapsed && (
            <span className="text-base font-bold tracking-tight text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap shrink-0">
              NetVOLT
            </span>
          )}
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-[#94A3B8] dark:hover:text-[#F8FAFC] hover:bg-slate-100 dark:hover:bg-[#12263A] cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex-1 py-3 px-2.5 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.groupLabel} className="space-y-1">
              {!collapsed && (
                <div className="px-2.5 pb-1 text-[11px] font-medium text-slate-400 dark:text-[#64748B]">
                  {group.groupLabel}
                </div>
              )}
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                const showAlertCount = item.id === "reports" && counts.changes > 0;

                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onSelect(item.id)}
                    title={collapsed ? item.label : undefined}
                    aria-current={active ? "page" : undefined}
                    className={`relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE] ${
                      active
                        ? "bg-cyan-50 dark:bg-[#22D3EE]/12 text-cyan-800 dark:text-[#22D3EE]"
                        : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-[#12263A] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
                    }`}
                  >
                    {active && (
                      <span
                        aria-hidden="true"
                        className="w-0.5 h-4 rounded-full bg-cyan-600 dark:bg-[#22D3EE] shrink-0"
                      />
                    )}
                    <Icon className="w-4 h-4 shrink-0" />
                    {!collapsed && <span className="truncate flex-1 text-left">{item.label}</span>}
                    {!collapsed && showAlertCount && (
                      <span
                        title={`${counts.changes} recorded drift & alert events`}
                        className="font-mono text-[11px] tabular-nums text-amber-700 dark:text-[#FBBF24] shrink-0"
                      >
                        {counts.changes}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {!collapsed && (
          <div className="p-4 border-t border-slate-200 dark:border-white/[0.08] text-xs space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="inline-flex items-center gap-2 min-w-0">
                <span
                  aria-hidden="true"
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    hasRunningScan
                      ? "bg-[#22D3EE] animate-pulse"
                      : collectorOnline
                      ? "bg-[#34D399]"
                      : "bg-[#FB7185]"
                  }`}
                />
                <span className="font-medium text-slate-800 dark:text-[#F8FAFC] truncate">
                  {hasRunningScan
                    ? "Collector Scanning"
                    : collectorOnline
                    ? "Collector Online"
                    : "Collector Offline"}
                </span>
              </div>
              {userRole && (
                <span className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] shrink-0">
                  {userRole}
                </span>
              )}
            </div>

            <div className="space-y-1 text-slate-500 dark:text-[#94A3B8]">
              <div className="flex items-center justify-between">
                <span>Managed Assets</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {counts.assets}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span>Topology Links</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                  {counts.links}
                </span>
              </div>
            </div>
          </div>
        )}
      </aside>

      {/* Mobile bottom navigation rail (< 768px) */}
      <nav
        aria-label="Mobile Primary Navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-40 h-14 bg-white/95 dark:bg-[#0D1B2A]/95 backdrop-blur-md border-t border-slate-200 dark:border-white/[0.08] flex items-center justify-around px-1"
      >
        {MOBILE_PRIMARY_TABS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              aria-current={active ? "page" : undefined}
              className={`flex flex-col items-center justify-center gap-0.5 px-2.5 py-1 rounded-lg min-w-[56px] min-h-[44px] text-[11px] font-medium cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE] ${
                active
                  ? "text-cyan-700 dark:text-[#22D3EE]"
                  : "text-slate-500 dark:text-[#94A3B8]"
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>
    </>
  );
};
