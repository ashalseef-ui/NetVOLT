import React from "react";
import {
  BarChart3,
  Bot,
  ChevronLeft,
  ChevronRight,
  History,
  Home,
  Monitor,
  Moon,
  Network,
  Radar,
  Settings,
  Share2,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { ThemeMode } from "../../hooks/useTheme";
import { WorkspaceTab } from "../../types/netvolt";

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelect: (tab: WorkspaceTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  theme: ThemeMode;
  onSetTheme: (mode: ThemeMode) => void;
  collectorOnline: boolean;
  hasRunningScan?: boolean;
  counts: {
    assets: number;
    subnets: number;
    securityIssues: number;
  };
}

const NAV_ITEMS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "dashboard", label: "Dashboard", icon: Home },
  { id: "topology", label: "Topology", icon: Share2 },
  { id: "discovery", label: "Discovery", icon: Radar },
  { id: "devices", label: "Devices", icon: Monitor },
  { id: "subnets", label: "Subnets", icon: Network },
  { id: "security", label: "Security", icon: ShieldCheck },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
  { id: "history", label: "History", icon: History },
  { id: "ai", label: "AI Assistant", icon: Bot },
  { id: "settings", label: "Settings", icon: Settings },
];

const MOBILE_PRIMARY_TABS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "dashboard", label: "Dashboard", icon: Home },
  { id: "topology", label: "Topology", icon: Share2 },
  { id: "devices", label: "Devices", icon: Monitor },
  { id: "discovery", label: "Discovery", icon: Radar },
  { id: "ai", label: "AI", icon: Bot },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelect,
  collapsed,
  onToggleCollapse,
  theme,
  onSetTheme,
  collectorOnline,
  hasRunningScan = false,
  counts,
}) => {
  return (
    <>
      <aside
        aria-label="Workspace Navigation"
        className={`hidden md:flex ${
          collapsed ? "w-[68px]" : "w-[228px]"
        } shrink-0 border-r border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0A1628] flex-col transition-all duration-150 select-none`}
      >
        {/* Brand Header */}
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-white/[0.06]">
          {!collapsed && (
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
                <svg viewBox="0 0 24 24" className="w-4.5 h-4.5 text-cyan-600 dark:text-[#22D3EE]" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="5" r="2.2" />
                  <circle cx="5" cy="18" r="2.2" />
                  <circle cx="19" cy="18" r="2.2" />
                  <path d="M10.7 6.8 6.3 16.1M13.3 6.8l4.4 9.3M7.2 18h9.6" />
                </svg>
              </div>
              <div className="min-w-0">
                <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap">
                  NetVOLT
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#64748B] truncate">
                  Network Intelligence
                </div>
              </div>
            </div>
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

        {/* Primary 10-Module Nav */}
        <nav className="flex-1 py-3 px-2.5 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            const badgeValue =
              item.id === "security" && counts.securityIssues > 0
                ? counts.securityIssues
                : null;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                title={collapsed ? item.label : undefined}
                aria-current={active ? "page" : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE] ${
                  active
                    ? "bg-gradient-to-r from-cyan-600 to-blue-600 dark:from-[#0EA5E9] dark:to-[#2563EB] text-white shadow-sm"
                    : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-[#12263A] hover:text-slate-900 dark:hover:text-[#F8FAFC]"
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? "text-white" : ""}`} />
                {!collapsed && <span className="truncate flex-1 text-left">{item.label}</span>}
                {!collapsed && badgeValue !== null && (
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      active ? "text-white/90" : "text-amber-600 dark:text-[#FBBF24]"
                    }`}
                  >
                    {badgeValue}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Footer: Segmented Theme Switch & Real Collector Status */}
        <div className="p-3.5 border-t border-slate-200 dark:border-white/[0.06] space-y-3">
          {!collapsed ? (
            <>
              <div
                role="group"
                aria-label="Theme mode"
                className="grid grid-cols-2 p-1 rounded-xl bg-slate-100 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.06]"
              >
                <button
                  type="button"
                  onClick={() => onSetTheme("light")}
                  aria-pressed={theme === "light"}
                  className={`py-1.5 rounded-lg flex items-center justify-center gap-1.5 text-xs font-medium cursor-pointer transition-colors ${
                    theme === "light"
                      ? "bg-white text-slate-900 shadow-sm"
                      : "text-slate-500 dark:text-[#64748B] hover:text-slate-900 dark:hover:text-[#E2E8F0]"
                  }`}
                >
                  <Sun className="w-3.5 h-3.5" />
                  <span>Light</span>
                </button>
                <button
                  type="button"
                  onClick={() => onSetTheme("dark")}
                  aria-pressed={theme === "dark"}
                  className={`py-1.5 rounded-lg flex items-center justify-center gap-1.5 text-xs font-medium cursor-pointer transition-colors ${
                    theme === "dark"
                      ? "bg-[#12263A] text-[#F8FAFC] shadow-sm"
                      : "text-slate-500 hover:text-slate-900"
                  }`}
                >
                  <Moon className="w-3.5 h-3.5" />
                  <span>Dark</span>
                </button>
              </div>

              <div className="flex items-center justify-between px-1 text-xs">
                <span className="inline-flex items-center gap-2 min-w-0">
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
                  <span className="text-slate-700 dark:text-[#CBD5E1] font-medium truncate">
                    {hasRunningScan
                      ? "Discovery Active"
                      : collectorOnline
                      ? "System Online"
                      : "Collector Offline"}
                  </span>
                </span>
                <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-[#64748B]">
                  {counts.assets}
                </span>
              </div>
            </>
          ) : (
            <button
              type="button"
              onClick={() => onSetTheme(theme === "dark" ? "light" : "dark")}
              title={theme === "dark" ? "Switch to Light mode" : "Switch to Dark mode"}
              aria-label="Toggle theme"
              className="w-full py-2 rounded-xl border border-slate-200 dark:border-white/[0.08] flex items-center justify-center text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-[#12263A] cursor-pointer"
            >
              {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          )}
        </div>
      </aside>

      {/* Mobile bottom navigation rail (< 768px) */}
      <nav
        aria-label="Mobile Primary Navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-40 h-14 bg-white/95 dark:bg-[#0A1628]/95 backdrop-blur-md border-t border-slate-200 dark:border-white/[0.08] flex items-center justify-around px-1"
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
