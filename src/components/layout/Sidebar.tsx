import React from "react";
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Database,
  FileText,
  KeyRound,
  LayoutDashboard,
  Network,
  Package,
  Radar,
  Search,
  Server,
  Terminal,
} from "lucide-react";
import { WorkspaceTab } from "../../types/netvolt";

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelect: (tab: WorkspaceTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  counts: {
    assets: number;
    links: number;
    changes: number;
  };
}

const NAV_ITEMS: Array<{ id: WorkspaceTab; label: string; icon: any }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "topology", label: "Topology Map", icon: Network },
  { id: "tracer", label: "Port & MAC Tracer", icon: Search },
  { id: "assets", label: "Asset Inventory", icon: Server },
  { id: "software", label: "Software & Licenses", icon: Package },
  { id: "cmdb", label: "CMDB & Racks", icon: Database },
  { id: "discovery", label: "Discovery & Scheduler", icon: Radar },
  { id: "automation", label: "Automation & CLI", icon: Terminal },
  { id: "credentials", label: "Credentials", icon: KeyRound },
  { id: "reports", label: "Reports & Backup", icon: FileText },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelect,
  collapsed,
  onToggleCollapse,
  counts,
}) => {
  return (
    <aside
      aria-label="Workspace Navigation"
      className={`${
        collapsed ? "w-16" : "w-[248px]"
      } shrink-0 border-r border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] flex flex-col transition-all duration-150`}
    >
      <div className="h-14 px-4 flex items-center justify-between border-b border-[#E2E8F0] dark:border-[#334155]">
        {!collapsed && (
          <span className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            NetVOLT
          </span>
        )}
        <button
          type="button"
          onClick={onToggleCollapse}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600"
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              title={collapsed ? item.label : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600 ${
                active
                  ? "bg-blue-50 dark:bg-blue-950/60 text-[#2563EB] dark:text-blue-400"
                  : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100"
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              {!collapsed && <span className="truncate">{item.label}</span>}
            </button>
          );
        })}
      </nav>

      {!collapsed && (
        <div className="p-4 border-t border-[#E2E8F0] dark:border-[#334155] text-xs text-slate-500 dark:text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>Managed Assets</span>
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
              {counts.assets}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Topology Links</span>
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
              {counts.links}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Change Events</span>
            <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
              {counts.changes}
            </span>
          </div>
        </div>
      )}
    </aside>
  );
};
