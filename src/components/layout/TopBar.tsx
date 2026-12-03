import React from "react";
import { Download, LogOut, Moon, Play, Search, Sun } from "lucide-react";
import { ThemeMode } from "../../hooks/useTheme";

interface TopBarProps {
  modeLabel: string;
  breadcrumb: string;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onQuickScan: () => void;
  onDownloadBundle: () => void;
  downloadingZip: boolean;
  username?: string | null;
  userRole?: "admin" | "viewer" | null;
  onLogout?: () => void;
  onOpenCommandPalette: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  modeLabel,
  breadcrumb,
  theme,
  onToggleTheme,
  onQuickScan,
  onDownloadBundle,
  downloadingZip,
  username,
  userRole,
  onLogout,
  onOpenCommandPalette,
}) => {
  return (
    <header className="h-14 px-4 md:px-6 border-b border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] flex items-center justify-between gap-4 shrink-0">
      <div className="flex items-center gap-2 text-sm text-slate-500 dark:text-[#94A3B8] min-w-0">
        <span className="md:hidden font-bold text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap shrink-0">
          NetVOLT
        </span>
        <span className="hidden md:inline font-medium text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap shrink-0">
          {modeLabel}
        </span>
        <span aria-hidden="true">/</span>
        <span className="truncate text-slate-600 dark:text-[#94A3B8] font-medium">{breadcrumb}</span>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Search or open command palette (Ctrl+K)"
          title="Search / Command Palette (Ctrl/Cmd + K)"
          className="px-2.5 md:px-3 py-1.5 min-h-[36px] text-xs font-medium text-slate-700 dark:text-[#F8FAFC] bg-slate-50 dark:bg-[#12263A] border border-slate-200 dark:border-white/[0.08] rounded-xl hover:bg-slate-100 dark:hover:bg-[#19334D] inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          <Search className="w-3.5 h-3.5 text-cyan-700 dark:text-[#22D3EE]" />
          <span className="hidden lg:inline">Search network...</span>
          <kbd className="hidden sm:inline font-mono text-[10px] text-slate-500 dark:text-[#94A3B8]">
            Ctrl+K
          </kbd>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          className="px-2.5 py-1.5 min-h-[36px] text-xs font-medium text-slate-700 dark:text-[#F8FAFC] border border-slate-200 dark:border-white/[0.08] rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          {theme === "dark" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          <span className="hidden xl:inline">{theme === "dark" ? "Light" : "Dark"}</span>
        </button>

        <button
          type="button"
          onClick={onDownloadBundle}
          disabled={downloadingZip}
          aria-label="Export NetVOLT Local Bundle"
          title="Download Local ZIP bundle"
          className="px-2.5 md:px-3 py-1.5 min-h-[36px] text-xs font-medium text-slate-700 dark:text-[#F8FAFC] border border-slate-200 dark:border-white/[0.08] rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          <Download className="w-3.5 h-3.5" />
          <span className="hidden md:inline">
            {downloadingZip ? "Building..." : "Local Bundle"}
          </span>
        </button>

        <button
          type="button"
          onClick={onQuickScan}
          className="px-3 md:px-4 py-1.5 min-h-[36px] text-xs font-semibold text-[#07111F] bg-[#22D3EE] hover:bg-cyan-300 rounded-xl inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Launch Scan</span>
        </button>

        {username && onLogout && (
          <button
            type="button"
            onClick={onLogout}
            aria-label={`Sign out ${username}`}
            title={`Signed in as ${username}${userRole ? ` (${userRole})` : ""} — Sign out`}
            className="px-2.5 py-1.5 min-h-[36px] text-xs font-medium text-slate-600 dark:text-[#94A3B8] border border-slate-200 dark:border-white/[0.08] rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span className="hidden lg:inline">Sign Out</span>
          </button>
        )}
      </div>
    </header>
  );
};
