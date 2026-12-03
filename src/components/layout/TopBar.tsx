import React from "react";
import { Download, LogOut, Moon, Play, Search, Sun } from "lucide-react";
import { ThemeMode } from "../../hooks/useTheme";

interface TopBarProps {
  breadcrumb: string;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onQuickScan: () => void;
  onDownloadBundle: () => void;
  downloadingZip: boolean;
  username?: string | null;
  onLogout?: () => void;
  onOpenCommandPalette: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  breadcrumb,
  theme,
  onToggleTheme,
  onQuickScan,
  onDownloadBundle,
  downloadingZip,
  username,
  onLogout,
  onOpenCommandPalette,
}) => {
  return (
    <header className="h-14 px-6 border-b border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] flex items-center justify-between gap-8 shrink-0">
      <div className="flex items-center gap-2 text-sm text-slate-500 dark:text-slate-400 min-w-0">
        <span className="font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
          Workspace
        </span>
        <span aria-hidden="true">/</span>
        <span className="truncate text-slate-600 dark:text-slate-300">{breadcrumb}</span>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Open Command Palette"
          className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600"
        >
          <Search className="w-3.5 h-3.5 text-[#22D3EE]" />
          <span>Search / Cmd+K</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label="Toggle light or dark theme"
          className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600"
        >
          {theme === "dark" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          <span>{theme === "dark" ? "Light" : "Dark"}</span>
        </button>

        <button
          type="button"
          onClick={onDownloadBundle}
          disabled={downloadingZip}
          className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-blue-600"
        >
          <Download className="w-3.5 h-3.5" />
          <span>{downloadingZip ? "Building ZIP..." : "Download Local ZIP"}</span>
        </button>

        <button
          type="button"
          onClick={onQuickScan}
          className="px-4 py-1.5 text-xs font-medium text-white bg-[#2563EB] hover:bg-blue-700 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Launch Scan</span>
        </button>

        {username && onLogout && (
          <button
            type="button"
            onClick={onLogout}
            title={`Signed in as ${username}`}
            className="px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 border border-[#E2E8F0] dark:border-[#334155] rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        )}
      </div>
    </header>
  );
};
