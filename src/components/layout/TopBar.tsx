import React, { useEffect, useRef, useState } from "react";
import {
  Bell,
  ChevronDown,
  Download,
  LogOut,
  Play,
  Search,
  Settings,
  ShieldAlert,
  User,
} from "lucide-react";
import { ChangeEvent, WorkspaceTab } from "../../types/netvolt";

interface TopBarProps {
  breadcrumb: string;
  unreadNotifications: number;
  recentAlerts: ChangeEvent[];
  onQuickScan: () => void;
  onDownloadBundle: () => void;
  downloadingZip: boolean;
  username?: string | null;
  userRole?: "admin" | "viewer" | null;
  onLogout?: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onOpenCommandPalette: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  breadcrumb,
  unreadNotifications,
  recentAlerts,
  onQuickScan,
  onDownloadBundle,
  downloadingZip,
  username,
  userRole,
  onLogout,
  onNavigate,
  onOpenAssetDrawer,
  onOpenCommandPalette,
}) => {
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement | null>(null);
  const userRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
      if (userRef.current && !userRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  return (
    <header className="h-14 px-4 md:px-6 border-b border-slate-200 dark:border-white/[0.06] bg-white dark:bg-[#0A1628] flex items-center justify-between gap-4 shrink-0">
      {/* Left: Mobile wordmark + Breadcrumb + Global Search */}
      <div className="flex items-center gap-3 flex-1 min-w-0 max-w-2xl">
        <span className="md:hidden font-bold text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap shrink-0">
          NetVOLT
        </span>
        <span className="hidden lg:inline text-xs font-medium text-slate-500 dark:text-[#94A3B8] whitespace-nowrap shrink-0">
          {breadcrumb}
        </span>
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Search devices, IP, MAC or subnet (Ctrl+K)"
          className="flex-1 max-w-md h-9 px-3 text-xs text-slate-500 dark:text-[#94A3B8] bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-xl hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 flex items-center justify-between gap-2 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <Search className="w-3.5 h-3.5 text-slate-400 dark:text-[#64748B] shrink-0" />
            <span className="truncate">Search devices, IP, MAC or subnet...</span>
          </span>
          <kbd className="hidden sm:inline font-mono text-[10px] text-slate-400 dark:text-[#64748B] shrink-0">
            Ctrl+K
          </kbd>
        </button>
      </div>

      {/* Right: Launch Scan + Notifications + User Menu */}
      <div className="flex items-center gap-2.5 shrink-0">
        <button
          type="button"
          onClick={onQuickScan}
          className="px-3.5 py-1.5 min-h-[36px] text-xs font-semibold text-[#07111F] bg-[#22D3EE] hover:bg-cyan-300 rounded-xl inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Launch Scan</span>
        </button>

        {/* Notifications Popover */}
        <div ref={notifRef} className="relative">
          <button
            type="button"
            onClick={() => setNotifOpen((o) => !o)}
            aria-label="Recent alerts and notifications"
            className="relative w-9 h-9 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#12263A] hover:bg-slate-100 dark:hover:bg-[#19334D] flex items-center justify-center text-slate-700 dark:text-[#E2E8F0] cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
          >
            <Bell className="w-4 h-4" />
            {unreadNotifications > 0 && (
              <span className="absolute -top-1 -right-1 min-w-[17px] h-[17px] px-1 rounded-full bg-rose-500 text-white text-[10px] font-mono font-bold flex items-center justify-center tabular-nums">
                {unreadNotifications > 9 ? "9+" : unreadNotifications}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="absolute right-0 top-11 z-40 w-80 rounded-2xl border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] shadow-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-white/[0.06] flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Network Alerts &amp; Drift
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setNotifOpen(false);
                    onNavigate("history");
                  }}
                  className="text-[11px] font-medium text-cyan-600 dark:text-[#22D3EE] hover:underline cursor-pointer"
                >
                  View History
                </button>
              </div>
              {recentAlerts.length === 0 ? (
                <div className="p-4 text-xs text-slate-500 dark:text-[#94A3B8] text-center">
                  No drift or alert events recorded yet.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-white/[0.06] max-h-72 overflow-y-auto">
                  {recentAlerts.slice(0, 6).map((ev) => (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => {
                        setNotifOpen(false);
                        onOpenAssetDrawer(ev.asset_ip || ev.asset_id);
                      }}
                      className="w-full text-left px-4 py-2.5 hover:bg-slate-50 dark:hover:bg-white/[0.04] flex items-start gap-2.5 cursor-pointer"
                    >
                      <ShieldAlert
                        className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${
                          ev.severity === "critical"
                            ? "text-rose-500 dark:text-[#FB7185]"
                            : ev.severity === "warning"
                            ? "text-amber-500 dark:text-[#FBBF24]"
                            : "text-cyan-500 dark:text-[#22D3EE]"
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                          {ev.summary}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                          {ev.asset_hostname || ev.asset_ip} · {new Date(ev.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* User / Admin Dropdown */}
        <div ref={userRef} className="relative">
          <button
            type="button"
            onClick={() => setUserMenuOpen((o) => !o)}
            className="h-9 px-2.5 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-[#12263A] hover:bg-slate-100 dark:hover:bg-[#19334D] flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
          >
            <span className="w-5 h-5 rounded-full bg-cyan-500/20 text-cyan-700 dark:text-[#22D3EE] flex items-center justify-center">
              <User className="w-3.5 h-3.5" />
            </span>
            <span className="hidden sm:inline capitalize">{username || "Admin"}</span>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {userMenuOpen && (
            <div className="absolute right-0 top-11 z-40 w-52 rounded-2xl border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-[#0D1B2A] shadow-2xl py-1.5 text-xs">
              <div className="px-3.5 py-2 border-b border-slate-200 dark:border-white/[0.06]">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {username || "admin"}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] capitalize">
                  Role: {userRole || "admin"}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen(false);
                  onNavigate("settings");
                }}
                className="w-full px-3.5 py-2 text-left text-slate-700 dark:text-[#E2E8F0] hover:bg-slate-50 dark:hover:bg-white/[0.04] flex items-center gap-2 cursor-pointer"
              >
                <Settings className="w-3.5 h-3.5 text-slate-400" />
                <span>Settings &amp; Vault</span>
              </button>
              <button
                type="button"
                disabled={downloadingZip}
                onClick={() => {
                  setUserMenuOpen(false);
                  onDownloadBundle();
                }}
                className="w-full px-3.5 py-2 text-left text-slate-700 dark:text-[#E2E8F0] hover:bg-slate-50 dark:hover:bg-white/[0.04] flex items-center gap-2 cursor-pointer disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5 text-slate-400" />
                <span>{downloadingZip ? "Building Bundle..." : "Download Local Bundle"}</span>
              </button>
              {onLogout && (
                <button
                  type="button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onLogout();
                  }}
                  className="w-full px-3.5 py-2 text-left text-rose-600 dark:text-[#FB7185] hover:bg-rose-50 dark:hover:bg-rose-500/10 flex items-center gap-2 cursor-pointer border-t border-slate-200 dark:border-white/[0.06] mt-1"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign Out</span>
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
