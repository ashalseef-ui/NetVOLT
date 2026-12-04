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
import { ChangeEvent, WorkspaceTab } from "../../shared/types/netvolt";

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
    <header className="h-14 px-4 md:px-6 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] bg-white dark:bg-[#08142C] flex items-center justify-between gap-4 shrink-0">
      {/* Left: Mobile wordmark + Breadcrumb + Global Search */}
      <div className="flex items-center gap-3 flex-1 min-w-0 max-w-2xl">
        <span className="md:hidden font-bold text-slate-900 dark:text-[#F8FAFC] whitespace-nowrap shrink-0">
          NetVOLT
        </span>
        <span className="hidden lg:inline text-xs font-medium text-slate-500 dark:text-[#93A8C8] whitespace-nowrap shrink-0">
          {breadcrumb}
        </span>
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Search devices, IP, MAC or subnet (Ctrl+K)"
          className="flex-1 max-w-md h-9 px-3 text-xs text-slate-500 dark:text-[#93A8C8] bg-slate-50 dark:bg-[#0B1D3D] border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-xl hover:border-blue-500/45 dark:hover:border-[#38BDF8]/50 flex items-center justify-between gap-2 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <Search className="w-3.5 h-3.5 text-slate-400 dark:text-[#7B93B8] shrink-0" />
            <span className="truncate">Search devices, IP, MAC or subnet...</span>
          </span>
          <kbd className="hidden sm:inline font-mono text-[10px] text-slate-400 dark:text-[#7B93B8] shrink-0">
            Ctrl+K
          </kbd>
        </button>
      </div>

      {/* Right: Launch Scan + Notifications + User Menu */}
      <div className="flex items-center gap-2.5 shrink-0">
        <button
          type="button"
          onClick={onQuickScan}
          className="px-3.5 py-1.5 min-h-[36px] text-xs font-semibold text-white bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] hover:from-[#38BDF8] hover:to-[#3B82F6] rounded-xl inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer shadow-[0_2px_12px_rgba(37,99,235,0.35)] focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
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
            className="relative w-9 h-9 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-slate-50 dark:bg-[#0E2247] hover:bg-slate-100 dark:hover:bg-[#143061] flex items-center justify-center text-slate-700 dark:text-[#E2E8F0] cursor-pointer focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
          >
            <Bell className="w-4 h-4" />
            {unreadNotifications > 0 && (
              <span className="absolute -top-1 -right-1 min-w-[17px] h-[17px] px-1 rounded-full bg-rose-500 text-white text-[10px] font-mono font-bold flex items-center justify-center tabular-nums">
                {unreadNotifications > 9 ? "9+" : unreadNotifications}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="absolute right-0 top-11 z-40 w-80 rounded-2xl border border-slate-200 dark:border-[#38BDF8]/25 bg-white dark:bg-[#0B1A36] shadow-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.12] flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Network Alerts &amp; Drift
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setNotifOpen(false);
                    onNavigate("history");
                  }}
                  className="text-[11px] font-medium text-blue-600 dark:text-[#38BDF8] hover:underline cursor-pointer"
                >
                  View History
                </button>
              </div>
              {recentAlerts.length === 0 ? (
                <div className="p-4 text-xs text-slate-500 dark:text-[#93A8C8] text-center">
                  No drift or alert events recorded yet.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-[#38BDF8]/[0.1] max-h-72 overflow-y-auto">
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
                            ? "text-rose-500 dark:text-[#EF4444]"
                            : ev.severity === "warning"
                            ? "text-amber-500 dark:text-[#F59E0B]"
                            : "text-blue-500 dark:text-[#38BDF8]"
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                          {ev.summary}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-[#93A8C8] truncate">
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
            className="h-9 px-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-slate-50 dark:bg-[#0E2247] hover:bg-slate-100 dark:hover:bg-[#143061] flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-[#F8FAFC] cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
          >
            <span className="w-5 h-5 rounded-full bg-blue-500/20 text-blue-700 dark:text-[#38BDF8] flex items-center justify-center">
              <User className="w-3.5 h-3.5" />
            </span>
            <span className="hidden sm:inline capitalize">{username || "Admin"}</span>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {userMenuOpen && (
            <div className="absolute right-0 top-11 z-40 w-52 rounded-2xl border border-slate-200 dark:border-[#38BDF8]/25 bg-white dark:bg-[#0B1A36] shadow-2xl py-1.5 text-xs">
              <div className="px-3.5 py-2 border-b border-slate-200 dark:border-[#38BDF8]/[0.12]">
                <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {username || "admin"}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#93A8C8] capitalize">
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
                  className="w-full px-3.5 py-2 text-left text-rose-600 dark:text-[#EF4444] hover:bg-rose-50 dark:hover:bg-rose-500/10 flex items-center gap-2 cursor-pointer border-t border-slate-200 dark:border-[#38BDF8]/[0.12] mt-1"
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
