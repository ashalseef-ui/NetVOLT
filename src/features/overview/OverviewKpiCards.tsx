import React from "react";
import { AlertCircle, CheckCircle2, Server, Waypoints } from "lucide-react";
import { WorkspaceTab } from "../../shared/types/netvolt";

interface OverviewKpiCardsProps {
  compactMode: boolean;
  totalCount: number;
  onlineCount: number;
  offlineCount: number;
  subnetCount: number;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
}

export const OverviewKpiCards: React.FC<OverviewKpiCardsProps> = ({
  compactMode,
  totalCount,
  onlineCount,
  offlineCount,
  subnetCount,
  onNavigate,
  onNavigateDevicesFiltered,
}) => (
  <>
    {/* 1. Total Devices - Cobalt Blue */}
    <button
      type="button"
      onClick={() => onNavigateDevicesFiltered({ state: "all", role: "all" })}
      className={`${
        compactMode ? "xl:col-span-2 p-3.5" : "p-4"
      } text-left rounded-2xl nv-kpi-blue hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
    >
      <div
        className={`${
          compactMode ? "w-10 h-10" : "w-11 h-11"
        } rounded-xl bg-gradient-to-br from-[#3B82F6] to-[#1D4ED8] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(37,99,235,0.45)]`}
      >
        <Server className="w-5 h-5" />
      </div>
      <div className="min-w-0">
        <div
          className={`${
            compactMode ? "text-xl" : "text-2xl"
          } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
        >
          {totalCount.toLocaleString()}
        </div>
        <div className="text-xs font-medium text-slate-600 dark:text-[#BFD6F6] truncate">
          Total Devices
        </div>
      </div>
    </button>

    {/* 2. Online - Emerald Green */}
    <button
      type="button"
      onClick={() => onNavigateDevicesFiltered({ state: "up", role: "all" })}
      className={`${
        compactMode ? "xl:col-span-2 p-3.5" : "p-4"
      } text-left rounded-2xl nv-kpi-green hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
    >
      <div
        className={`${
          compactMode ? "w-10 h-10" : "w-11 h-11"
        } rounded-xl bg-gradient-to-br from-[#22C55E] to-[#059669] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(16,185,129,0.4)]`}
      >
        <CheckCircle2 className="w-5 h-5" />
      </div>
      <div className="min-w-0">
        <div
          className={`${
            compactMode ? "text-xl" : "text-2xl"
          } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
        >
          {onlineCount.toLocaleString()}
        </div>
        <div className="text-xs font-medium text-slate-600 dark:text-[#A7F3D0] truncate">
          Online
        </div>
      </div>
    </button>

    {/* 3. Offline - Crimson Red */}
    <button
      type="button"
      onClick={() => onNavigateDevicesFiltered({ state: "down", role: "all" })}
      className={`${
        compactMode ? "xl:col-span-2 p-3.5" : "p-4"
      } text-left rounded-2xl nv-kpi-red hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
    >
      <div
        className={`${
          compactMode ? "w-10 h-10" : "w-11 h-11"
        } rounded-xl bg-gradient-to-br from-[#F43F5E] to-[#DC2626] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(239,68,68,0.42)]`}
      >
        <AlertCircle className="w-5 h-5" />
      </div>
      <div className="min-w-0">
        <div
          className={`${
            compactMode ? "text-xl" : "text-2xl"
          } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
        >
          {offlineCount.toLocaleString()}
        </div>
        <div className="text-xs font-medium text-slate-600 dark:text-[#FECACA] truncate">
          Offline
        </div>
      </div>
    </button>

    {/* 4. Subnets - Royal Purple */}
    <button
      type="button"
      onClick={() => onNavigate("subnets")}
      className={`${
        compactMode ? "xl:col-span-2 p-3.5" : "p-4"
      } text-left rounded-2xl nv-kpi-purple hover:brightness-110 cursor-pointer transition-all flex items-center gap-3.5`}
    >
      <div
        className={`${
          compactMode ? "w-10 h-10" : "w-11 h-11"
        } rounded-xl bg-gradient-to-br from-[#8B5CF6] to-[#6D28D9] flex items-center justify-center text-white shrink-0 shadow-[0_4px_14px_rgba(124,58,237,0.42)]`}
      >
        <Waypoints className="w-5 h-5" />
      </div>
      <div className="min-w-0">
        <div
          className={`${
            compactMode ? "text-xl" : "text-2xl"
          } font-mono font-bold tabular-nums text-slate-900 dark:text-[#F8FAFC] leading-tight`}
        >
          {subnetCount.toLocaleString()}
        </div>
        <div className="text-xs font-medium text-slate-600 dark:text-[#DDD6FE] truncate">
          Subnets
        </div>
      </div>
    </button>
  </>
);
