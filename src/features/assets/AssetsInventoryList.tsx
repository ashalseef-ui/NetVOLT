import React from "react";
import { PanelRightOpen, Radar, Trash2 } from "lucide-react";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { Asset } from "../../shared/types/netvolt";

interface AssetsInventoryListProps {
  layoutView: "table" | "cards" | "subnets";
  filtered: Asset[];
  subnetGroups: Array<[string, Asset[]]>;
  selectedIp: string | null;
  quickScanningIp: string | null;
  isViewer: boolean;
  onSelectIp: (ip: string) => void;
  onQuickAudit: (asset: Asset) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onRequestDeleteIp: (ip: string) => void;
}

export const AssetsInventoryList: React.FC<AssetsInventoryListProps> = ({
  layoutView,
  filtered,
  subnetGroups,
  selectedIp,
  quickScanningIp,
  isViewer,
  onSelectIp,
  onQuickAudit,
  onOpenAssetDrawer,
  onRequestDeleteIp,
}) => {
  if (layoutView === "table") {
    return (
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
              <th className="px-4 py-3">IP &amp; Hostname</th>
              <th className="px-4 py-3">Role &amp; OS / Firmware</th>
              <th className="px-4 py-3">Hardware &amp; MAC</th>
              <th className="px-4 py-3">Ports / Protocols</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
            {filtered.map((a) => (
              <tr
                key={a.id}
                onClick={() => onSelectIp(a.ip)}
                className={`cursor-pointer transition-colors ${
                  selectedIp === a.ip
                    ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                    : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                }`}
              >
                <td className="px-4 py-3">
                  <div className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC]">{a.ip}</div>
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate max-w-[170px]">
                    {a.hostname && a.hostname !== a.ip ? a.hostname : "N/A"}
                    {a.domain_workgroup ? ` · ${a.domain_workgroup}` : ""}
                  </div>
                </td>
                <td className="px-4 py-3">
                  <div className="font-medium uppercase text-[11px] tracking-wide text-slate-800 dark:text-[#E2E8F0]">
                    {a.role}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate max-w-[180px]">
                    {a.os_version || a.os_family || "N/A"}
                    {a.architecture ? ` · ${a.architecture}` : ""}
                  </div>
                  {(a.kernel_version || a.firmware_version) && (
                    <div className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] truncate max-w-[180px]">
                      {a.kernel_version || `FW ${a.firmware_version}`}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3">
                  <div className="truncate max-w-[160px] text-slate-800 dark:text-[#E2E8F0]">
                    {[a.manufacturer, a.model].filter(Boolean).join(" ") ||
                      (a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" ? a.vendor : "N/A")}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8]">{a.mac}</div>
                </td>
                <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-[#E2E8F0]">
                  <div>
                    {a.open_ports.slice(0, 4).map((p) => p.port).join(", ") || "N/A"}
                    {a.open_ports.length > 4 ? ` +${a.open_ports.length - 4}` : ""}
                  </div>
                  {a.industrial_info && a.industrial_info.length > 0 && (
                    <div className="text-[11px] text-violet-600 dark:text-[#A78BFA] truncate max-w-[140px]">
                      {a.industrial_info.map((r) => r.protocol.toUpperCase()).join(", ")}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3">
                  <StatusLabel
                    tone={a.state === "down" ? "critical" : a.lifecycle_state === "stale" ? "warning" : "nominal"}
                    label={a.state === "down" ? "Down" : a.lifecycle_state === "stale" ? "Stale" : "Up"}
                  />
                </td>
                <td className="px-4 py-3 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    {!isViewer && (
                      <button
                        type="button"
                        disabled={Boolean(quickScanningIp)}
                        onClick={(e) => {
                          e.stopPropagation();
                          onQuickAudit(a);
                        }}
                        title="Scan endpoint using saved Vault credentials"
                        aria-label={`Scan ${a.ip}`}
                        className="p-1.5 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer disabled:opacity-40"
                      >
                        <Radar className={`w-3.5 h-3.5 ${quickScanningIp === a.ip ? "animate-spin text-cyan-500" : ""}`} />
                      </button>
                    )}
                    {onOpenAssetDrawer && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenAssetDrawer(a.ip);
                        }}
                        title="Open slide-over drawer"
                        aria-label={`Inspect ${a.ip} in drawer`}
                        className="p-1.5 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer"
                      >
                        <PanelRightOpen className="w-3.5 h-3.5" />
                      </button>
                    )}
                    {!isViewer && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onRequestDeleteIp(a.ip);
                        }}
                        aria-label={`Delete ${a.ip}`}
                        className="p-1.5 text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (layoutView === "cards") {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {filtered.map((a) => (
          <div
            key={a.id}
            onClick={() => onSelectIp(a.ip)}
            className={`p-4 rounded-2xl border cursor-pointer transition-colors space-y-2.5 ${
              selectedIp === a.ip
                ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10 border-cyan-500/45 dark:border-[#38BDF8]/45"
                : "bg-white dark:bg-[#0A1838] border-slate-200 dark:border-[#38BDF8]/[0.16] hover:border-cyan-500/35"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                  {a.hostname || a.ip}
                </div>
                <div className="text-xs font-mono text-cyan-700 dark:text-[#38BDF8]">{a.ip}</div>
              </div>
              <StatusLabel tone={a.state === "down" ? "critical" : "nominal"} label={a.state === "down" ? "Down" : "Up"} />
            </div>
            <div className="text-xs text-slate-600 dark:text-[#94A3B8] space-y-1">
              <div className="flex justify-between gap-2">
                <span className="uppercase font-medium text-[11px]">{a.role}</span>
                <span className="font-mono text-[11px] truncate">{a.mac}</span>
              </div>
              <div className="truncate">{a.os_version || a.os_family || "N/A"}</div>
              <div className="truncate text-[11px] text-slate-500">
                {[
                  a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" ? a.vendor : "",
                  a.model,
                ]
                  .filter(Boolean)
                  .join(" · ") || "N/A"}
              </div>
            </div>
            <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-white/[0.06] text-[11px] font-mono">
              <span className="text-slate-500 dark:text-[#94A3B8]">{a.open_ports.length} open port(s)</span>
              <div className="inline-flex items-center gap-2.5">
                {!isViewer && (
                  <button
                    type="button"
                    disabled={Boolean(quickScanningIp)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onQuickAudit(a);
                    }}
                    className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer disabled:opacity-40"
                  >
                    {quickScanningIp === a.ip ? "Scanning..." : "Scan"}
                  </button>
                )}
                {onOpenAssetDrawer && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenAssetDrawer(a.ip);
                    }}
                    className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                  >
                    Drawer →
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {subnetGroups.map(([cidr, members]) => (
        <div
          key={cidr}
          className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-hidden"
        >
          <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-between">
            <div className="font-mono text-xs font-semibold text-cyan-700 dark:text-[#38BDF8]">{cidr}</div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums">
              {members.filter((m) => m.state === "up").length}/{members.length} Online
            </div>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
            {members.map((m) => (
              <div
                key={m.id}
                onClick={() => onSelectIp(m.ip)}
                className={`px-4 py-2.5 flex items-center justify-between gap-3 text-xs cursor-pointer ${
                  selectedIp === m.ip
                    ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                    : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                }`}
              >
                <div className="min-w-0">
                  <span className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC]">{m.ip}</span>{" "}
                  <span className="text-slate-600 dark:text-[#94A3B8]">
                    · {m.hostname || m.role} ({m.role})
                  </span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <StatusLabel tone={m.state === "down" ? "critical" : "nominal"} label={m.state === "down" ? "Down" : "Up"} />
                  {onOpenAssetDrawer && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenAssetDrawer(m.ip);
                      }}
                      className="p-1 text-slate-400 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer"
                    >
                      <PanelRightOpen className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
};
