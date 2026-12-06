import React from "react";
import {
  Activity,
  Cpu,
  Download,
  ExternalLink,
  GitCompare,
  HardDrive,
  Network,
  RefreshCw,
  Router,
  Server,
  ShieldCheck,
  Smartphone,
  Wifi,
  X,
} from "lucide-react";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { Asset, CredentialSummary, DeviceRole } from "../../shared/types/netvolt";

function getRoleIcon(role: DeviceRole) {
  switch (role) {
    case "router":
    case "firewall":
      return Router;
    case "switch":
      return Network;
    case "ap":
      return Wifi;
    case "storage":
      return HardDrive;
    case "plc":
    case "scada":
      return Cpu;
    case "mobile":
      return Smartphone;
    default:
      return Server;
  }
}

function formatLastSeen(value: string): string {
  if (!value) return "N/A";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const diffMin = Math.round((Date.now() - date.getTime()) / 60000);
  if (diffMin < 1) return "Just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return date.toLocaleDateString();
}

interface AssetDrawerHeaderProps {
  asset: Asset | null;
  displayName: string;
  isViewer: boolean;
  isTrusted: boolean;
  scanning: boolean;
  togglingTrust: boolean;
  scanStatus: string | null;
  scanTone: "info" | "error";
  credentials: CredentialSummary[];
  selectedCredId: string;
  onSelectCredId: (id: string) => void;
  onClose: () => void;
  onTrace: (query: string) => void;
  onScanAgain: () => void;
  onToggleTrusted: () => void;
  onOpenBaselineMap: () => void;
  onExportDossier: () => void;
  onOpenFullAsset: (ip: string) => void;
}

export const AssetDrawerHeader: React.FC<AssetDrawerHeaderProps> = ({
  asset,
  displayName,
  isViewer,
  isTrusted,
  scanning,
  togglingTrust,
  scanStatus,
  scanTone,
  credentials,
  selectedCredId,
  onSelectCredId,
  onClose,
  onTrace,
  onScanAgain,
  onToggleTrusted,
  onOpenBaselineMap,
  onExportDossier,
  onOpenFullAsset,
}) => {
  const RoleIcon = asset ? getRoleIcon(asset.role) : Server;

  return (
    <div className="px-5 py-4 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/85 space-y-3 shrink-0">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/12 dark:bg-[#38BDF8]/12 border border-cyan-500/25 dark:border-[#38BDF8]/25 flex items-center justify-center shrink-0 text-cyan-600 dark:text-[#38BDF8]">
            <RoleIcon className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2.5 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                {displayName}
              </h2>
              {asset && (
                <StatusLabel
                  tone={asset.state === "up" ? "nominal" : "critical"}
                  label={asset.state === "up" ? "Reachable" : "Offline"}
                />
              )}
            </div>
            {asset && (
              <div className="text-xs font-mono text-slate-600 dark:text-[#94A3B8] mt-1 truncate">
                {asset.ip}
                {asset.mac && asset.mac !== "Unknown" && asset.mac !== "N/A" ? ` · ${asset.mac}` : ""}
                {asset.asset_tag ? ` · ${asset.asset_tag}` : ""}
              </div>
            )}
            {asset && (
              <div className="text-[11px] text-slate-500 dark:text-[#64748B] mt-0.5 flex items-center gap-2 flex-wrap">
                <span>Role: {asset.role}</span>
                <span>·</span>
                <span>Last seen {formatLastSeen(asset.last_seen)}</span>
                <span>·</span>
                <span className="font-mono">{asset.source}</span>
              </div>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close asset detail drawer"
          title="Close (Esc)"
          className="p-1.5 rounded-lg text-slate-500 dark:text-[#94A3B8] hover:text-slate-900 dark:hover:text-[#F8FAFC] hover:bg-slate-200/70 dark:hover:bg-white/[0.08] cursor-pointer shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {asset && (
        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            type="button"
            onClick={() => {
              const query =
                asset.mac && asset.mac !== "Unknown" && asset.mac !== "N/A"
                  ? asset.mac
                  : asset.ip;
              onClose();
              onTrace(query);
            }}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Activity className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
            <span>Trace MAC</span>
          </button>

          <button
            type="button"
            disabled={scanning || isViewer}
            onClick={onScanAgain}
            title={isViewer ? "Admin role required to launch host scans" : "Run targeted host audit"}
            className="px-2.5 py-1.5 text-[11px] font-semibold rounded-lg bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm hover:opacity-95 disabled:opacity-50 inline-flex items-center gap-1 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
            <span>{scanning ? "Auditing..." : "Scan Again"}</span>
          </button>

          {!isViewer && (
            <button
              type="button"
              disabled={togglingTrust}
              onClick={onToggleTrusted}
              className={`px-2.5 py-1.5 text-[11px] font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0 ${
                isTrusted
                  ? "border-emerald-500/40 bg-emerald-50 dark:bg-[#34D399]/12 text-emerald-700 dark:text-[#34D399]"
                  : "border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0]"
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{isTrusted ? "Trusted" : "Mark Trusted"}</span>
            </button>
          )}

          <button
            type="button"
            onClick={onOpenBaselineMap}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
          >
            <GitCompare className="w-3.5 h-3.5 text-violet-600 dark:text-[#A78BFA]" />
            <span>Baseline &amp; Map</span>
          </button>

          <button
            type="button"
            onClick={onExportDossier}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Dossier</span>
          </button>

          <button
            type="button"
            onClick={() => {
              const ip = asset.ip;
              onClose();
              onOpenFullAsset(ip);
            }}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] text-slate-700 dark:text-[#E2E8F0] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0 ml-auto"
          >
            <span>Full Asset</span>
            <ExternalLink className="w-3 h-3" />
          </button>
        </div>
      )}

      {asset && credentials.length > 0 && !isViewer && (
        <div className="flex items-center gap-2">
          <label htmlFor="drawer-cred-select" className="text-[11px] text-slate-500 dark:text-[#94A3B8] shrink-0">
            Audit Profile:
          </label>
          <select
            id="drawer-cred-select"
            value={selectedCredId}
            onChange={(e) => onSelectCredId(e.target.value)}
            className="flex-1 min-w-0 px-2.5 py-1 text-[11px] bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-md text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="">Auto-match all saved Vault profiles ({credentials.length})</option>
            <option value="__none__">None (Unauthenticated only)</option>
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.kind})
              </option>
            ))}
          </select>
        </div>
      )}

      {scanStatus && (
        <div
          className={`px-3 py-2 text-xs rounded-lg border ${
            scanTone === "error"
              ? "bg-rose-50 dark:bg-rose-500/10 border-rose-300 dark:border-rose-500/30 text-rose-700 dark:text-[#FB7185]"
              : "bg-cyan-50 dark:bg-[#38BDF8]/10 border-cyan-200 dark:border-[#38BDF8]/25 text-cyan-800 dark:text-[#38BDF8]"
          }`}
        >
          {scanStatus}
        </div>
      )}
    </div>
  );
};
