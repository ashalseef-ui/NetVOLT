import React, { useEffect, useState } from "react";
import { Search, Server, Radar, Shield, X, Cpu, Network, KeyRound, Database, Package, Layers } from "lucide-react";
import { Asset, WorkspaceTab } from "../../types/netvolt";

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  assets: Asset[];
  onNavigate: (tab: WorkspaceTab) => void;
  onSelectAsset?: (ip: string) => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  assets,
  onNavigate,
  onSelectAsset,
}) => {
  const [query, setQuery] = useState("");

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (isOpen) onClose();
      } else if (e.key === "Escape" && isOpen) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const q = query.trim().toLowerCase();

  const matchingAssets = assets.filter((a) => {
    if (!q) return false;
    return (
      a.ip.toLowerCase().includes(q) ||
      a.hostname.toLowerCase().includes(q) ||
      a.mac.toLowerCase().includes(q) ||
      a.role.toLowerCase().includes(q) ||
      (a.os_version || "").toLowerCase().includes(q) ||
      (a.manufacturer || "").toLowerCase().includes(q)
    );
  }).slice(0, 8);

  const navigationItems = [
    { label: "Command Center Overview", tab: "overview" as WorkspaceTab, icon: Radar, desc: "Fleet health KPIs & recent change timeline" },
    { label: "Topology Map & Links", tab: "topology" as WorkspaceTab, icon: Network, desc: "L2/L3 relationship graph & switchports" },
    { label: "Port & MAC Tracer", tab: "tracer" as WorkspaceTab, icon: Shield, desc: "Netdisco path tracing across switch hops" },
    { label: "Asset Inventory", tab: "assets" as WorkspaceTab, icon: Server, desc: "Hardware components, OS versions & dossiers" },
    { label: "Endpoint Intelligence", tab: "endpoints" as WorkspaceTab, icon: Cpu, desc: "Golden-Twin drift, dependency maps & patch sim" },
    { label: "Software & Licenses", tab: "software" as WorkspaceTab, icon: Package, desc: "Installed catalog & seat entitlement compliance" },
    { label: "CMDB & Racks", tab: "cmdb" as WorkspaceTab, icon: Layers, desc: "Locations, rack U-elevation, cables & blast radius" },
    { label: "Discovery & Scheduler", tab: "discovery" as WorkspaceTab, icon: Radar, desc: "On-demand subnets, agent bridge & cron audits" },
    { label: "Credentials Vault", tab: "credentials" as WorkspaceTab, icon: KeyRound, desc: "AES-256-GCM vault & SNMPv3/SSH profiles" },
    { label: "Reports & Backup", tab: "reports" as WorkspaceTab, icon: Database, desc: "Compliance reports, JSON/CSV/GraphML & backups" },
  ].filter((item) => !q || item.label.toLowerCase().includes(q) || item.desc.toLowerCase().includes(q));

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-slate-950/70 backdrop-blur-xs">
      <div className="w-full max-w-2xl bg-[#0D1B2A] border border-[#22D3EE]/30 rounded-xl shadow-2xl overflow-hidden text-slate-100">
        <div className="flex items-center px-4 py-3 border-b border-white/10 gap-3">
          <Search className="w-5 h-5 text-[#22D3EE] shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command or search IP, hostname, MAC, role..."
            className="w-full bg-transparent text-sm text-slate-100 placeholder-slate-400 outline-none font-mono"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-white rounded cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2 space-y-1">
          {matchingAssets.length > 0 && (
            <div className="px-2 py-1.5 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
              Discovered Assets ({matchingAssets.length})
            </div>
          )}
          {matchingAssets.map((a) => (
            <button
              key={a.id}
              type="button"
              onClick={() => {
                onNavigate("assets");
                if (onSelectAsset) onSelectAsset(a.ip);
                onClose();
              }}
              className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-white/5 flex items-center justify-between gap-3 cursor-pointer group transition-colors"
            >
              <div className="min-w-0">
                <div className="font-mono font-medium text-slate-200 group-hover:text-[#22D3EE] text-xs">
                  {a.ip} <span className="text-slate-400 font-sans">({a.hostname})</span>
                </div>
                <div className="text-[11px] text-slate-400 truncate mt-0.5">
                  {a.role.toUpperCase()} · {a.os_version || a.os_family || "Generic OS"} · {a.mac}
                </div>
              </div>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-white/5 text-slate-300 shrink-0">
                {a.state.toUpperCase()}
              </span>
            </button>
          ))}

          <div className="px-2 py-1.5 text-[11px] font-semibold text-slate-400 uppercase tracking-wider mt-2">
            Workspaces &amp; Tools ({navigationItems.length})
          </div>
          {navigationItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.tab}
                type="button"
                onClick={() => {
                  onNavigate(item.tab);
                  onClose();
                }}
                className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-white/5 flex items-center gap-3 cursor-pointer group transition-colors"
              >
                <div className="p-2 rounded bg-white/5 text-[#22D3EE] group-hover:bg-[#22D3EE]/20 transition-colors">
                  <Icon className="w-4 h-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold text-slate-200 group-hover:text-[#22D3EE]">
                    {item.label}
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">{item.desc}</div>
                </div>
              </button>
            );
          })}

          {matchingAssets.length === 0 && navigationItems.length === 0 && (
            <div className="py-8 text-center text-xs text-slate-400 font-mono">
              No matching assets or workspaces found for "{query}"
            </div>
          )}
        </div>

        <div className="px-4 py-2.5 bg-[#07111F] border-t border-white/10 flex items-center justify-between text-[11px] text-slate-400">
          <span>Tip: Press <kbd className="px-1.5 py-0.5 bg-white/10 rounded font-mono">Esc</kbd> to close</span>
          <span className="font-mono text-[#22D3EE]">NetVOLT Operations Cockpit</span>
        </div>
      </div>
    </div>
  );
};
