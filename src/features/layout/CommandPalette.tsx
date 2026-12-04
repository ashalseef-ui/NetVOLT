import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bookmark,
  CalendarClock,
  Clock,
  Cpu,
  KeyRound,
  Network,
  Radar,
  Search,
  Server,
  Shield,
  X,
} from "lucide-react";
import {
  Asset,
  ChangeEvent,
  ScanSchedule,
  Subnet,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { SavedFilterPreset, getRecentAssets, getSavedFilters } from "../../shared/utils/cockpit";

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  assets: Asset[];
  subnets: Subnet[];
  schedules: ScanSchedule[];
  changes: ChangeEvent[];
  onNavigate: (tab: WorkspaceTab) => void;
  onSelectAsset: (ip: string) => void;
  onSelectSubnetCidr: (cidr: string) => void;
  onApplySavedFilter?: (preset: SavedFilterPreset) => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  assets,
  subnets,
  schedules,
  changes,
  onNavigate,
  onSelectAsset,
  onSelectSubnetCidr,
  onApplySavedFilter,
}) => {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (isOpen) {
      setQuery("");
    }
  }, [isOpen]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isOpen) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, onClose]);

  const q = query.trim().toLowerCase();

  const recentAssets = useMemo(() => {
    if (!isOpen || q) return [];
    return getRecentAssets();
  }, [isOpen, q]);

  const savedFilters = useMemo(() => {
    if (!isOpen || q) return [];
    return [...getSavedFilters("topology"), ...getSavedFilters("assets")];
  }, [isOpen, q]);

  const matchingAssets = useMemo(() => {
    if (!q) return [];
    return assets
      .filter((a) => {
        const portMatch = a.open_ports.some(
          (p) =>
            String(p.port).includes(q) ||
            p.name.toLowerCase().includes(q) ||
            (p.product || "").toLowerCase().includes(q)
        );
        return (
          a.ip.toLowerCase().includes(q) ||
          a.hostname.toLowerCase().includes(q) ||
          a.mac.toLowerCase().includes(q) ||
          a.asset_tag.toLowerCase().includes(q) ||
          a.role.toLowerCase().includes(q) ||
          (a.os_version || "").toLowerCase().includes(q) ||
          (a.manufacturer || "").toLowerCase().includes(q) ||
          portMatch
        );
      })
      .slice(0, 6);
  }, [assets, q]);

  const matchingTargets = useMemo(() => {
    if (!q) return [];
    const subMatches = subnets
      .filter((s) => s.name.toLowerCase().includes(q) || s.cidr.toLowerCase().includes(q))
      .map((s) => ({
        id: `sub-${s.id}`,
        title: s.name,
        meta: `${s.cidr}${s.vlan_id ? ` · VLAN ${s.vlan_id}` : ""} · Saved Subnet`,
        cidr: s.cidr,
      }));
    const schMatches = schedules
      .filter(
        (sch) =>
          sch.name.toLowerCase().includes(q) ||
          sch.targets.some((t) => t.toLowerCase().includes(q))
      )
      .map((sch) => ({
        id: `sch-${sch.id}`,
        title: sch.name,
        meta: `${sch.targets.join(", ")} · Every ${sch.interval_minutes}m · Scheduled Audit`,
        cidr: sch.targets[0] || "",
      }));
    return [...subMatches, ...schMatches].slice(0, 4);
  }, [subnets, schedules, q]);

  const matchingChanges = useMemo(() => {
    if (!q) return [];
    return changes
      .filter(
        (c) =>
          c.summary.toLowerCase().includes(q) ||
          c.event_type.toLowerCase().includes(q) ||
          c.asset_hostname.toLowerCase().includes(q) ||
          c.asset_ip.toLowerCase().includes(q)
      )
      .slice(0, 4);
  }, [changes, q]);

  const navigationItems = useMemo(
    () =>
      [
        {
          label: "Dashboard",
          tab: "dashboard" as WorkspaceTab,
          icon: Radar,
          desc: "NOC Overview · Health gauge, 2D/3D topology, traffic & AI insights",
        },
        {
          label: "Topology",
          tab: "topology" as WorkspaceTab,
          icon: Network,
          desc: "Interactive 2D/3D L1/L2/L3 map, Port Trace & blast radius",
        },
        {
          label: "Discovery",
          tab: "discovery" as WorkspaceTab,
          icon: Radar,
          desc: "5-step guided scan wizard, pause/resume cockpit & schedules",
        },
        {
          label: "Devices",
          tab: "devices" as WorkspaceTab,
          icon: Server,
          desc: "Inventory (Table/Cards/Subnet), Dossiers & Endpoint Intel",
        },
        {
          label: "Subnets",
          tab: "subnets" as WorkspaceTab,
          icon: Network,
          desc: "Discovered CIDR hierarchy, gateways, VLANs & CIDR calculator",
        },
        {
          label: "Security",
          tab: "security" as WorkspaceTab,
          icon: Shield,
          desc: "Risky ports, expiring TLS, SSH trust, drift & ghost runtimes",
        },
        {
          label: "Analytics",
          tab: "analytics" as WorkspaceTab,
          icon: Activity,
          desc: "SNMP traffic trends, top ports, OS/vendor mix & L1 health",
        },
        {
          label: "History",
          tab: "history" as WorkspaceTab,
          icon: Clock,
          desc: "Scan timeline, change events & side-by-side snapshot comparison",
        },
        {
          label: "AI Assistant",
          tab: "ai" as WorkspaceTab,
          icon: Cpu,
          desc: "Natural-language network queries, anomaly detection & explanations",
        },
        {
          label: "Settings",
          tab: "settings" as WorkspaceTab,
          icon: KeyRound,
          desc: "Encrypted Vault, Users/Auth, SQLite backup & retention limits",
        },
      ].filter(
        (item) =>
          !q || item.label.toLowerCase().includes(q) || item.desc.toLowerCase().includes(q)
      ),
    [q]
  );

  if (!isOpen) return null;

  const hasAnyResult =
    recentAssets.length > 0 ||
    savedFilters.length > 0 ||
    matchingAssets.length > 0 ||
    matchingTargets.length > 0 ||
    matchingChanges.length > 0 ||
    navigationItems.length > 0;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global Command Palette"
      className="fixed inset-0 z-50 flex items-start justify-center pt-16 md:pt-20 px-4 bg-slate-950/70 backdrop-blur-xs"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-2xl bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/30 rounded-2xl shadow-2xl overflow-hidden text-slate-900 dark:text-[#F8FAFC]">
        <div className="flex items-center px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] gap-3">
          <Search className="w-5 h-5 text-cyan-600 dark:text-[#38BDF8] shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search host, IP, MAC, port, subnet, change event, or workspace..."
            className="w-full bg-transparent text-sm text-slate-900 dark:text-[#F8FAFC] placeholder-slate-400 dark:placeholder-[#94A3B8] outline-none font-mono"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="p-1.5 text-slate-400 hover:text-slate-900 dark:hover:text-[#F8FAFC] rounded-lg cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[460px] overflow-y-auto p-2 space-y-2">
          {recentAssets.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Recently Viewed Assets ({recentAssets.length})
              </div>
              {recentAssets.map((item) => (
                <button
                  key={item.ip}
                  type="button"
                  onClick={() => {
                    onSelectAsset(item.ip);
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center justify-between gap-3 cursor-pointer group"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Clock className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8] shrink-0" />
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-xs text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#38BDF8] truncate">
                        {item.ip} <span className="font-sans text-slate-500 dark:text-[#94A3B8]">· {item.hostname}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] uppercase">
                        {item.role}
                      </div>
                    </div>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] shrink-0">
                    Open Drawer
                  </span>
                </button>
              ))}
            </div>
          )}

          {savedFilters.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Saved Filter Presets ({savedFilters.length})
              </div>
              {savedFilters.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    if (onApplySavedFilter) {
                      onApplySavedFilter(preset);
                    } else {
                      onNavigate(preset.scope === "assets" ? "devices" : "topology");
                    }
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center justify-between gap-3 cursor-pointer group"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Bookmark className="w-3.5 h-3.5 text-violet-600 dark:text-[#A78BFA] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#38BDF8] truncate">
                        {preset.name}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] uppercase">
                        {preset.scope} View
                      </div>
                    </div>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 dark:text-[#64748B] shrink-0">
                    Apply
                  </span>
                </button>
              ))}
            </div>
          )}

          {matchingAssets.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Assets &amp; Services ({matchingAssets.length})
              </div>
              {matchingAssets.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => {
                    onSelectAsset(a.ip);
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center justify-between gap-3 cursor-pointer group transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#38BDF8] text-xs">
                      {a.ip} <span className="text-slate-500 dark:text-[#94A3B8] font-sans">· {a.hostname}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate mt-0.5">
                      {a.role} · {a.os_version || a.os_family || "Generic OS"} · {a.mac}
                      {a.open_ports.length > 0 ? ` · Ports ${a.open_ports.slice(0, 4).map((p) => p.port).join(", ")}` : ""}
                    </div>
                  </div>
                  <span
                    className={`text-[11px] font-mono shrink-0 ${
                      a.state === "up"
                        ? "text-emerald-700 dark:text-[#34D399]"
                        : "text-rose-700 dark:text-[#FB7185]"
                    }`}
                  >
                    {a.state === "up" ? "Reachable" : "Offline"}
                  </span>
                </button>
              ))}
            </div>
          )}

          {matchingTargets.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Scan Targets &amp; Schedules ({matchingTargets.length})
              </div>
              {matchingTargets.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    if (item.cidr) onSelectSubnetCidr(item.cidr);
                    onNavigate("discovery");
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center gap-3 cursor-pointer group"
                >
                  <CalendarClock className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8] shrink-0" />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#38BDF8]">
                      {item.title}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                      {item.meta}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          )}

          {matchingChanges.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Change Events &amp; Reports ({matchingChanges.length})
              </div>
              {matchingChanges.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => {
                    onSelectAsset(ev.asset_ip);
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center gap-3 cursor-pointer group"
                >
                  <Activity className="w-4 h-4 text-amber-600 dark:text-[#FBBF24] shrink-0" />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                      {ev.summary}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                      {ev.asset_hostname} ({ev.asset_ip}) · {ev.event_type} · {ev.severity}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          )}

          {navigationItems.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                Workspaces ({navigationItems.length})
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
                    className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#112654] flex items-center gap-3 cursor-pointer group transition-colors"
                  >
                    <div className="p-2 rounded-lg bg-slate-100 dark:bg-[#112654] text-cyan-700 dark:text-[#38BDF8] shrink-0">
                      <Icon className="w-4 h-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#38BDF8]">
                        {item.label}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                        {item.desc}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {!hasAnyResult && (
            <div className="py-8 text-center text-xs text-slate-500 dark:text-[#94A3B8] font-mono">
              No matching assets, targets, or workspaces for "{query}"
            </div>
          )}
        </div>

        <div className="px-4 py-2.5 bg-slate-50 dark:bg-[#050E22] border-t border-slate-200 dark:border-[#38BDF8]/[0.16] flex items-center justify-between text-[11px] text-slate-500 dark:text-[#94A3B8]">
          <span>
            Press <kbd className="px-1.5 py-0.5 bg-slate-200 dark:bg-white/10 rounded font-mono">Esc</kbd> to close
          </span>
          <span className="font-mono text-cyan-700 dark:text-[#38BDF8]">NetVOLT Cockpit</span>
        </div>
      </div>
    </div>
  );
};
