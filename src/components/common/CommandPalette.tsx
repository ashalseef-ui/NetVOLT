import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bookmark,
  CalendarClock,
  Clock,
  Cpu,
  Database,
  KeyRound,
  Layers,
  Network,
  Package,
  Radar,
  Search,
  Server,
  Shield,
  X,
} from "lucide-react";
import {
  Asset,
  ChangeEvent,
  CmdbLocation,
  CmdbRack,
  ScanSchedule,
  Subnet,
  WorkspaceTab,
} from "../../types/netvolt";
import { SavedFilterPreset, getRecentAssets, getSavedFilters } from "../../utils/cockpit";

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  assets: Asset[];
  subnets: Subnet[];
  schedules: ScanSchedule[];
  changes: ChangeEvent[];
  locations: CmdbLocation[];
  racks: CmdbRack[];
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
  locations,
  racks,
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

  const matchingCmdb = useMemo(() => {
    if (!q) return [];
    const locMatches = locations
      .filter((l) => l.name.toLowerCase().includes(q) || l.location_type.toLowerCase().includes(q))
      .map((l) => ({
        id: `loc-${l.id}`,
        title: l.name,
        meta: `Location · ${l.location_type}`,
      }));
    const rackMatches = racks
      .filter((r) => r.name.toLowerCase().includes(q))
      .map((r) => ({
        id: `rack-${r.id}`,
        title: r.name,
        meta: `Rack Cabinet · ${r.total_u}U`,
      }));
    return [...locMatches, ...rackMatches].slice(0, 4);
  }, [locations, racks, q]);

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
          label: "Command Center",
          tab: "overview" as WorkspaceTab,
          icon: Radar,
          desc: "Orient · Fleet health KPIs, topology pulse & attention required",
        },
        {
          label: "Discover",
          tab: "discovery" as WorkspaceTab,
          icon: Radar,
          desc: "Discover · 5-step guided scan wizard, local agent & schedules",
        },
        {
          label: "Topology",
          tab: "topology" as WorkspaceTab,
          icon: Network,
          desc: "Investigate · L2/L3 relationship graph, blast radius & switchports",
        },
        {
          label: "Assets",
          tab: "assets" as WorkspaceTab,
          icon: Server,
          desc: "Investigate · Endpoint hardware, OS versions & audit dossiers",
        },
        {
          label: "Trace",
          tab: "tracer" as WorkspaceTab,
          icon: Shield,
          desc: "Investigate · Visual hop trace by MAC, IP, hostname, serial or tag",
        },
        {
          label: "Endpoint Intel",
          tab: "endpoints" as WorkspaceTab,
          icon: Cpu,
          desc: "Investigate · Golden-Twin matrix, dependency graph & patch sim",
        },
        {
          label: "Software",
          tab: "software" as WorkspaceTab,
          icon: Package,
          desc: "Inventory · Aggregated software catalog & seat entitlements",
        },
        {
          label: "CMDB",
          tab: "cmdb" as WorkspaceTab,
          icon: Layers,
          desc: "Operate · Sites, draggable U-elevation racks & outage blast radius",
        },
        {
          label: "Reports & Settings",
          tab: "reports" as WorkspaceTab,
          icon: Database,
          desc: "Operate · Escaped audit reports, SQLite backups & limits",
        },
        {
          label: "Vault",
          tab: "credentials" as WorkspaceTab,
          icon: KeyRound,
          desc: "Operate · AES-256-GCM vault for SNMPv3, SSH & WinRM",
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
    matchingCmdb.length > 0 ||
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
      <div className="w-full max-w-2xl bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-[#22D3EE]/30 rounded-2xl shadow-2xl overflow-hidden text-slate-900 dark:text-[#F8FAFC]">
        <div className="flex items-center px-4 py-3 border-b border-slate-200 dark:border-white/[0.08] gap-3">
          <Search className="w-5 h-5 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search host, IP, MAC, port, subnet, rack, change event, or workspace..."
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
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center justify-between gap-3 cursor-pointer group"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Clock className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-xs text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE] truncate">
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
                      onNavigate(preset.scope);
                    }
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center justify-between gap-3 cursor-pointer group"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Bookmark className="w-3.5 h-3.5 text-violet-600 dark:text-[#A78BFA] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE] truncate">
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
                  className="w-full text-left px-3 py-2.5 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center justify-between gap-3 cursor-pointer group transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE] text-xs">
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
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center gap-3 cursor-pointer group"
                >
                  <CalendarClock className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE]">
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

          {matchingCmdb.length > 0 && (
            <div>
              <div className="px-3 py-1 text-[11px] font-semibold text-slate-500 dark:text-[#94A3B8] uppercase tracking-wider">
                CMDB Locations &amp; Racks ({matchingCmdb.length})
              </div>
              {matchingCmdb.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onNavigate("cmdb");
                    onClose();
                  }}
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center gap-3 cursor-pointer group"
                >
                  <Layers className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE]">
                      {item.title}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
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
                  className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center gap-3 cursor-pointer group"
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
                    className="w-full text-left px-3 py-2 rounded-xl hover:bg-slate-100 dark:hover:bg-[#12263A] flex items-center gap-3 cursor-pointer group transition-colors"
                  >
                    <div className="p-2 rounded-lg bg-slate-100 dark:bg-[#12263A] text-cyan-700 dark:text-[#22D3EE] shrink-0">
                      <Icon className="w-4 h-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-700 dark:group-hover:text-[#22D3EE]">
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
              No matching assets, targets, CMDB objects, or workspaces for "{query}"
            </div>
          )}
        </div>

        <div className="px-4 py-2.5 bg-slate-50 dark:bg-[#07111F] border-t border-slate-200 dark:border-white/[0.08] flex items-center justify-between text-[11px] text-slate-500 dark:text-[#94A3B8]">
          <span>
            Press <kbd className="px-1.5 py-0.5 bg-slate-200 dark:bg-white/10 rounded font-mono">Esc</kbd> to close
          </span>
          <span className="font-mono text-cyan-700 dark:text-[#22D3EE]">NetVOLT Cockpit</span>
        </div>
      </div>
    </div>
  );
};
