import React from "react";
import { BookmarkPlus, ChevronDown, Crosshair, Filter, Layers, Search, X } from "lucide-react";
import { Asset, TopologyProtocol } from "../../shared/types/netvolt";
import { SavedFilterPreset } from "../../shared/utils/cockpit";
import {
  ALL_TOPOLOGY_PROTOCOLS,
  TopologyPerspective,
  TopologyViewMode,
} from "./topologySelectors";

interface TopologyFilterBarProps {
  viewMode: TopologyViewMode;
  onSetViewMode: (mode: TopologyViewMode) => void;
  filteredLinksCount: number;
  filteredInterfacesCount: number;
  filteredVlansCount: number;
  filteredRoutesCount: number;
  focusQuery: string;
  onFocusQueryChange: (q: string) => void;
  focusMatches: Asset[];
  onSelectFocusAsset: (assetId: string) => void;
  showZones: boolean;
  layoutMode: "force" | "hierarchical";
  onLayoutChange: (mode: "force" | "hierarchical" | "zones") => void;
  collapseEndpoints: boolean;
  onToggleCollapseEndpoints: () => void;
  impactMode: boolean;
  onToggleImpactMode: () => void;
  showFilters: boolean;
  onToggleFilters: () => void;
  activeFilterCount: number;
  perspective: TopologyPerspective;
  onPerspectiveChange: (p: TopologyPerspective) => void;
  roleFilter: string;
  onRoleFilterChange: (r: string) => void;
  uniqueRoles: string[];
  vlanFilter: string;
  onVlanFilterChange: (v: string) => void;
  uniqueVlans: number[];
  healthFilter: "all" | "up" | "down";
  onHealthFilterChange: (h: "all" | "up" | "down") => void;
  lifecycleFilter: string;
  onLifecycleFilterChange: (l: string) => void;
  sourceFilter: string;
  onSourceFilterChange: (s: string) => void;
  uniqueSources: string[];
  enabledProtos: Set<TopologyProtocol>;
  onToggleProtocol: (proto: TopologyProtocol) => void;
  savedPresets: SavedFilterPreset[];
  onApplyPreset: (preset: SavedFilterPreset) => void;
  onDeletePreset: (presetId: string) => void;
  presetNameDraft: string;
  onPresetNameDraftChange: (name: string) => void;
  onSavePreset: () => void;
}

export const TopologyFilterBar: React.FC<TopologyFilterBarProps> = ({
  viewMode,
  onSetViewMode,
  filteredLinksCount,
  filteredInterfacesCount,
  filteredVlansCount,
  filteredRoutesCount,
  focusQuery,
  onFocusQueryChange,
  focusMatches,
  onSelectFocusAsset,
  showZones,
  layoutMode,
  onLayoutChange,
  collapseEndpoints,
  onToggleCollapseEndpoints,
  impactMode,
  onToggleImpactMode,
  showFilters,
  onToggleFilters,
  activeFilterCount,
  perspective,
  onPerspectiveChange,
  roleFilter,
  onRoleFilterChange,
  uniqueRoles,
  vlanFilter,
  onVlanFilterChange,
  uniqueVlans,
  healthFilter,
  onHealthFilterChange,
  lifecycleFilter,
  onLifecycleFilterChange,
  sourceFilter,
  onSourceFilterChange,
  uniqueSources,
  enabledProtos,
  onToggleProtocol,
  savedPresets,
  onApplyPreset,
  onDeletePreset,
  presetNameDraft,
  onPresetNameDraftChange,
  onSavePreset,
}) => {
  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-3 space-y-2.5">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-1 flex-wrap">
          {(
            [
              { id: "map", label: "Topology Map" },
              { id: "table", label: `Links (${filteredLinksCount})` },
              { id: "l1", label: `L1 Physical (${filteredInterfacesCount})` },
              { id: "l2_vlans", label: `L2 VLANs (${filteredVlansCount})` },
              { id: "l3_routes", label: `L3 Routes (${filteredRoutesCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => onSetViewMode(tab.id)}
              className={`px-2.5 py-1.5 text-xs font-medium rounded-lg cursor-pointer whitespace-nowrap transition-colors ${
                viewMode === tab.id
                  ? "bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] text-white shadow-sm"
                  : "text-slate-600 dark:text-[#94A3B8] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          <div className="relative w-52">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
            <input
              type="text"
              aria-label="Search and focus asset on map"
              value={focusQuery}
              onChange={(e) => onFocusQueryChange(e.target.value)}
              placeholder="Focus host or IP..."
              className="w-full pl-8 pr-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            />
            {focusMatches.length > 0 && (
              <div className="absolute left-0 right-0 top-9 z-20 rounded-xl border border-slate-200 dark:border-white/[0.12] bg-white dark:bg-[#0A1838] shadow-xl divide-y divide-slate-200 dark:divide-white/[0.06]">
                {focusMatches.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => onSelectFocusAsset(m.id)}
                    className="w-full text-left px-3 py-2 text-xs hover:bg-slate-50 dark:hover:bg-[#112654] flex items-center justify-between gap-2 cursor-pointer"
                  >
                    <span className="truncate font-medium text-slate-900 dark:text-[#F8FAFC]">
                      {m.hostname || m.ip}
                    </span>
                    <span className="font-mono text-[11px] text-cyan-600 dark:text-[#38BDF8]">
                      {m.ip}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <select
            aria-label="Topology layout mode"
            value={showZones ? "zones" : layoutMode}
            onChange={(e) => onLayoutChange(e.target.value as "force" | "hierarchical" | "zones")}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="force">Force Graph</option>
            <option value="hierarchical">Hierarchical</option>
            <option value="zones">Category Zones</option>
          </select>

          <button
            type="button"
            onClick={onToggleCollapseEndpoints}
            aria-pressed={collapseEndpoints}
            title="Collapse endpoint clusters behind switches"
            className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
              collapseEndpoints
                ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>Cluster</span>
          </button>

          <button
            type="button"
            onClick={onToggleImpactMode}
            aria-pressed={impactMode}
            title="Toggle Blast Radius impact highlighting"
            className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
              impactMode
                ? "border-rose-400/50 bg-rose-500/15 text-rose-600 dark:text-[#FB7185]"
                : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <Crosshair className="w-3.5 h-3.5" />
            <span>Blast</span>
          </button>

          <button
            type="button"
            onClick={onToggleFilters}
            aria-expanded={showFilters}
            className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              showFilters || activeFilterCount > 0
                ? "border-cyan-500/45 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-600 dark:text-[#94A3B8]"
            }`}
          >
            <Filter className="w-3.5 h-3.5" />
            <span>Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}</span>
            <ChevronDown className={`w-3 h-3 transition-transform ${showFilters ? "rotate-180" : ""}`} />
          </button>
        </div>
      </div>

      {showFilters && (
        <div className="pt-2.5 border-t border-slate-200 dark:border-white/[0.06] space-y-2.5 text-xs">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            <select
              aria-label="Topology perspective"
              value={perspective}
              onChange={(e) => onPerspectiveChange(e.target.value as TopologyPerspective)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="logical">Perspective: Logical All</option>
              <option value="physical">Perspective: Physical L1</option>
              <option value="l2">Perspective: L2 &amp; STP</option>
              <option value="l3">Perspective: L3 Routing</option>
              <option value="dependency">Perspective: App Dependencies</option>
              <option value="unmanaged">Perspective: Unmanaged</option>
            </select>

            <select
              aria-label="Filter by role"
              value={roleFilter}
              onChange={(e) => onRoleFilterChange(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="all">Role: All</option>
              {uniqueRoles.map((r) => (
                <option key={r} value={r}>
                  Role: {r}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by VLAN"
              value={vlanFilter}
              onChange={(e) => onVlanFilterChange(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="all">VLAN: All</option>
              {uniqueVlans.map((v) => (
                <option key={v} value={String(v)}>
                  VLAN {v}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by health"
              value={healthFilter}
              onChange={(e) => onHealthFilterChange(e.target.value as "all" | "up" | "down")}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="all">Status: All</option>
              <option value="up">Online Only</option>
              <option value="down">Offline Only</option>
            </select>

            <select
              aria-label="Filter by lifecycle"
              value={lifecycleFilter}
              onChange={(e) => onLifecycleFilterChange(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="all">Lifecycle: All</option>
              <option value="active">Active</option>
              <option value="stale">Stale</option>
              <option value="planned">Planned</option>
              <option value="decommissioned">Decommissioned</option>
            </select>

            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => onSourceFilterChange(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
            >
              <option value="all">Source: All</option>
              {uniqueSources.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-[11px] text-slate-500 dark:text-[#64748B] mr-1">Protocols:</span>
              {ALL_TOPOLOGY_PROTOCOLS.map((proto) => {
                const active = enabledProtos.has(proto);
                return (
                  <button
                    key={proto}
                    type="button"
                    onClick={() => onToggleProtocol(proto)}
                    aria-pressed={active}
                    className={`px-2 py-0.5 text-[11px] font-mono rounded-md border cursor-pointer whitespace-nowrap transition-colors ${
                      active
                        ? "border-cyan-500/40 dark:border-[#38BDF8]/40 bg-cyan-50 dark:bg-[#38BDF8]/12 text-cyan-700 dark:text-[#38BDF8]"
                        : "border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-400 dark:text-[#64748B]"
                    }`}
                  >
                    {proto}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-1.5 flex-wrap">
              {savedPresets.map((p) => (
                <span
                  key={p.id}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#112654] text-[11px]"
                >
                  <button
                    type="button"
                    onClick={() => onApplyPreset(p)}
                    className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                  >
                    {p.name}
                  </button>
                  <button
                    type="button"
                    aria-label={`Remove preset ${p.name}`}
                    onClick={() => onDeletePreset(p.id)}
                    className="text-slate-400 hover:text-rose-500 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
              <input
                type="text"
                value={presetNameDraft}
                onChange={(e) => onPresetNameDraftChange(e.target.value)}
                placeholder="Save filter preset..."
                className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-md w-32 text-slate-900 dark:text-[#F8FAFC]"
              />
              <button
                type="button"
                onClick={onSavePreset}
                disabled={!presetNameDraft.trim()}
                className="px-2 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-[#38BDF8]/[0.18] hover:border-cyan-500/40 inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 whitespace-nowrap"
              >
                <BookmarkPlus className="w-3 h-3 text-cyan-600 dark:text-[#38BDF8]" />
                <span>Save</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
