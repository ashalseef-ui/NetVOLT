import React from "react";
import { Activity, ExternalLink, Plus, Trash2 } from "lucide-react";
import { Asset, AssetInterface, TopologyLink } from "../../shared/types/netvolt";

export interface TopologySwitchInsight {
  uplinkLinkIds: Set<string>;
  downstreamAssetIds: Set<string>;
  impactedAssetIds: Set<string> | undefined;
  uplinkPeers: Array<{ asset: Asset; link: TopologyLink }>;
  downstreamDevices: Array<{ asset: Asset; port: string }>;
}

interface TopologyInspectorPanelProps {
  assets: Asset[];
  interfaces: AssetInterface[];
  assetById: Map<string, Asset>;
  primarySelectedAsset: Asset | null;
  selectedAssetCount: number;
  selectedLink: TopologyLink | null;
  switchInsight: TopologySwitchInsight;
  impactMode: boolean;
  isViewer: boolean;
  srcId: string;
  tgtId: string;
  srcPort: string;
  tgtPort: string;
  onSetSrcId: (v: string) => void;
  onSetTgtId: (v: string) => void;
  onSetSrcPort: (v: string) => void;
  onSetTgtPort: (v: string) => void;
  onClearSelection: () => void;
  onToggleImpactMode: () => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onRequestDeleteLink: (link: TopologyLink) => void;
  onAddManualLink: (e: React.FormEvent) => Promise<void>;
}

export const TopologyInspectorPanel: React.FC<TopologyInspectorPanelProps> = ({
  assets,
  interfaces,
  assetById,
  primarySelectedAsset,
  selectedAssetCount,
  selectedLink,
  switchInsight,
  impactMode,
  isViewer,
  srcId,
  tgtId,
  srcPort,
  tgtPort,
  onSetSrcId,
  onSetTgtId,
  onSetSrcPort,
  onSetTgtPort,
  onClearSelection,
  onToggleImpactMode,
  onOpenAssetDrawer,
  onRequestDeleteLink,
  onAddManualLink,
}) => {
  return (
    <div className="space-y-4">
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            {switchInsight.impactedAssetIds && switchInsight.impactedAssetIds.size > 0
              ? `Blast Radius (${switchInsight.impactedAssetIds.size} nodes)`
              : primarySelectedAsset
              ? "Selected Node Insight"
              : selectedLink
              ? "Selected Link"
              : "Topology Inspector"}
          </h2>
          {selectedAssetCount > 0 && (
            <button
              type="button"
              onClick={onClearSelection}
              className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-[#F8FAFC] cursor-pointer"
            >
              Clear
            </button>
          )}
        </div>

        {primarySelectedAsset ? (
          <div className="space-y-3 text-xs">
            <div>
              <div className="font-semibold text-sm text-slate-900 dark:text-[#F8FAFC]">
                {primarySelectedAsset.hostname || primarySelectedAsset.ip}
              </div>
              <div className="font-mono text-slate-500 dark:text-[#94A3B8] mt-0.5">
                {primarySelectedAsset.ip} · {primarySelectedAsset.role}
              </div>
            </div>

            <button
              type="button"
              onClick={() => onOpenAssetDrawer(primarySelectedAsset.ip)}
              className="w-full py-2 px-3 rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              <span>Open Asset Drawer</span>
            </button>

            {switchInsight.uplinkPeers.length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                <div className="font-medium text-emerald-700 dark:text-[#34D399]">
                  1. Uplinks ({switchInsight.uplinkPeers.length})
                </div>
                {switchInsight.uplinkPeers.map(({ asset, link }) => (
                  <div key={link.id} className="font-mono text-[11px] flex justify-between gap-2">
                    <span className="truncate text-slate-800 dark:text-[#E2E8F0]">
                      {asset.hostname || asset.ip}
                    </span>
                    <span className="text-slate-500 shrink-0">
                      {link.source_port_name} ({link.protocol})
                    </span>
                  </div>
                ))}
              </div>
            )}

            {switchInsight.downstreamDevices.length > 0 && (
              <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1">
                <div className="font-medium text-cyan-700 dark:text-[#38BDF8]">
                  2. Downstream Devices ({switchInsight.downstreamDevices.length})
                </div>
                <div className="max-h-28 overflow-y-auto space-y-1">
                  {switchInsight.downstreamDevices.map(({ asset, port }) => (
                    <button
                      key={`${asset.id}-${port}`}
                      type="button"
                      onClick={() => onOpenAssetDrawer(asset.ip)}
                      className="w-full text-left font-mono text-[11px] flex justify-between gap-2 hover:text-cyan-600 dark:hover:text-[#38BDF8] cursor-pointer"
                    >
                      <span className="truncate">{asset.hostname || asset.ip}</span>
                      <span className="text-slate-500 shrink-0">{port}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
              <div className="font-medium text-slate-800 dark:text-[#E2E8F0] mb-1.5">
                3. Switch Interfaces ({interfaces.filter((i) => i.asset_id === primarySelectedAsset.id).length})
              </div>
              <div className="max-h-32 overflow-y-auto space-y-1 font-mono text-[11px] tabular-nums">
                {interfaces
                  .filter((i) => i.asset_id === primarySelectedAsset.id)
                  .slice(0, 14)
                  .map((iface) => {
                    const errCount = (iface.in_errors || 0) + (iface.out_errors || 0);
                    return (
                      <div key={iface.id} className="flex justify-between gap-2">
                        <span className="truncate text-slate-700 dark:text-[#E2E8F0]">
                          {iface.name}
                          {iface.vlan_id ? ` · V${iface.vlan_id}` : ""}
                          {iface.duplex && iface.duplex !== "unknown" ? ` · ${iface.duplex}` : ""}
                        </span>
                        <span
                          className={
                            errCount > 0
                              ? "text-amber-600 dark:text-[#FBBF24]"
                              : iface.oper_status === "up"
                              ? "text-emerald-600 dark:text-[#34D399]"
                              : "text-slate-400"
                          }
                        >
                          {iface.oper_status} {iface.speed_mbps ? `${iface.speed_mbps}M` : ""}
                          {errCount > 0 ? ` · ${errCount}e` : ""}
                          {iface.poe_power_mw ? ` · ${(iface.poe_power_mw / 1000).toFixed(1)}W` : ""}
                        </span>
                      </div>
                    );
                  })}
              </div>
            </div>

            <button
              type="button"
              onClick={onToggleImpactMode}
              className="w-full py-1.5 px-3 rounded-lg border border-rose-400/40 bg-rose-500/5 hover:bg-rose-500/10 text-rose-600 dark:text-[#FB7185] font-medium cursor-pointer"
            >
              {impactMode ? "Hide Failure Blast Radius" : "Show Failure Blast Radius"}
            </button>
          </div>
        ) : selectedLink ? (
          <div className="space-y-2.5 text-xs">
            <div className="font-mono text-slate-900 dark:text-[#F8FAFC]">
              {assetById.get(selectedLink.source_asset_id)?.hostname || selectedLink.source_asset_id}{" "}
              <span className="text-cyan-600 dark:text-[#38BDF8]">[{selectedLink.source_port_name}]</span>
            </div>
            <div className="text-slate-500 dark:text-[#94A3B8] flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-500 dark:text-[#38BDF8]" />
              <span>
                {selectedLink.protocol} ({selectedLink.link_type}) · {selectedLink.confidence}% confidence
              </span>
            </div>
            <div className="font-mono text-slate-900 dark:text-[#F8FAFC]">
              {assetById.get(selectedLink.target_asset_id)?.hostname || selectedLink.target_asset_id}{" "}
              <span className="text-cyan-600 dark:text-[#38BDF8]">[{selectedLink.target_port_name}]</span>
            </div>
            {selectedLink.notes && (
              <div className="p-2 rounded-lg border border-amber-400/35 bg-amber-50/70 dark:bg-amber-500/10 text-[11px] text-amber-800 dark:text-[#FBBF24]">
                {selectedLink.notes}
              </div>
            )}
            {!isViewer && (
              <button
                type="button"
                onClick={() => onRequestDeleteLink(selectedLink)}
                className="mt-2 px-3 py-1.5 text-xs text-rose-600 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/40 rounded-lg inline-flex items-center gap-1 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Delete Link</span>
              </button>
            )}
          </div>
        ) : (
          <p className="text-xs text-slate-500 dark:text-[#94A3B8]">
            Click a switch to view uplinks, downstream nodes, and failure blast radius. Click any endpoint to open its full slide-over drawer.
          </p>
        )}
      </div>

      {!isViewer && (
        <form
          onSubmit={onAddManualLink}
          className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-2.5"
        >
          <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Add Manual Topology Link
          </h3>
          <select
            aria-label="Source device"
            value={srcId}
            onChange={(e) => onSetSrcId(e.target.value)}
            className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="">Source Asset...</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || a.ip} ({a.ip})
              </option>
            ))}
          </select>
          <input
            type="text"
            value={srcPort}
            onChange={(e) => onSetSrcPort(e.target.value)}
            placeholder="Source Port"
            className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
          <select
            aria-label="Target device"
            value={tgtId}
            onChange={(e) => onSetTgtId(e.target.value)}
            className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="">Target Asset...</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || a.ip} ({a.ip})
              </option>
            ))}
          </select>
          <input
            type="text"
            value={tgtPort}
            onChange={(e) => onSetTgtPort(e.target.value)}
            placeholder="Target Port"
            className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
          <button
            type="submit"
            className="w-full py-2 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl inline-flex items-center justify-center gap-1 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Link Devices</span>
          </button>
        </form>
      )}
    </div>
  );
};
