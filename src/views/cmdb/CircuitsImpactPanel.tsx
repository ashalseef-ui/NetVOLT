import React, { useMemo, useState } from "react";
import { Trash2 } from "lucide-react";
import { apiFetch } from "../../api/client";
import { Asset, CmdbConnection, ImpactReport } from "../../types/netvolt";

interface CircuitsImpactPanelProps {
  connections: CmdbConnection[];
  assets: Asset[];
  impact: ImpactReport | null;
  onRefresh: () => Promise<void>;
  onRunImpact: (targetType: "asset" | "rack", targetId: string) => Promise<void>;
  onError: (msg: string | null) => void;
}

export const CircuitsImpactPanel: React.FC<CircuitsImpactPanelProps> = ({
  connections,
  assets,
  impact,
  onRefresh,
  onRunImpact,
  onError,
}) => {
  const [connName, setConnName] = useState("");
  const [connType, setConnType] = useState("fiber");
  const [connSrc, setConnSrc] = useState("");
  const [connSrcPort, setConnSrcPort] = useState("SFP+1");
  const [connTgt, setConnTgt] = useState("");
  const [connTgtPort, setConnTgtPort] = useState("eth0");
  const [connVlan, setConnVlan] = useState("");

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const handleCreateConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connName.trim() || !connSrc || !connTgt) return;
    onError(null);
    try {
      await apiFetch("/api/cmdb/connections", {
        method: "POST",
        body: JSON.stringify({
          name: connName,
          connection_type: connType,
          source_asset_id: connSrc,
          source_port: connSrcPort,
          target_asset_id: connTgt,
          target_port: connTgtPort,
          vlan_id: connVlan ? Number(connVlan) : null,
        }),
      });
      setConnName("");
      await onRefresh();
    } catch (err: any) {
      onError(err?.message || "Failed to add CMDB connection");
    }
  };

  const handleDeleteConnection = async (id: string) => {
    onError(null);
    try {
      await apiFetch(`/api/cmdb/connections/${encodeURIComponent(id)}`, { method: "DELETE" });
      await onRefresh();
    } catch (err: any) {
      onError(err?.message || "Failed to delete connection");
    }
  };

  return (
    <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
      <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
        Cables, Circuits &amp; Impact Analysis
      </h2>

      <form onSubmit={handleCreateConnection} className="space-y-2 text-xs">
        <input
          type="text"
          placeholder="Circuit / Patch label"
          value={connName}
          onChange={(e) => setConnName(e.target.value)}
          className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
        />
        <div className="grid grid-cols-2 gap-2">
          <select
            aria-label="Connection type"
            value={connType}
            onChange={(e) => setConnType(e.target.value)}
            className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          >
            <option value="fiber">Fiber Patch</option>
            <option value="copper">Copper Cat6A</option>
            <option value="uplink">Trunk Uplink</option>
            <option value="vlan_circuit">VLAN Circuit</option>
            <option value="wan_circuit">WAN MPLS</option>
            <option value="power">PDU Power Feed</option>
          </select>
          <input
            type="number"
            placeholder="VLAN ID"
            value={connVlan}
            onChange={(e) => setConnVlan(e.target.value)}
            className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          />
        </div>
        <div className="grid grid-cols-2 gap-2">
          <select
            aria-label="Source asset"
            value={connSrc}
            onChange={(e) => setConnSrc(e.target.value)}
            className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          >
            <option value="">Source Asset...</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || a.ip}
              </option>
            ))}
          </select>
          <input
            type="text"
            placeholder="Port"
            value={connSrcPort}
            onChange={(e) => setConnSrcPort(e.target.value)}
            className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          />
        </div>
        <div className="grid grid-cols-2 gap-2">
          <select
            aria-label="Target asset"
            value={connTgt}
            onChange={(e) => setConnTgt(e.target.value)}
            className="px-2 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          >
            <option value="">Target Asset...</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || a.ip}
              </option>
            ))}
          </select>
          <input
            type="text"
            placeholder="Port"
            value={connTgtPort}
            onChange={(e) => setConnTgtPort(e.target.value)}
            className="px-2 py-1.5 font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
          />
        </div>
        <button
          type="submit"
          className="w-full py-1.5 font-medium bg-[#2563EB] text-white rounded cursor-pointer"
        >
          Add CMDB Connection
        </button>
      </form>

      {connections.length > 0 && (
        <div className="divide-y divide-[#E2E8F0] dark:divide-[#334155] text-xs max-h-40 overflow-y-auto">
          {connections.map((c) => (
            <div key={c.id} className="py-2 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-medium truncate">
                  {c.name} ({c.connection_type})
                </div>
                <div className="font-mono text-[11px] text-slate-500 truncate">
                  {assetById.get(c.source_asset_id)?.hostname || c.source_asset_id} [{c.source_port}] -&gt;{" "}
                  {assetById.get(c.target_asset_id)?.hostname || c.target_asset_id} [{c.target_port}]
                </div>
              </div>
              <button
                type="button"
                aria-label={`Delete connection ${c.name}`}
                onClick={() => void handleDeleteConnection(c.id)}
                className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}

      {assets.length > 0 && (
        <div className="pt-3 border-t border-[#E2E8F0] dark:border-[#334155] space-y-2 text-xs">
          <div className="font-semibold">Simulate Switch / Asset Outage</div>
          <div className="flex gap-2">
            <select
              aria-label="Pick node for outage simulation"
              onChange={(e) => {
                if (e.target.value) void onRunImpact("asset", e.target.value);
              }}
              defaultValue=""
              className="flex-1 px-2.5 py-1.5 bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded"
            >
              <option value="">Pick node to simulate failure...</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.hostname || a.ip} ({a.role})
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {impact && (
        <div className="p-3 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md space-y-2 text-xs">
          <div className="font-semibold text-[#DC2626] dark:text-red-300">
            Impact Report: {impact.root_label} ({impact.total_impacted_count} impacted)
          </div>
          {impact.downstream_assets.length === 0 ? (
            <div className="text-slate-600 dark:text-slate-300">
              No downstream dependent assets found.
            </div>
          ) : (
            <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px]">
              {impact.downstream_assets.map((d) => (
                <div key={d.asset.id}>
                  [Hop {d.hop_distance}] {d.asset.hostname || d.asset.ip} ({d.asset.ip})
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
