import React, { useMemo, useState } from "react";
import { Trash2 } from "lucide-react";
import { apiFetch } from "../../api/client";
import { ConfirmDialog } from "../../components/common/ConfirmDialog";
import { Asset, CmdbConnection, ImpactReport } from "../../types/netvolt";
import { formatHumanError } from "../../utils/cockpit";

interface CircuitsImpactPanelProps {
  connections: CmdbConnection[];
  assets: Asset[];
  impact: ImpactReport | null;
  isViewer?: boolean;
  onRefresh: () => Promise<void>;
  onRunImpact: (targetType: "asset" | "rack", targetId: string) => Promise<void>;
  onOpenAssetDrawer?: (ipOrId: string) => void;
  onError: (msg: string | null) => void;
}

export const CircuitsImpactPanel: React.FC<CircuitsImpactPanelProps> = ({
  connections,
  assets,
  impact,
  isViewer = false,
  onRefresh,
  onRunImpact,
  onOpenAssetDrawer,
  onError,
}) => {
  const [connName, setConnName] = useState("");
  const [connType, setConnType] = useState("fiber");
  const [connSrc, setConnSrc] = useState("");
  const [connSrcPort, setConnSrcPort] = useState("SFP+1");
  const [connTgt, setConnTgt] = useState("");
  const [connTgtPort, setConnTgtPort] = useState("eth0");
  const [connVlan, setConnVlan] = useState("");
  const [pendingDeleteConn, setPendingDeleteConn] = useState<CmdbConnection | null>(null);
  const [deleting, setDeleting] = useState(false);

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const impactedIds = useMemo(() => {
    const s = new Set<string>();
    if (!impact) return s;
    for (const a of impact.directly_affected_assets) s.add(a.id);
    for (const d of impact.downstream_assets) s.add(d.asset.id);
    return s;
  }, [impact]);

  const handleCreateConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !connName.trim() || !connSrc || !connTgt) return;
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
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to add CMDB connection"));
    }
  };

  const confirmDeleteConnection = async () => {
    if (isViewer || !pendingDeleteConn) return;
    onError(null);
    setDeleting(true);
    try {
      await apiFetch(`/api/cmdb/connections/${encodeURIComponent(pendingDeleteConn.id)}`, {
        method: "DELETE",
      });
      setPendingDeleteConn(null);
      await onRefresh();
    } catch (err: unknown) {
      onError(formatHumanError(err, "Failed to delete connection"));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="bg-white dark:bg-[#0D1B2A] border border-slate-200 dark:border-white/[0.08] rounded-2xl p-5 space-y-4">
      <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Cables, Circuits &amp; Impact Analysis
      </h2>

      {!isViewer && (
        <form onSubmit={handleCreateConnection} className="space-y-2 text-xs">
          <input
            type="text"
            placeholder="Circuit / Patch label"
            value={connName}
            onChange={(e) => setConnName(e.target.value)}
            className="w-full px-3 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
          <div className="grid grid-cols-2 gap-2">
            <select
              aria-label="Connection type"
              value={connType}
              onChange={(e) => setConnType(e.target.value)}
              className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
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
              className="px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <select
              aria-label="Source asset"
              value={connSrc}
              onChange={(e) => setConnSrc(e.target.value)}
              className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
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
              className="px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <select
              aria-label="Target asset"
              value={connTgt}
              onChange={(e) => setConnTgt(e.target.value)}
              className="px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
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
              className="px-2.5 py-1.5 font-mono bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <button
            type="submit"
            className="w-full py-2 font-semibold bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] rounded-xl cursor-pointer"
          >
            Add CMDB Connection
          </button>
        </form>
      )}

      {connections.length > 0 && (
        <div className="divide-y divide-slate-200 dark:divide-white/[0.06] text-xs max-h-44 overflow-y-auto">
          {connections.map((c) => {
            const isImpacted = impactedIds.has(c.source_asset_id) || impactedIds.has(c.target_asset_id);
            return (
              <div
                key={c.id}
                className={`py-2.5 flex items-center justify-between gap-2 ${
                  isImpacted ? "text-rose-600 dark:text-[#FB7185]" : ""
                }`}
              >
                <div className="min-w-0">
                  <div className="font-medium truncate">
                    {c.name} ({c.connection_type})
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                    {assetById.get(c.source_asset_id)?.hostname || c.source_asset_id} [{c.source_port}] -&gt;{" "}
                    {assetById.get(c.target_asset_id)?.hostname || c.target_asset_id} [{c.target_port}]
                  </div>
                </div>
                {!isViewer && (
                  <button
                    type="button"
                    aria-label={`Delete connection ${c.name}`}
                    onClick={() => setPendingDeleteConn(c)}
                    className="text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {assets.length > 0 && (
        <div className="pt-3 border-t border-slate-200 dark:border-white/[0.08] space-y-2 text-xs">
          <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Simulate Switch / Asset Outage
          </div>
          <select
            aria-label="Pick node for outage simulation"
            onChange={(e) => {
              if (e.target.value) void onRunImpact("asset", e.target.value);
            }}
            defaultValue=""
            className="w-full px-2.5 py-1.5 bg-slate-50 dark:bg-[#07111F] border border-slate-200 dark:border-white/[0.08] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          >
            <option value="">Pick node to simulate failure...</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || a.ip} ({a.role})
              </option>
            ))}
          </select>
        </div>
      )}

      {impact && (
        <div className="p-3.5 border border-rose-400/45 bg-rose-50 dark:bg-rose-500/10 rounded-xl space-y-2 text-xs">
          <div className="font-semibold text-rose-700 dark:text-[#FB7185]">
            Impact Report: {impact.root_label} ({impact.total_impacted_count} impacted)
          </div>
          {impact.downstream_assets.length === 0 ? (
            <div className="text-slate-600 dark:text-[#94A3B8]">
              No downstream dependent assets found.
            </div>
          ) : (
            <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px]">
              {impact.downstream_assets.map((d) => (
                <button
                  key={d.asset.id}
                  type="button"
                  onClick={() => onOpenAssetDrawer?.(d.asset.ip)}
                  className="block w-full text-left text-slate-800 dark:text-[#F8FAFC] hover:text-cyan-600 dark:hover:text-[#22D3EE] cursor-pointer"
                >
                  [Hop {d.hop_distance}] {d.asset.hostname || d.asset.ip} ({d.asset.ip})
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(pendingDeleteConn)}
        title="Delete CMDB Cable / Circuit"
        message={`Remove physical connection "${pendingDeleteConn?.name || ""}"? Impact simulations will no longer traverse this link.`}
        confirmLabel="Remove Circuit"
        tone="danger"
        busy={deleting}
        onConfirm={() => void confirmDeleteConnection()}
        onCancel={() => setPendingDeleteConn(null)}
      />
    </div>
  );
};
