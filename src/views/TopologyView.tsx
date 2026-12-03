import React, { useMemo, useRef, useState } from "react";
import { Network, Plus, Table, Trash2 } from "lucide-react";
import { Asset, AssetInterface, TopologyLink, WorkspaceTab } from "../types/netvolt";
import { apiFetch, downloadBlobFromApi, downloadTextFile } from "../api/client";
import { TopologyCanvas } from "../components/topology/TopologyCanvas";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";

interface TopologyViewProps {
  assets: Asset[];
  links: TopologyLink[];
  interfaces: AssetInterface[];
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
}

export const TopologyView: React.FC<TopologyViewProps> = ({
  assets,
  links,
  interfaces,
  onRefresh,
  onNavigate,
}) => {
  const [layerFilter, setLayerFilter] = useState<"all" | "l2" | "l3" | "unmanaged">("all");
  const [protoFilter, setProtoFilter] = useState<string>("all");
  const [layoutMode, setLayoutMode] = useState<"force" | "hierarchical">("force");
  const [viewMode, setViewMode] = useState<"map" | "table">("map");
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [selectedLink, setSelectedLink] = useState<TopologyLink | null>(null);
  const [topoError, setTopoError] = useState<string | null>(null);

  // Manual link builder
  const [srcId, setSrcId] = useState("");
  const [tgtId, setTgtId] = useState("");
  const [srcPort, setSrcPort] = useState("Gi1/0/1");
  const [tgtPort, setTgtPort] = useState("eth0");

  const svgRef = useRef<SVGSVGElement | null>(null);

  const filteredLinks = useMemo(() => {
    return links.filter((l) => {
      if (layerFilter === "l2" && l.link_type !== "L2" && l.link_type !== "Trunk" && l.link_type !== "Uplink") {
        return false;
      }
      if (layerFilter === "l3" && l.link_type !== "L3") return false;
      if (protoFilter !== "all" && l.protocol !== protoFilter) return false;
      return true;
    });
  }, [links, layerFilter, protoFilter]);

  const filteredAssets = useMemo(() => {
    if (layerFilter === "unmanaged") {
      return assets.filter((a) => !a.snmp && a.role === "unknown");
    }
    return assets;
  }, [assets, layerFilter]);

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const handleSavePositions = async (positions: Array<{ id: string; x: number; y: number }>) => {
    setTopoError(null);
    try {
      await apiFetch("/api/topology/positions", {
        method: "POST",
        body: JSON.stringify({ positions }),
      });
    } catch (err: any) {
      setTopoError(err?.message || "Failed to persist node coordinates");
    }
  };

  const handleExportSvg = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const svgStr = serializer.serializeToString(svgRef.current);
    downloadTextFile("netvolt-topology.svg", svgStr, "image/svg+xml;charset=utf-8");
  };

  const handleExportPng = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const svgStr = serializer.serializeToString(svgRef.current);
    const img = new Image();
    const svgBlob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = 1600;
      canvas.height = 992;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#0F172A";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        canvas.toBlob((blob) => {
          if (blob) {
            const dlUrl = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = dlUrl;
            a.download = "netvolt-topology.png";
            a.click();
            setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
          }
        }, "image/png");
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  const handleAddManualLink = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!srcId || !tgtId || srcId === tgtId) return;
    setTopoError(null);
    try {
      await apiFetch("/api/topology/links", {
        method: "POST",
        body: JSON.stringify({
          source_asset_id: srcId,
          target_asset_id: tgtId,
          source_port_name: srcPort,
          target_port_name: tgtPort,
          link_type: "L2",
        }),
      });
      await onRefresh();
    } catch (err: any) {
      setTopoError(err?.message || "Failed to create manual topology link");
    }
  };

  const handleDeleteLink = async (id: string) => {
    setTopoError(null);
    try {
      await apiFetch(`/api/topology/links/${encodeURIComponent(id)}`, { method: "DELETE" });
      setSelectedLink(null);
      await onRefresh();
    } catch (err: any) {
      setTopoError(err?.message || "Failed to delete link");
    }
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={Network}
        title="No topology nodes discovered yet"
        description="Run a discovery scan with ICMP, TCP, or SNMP LLDP/CDP enabled to populate the interactive L2/L3 network topology map."
        actionLabel="Launch Discovery Scan"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            L2 / L3 Topology Map
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            SolarWinds NTM-style multi-protocol map stitched from LLDP, CDP, Bridge FDB, and L3 Gateways.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={handleExportSvg}
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] rounded-md cursor-pointer"
          >
            Export SVG
          </button>
          <button
            type="button"
            onClick={handleExportPng}
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] rounded-md cursor-pointer"
          >
            Export PNG
          </button>
          <button
            type="button"
            onClick={() =>
              void downloadBlobFromApi("/api/export/graphml", "netvolt-topology.graphml").catch((err: any) =>
                setTopoError(err?.message || "Failed to download GraphML")
              )
            }
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] rounded-md cursor-pointer"
          >
            GraphML
          </button>
          <button
            type="button"
            onClick={() =>
              void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json").catch((err: any) =>
                setTopoError(err?.message || "Failed to download JSON export")
              )
            }
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] rounded-md cursor-pointer"
          >
            JSON
          </button>
        </div>
      </div>

      {topoError && (
        <div className="p-3 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded-md">
          {topoError}
        </div>
      )}

      {/* Controls Bar */}
      <div className="flex items-center justify-between gap-4 flex-wrap bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg px-4 py-2.5">
        <div className="flex items-center gap-1">
          {(["all", "l2", "l3", "unmanaged"] as const).map((layer) => (
            <button
              key={layer}
              type="button"
              onClick={() => setLayerFilter(layer)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                layerFilter === layer
                  ? "bg-[#2563EB] text-white"
                  : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              }`}
            >
              {layer === "all"
                ? "All Nodes"
                : layer === "l2"
                ? "L2 Physical"
                : layer === "l3"
                ? "L3 Routed"
                : "Unmanaged"}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <select
            aria-label="Filter links by discovery protocol"
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          >
            <option value="all">All Protocols</option>
            <option value="LLDP">LLDP</option>
            <option value="CDP">CDP</option>
            <option value="FDB">Bridge FDB</option>
            <option value="Gateway">L3 Gateway</option>
            <option value="Manual">Manual</option>
          </select>

          <select
            aria-label="Topology layout mode"
            value={layoutMode}
            onChange={(e) => setLayoutMode(e.target.value as "force" | "hierarchical")}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
          >
            <option value="force">Force Layout</option>
            <option value="hierarchical">Hierarchical Tiers</option>
          </select>

          <button
            type="button"
            onClick={() => setViewMode((v) => (v === "map" ? "table" : "map"))}
            className="px-3 py-1.5 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] rounded-md inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Table className="w-3.5 h-3.5" />
            <span>{viewMode === "map" ? "Accessible Table" : "Graph Canvas"}</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-5">
        <div className="xl:col-span-3">
          {viewMode === "map" ? (
            <TopologyCanvas
              assets={filteredAssets}
              links={filteredLinks}
              layoutMode={layoutMode}
              selectedAssetId={selectedAsset?.id || null}
              selectedLinkId={selectedLink?.id || null}
              onSelectAsset={(a) => {
                setSelectedAsset(a);
                setSelectedLink(null);
              }}
              onSelectLink={(l) => {
                setSelectedLink(l);
                setSelectedAsset(null);
              }}
              onSavePositions={(pos) => void handleSavePositions(pos)}
              svgRef={svgRef}
            />
          ) : (
            <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] dark:border-[#334155] text-slate-500 dark:text-slate-400">
                    <th className="px-4 py-3">Source Device & Port</th>
                    <th className="px-4 py-3">Target Device & Port</th>
                    <th className="px-4 py-3">Protocol</th>
                    <th className="px-4 py-3">Link Type</th>
                    <th className="px-4 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                  {filteredLinks.map((l) => {
                    const src = assetById.get(l.source_asset_id);
                    const tgt = assetById.get(l.target_asset_id);
                    return (
                      <tr key={l.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                        <td className="px-4 py-2.5 font-mono">
                          {src?.hostname || src?.ip} ({l.source_port_name})
                        </td>
                        <td className="px-4 py-2.5 font-mono">
                          {tgt?.hostname || tgt?.ip} ({l.target_port_name})
                        </td>
                        <td className="px-4 py-2.5">{l.protocol}</td>
                        <td className="px-4 py-2.5">{l.link_type}</td>
                        <td className="px-4 py-2.5">
                          <StatusLabel
                            tone={l.stale ? "warning" : "nominal"}
                            label={l.stale ? "Stale" : "Active"}
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Side Drawer / Inspector & Manual Link Builder */}
        <div className="space-y-4">
          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {selectedAsset
                ? "Selected Node Details"
                : selectedLink
                ? "Selected Link Details"
                : "Topology Inspector"}
            </h2>

            {selectedAsset ? (
              <div className="space-y-3 text-xs">
                <div>
                  <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                    {selectedAsset.hostname}
                  </div>
                  <div className="font-mono text-slate-500 dark:text-slate-400">
                    {selectedAsset.ip} · {selectedAsset.role}
                  </div>
                </div>
                <div className="text-slate-600 dark:text-slate-300">
                  Vendor: {selectedAsset.vendor} · MAC:{" "}
                  <span className="font-mono">{selectedAsset.mac}</span>
                </div>
                <div className="pt-2 border-t border-[#E2E8F0] dark:border-[#334155]">
                  <div className="font-medium mb-1.5">
                    Interfaces ({interfaces.filter((i) => i.asset_id === selectedAsset.id).length})
                  </div>
                  <div className="max-h-44 overflow-y-auto space-y-1 font-mono text-[11px]">
                    {interfaces
                      .filter((i) => i.asset_id === selectedAsset.id)
                      .slice(0, 20)
                      .map((iface) => (
                        <div key={iface.id} className="flex justify-between gap-2">
                          <span className="truncate">{iface.name}</span>
                          <span className={iface.oper_status === "up" ? "text-[#16A34A]" : "text-slate-400"}>
                            {iface.oper_status} {iface.speed_mbps ? `${iface.speed_mbps}M` : ""}
                          </span>
                        </div>
                      ))}
                  </div>
                </div>
              </div>
            ) : selectedLink ? (
              <div className="space-y-2 text-xs">
                <div className="font-mono">
                  {assetById.get(selectedLink.source_asset_id)?.hostname || selectedLink.source_asset_id}{" "}
                  [{selectedLink.source_port_name}]
                </div>
                <div className="text-slate-500">connected via {selectedLink.protocol} ({selectedLink.link_type}) to</div>
                <div className="font-mono">
                  {assetById.get(selectedLink.target_asset_id)?.hostname || selectedLink.target_asset_id}{" "}
                  [{selectedLink.target_port_name}]
                </div>
                <div>Confidence: {selectedLink.confidence}%</div>
                <button
                  type="button"
                  onClick={() => void handleDeleteLink(selectedLink.id)}
                  className="mt-2 px-3 py-1.5 text-xs text-[#DC2626] border border-[#DC2626]/40 rounded-md inline-flex items-center gap-1 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete Link</span>
                </button>
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Click any node or link on the canvas to inspect port utilization, neighbors, or drag nodes to save custom positions.
              </p>
            )}
          </div>

          {/* Manual Link Builder */}
          <form
            onSubmit={handleAddManualLink}
            className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-2.5"
          >
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Add Manual Topology Link
            </h3>
            <select
              value={srcId}
              onChange={(e) => setSrcId(e.target.value)}
              className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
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
              onChange={(e) => setSrcPort(e.target.value)}
              placeholder="Source Port"
              className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
            />
            <select
              value={tgtId}
              onChange={(e) => setTgtId(e.target.value)}
              className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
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
              onChange={(e) => setTgtPort(e.target.value)}
              placeholder="Target Port"
              className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
            />
            <button
              type="submit"
              className="w-full py-1.5 text-xs font-medium bg-[#2563EB] text-white rounded-md inline-flex items-center justify-center gap-1 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Link Devices</span>
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
