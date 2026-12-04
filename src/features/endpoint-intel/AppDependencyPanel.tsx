import React, { useMemo, useState } from "react";
import { Info, Radar } from "lucide-react";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { AppDependencyEdge, AppDependencyMapResponse, WorkspaceTab } from "../../shared/types/netvolt";

interface AppDependencyPanelProps {
  depMap: AppDependencyMapResponse | null;
  onNavigate: (tab: WorkspaceTab) => void;
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

export const AppDependencyPanel: React.FC<AppDependencyPanelProps> = ({
  depMap,
  onNavigate,
  onOpenAssetDrawer,
}) => {
  const [depSearch, setDepSearch] = useState("");
  const [depOnlyResolved, setDepOnlyResolved] = useState(false);

  const filteredEdges = useMemo(() => {
    if (!depMap) return [];
    const q = depSearch.trim().toLowerCase();
    return depMap.edges.filter((edge) => {
      if (depOnlyResolved && !edge.target_asset_id) return false;
      if (!q) return true;
      return (
        edge.source_ip.toLowerCase().includes(q) ||
        edge.source_hostname.toLowerCase().includes(q) ||
        edge.process_name.toLowerCase().includes(q) ||
        edge.remote_ip.toLowerCase().includes(q) ||
        (edge.target_hostname || "").toLowerCase().includes(q) ||
        edge.service_label.toLowerCase().includes(q)
      );
    });
  }, [depMap, depSearch, depOnlyResolved]);

  const totalEdges = depMap?.summary.total_active_edges ?? 0;
  const resolvedEdges = depMap?.summary.resolved_peer_edges ?? 0;
  const resolvedPct = totalEdges > 0 ? Math.round((resolvedEdges / totalEdges) * 100) : 0;

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-[#0A1838] p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-[#94A3B8] max-w-2xl">
          <Info className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8] shrink-0 mt-0.5" />
          <span>
            <strong className="text-slate-900 dark:text-[#F8FAFC]">Why this matters:</strong>{" "}
            Live socket telemetry proves which processes actually depend on internal databases, controllers, or external SaaS peers before you reboot a server or isolate a VLAN.
          </span>
        </div>
        {totalEdges > 0 && (
          <div className="w-full lg:w-72 shrink-0 space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
              <span className="text-cyan-700 dark:text-[#38BDF8]">{resolvedEdges} internal peers ({resolvedPct}%)</span>
              <span className="text-slate-500 dark:text-[#94A3B8]">{totalEdges - resolvedEdges} external</span>
            </div>
            <div className="h-2 rounded-full bg-slate-200 dark:bg-[#112654] overflow-hidden">
              <div
                className="h-full bg-cyan-500 dark:bg-[#38BDF8]"
                style={{ width: `${resolvedPct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Active Peer Edges</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {totalEdges}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Resolved Discovered Peers</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-cyan-600 dark:text-[#38BDF8] mt-1">
            {resolvedEdges}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Distinct Processes</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {depMap?.summary.unique_processes ?? 0}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4">
          <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Listening Sockets</div>
          <div className="text-2xl font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC] mt-1">
            {depMap?.summary.listening_ports_count ?? 0}
          </div>
        </div>
      </div>

      {!depMap || (depMap.edges.length === 0 && depMap.listening_services.length === 0) ? (
        <EmptyState
          icon={Radar}
          title="No live process socket telemetry collected yet"
          description="Run an SSH or WinRM scan with credentials to collect read-only ss/netstat/Get-NetTCPConnection process bindings and correlate which endpoint applications talk to which databases, servers, or PLCs."
          actionLabel="Launch Endpoint Scan"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="space-y-5">
          {/* Visual Directional Application & Service Dependency Graph */}
          {depMap.edges.length > 0 && (() => {
            const DB_PORTS = new Set([1433, 1521, 3306, 5432, 6379, 27017, 9200]);
            const nodeMap = new Map<string, { id: string; label: string; ip: string; external: boolean; role: string }>();
            for (const e of depMap.edges) {
              const srcKey = e.source_asset_id || e.source_ip;
              if (!nodeMap.has(srcKey)) {
                nodeMap.set(srcKey, {
                  id: srcKey,
                  label: e.source_hostname || e.source_ip,
                  ip: e.source_ip,
                  external: false,
                  role: e.source_role,
                });
              }
              const tgtKey = e.target_asset_id || e.remote_ip;
              if (!nodeMap.has(tgtKey)) {
                nodeMap.set(tgtKey, {
                  id: tgtKey,
                  label: e.target_hostname || e.remote_ip,
                  ip: e.remote_ip,
                  external: !e.target_asset_id,
                  role: e.target_role || "external",
                });
              }
            }
            const nodes = Array.from(nodeMap.values()).slice(0, 14);
            const nodeIdSet = new Set(nodes.map((n) => n.id));
            const graphEdges = depMap.edges
              .filter((e) => nodeIdSet.has(e.source_asset_id || e.source_ip) && nodeIdSet.has(e.target_asset_id || e.remote_ip))
              .slice(0, 32);

            const cx = 360;
            const cy = 155;
            const rx = 250;
            const ry = 105;
            const posMap = new Map<string, { x: number; y: number }>();
            nodes.forEach((n, idx) => {
              const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
              posMap.set(n.id, {
                x: Math.round(cx + rx * Math.cos(angle)),
                y: Math.round(cy + ry * Math.sin(angle)),
              });
            });

            const uniqueProcesses = Array.from(new Set(depMap.edges.map((e) => e.process_name).filter(Boolean))).slice(0, 14);

            return <DependencyMapVisual
              nodes={nodes}
              graphEdges={graphEdges}
              posMap={posMap}
              uniqueProcesses={uniqueProcesses}
              dbPorts={DB_PORTS}
              listeningServices={depMap.listening_services}
              onOpenAssetDrawer={onOpenAssetDrawer}
            />;
          })()}

          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Process-to-Peer Connections ({filteredEdges.length})
              </h2>
              <div className="flex items-center gap-3 flex-wrap">
                <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-[#94A3B8] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={depOnlyResolved}
                    onChange={(e) => setDepOnlyResolved(e.target.checked)}
                    className="accent-[#22D3EE]"
                  />
                  <span>Only resolved NetVOLT peers</span>
                </label>
                <input
                  type="text"
                  value={depSearch}
                  onChange={(e) => setDepSearch(e.target.value)}
                  placeholder="Filter process, IP, port, service..."
                  className="px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg w-64 text-slate-900 dark:text-[#F8FAFC]"
                />
              </div>
            </div>

            {filteredEdges.length === 0 ? (
              <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-6 text-center">
                No active established peer connections match the current filter.
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[380px]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                      <th className="py-2.5 pr-4">Source Endpoint</th>
                      <th className="py-2.5 pr-4">Process (PID)</th>
                      <th className="py-2.5 pr-4">Target Peer</th>
                      <th className="py-2.5 pr-4">Service / Port</th>
                      <th className="py-2.5">Peer Match</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                    {filteredEdges.map((edge) => (
                      <tr key={edge.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.02]">
                        <td className="py-2.5 pr-4">
                          <button
                            type="button"
                            onClick={() => onOpenAssetDrawer?.(edge.source_ip)}
                            className="text-left cursor-pointer group"
                          >
                            <div className="font-mono font-medium text-cyan-700 dark:text-[#38BDF8] group-hover:underline">
                              {edge.source_ip}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                              {edge.source_hostname}
                            </div>
                          </button>
                        </td>
                        <td className="py-2.5 pr-4 font-mono">
                          <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                            {edge.process_name}
                          </span>
                          {edge.pid ? <span className="text-slate-400"> · PID {edge.pid}</span> : null}
                        </td>
                        <td className="py-2.5 pr-4">
                          {edge.target_asset_id ? (
                            <button
                              type="button"
                              onClick={() => onOpenAssetDrawer?.(edge.remote_ip)}
                              className="text-left cursor-pointer group"
                            >
                              <div className="font-mono text-cyan-700 dark:text-[#38BDF8] group-hover:underline">
                                {edge.remote_ip}
                              </div>
                              {edge.target_hostname && (
                                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                                  {edge.target_hostname} ({edge.target_role?.toUpperCase()})
                                </div>
                              )}
                            </button>
                          ) : (
                            <div className="font-mono text-slate-700 dark:text-[#E2E8F0]">{edge.remote_ip}</div>
                          )}
                        </td>
                        <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-700 dark:text-[#E2E8F0]">
                          {edge.remote_port ?? "N/A"} · {edge.service_label}
                        </td>
                        <td className="py-2.5">
                          <StatusLabel
                            tone={edge.target_asset_id ? "nominal" : "neutral"}
                            label={edge.target_asset_id ? "Known Asset" : "External IP"}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
            <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Listening Process Ports &amp; Inbound Dependents ({depMap.listening_services.length})
            </h2>
            <div className="overflow-x-auto max-h-[300px]">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                    <th className="py-2 pr-4">Endpoint</th>
                    <th className="py-2 pr-4">Process (PID)</th>
                    <th className="py-2 pr-4">Listening Socket</th>
                    <th className="py-2 text-right">Inbound Peer Connections</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                  {depMap.listening_services.map((svc, idx) => (
                    <tr key={`${svc.asset_id}-${svc.local_port}-${idx}`}>
                      <td className="py-2 pr-4">
                        <button
                          type="button"
                          onClick={() => onOpenAssetDrawer?.(svc.ip)}
                          className="font-mono font-medium text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                        >
                          {svc.ip}
                        </button>
                        <span className="text-slate-500 dark:text-[#94A3B8] ml-2">{svc.hostname}</span>
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-800 dark:text-[#E2E8F0]">
                        {svc.process_name}
                        {svc.pid ? ` (${svc.pid})` : ""}
                      </td>
                      <td className="py-2 pr-4 font-mono tabular-nums text-slate-700 dark:text-[#94A3B8]">
                        {svc.protocol.toUpperCase()} {svc.local_ip}:{svc.local_port}
                      </td>
                      <td className="py-2 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        {svc.inbound_peer_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

interface DependencyMapVisualProps {
  nodes: Array<{ id: string; label: string; ip: string; external: boolean; role: string }>;
  graphEdges: AppDependencyEdge[];
  posMap: Map<string, { x: number; y: number }>;
  uniqueProcesses: string[];
  dbPorts: Set<number>;
  listeningServices: AppDependencyMapResponse["listening_services"];
  onOpenAssetDrawer?: (ipOrId: string) => void;
}

const DependencyMapVisual: React.FC<DependencyMapVisualProps> = ({
  nodes,
  graphEdges,
  posMap,
  uniqueProcesses,
  dbPorts,
  listeningServices,
  onOpenAssetDrawer,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(nodes[0]?.id || null);
  const [selectedProcess, setSelectedProcess] = useState<string | null>(null);

  const focusedEdges = useMemo(() => {
    if (selectedProcess) {
      return graphEdges.filter((e) => e.process_name === selectedProcess);
    }
    if (selectedNodeId) {
      return graphEdges.filter(
        (e) =>
          (e.source_asset_id || e.source_ip) === selectedNodeId ||
          (e.target_asset_id || e.remote_ip) === selectedNodeId
      );
    }
    return [];
  }, [graphEdges, selectedNodeId, selectedProcess]);

  const focusedEdgeIds = useMemo(() => new Set(focusedEdges.map((e) => e.id)), [focusedEdges]);
  const highlightedPeers = useMemo(() => {
    const s = new Set<string>();
    if (selectedNodeId) s.add(selectedNodeId);
    for (const e of focusedEdges) {
      s.add(e.source_asset_id || e.source_ip);
      s.add(e.target_asset_id || e.remote_ip);
    }
    return s;
  }, [focusedEdges, selectedNodeId]);

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || null;
  const nodeListeners = selectedNode
    ? listeningServices.filter((svc) => svc.asset_id === selectedNode.id || svc.ip === selectedNode.ip)
    : [];
  const dbEdges = focusedEdges.filter((e) => e.remote_port !== null && dbPorts.has(e.remote_port));
  const inboundCount = selectedNode
    ? focusedEdges.filter((e) => (e.target_asset_id || e.remote_ip) === selectedNode.id).length
    : 0;

  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Interactive Service Dependency Graph
          </h2>
          <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
            Click a process or host node to highlight peers, listening ports, database links, and inbound dependents.
          </p>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono">
          <span className="text-cyan-600 dark:text-[#38BDF8]">— Internal Flow</span>
          <span className="text-violet-600 dark:text-[#A78BFA]">— DB Socket</span>
          <span className="text-slate-400">— External Peer</span>
        </div>
      </div>

      {uniqueProcesses.length > 0 && (
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="text-[11px] text-slate-500 dark:text-[#64748B] mr-1">Processes:</span>
          {uniqueProcesses.map((proc) => {
            const active = selectedProcess === proc;
            return (
              <button
                key={proc}
                type="button"
                onClick={() => setSelectedProcess(active ? null : proc)}
                className={`px-2 py-0.5 text-[11px] font-mono rounded-md border cursor-pointer transition-colors ${
                  active
                    ? "border-violet-400 bg-violet-500/15 text-violet-700 dark:text-[#A78BFA]"
                    : "border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#112654]/60 text-slate-700 dark:text-[#E2E8F0]"
                }`}
              >
                {proc}
              </button>
            );
          })}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50 dark:bg-[#050E22] overflow-hidden">
          <svg viewBox="0 0 720 310" className="w-full h-64 sm:h-72 select-none" role="img" aria-label="Service dependency graph">
            <defs>
              <marker id="dep-arrow-cyan" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8" />
              </marker>
              <marker id="dep-arrow-violet" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#A78BFA" />
              </marker>
            </defs>

            {graphEdges.map((edge) => {
              const sPos = posMap.get(edge.source_asset_id || edge.source_ip);
              const tPos = posMap.get(edge.target_asset_id || edge.remote_ip);
              if (!sPos || !tPos) return null;
              const isDb = edge.remote_port !== null && dbPorts.has(edge.remote_port);
              const isHighlighted = focusedEdgeIds.size === 0 || focusedEdgeIds.has(edge.id);
              const strokeColor = isDb ? "#A78BFA" : edge.target_asset_id ? "#22D3EE" : "#64748B";
              const mx = (sPos.x + tPos.x) / 2;
              const my = (sPos.y + tPos.y) / 2 - 18;
              return (
                <path
                  key={edge.id}
                  d={`M ${sPos.x} ${sPos.y} Q ${mx} ${my} ${tPos.x} ${tPos.y}`}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={isHighlighted ? 2 : 1}
                  strokeOpacity={isHighlighted ? 0.85 : 0.18}
                  strokeDasharray="6 4"
                  className={isHighlighted ? "nv-dash-flow" : ""}
                  markerEnd={isDb ? "url(#dep-arrow-violet)" : "url(#dep-arrow-cyan)"}
                />
              );
            })}

            {nodes.map((node) => {
              const pos = posMap.get(node.id);
              if (!pos) return null;
              const active = selectedNodeId === node.id && !selectedProcess;
              const peerLit = highlightedPeers.size === 0 || highlightedPeers.has(node.id);
              return (
                <g
                  key={node.id}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={() => {
                    setSelectedProcess(null);
                    setSelectedNodeId(node.id);
                  }}
                  style={{ cursor: "pointer", opacity: peerLit ? 1 : 0.35 }}
                >
                  <circle
                    r={active ? 22 : 18}
                    fill="#0D1B2A"
                    stroke={node.external ? "#94A3B8" : active ? "#22D3EE" : "#34D399"}
                    strokeWidth={active ? 2.5 : 1.5}
                  />
                  <text
                    textAnchor="middle"
                    y={4}
                    fill="#F8FAFC"
                    fontSize={9}
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight={600}
                  >
                    {(node.label || node.ip).slice(0, 10)}
                  </text>
                  <text
                    textAnchor="middle"
                    y={32}
                    fill="#94A3B8"
                    fontSize={8.5}
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {node.ip}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Highlighted Selection Summary */}
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/60 p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
              {selectedProcess
                ? `Process: ${selectedProcess}`
                : selectedNode
                ? selectedNode.label
                : "Selection"}
            </span>
            {selectedNode && !selectedNode.external && onOpenAssetDrawer && (
              <button
                type="button"
                onClick={() => onOpenAssetDrawer(selectedNode.ip)}
                className="text-[11px] font-medium text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer shrink-0"
              >
                Open Drawer
              </button>
            )}
          </div>
          <dl className="grid grid-cols-2 gap-2 text-[11px]">
            <div>
              <dt className="text-slate-500 dark:text-[#64748B]">Peer Flows</dt>
              <dd className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] tabular-nums">
                {focusedEdges.length}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-[#64748B]">DB Connections</dt>
              <dd className="font-mono font-semibold text-violet-600 dark:text-[#A78BFA] tabular-nums">
                {dbEdges.length}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-[#64748B]">Listening Ports</dt>
              <dd className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] tabular-nums">
                {nodeListeners.length}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-[#64748B]">Inbound Dependents</dt>
              <dd className="font-mono font-semibold text-cyan-700 dark:text-[#38BDF8] tabular-nums">
                {inboundCount}
              </dd>
            </div>
          </dl>
          {focusedEdges.length > 0 && (
            <div className="space-y-1 max-h-28 overflow-y-auto pt-2 border-t border-slate-200 dark:border-white/[0.06] font-mono text-[10px]">
              {focusedEdges.slice(0, 6).map((e) => (
                <div key={e.id} className="truncate text-slate-700 dark:text-[#E2E8F0]">
                  {e.process_name}: {e.source_ip} -&gt; {e.remote_ip}:{e.remote_port ?? "*"}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
