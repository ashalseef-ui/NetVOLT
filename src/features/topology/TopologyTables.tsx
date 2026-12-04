import React from "react";
import {
  Asset,
  AssetInterface,
  IpRouteEntry,
  L3SubnetSummary,
  RoutingPeer,
  StpBridgeInfo,
  TopologyLink,
  VlanDefinition,
} from "../../shared/types/netvolt";
import { StatusLabel } from "../../shared/components/StatusLabel";

export type TopologyTableMode = "table" | "l1" | "l2_vlans" | "l3_routes";

interface TopologyTablesProps {
  viewMode: TopologyTableMode;
  assetById: Map<string, Asset>;
  filteredLinks: TopologyLink[];
  filteredInterfaces: AssetInterface[];
  filteredVlans: VlanDefinition[];
  filteredRoutes: IpRouteEntry[];
  filteredPeers: RoutingPeer[];
  stpBridges: StpBridgeInfo[];
  l3Subnets: L3SubnetSummary[];
  onOpenAssetDrawer: (ipOrId: string) => void;
}

export const TopologyTables: React.FC<TopologyTablesProps> = ({
  viewMode,
  assetById,
  filteredLinks,
  filteredInterfaces,
  filteredVlans,
  filteredRoutes,
  filteredPeers,
  stpBridges,
  l3Subnets,
  onOpenAssetDrawer,
}) => {
  if (viewMode === "table") {
    return (
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
              <th className="px-4 py-3">Source Device &amp; Port</th>
              <th className="px-4 py-3">Target Device &amp; Port</th>
              <th className="px-4 py-3">Protocol</th>
              <th className="px-4 py-3">Link Type</th>
              <th className="px-4 py-3">Telemetry / Notes</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
            {filteredLinks.map((l) => {
              const src = assetById.get(l.source_asset_id);
              const tgt = assetById.get(l.target_asset_id);
              return (
                <tr key={l.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                  <td className="px-4 py-2.5 font-mono">
                    <button
                      type="button"
                      onClick={() => src && onOpenAssetDrawer(src.ip)}
                      className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                    >
                      {src?.hostname || src?.ip}
                    </button>{" "}
                    <span className="text-slate-500">({l.source_port_name})</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    <button
                      type="button"
                      onClick={() => tgt && onOpenAssetDrawer(tgt.ip)}
                      className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                    >
                      {tgt?.hostname || tgt?.ip}
                    </button>{" "}
                    <span className="text-slate-500">({l.target_port_name})</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono">{l.protocol}</td>
                  <td className="px-4 py-2.5 font-mono">{l.link_type}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-[#94A3B8] max-w-xs truncate">
                    {l.notes || "N/A"}
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusLabel
                      tone={l.stale ? "warning" : l.notes?.toLowerCase().includes("mismatch") ? "critical" : "nominal"}
                      label={l.stale ? "Stale" : l.notes?.toLowerCase().includes("mismatch") ? "Mismatch" : "Observed"}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }

  if (viewMode === "l1") {
    return (
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
              <th className="px-4 py-3">Device &amp; Interface</th>
              <th className="px-4 py-3">Link</th>
              <th className="px-4 py-3">Speed · Duplex · MTU · Media</th>
              <th className="px-4 py-3">Errors / Discards (In/Out)</th>
              <th className="px-4 py-3">PoE</th>
              <th className="px-4 py-3">SFP Optical Rx / Tx / °C</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
            {filteredInterfaces.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-[#94A3B8] font-sans">
                  No L1 interface telemetry recorded for the active filter. Poll switches or hosts with SNMP, SSH, or WinRM.
                </td>
              </tr>
            ) : (
              filteredInterfaces.slice(0, 200).map((iface) => {
                const host = assetById.get(iface.asset_id);
                const errs = (iface.in_errors || 0) + (iface.out_errors || 0);
                const discs = (iface.in_discards || 0) + (iface.out_discards || 0);
                return (
                  <tr key={iface.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => host && onOpenAssetDrawer(host.ip)}
                        className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                      >
                        {host?.hostname || host?.ip || iface.asset_id}
                      </button>
                      <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                        {iface.name}
                        {iface.lag_group ? ` · LAG ${iface.lag_group}` : ""}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-sans">
                      <StatusLabel
                        tone={iface.oper_status === "up" ? "nominal" : "critical"}
                        label={iface.oper_status}
                      />
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                      {[
                        iface.speed_mbps ? `${iface.speed_mbps}M` : null,
                        iface.duplex && iface.duplex !== "unknown" ? iface.duplex : null,
                        iface.mtu ? `MTU ${iface.mtu}` : null,
                        iface.media_type || null,
                      ]
                        .filter(Boolean)
                        .join(" · ") || "N/A"}
                    </td>
                    <td
                      className={`px-4 py-2.5 ${
                        errs > 0
                          ? "text-rose-600 dark:text-[#FB7185] font-semibold"
                          : discs > 0
                          ? "text-amber-600 dark:text-[#FBBF24]"
                          : "text-slate-500 dark:text-[#94A3B8]"
                      }`}
                    >
                      {iface.in_errors ?? 0}/{iface.out_errors ?? 0} err · {iface.in_discards ?? 0}/{iface.out_discards ?? 0} drop
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                      {iface.poe_power_mw !== null && iface.poe_power_mw !== undefined
                        ? `${(iface.poe_power_mw / 1000).toFixed(1)} W`
                        : iface.poe_status || "N/A"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                      {iface.optical_rx_dbm !== null && iface.optical_rx_dbm !== undefined
                        ? `${iface.optical_rx_dbm.toFixed(1)} / ${iface.optical_tx_dbm?.toFixed(1) ?? "N/A"} dBm${
                            iface.optical_temp_c !== null && iface.optical_temp_c !== undefined
                              ? ` · ${iface.optical_temp_c.toFixed(0)}°C`
                              : ""
                          }`
                        : "N/A"}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    );
  }

  if (viewMode === "l2_vlans") {
    return (
      <div className="space-y-4">
        {stpBridges.length > 0 && (
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-4 space-y-2">
            <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Spanning Tree Protocol (STP) Bridges ({stpBridges.length})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
              {stpBridges.map((stp) => {
                const sw = assetById.get(stp.asset_id);
                return (
                  <div
                    key={stp.asset_id}
                    className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/60 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => sw && onOpenAssetDrawer(sw.ip)}
                        className="font-semibold text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer truncate block"
                      >
                        {sw?.hostname || sw?.ip || stp.asset_id}
                      </button>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                        Bridge: {stp.bridge_id} · Root: {stp.root_bridge_id} · Cost {stp.root_cost}
                      </div>
                    </div>
                    <StatusLabel
                      tone={stp.is_root ? "accent" : "nominal"}
                      label={stp.is_root ? "STP Root" : `Pri ${stp.priority ?? "N/A"}`}
                    />
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                <th className="px-4 py-3">VLAN ID</th>
                <th className="px-4 py-3">VLAN Name</th>
                <th className="px-4 py-3">Device</th>
                <th className="px-4 py-3">Untagged Ports</th>
                <th className="px-4 py-3">Tagged Trunk Ports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
              {filteredVlans.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-[#94A3B8] font-sans">
                    No VLAN definitions discovered yet. Poll managed switches with Q-BRIDGE-MIB SNMP or Linux hosts with 8021q VLANs.
                  </td>
                </tr>
              ) : (
                filteredVlans.map((v) => {
                  const sw = assetById.get(v.asset_id);
                  return (
                    <tr key={`${v.asset_id}-${v.vlan_id}`} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                      <td className="px-4 py-2.5 font-semibold text-cyan-700 dark:text-[#38BDF8]">
                        VLAN {v.vlan_id}
                      </td>
                      <td className="px-4 py-2.5 font-sans text-slate-800 dark:text-[#E2E8F0]">
                        {v.name || `VLAN${v.vlan_id}`}
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          onClick={() => sw && onOpenAssetDrawer(sw.ip)}
                          className="text-slate-700 dark:text-[#E2E8F0] hover:underline cursor-pointer"
                        >
                          {sw?.hostname || sw?.ip || v.asset_id}
                        </button>
                      </td>
                      <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                        {v.untagged_ports.length > 0 ? v.untagged_ports.join(", ") : "N/A"}
                      </td>
                      <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                        {v.tagged_ports.length > 0 ? v.tagged_ports.join(", ") : "N/A"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {l3Subnets.length > 0 && (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Discovered L3 Subnets ({l3Subnets.length})
          </div>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                <th className="px-4 py-2.5">Subnet CIDR</th>
                <th className="px-4 py-2.5">Gateway</th>
                <th className="px-4 py-2.5">VLANs</th>
                <th className="px-4 py-2.5">Hosts</th>
                <th className="px-4 py-2.5">Interfaces</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
              {l3Subnets.map((sub) => (
                <tr key={sub.cidr} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                  <td className="px-4 py-2.5 font-semibold text-cyan-700 dark:text-[#38BDF8]">{sub.cidr}</td>
                  <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                    {sub.gateway_ip
                      ? sub.gateway_name && sub.gateway_name !== sub.gateway_ip
                        ? `${sub.gateway_name} (${sub.gateway_ip})`
                        : sub.gateway_ip
                      : "N/A"}
                  </td>
                  <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                    {sub.vlan_ids.length > 0 ? sub.vlan_ids.map((id) => `V${id}`).join(", ") : "N/A"}
                  </td>
                  <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">{sub.host_count}</td>
                  <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">{sub.interface_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {filteredPeers.length > 0 && (
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Dynamic Routing &amp; Redundancy Peers ({filteredPeers.length})
          </div>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                <th className="px-4 py-2.5">Local Device</th>
                <th className="px-4 py-2.5">Protocol</th>
                <th className="px-4 py-2.5">Peer IP / Router ID</th>
                <th className="px-4 py-2.5">AS / Area / VRID</th>
                <th className="px-4 py-2.5">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
              {filteredPeers.map((peer) => {
                const dev = assetById.get(peer.asset_id);
                return (
                  <tr key={peer.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => dev && onOpenAssetDrawer(dev.ip)}
                        className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                      >
                        {dev?.hostname || dev?.ip || peer.asset_id}
                      </button>
                    </td>
                    <td className="px-4 py-2.5 font-semibold text-slate-800 dark:text-[#E2E8F0]">
                      {peer.protocol}
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                      {peer.neighbor_ip || "N/A"}
                      {peer.neighbor_id && peer.neighbor_id !== peer.neighbor_ip ? ` (${peer.neighbor_id})` : ""}
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                      {peer.remote_as
                        ? `AS${peer.remote_as}`
                        : peer.vrid
                        ? `VRID ${peer.vrid}`
                        : peer.area_id || "N/A"}
                    </td>
                    <td className="px-4 py-2.5 font-sans">
                      <StatusLabel
                        tone={/full|established|master/i.test(peer.state) ? "nominal" : "warning"}
                        label={peer.state || "active"}
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          IP Routing Table ({filteredRoutes.length})
        </div>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
              <th className="px-4 py-2.5">Device</th>
              <th className="px-4 py-2.5">Destination CIDR</th>
              <th className="px-4 py-2.5">Next Hop</th>
              <th className="px-4 py-2.5">Interface</th>
              <th className="px-4 py-2.5">Protocol</th>
              <th className="px-4 py-2.5">Metric</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
            {filteredRoutes.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-[#94A3B8] font-sans">
                  No IP routes collected yet. Audit routers, switches, or hosts via SNMP, SSH, or WinRM.
                </td>
              </tr>
            ) : (
              filteredRoutes.slice(0, 200).map((r) => {
                const dev = assetById.get(r.asset_id);
                return (
                  <tr key={r.id} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => dev && onOpenAssetDrawer(dev.ip)}
                        className="text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                      >
                        {dev?.hostname || dev?.ip || r.asset_id}
                      </button>
                    </td>
                    <td className="px-4 py-2.5 font-semibold text-slate-900 dark:text-[#F8FAFC]">
                      {r.cidr}
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-[#E2E8F0]">
                      {r.next_hop || "direct"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">
                      {r.interface_name || "N/A"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-600 dark:text-[#94A3B8]">{r.protocol}</td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-[#94A3B8]">{r.metric ?? 0}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
