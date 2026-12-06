import React from "react";
import { ArrowRight, Shield } from "lucide-react";
import { StatusLabel } from "../../shared/components/StatusLabel";
import {
  AppDependencyEdge,
  ArpEntry,
  Asset,
  AssetInterface,
  ChangeEvent,
  EndpointArtifact,
  IpRouteEntry,
  RoutingPeer,
  SoftwareItem,
  StpBridgeInfo,
  VlanDefinition,
} from "../../shared/types/netvolt";

export const AssetDrawerInterfacesTab: React.FC<{
  interfaces: AssetInterface[];
  stpBridge?: StpBridgeInfo | null;
  vlans?: VlanDefinition[];
  routes?: IpRouteEntry[];
  routingPeers?: RoutingPeer[];
  arp?: ArpEntry[];
}> = ({ interfaces, stpBridge, vlans = [], routes = [], routingPeers = [], arp = [] }) => (
  <div className="space-y-3">
    {stpBridge && (
      <div className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#112654]/70 text-xs space-y-1">
        <div className="flex items-center justify-between gap-2">
          <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">Spanning Tree Bridge (STP)</span>
          <StatusLabel
            tone={stpBridge.is_root ? "accent" : "nominal"}
            label={stpBridge.is_root ? "STP Root Bridge" : `Priority ${stpBridge.priority ?? "N/A"}`}
          />
        </div>
        <div className="font-mono text-[11px] text-slate-500 dark:text-[#94A3B8] tabular-nums">
          Bridge: {stpBridge.bridge_id} · Root: {stpBridge.root_bridge_id} · Cost {stpBridge.root_cost}
        </div>
      </div>
    )}

    {interfaces.length === 0 ? (
      <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
        No L1/L2/L3 interfaces collected yet. Run an audit with SNMP, SSH, or WinRM enabled.
      </div>
    ) : (
      interfaces.map((iface) => {
        const errs = (iface.in_errors || 0) + (iface.out_errors || 0);
        const drops = (iface.in_discards || 0) + (iface.out_discards || 0);
        return (
          <div
            key={iface.id}
            className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1.5"
          >
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {iface.name}
                  </span>
                  {iface.is_uplink && <StatusLabel tone="accent" label="Uplink" />}
                  {iface.lag_group && (
                    <span className="text-[11px] font-mono text-cyan-700 dark:text-[#38BDF8]">
                      · LAG {iface.lag_group}
                    </span>
                  )}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate mt-0.5 font-mono">
                  {[
                    iface.cidr || iface.ip_address || null,
                    iface.mac || null,
                    iface.vlan_id ? `VLAN ${iface.vlan_id}` : null,
                    iface.tagged_vlans && iface.tagged_vlans.length > 0
                      ? `Tagged [${iface.tagged_vlans.join(",")}]`
                      : null,
                    iface.description || null,
                  ]
                    .filter(Boolean)
                    .join(" · ") || "No L2/L3 description"}
                </div>
              </div>
              <div className="text-right shrink-0 space-y-0.5">
                <StatusLabel tone={iface.oper_status === "up" ? "nominal" : "critical"} label={iface.oper_status} />
                <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#64748B]">
                  {iface.speed_mbps ? `${iface.speed_mbps} Mbps` : `ifIndex ${iface.if_index}`}
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 flex-wrap text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#94A3B8] pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <span>
                {[
                  iface.duplex && iface.duplex !== "unknown" ? iface.duplex : null,
                  iface.mtu ? `MTU ${iface.mtu}` : null,
                  iface.media_type || null,
                  iface.stp_state ? `STP:${iface.stp_state}` : null,
                ]
                  .filter(Boolean)
                  .join(" · ") || "L1/L2 standard"}
              </span>
              <span
                className={
                  errs > 0
                    ? "text-rose-600 dark:text-[#FB7185] font-semibold"
                    : drops > 0
                    ? "text-amber-600 dark:text-[#FBBF24]"
                    : ""
                }
              >
                {[
                  errs > 0 || drops > 0 ? `${errs} err / ${drops} drop` : null,
                  iface.poe_power_mw !== null && iface.poe_power_mw !== undefined
                    ? `PoE ${(iface.poe_power_mw / 1000).toFixed(1)}W`
                    : iface.poe_status || null,
                  iface.optical_rx_dbm !== null && iface.optical_rx_dbm !== undefined
                    ? `Rx ${iface.optical_rx_dbm.toFixed(1)} / Tx ${iface.optical_tx_dbm?.toFixed(1) ?? "N/A"} dBm`
                    : null,
                ]
                  .filter(Boolean)
                  .join(" · ") || "0 err"}
              </span>
            </div>
          </div>
        );
      })
    )}

    {vlans.length > 0 && (
      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">VLAN Database ({vlans.length})</div>
        {vlans.slice(0, 15).map((v) => (
          <div
            key={v.vlan_id}
            className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2"
          >
            <span className="text-cyan-700 dark:text-[#38BDF8] font-semibold">
              VLAN {v.vlan_id} ({v.name || `VLAN${v.vlan_id}`})
            </span>
            <span className="text-slate-500 dark:text-[#94A3B8] truncate">
              {[...v.untagged_ports, ...v.tagged_ports].join(", ") || "no ports"}
            </span>
          </div>
        ))}
      </div>
    )}

    {routes.length > 0 && (
      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          IP Routing Table ({routes.length})
        </div>
        {routes.slice(0, 18).map((r) => (
          <div
            key={r.id}
            className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2 tabular-nums"
          >
            <span className="text-slate-900 dark:text-[#F8FAFC] font-semibold">
              {r.cidr} → {r.next_hop || "direct"}
            </span>
            <span className="text-slate-500 dark:text-[#94A3B8] shrink-0">
              {r.interface_name || "N/A"} · {r.protocol}
            </span>
          </div>
        ))}
      </div>
    )}

    {routingPeers.length > 0 && (
      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          Dynamic Routing &amp; Redundancy Peers ({routingPeers.length})
        </div>
        {routingPeers.map((p) => (
          <div
            key={p.id}
            className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/50 dark:bg-[#112654]/50 font-mono text-[11px] flex justify-between gap-2"
          >
            <span className="text-slate-900 dark:text-[#F8FAFC]">
              {p.protocol} · {p.neighbor_ip || p.neighbor_id}
              {p.remote_as ? ` (AS${p.remote_as})` : p.vrid ? ` (VRID ${p.vrid})` : p.area_id ? ` (${p.area_id})` : ""}
            </span>
            <span className="text-emerald-600 dark:text-[#34D399]">{p.state}</span>
          </div>
        ))}
      </div>
    )}

    {arp.length > 0 && (
      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-1.5">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          ARP / Neighbor Cache ({arp.length})
        </div>
        {arp.slice(0, 15).map((entry) => (
          <div
            key={`${entry.ip_address}-${entry.mac_address}`}
            className="px-3 py-1 rounded-lg border border-slate-200 dark:border-white/[0.06] font-mono text-[11px] flex justify-between gap-2"
          >
            <span className="text-slate-800 dark:text-[#E2E8F0]">{entry.ip_address}</span>
            <span className="text-slate-500 dark:text-[#94A3B8]">{entry.mac_address}</span>
          </div>
        ))}
      </div>
    )}
  </div>
);

export const AssetDrawerServicesTab: React.FC<{
  asset: Asset;
  totalSoftwareCount: number;
  filteredSoftware: SoftwareItem[];
  swQuery: string;
  swKindFilter: string;
  onSwQueryChange: (val: string) => void;
  onSwKindFilterChange: (val: string) => void;
}> = ({
  asset,
  totalSoftwareCount,
  filteredSoftware,
  swQuery,
  swKindFilter,
  onSwQueryChange,
  onSwKindFilterChange,
}) => (
  <div className="space-y-4">
    <div className="space-y-2">
      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Open Services &amp; TLS Banners ({asset.open_ports.length})
      </div>
      {asset.open_ports.length === 0 ? (
        <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-6 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
          No open ports detected on last probe.
        </div>
      ) : (
        asset.open_ports.map((p) => (
          <div
            key={`${p.protocol}:${p.port}`}
            className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] tabular-nums">
                {p.port}/{p.protocol.toUpperCase()} · {p.name}
              </span>
              {p.product && <span className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">{p.product}</span>}
            </div>
            {p.tlsSubject && (
              <div className="text-[11px] font-mono text-amber-700 dark:text-[#FBBF24] flex items-center gap-1.5 flex-wrap">
                <Shield className="w-3 h-3 shrink-0" />
                <span>Unauthenticated TLS Probe · CN={p.tlsSubject}</span>
                {p.tlsExpiresAt && <span>· Exp {p.tlsExpiresAt}</span>}
              </div>
            )}
            {p.banner && (
              <div className="text-[11px] font-mono text-slate-500 dark:text-[#64748B] truncate">{p.banner}</div>
            )}
          </div>
        ))
      )}
    </div>

    {totalSoftwareCount > 0 ? (
      <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          Software, Hotfixes &amp; Services ({filteredSoftware.length} / {totalSoftwareCount})
        </div>
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={swQuery}
            onChange={(e) => onSwQueryChange(e.target.value)}
            placeholder="Filter name, version, publisher..."
            className="flex-1 min-w-0 px-2.5 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
          <select
            aria-label="Filter drawer software category"
            value={swKindFilter}
            onChange={(e) => onSwKindFilterChange(e.target.value)}
            className="px-2 py-1 text-[11px] bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value="all">All</option>
            <option value="apps">Apps &amp; Packages</option>
            <option value="appx">Store / AppX</option>
            <option value="snap">Snap / Flatpak</option>
            <option value="service">Services</option>
            <option value="hotfix">Hotfixes / KBs</option>
          </select>
        </div>
        <div className="space-y-1.5 max-h-80 overflow-y-auto pr-1">
          {filteredSoftware.slice(0, 150).map((sw) => {
            const isSvc = sw.source_type === "service";
            const isRunning = isSvc && /running/i.test(sw.version);
            return (
              <div
                key={sw.id}
                className="px-3 py-2 rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 flex items-center justify-between gap-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-medium text-slate-800 dark:text-[#E2E8F0] truncate">{sw.name}</div>
                  {(sw.publisher || sw.install_date) && (
                    <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
                      {[sw.publisher, sw.install_date].filter(Boolean).join(" · ")}
                    </div>
                  )}
                </div>
                <span
                  className={`font-mono text-[11px] shrink-0 ${
                    isSvc
                      ? isRunning
                        ? "text-emerald-600 dark:text-[#34D399]"
                        : "text-amber-600 dark:text-[#FBBF24]"
                      : "text-slate-500 dark:text-[#94A3B8]"
                  }`}
                >
                  {sw.version || sw.source_type}
                </span>
              </div>
            );
          })}
          {filteredSoftware.length > 150 && (
            <div className="text-[11px] text-center text-slate-500 dark:text-[#64748B] pt-1">
              Showing first 150 matches. Refine filter or open Full Asset view to inspect all {filteredSoftware.length}.
            </div>
          )}
        </div>
      </div>
    ) : (
      <div className="pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
        <div className="p-3 rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.18] text-[11px] text-slate-500 dark:text-[#94A3B8]">
          {asset.role === "mobile" || /ios|ipados|android/i.test(asset.os_family || "")
            ? "Installed apps are not exposed by mobile OSes over Wi-Fi without MDM or authorized ADB."
            : "No installed software audited yet. Run a Live Audit with an SSH, WinRM HTTPS, or SNMP hrSWInstalled Vault profile."}
        </div>
      </div>
    )}

    {(asset.industrial_info || []).length > 0 && (
      <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
        <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
          OT / Industrial &amp; BMC Protocols ({asset.industrial_info.length})
        </div>
        {asset.industrial_info.map((ind, idx) => (
          <div
            key={`${ind.protocol}-${ind.port}-${idx}`}
            className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs space-y-1"
          >
            <div className="font-mono font-semibold text-violet-700 dark:text-[#A78BFA]">
              {ind.protocol.toUpperCase()} · {ind.transport.toUpperCase()}/{ind.port}
            </div>
            <div className="text-[11px] text-slate-600 dark:text-[#94A3B8]">
              {[ind.vendor, ind.productName, ind.deviceType, ind.firmwareVersion].filter(Boolean).join(" · ") ||
                "Protocol response captured"}
            </div>
          </div>
        ))}
      </div>
    )}
  </div>
);

export const AssetDrawerChangesTab: React.FC<{ changes: ChangeEvent[] }> = ({ changes }) => (
  <div className="space-y-2.5">
    {changes.length === 0 ? (
      <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
        No configuration, port, or software drift recorded across snapshots yet.
      </div>
    ) : (
      changes.map((c) => (
        <div
          key={c.id}
          className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 space-y-1"
        >
          <div className="flex items-center justify-between gap-2">
            <StatusLabel
              tone={c.severity === "critical" ? "critical" : c.severity === "warning" ? "warning" : "info"}
              label={c.severity}
            />
            <span className="text-[11px] font-mono text-slate-500 dark:text-[#64748B]">
              {new Date(c.created_at).toLocaleString()}
            </span>
          </div>
          <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC]">{c.summary}</div>
          <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8]">{c.event_type}</div>
        </div>
      ))
    )}
  </div>
);

export const AssetDrawerDependenciesTab: React.FC<{
  outbound: AppDependencyEdge[];
  inbound: AppDependencyEdge[];
  artifacts: EndpointArtifact[];
}> = ({ outbound, inbound, artifacts }) => (
  <div className="space-y-4">
    {outbound.length === 0 && inbound.length === 0 && artifacts.length === 0 ? (
      <div className="text-xs text-slate-500 dark:text-[#94A3B8] py-8 text-center rounded-xl border border-dashed border-slate-200 dark:border-[#38BDF8]/[0.16]">
        No live socket dependencies or endpoint artifacts captured for this host yet. Audit endpoints with SSH or WinRM enabled.
      </div>
    ) : (
      <>
        {outbound.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Outbound Connections ({outbound.length})
            </div>
            {outbound.slice(0, 25).map((edge) => (
              <div
                key={edge.id}
                className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {edge.process_name || "process"}{" "}
                    <ArrowRight className="w-3 h-3 inline mx-1 text-cyan-500 dark:text-[#38BDF8]" />{" "}
                    {edge.target_hostname || edge.remote_ip}:{edge.remote_port ?? "*"}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                    {edge.service_label} · {edge.protocol.toUpperCase()}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {inbound.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Inbound Dependents ({inbound.length})
            </div>
            {inbound.slice(0, 25).map((edge) => (
              <div
                key={edge.id}
                className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs"
              >
                <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  {edge.source_hostname || edge.source_ip} ({edge.process_name})
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8]">
                  Connects to :{edge.remote_port ?? edge.local_port} · {edge.service_label}
                </div>
              </div>
            ))}
          </div>
        )}

        {artifacts.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Endpoint Runtimes &amp; Artifacts ({artifacts.length})
            </div>
            {artifacts.slice(0, 20).map((art) => (
              <div
                key={art.id}
                className="p-2.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/60 text-xs flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {art.name} {art.version}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                    {art.artifact_kind} · {art.path || art.trigger_schedule}
                  </div>
                </div>
                {art.is_unmanaged && <StatusLabel tone="warning" label="Unmanaged" />}
              </div>
            ))}
          </div>
        )}
      </>
    )}
  </div>
);
