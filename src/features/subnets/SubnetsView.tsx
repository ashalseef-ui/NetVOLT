import React, { useMemo, useState } from "react";
import { Calculator, Network, Play, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { HorizontalBarChart } from "../../shared/components/charts/NetworkCharts";
import { ConfirmDialog } from "../../shared/components/ConfirmDialog";
import { EmptyState } from "../../shared/components/EmptyState";
import { StatusLabel } from "../../shared/components/StatusLabel";
import { ToastMessage } from "../../shared/components/ToastContainer";
import { Asset, L3SubnetSummary, Subnet, WorkspaceTab } from "../../shared/types/netvolt";
import { formatHumanError } from "../../shared/utils/cockpit";

interface SubnetsViewProps {
  assets: Asset[];
  subnets: Subnet[];
  l3Subnets: L3SubnetSummary[];
  userRole?: "admin" | "viewer" | null;
  onQuickTargetScan: (cidr: string) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: WorkspaceTab) => void;
  onNotify?: (toast: Omit<ToastMessage, "id">) => void;
}

function ipToLong(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

function longToIp(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

function computeCidrInfo(cidrInput: string) {
  const [ipPart, prefixPart] = cidrInput.trim().split("/");
  const ipLong = ipToLong(ipPart || "");
  const prefix = prefixPart === undefined ? 24 : Number(prefixPart);
  if (ipLong === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return null;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcard = (~mask) >>> 0;
  const network = (ipLong & mask) >>> 0;
  const broadcast = (network | wildcard) >>> 0;
  const totalAddresses = Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? (prefix === 32 ? 1 : 2) : Math.max(0, totalAddresses - 2);
  const firstUsable = prefix >= 31 ? network : (network + 1) >>> 0;
  const lastUsable = prefix >= 31 ? broadcast : (broadcast - 1) >>> 0;

  return {
    cidr: `${longToIp(network)}/${prefix}`,
    network: longToIp(network),
    broadcast: longToIp(broadcast),
    mask: longToIp(mask),
    wildcard: longToIp(wildcard),
    firstUsable: longToIp(firstUsable),
    lastUsable: longToIp(lastUsable),
    usableHosts,
  };
}

function ipInCidr(ip: string, cidr: string): boolean {
  const ipLong = ipToLong(ip);
  const [netStr, prefixStr] = cidr.split("/");
  const netLong = ipToLong(netStr || "");
  const prefix = Number(prefixStr || "24");
  if (ipLong === null || netLong === null || Number.isNaN(prefix)) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipLong & mask) >>> 0) === ((netLong & mask) >>> 0);
}

export const SubnetsView: React.FC<SubnetsViewProps> = ({
  assets,
  subnets,
  l3Subnets,
  userRole = "admin",
  onQuickTargetScan,
  onOpenAssetDrawer,
  onRefresh,
  onNavigate,
  onNotify,
}) => {
  const [selectedCidr, setSelectedCidr] = useState<string | null>(null);
  const [calcInput, setCalcInput] = useState("");
  const [newName, setNewName] = useState("");
  const [newCidr, setNewCidr] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pendingDeleteSubnet, setPendingDeleteSubnet] = useState<Subnet | null>(null);

  const isViewer = userRole === "viewer";

  const discoveredSubnets = useMemo(() => {
    const map = new Map<
      string,
      {
        cidr: string;
        gateway: string;
        vlans: number[];
        hosts: Asset[];
        interfacesCount: number;
      }
    >();

    for (const s of l3Subnets) {
      map.set(s.cidr, {
        cidr: s.cidr,
        gateway: s.gateway_ip
          ? `${s.gateway_name && s.gateway_name !== s.gateway_ip ? `${s.gateway_name} (${s.gateway_ip})` : s.gateway_ip}`
          : "N/A",
        vlans: s.vlan_ids,
        hosts: assets.filter((a) => ipInCidr(a.ip, s.cidr)),
        interfacesCount: s.interface_count,
      });
    }

    for (const a of assets) {
      const matchedExisting = Array.from(map.keys()).some((c) => ipInCidr(a.ip, c));
      if (!matchedExisting) {
        const parts = a.ip.split(".");
        if (parts.length === 4) {
          const fallbackCidr = `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
          if (!map.has(fallbackCidr)) {
            map.set(fallbackCidr, {
              cidr: fallbackCidr,
              gateway: "N/A",
              vlans: [],
              hosts: [],
              interfacesCount: 0,
            });
          }
          map.get(fallbackCidr)!.hosts.push(a);
        }
      }
    }

    return Array.from(map.values()).sort((a, b) => b.hosts.length - a.hosts.length);
  }, [l3Subnets, assets]);

  const activeSubnetDetail = useMemo(() => {
    if (!selectedCidr && discoveredSubnets.length > 0) return discoveredSubnets[0];
    return discoveredSubnets.find((s) => s.cidr === selectedCidr) || discoveredSubnets[0] || null;
  }, [selectedCidr, discoveredSubnets]);

  const cidrInfo = useMemo(() => computeCidrInfo(calcInput), [calcInput]);

  const barItems = useMemo(
    () =>
      discoveredSubnets.slice(0, 8).map((s) => ({
        key: s.cidr,
        label: s.cidr,
        value: s.hosts.length,
        hint: s.vlans.length > 0 ? `V${s.vlans.join(",")}` : undefined,
        color: "#22D3EE",
      })),
    [discoveredSubnets]
  );

  const handleSaveSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isViewer || !newCidr.trim()) return;
    setError(null);
    try {
      await apiFetch("/api/subnets", {
        method: "POST",
        body: JSON.stringify({
          name: newName.trim() || newCidr.trim(),
          cidr: newCidr.trim(),
          description: newDesc.trim(),
        }),
      });
      setNewName("");
      setNewCidr("");
      setNewDesc("");
      await onRefresh();
      onNotify?.({ tone: "success", title: "Subnet target saved", detail: newCidr.trim() });
    } catch (err: unknown) {
      setError(formatHumanError(err, "Failed to save subnet target"));
    }
  };

  const confirmDelete = async () => {
    if (!pendingDeleteSubnet || isViewer) return;
    const sub = pendingDeleteSubnet;
    setPendingDeleteSubnet(null);
    try {
      await apiFetch(`/api/subnets/${encodeURIComponent(sub.id)}`, { method: "DELETE" });
      await onRefresh();
      onNotify?.({ tone: "info", title: "Subnet target deleted", detail: sub.cidr });
    } catch (err: unknown) {
      setError(formatHumanError(err, "Failed to delete subnet"));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Subnets &amp; Address Hierarchy
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Explore L3 subnets, VLAN mappings, member endpoints, saved scan targets, and CIDR capacity.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate("discovery")}
          className="px-3.5 py-2 text-xs font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
        >
          <Play className="w-3.5 h-3.5 shrink-0" />
          <span>Open Scan Wizard</span>
        </button>
      </div>

      {error && (
        <div className="p-3 text-xs text-rose-700 dark:text-[#FB7185] border border-rose-300 dark:border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 rounded-xl">
          {error}
        </div>
      )}

      {discoveredSubnets.length === 0 ? (
        <EmptyState
          icon={Network}
          title="No subnets discovered yet"
          description="Run an ICMP, SNMP, or ARP discovery sweep to automatically map L3 subnets, default gateways, and VLAN assignments."
          steps={["Enter subnet CIDR in Discovery", "Discover hosts & routers", "Inspect subnet utilization"]}
          actionLabel="Scan First Subnet"
          onAction={() => onNavigate("discovery")}
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2 min-w-0 space-y-5">
            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Subnet Device Density
                </h2>
                <span className="text-xs font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums">
                  {discoveredSubnets.length} active subnet(s)
                </span>
              </div>
              <HorizontalBarChart
                items={barItems}
                unit="hosts"
                onBarClick={(item) => setSelectedCidr(item.key)}
              />
            </div>

            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-500 dark:text-[#94A3B8]">
                    <th className="px-4 py-3">CIDR Range</th>
                    <th className="px-4 py-3">Gateway</th>
                    <th className="px-4 py-3">VLANs</th>
                    <th className="px-4 py-3">Devices (Online)</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] font-mono tabular-nums">
                  {discoveredSubnets.map((sub) => {
                    const online = sub.hosts.filter((h) => h.state === "up").length;
                    const active = activeSubnetDetail?.cidr === sub.cidr;
                    return (
                      <tr
                        key={sub.cidr}
                        onClick={() => setSelectedCidr(sub.cidr)}
                        className={`cursor-pointer transition-colors ${
                          active
                            ? "bg-cyan-50/70 dark:bg-[#38BDF8]/10"
                            : "hover:bg-slate-50 dark:hover:bg-white/[0.03]"
                        }`}
                      >
                        <td className="px-4 py-3 font-semibold text-cyan-700 dark:text-[#38BDF8]">
                          {sub.cidr}
                        </td>
                        <td className="px-4 py-3 font-sans text-slate-700 dark:text-[#E2E8F0]">
                          {sub.gateway}
                        </td>
                        <td className="px-4 py-3 text-slate-500 dark:text-[#94A3B8]">
                          {sub.vlans.length > 0 ? sub.vlans.map((v) => `V${v}`).join(", ") : "N/A"}
                        </td>
                        <td className="px-4 py-3 text-slate-800 dark:text-[#E2E8F0]">
                          {sub.hosts.length} ({online} up)
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onQuickTargetScan(sub.cidr);
                            }}
                            className="px-2.5 py-1 text-[11px] font-sans font-medium rounded-lg border border-slate-200 dark:border-[#38BDF8]/[0.18] hover:border-cyan-500/40 text-cyan-700 dark:text-[#38BDF8] cursor-pointer"
                          >
                            Scan
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="min-w-0 space-y-5">
            {activeSubnetDetail && (
              <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs text-slate-500 dark:text-[#94A3B8]">Selected Subnet</div>
                    <div className="text-sm font-mono font-bold text-cyan-700 dark:text-[#38BDF8] truncate">
                      {activeSubnetDetail.cidr}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onQuickTargetScan(activeSubnetDetail.cidr)}
                    className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm cursor-pointer whitespace-nowrap shrink-0"
                  >
                    Re-Scan CIDR
                  </button>
                </div>

                <div className="max-h-64 overflow-y-auto divide-y divide-slate-200 dark:divide-white/[0.06]">
                  {activeSubnetDetail.hosts.map((h) => (
                    <button
                      key={h.id}
                      type="button"
                      onClick={() => onOpenAssetDrawer(h.ip)}
                      className="w-full py-2 text-left flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-white/[0.03] px-1 rounded-md cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-mono font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                          {h.ip}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                          {h.hostname || h.role} · {h.role}
                        </div>
                      </div>
                      <StatusLabel
                        tone={h.state === "down" ? "critical" : "nominal"}
                        label={h.state === "down" ? "Down" : "Up"}
                      />
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3 text-xs">
              <div className="flex items-center gap-2">
                <Calculator className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8]" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  CIDR Capacity Calculator
                </h2>
              </div>
              <input
                type="text"
                value={calcInput}
                onChange={(e) => setCalcInput(e.target.value)}
                placeholder="Enter IPv4 CIDR (<network>/<prefix>)"
                className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
              />
              {cidrInfo ? (
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px] pt-1">
                  <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#050E22]">
                    <div className="text-slate-400">Network</div>
                    <div className="text-slate-900 dark:text-[#F8FAFC]">{cidrInfo.network}</div>
                  </div>
                  <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#050E22]">
                    <div className="text-slate-400">Broadcast</div>
                    <div className="text-slate-900 dark:text-[#F8FAFC]">{cidrInfo.broadcast}</div>
                  </div>
                  <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#050E22]">
                    <div className="text-slate-400">Subnet Mask</div>
                    <div className="text-slate-900 dark:text-[#F8FAFC]">{cidrInfo.mask}</div>
                  </div>
                  <div className="p-2 rounded-lg bg-slate-50 dark:bg-[#050E22]">
                    <div className="text-slate-400">Usable Hosts</div>
                    <div className="text-cyan-700 dark:text-[#38BDF8] font-semibold">
                      {cidrInfo.usableHosts.toLocaleString()}
                    </div>
                  </div>
                  <div className="col-span-2 p-2 rounded-lg bg-slate-50 dark:bg-[#050E22]">
                    <div className="text-slate-400">Host Range</div>
                    <div className="text-slate-900 dark:text-[#F8FAFC]">
                      {cidrInfo.firstUsable} – {cidrInfo.lastUsable}
                    </div>
                  </div>
                </div>
              ) : !calcInput.trim() ? (
                <div className="text-slate-500 dark:text-[#94A3B8]">
                  Enter an IPv4 CIDR prefix (format: &lt;network&gt;/&lt;prefix&gt;) to calculate usable host bounds.
                </div>
              ) : (
                <div className="text-rose-600 dark:text-[#FB7185]">Enter a valid IPv4/CIDR address.</div>
              )}
            </div>
          </div>
        </div>
      )}

      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Saved Scan Subnet Bookmarks ({subnets.length})
          </h2>
        </div>

        {!isViewer && (
          <form onSubmit={(e) => void handleSaveSubnet(e)} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 text-xs items-end">
            <input
              type="text"
              placeholder="Label (e.g. Corp LAN)"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="w-full px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl min-w-0"
            />
            <input
              type="text"
              required
              placeholder="CIDR (<network>/<prefix>)"
              value={newCidr}
              onChange={(e) => setNewCidr(e.target.value)}
              className="w-full px-3 py-2 font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl min-w-0"
            />
            <input
              type="text"
              placeholder="Description (optional)"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full px-3 py-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl min-w-0"
            />
            <button
              type="submit"
              className="px-3 py-2 font-semibold rounded-xl bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm inline-flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5 shrink-0" />
              <span>Save Subnet</span>
            </button>
          </form>
        )}

        {subnets.length > 0 && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {subnets.map((sub) => (
              <div
                key={sub.id}
                className="p-3.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#050E22] flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                    {sub.name}
                  </div>
                  <div className="font-mono text-cyan-700 dark:text-[#38BDF8] truncate">
                    {sub.cidr}
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => onQuickTargetScan(sub.cidr)}
                    className="px-2.5 py-1 rounded-lg bg-cyan-500/15 text-cyan-700 dark:text-[#38BDF8] font-medium cursor-pointer"
                  >
                    Scan
                  </button>
                  {!isViewer && (
                    <button
                      type="button"
                      onClick={() => setPendingDeleteSubnet(sub)}
                      aria-label={`Delete subnet ${sub.name}`}
                      className="p-1.5 text-slate-400 hover:text-rose-500 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingDeleteSubnet)}
        title="Delete saved subnet bookmark?"
        description={`Remove "${pendingDeleteSubnet?.name || ""}" (${pendingDeleteSubnet?.cidr || ""}) from saved discovery targets?`}
        confirmLabel="Delete Subnet"
        onConfirm={() => void confirmDelete()}
        onCancel={() => setPendingDeleteSubnet(null)}
      />
    </div>
  );
};
