import React, { useEffect, useMemo, useState } from "react";
import { BarChart3, Download } from "lucide-react";
import { apiFetch, downloadBlobFromApi } from "../../shared/api/client";
import {
  DistributionDonutChart,
  HorizontalBarChart,
  NetworkActivityChart,
} from "../../shared/components/charts/NetworkCharts";
import { EmptyState } from "../../shared/components/EmptyState";
import {
  Asset,
  AssetInterface,
  TrafficActivityPoint,
  WorkspaceTab,
} from "../../shared/types/netvolt";

interface AnalyticsViewProps {
  assets: Asset[];
  interfaces: AssetInterface[];
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateDevicesFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
}

const PALETTE = ["#22D3EE", "#34D399", "#FBBF24", "#A78BFA", "#FB7185", "#60A5FA"];

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({
  assets,
  interfaces,
  onNavigate,
  onNavigateDevicesFiltered,
  onOpenAssetDrawer,
}) => {
  const [hoursRange, setHoursRange] = useState<6 | 24 | 168>(24);
  const [trafficMode, setTrafficMode] = useState<"snmp_octets" | "scan_activity">("scan_activity");
  const [trafficSeries, setTrafficSeries] = useState<TrafficActivityPoint[]>([]);

  useEffect(() => {
    let cancelled = false;
    void apiFetch<{ mode: "snmp_octets" | "scan_activity"; points: TrafficActivityPoint[] }>(
      `/api/analytics/traffic?hours=${hoursRange}`
    )
      .then((res) => {
        if (!cancelled) {
          setTrafficMode(res.mode);
          setTrafficSeries(res.points || []);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [hoursRange, assets.length, interfaces.length]);

  const topPorts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of assets) {
      for (const p of a.open_ports) {
        const label = p.name ? `${p.port}/${p.name}` : `TCP/${p.port}`;
        counts.set(label, (counts.get(label) || 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([label, value], i) => ({
        key: label,
        label,
        value,
        color: PALETTE[i % PALETTE.length],
      }));
  }, [assets]);

  const vendorSlices = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of assets) {
      const v =
        a.vendor && a.vendor !== "Unknown" && a.vendor !== "Unknown Vendor" && a.vendor !== "N/A"
          ? a.vendor
          : "N/A";
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    const entries = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
    const top = entries.slice(0, 5);
    const restCount = entries.slice(5).reduce((acc, e) => acc + e[1], 0);
    if (restCount > 0) top.push(["Other Vendors", restCount]);
    const total = Math.max(1, assets.length);
    return top.map(([label, count], idx) => ({
      key: label,
      label,
      count,
      pct: Math.round((count / total) * 100),
      color: PALETTE[idx % PALETTE.length],
    }));
  }, [assets]);

  const osSlices = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of assets) {
      const os = a.os_family || a.os_version || "N/A";
      counts.set(os, (counts.get(os) || 0) + 1);
    }
    const entries = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const total = Math.max(1, assets.length);
    return entries.map(([label, count], idx) => ({
      key: label,
      label,
      count,
      pct: Math.round((count / total) * 100),
      color: PALETTE[idx % PALETTE.length],
    }));
  }, [assets]);

  const l1ErrorPorts = useMemo(() => {
    const byId = new Map(assets.map((a) => [a.id, a]));
    return interfaces
      .map((iface) => {
        const errs = (iface.in_errors || 0) + (iface.out_errors || 0) + (iface.in_discards || 0) + (iface.out_discards || 0);
        const host = byId.get(iface.asset_id);
        return {
          key: host?.ip || iface.asset_id,
          label: `${host?.hostname || host?.ip || iface.asset_id} · ${iface.name}`,
          value: errs,
          hint: iface.speed_mbps ? `${iface.speed_mbps}M` : undefined,
          color: errs > 10 ? "#FB7185" : "#FBBF24",
        };
      })
      .filter((x) => x.value > 0)
      .sort((a, b) => b.value - a.value)
      .slice(0, 8);
  }, [interfaces, assets]);

  if (assets.length === 0) {
    return (
      <EmptyState
        icon={BarChart3}
        title="No analytics telemetry collected yet"
        description="Discover devices and poll SNMP interfaces to generate real utilization series, open-port distributions, vendor analytics, and L1 error histograms."
        actionLabel="Run Discovery"
        onAction={() => onNavigate("discovery")}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            Network Analytics &amp; Telemetry
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Real SNMP traffic counter deltas, service port density, vendor/OS breakdowns, and L1 physical interface error analysis.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <select
            aria-label="Analytics time range"
            value={hoursRange}
            onChange={(e) => setHoursRange(Number(e.target.value) as 6 | 24 | 168)}
            className="px-3 py-1.5 text-xs bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.18] rounded-xl text-slate-800 dark:text-[#E2E8F0]"
          >
            <option value={6}>Last 6 Hours</option>
            <option value={24}>Last 24 Hours</option>
            <option value={168}>Last 7 Days</option>
          </select>
          <button
            type="button"
            onClick={() => void downloadBlobFromApi("/api/export/csv", "netvolt-inventory.csv")}
            className="px-3 py-1.5 text-xs font-medium rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>CSV Export</span>
          </button>
          <button
            type="button"
            onClick={() => void downloadBlobFromApi("/api/export/json", "netvolt-inventory.json")}
            className="px-3 py-1.5 text-xs font-medium rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#0A1838] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>JSON Snapshot</span>
          </button>
        </div>
      </div>

      {/* Main Traffic / Scan Activity Chart */}
      <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3 min-w-0">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            {trafficMode === "snmp_octets"
              ? "Aggregated SNMP Throughput (Traffic In / Out)"
              : "Discovery & Scan Probe Throughput"}
          </h2>
          <span className="text-xs font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums whitespace-nowrap">
            {trafficSeries.length} sample(s)
          </span>
        </div>
        <NetworkActivityChart mode={trafficMode} series={trafficSeries} height={210} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4 min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Top Open Ports &amp; Exposed Services
          </h2>
          <HorizontalBarChart
            items={topPorts}
            unit="hosts"
            emptyLabel="No open TCP/UDP ports observed."
            onBarClick={() => onNavigate("security")}
          />
        </div>

        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4 min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            L1 Interface Errors &amp; Packet Drops
          </h2>
          <HorizontalBarChart
            items={l1ErrorPorts}
            unit="pkts"
            emptyLabel="Zero L1 interface errors or discards recorded across polled switches."
            onBarClick={(item) => onOpenAssetDrawer(item.key)}
          />
        </div>

        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4 min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Vendor OUI Distribution
          </h2>
          <DistributionDonutChart
            total={assets.length}
            centerLabel="Devices"
            slices={vendorSlices}
            onSliceClick={() => onNavigateDevicesFiltered({ state: "all" })}
          />
        </div>

        <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4 min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
            Operating System &amp; Firmware Families
          </h2>
          <DistributionDonutChart
            total={assets.length}
            centerLabel="OS"
            slices={osSlices}
            onSliceClick={() => onNavigateDevicesFiltered({ state: "all" })}
          />
        </div>
      </div>
    </div>
  );
};
