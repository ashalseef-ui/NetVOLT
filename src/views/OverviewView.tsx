import React from "react";
import { Database, KeyRound, Network, Radar, Server } from "lucide-react";
import {
  Asset,
  ChangeEvent,
  LocalInterfaceInfo,
  Subnet,
  TopologyLink,
  WorkspaceTab,
} from "../types/netvolt";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";

interface OverviewViewProps {
  assets: Asset[];
  links: TopologyLink[];
  subnets: Subnet[];
  changes: ChangeEvent[];
  interfaces: LocalInterfaceInfo[];
  isCloudContainer: boolean;
  onNavigate: (tab: WorkspaceTab) => void;
  onQuickTargetScan: (cidr: string) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  assets,
  links,
  subnets,
  changes,
  interfaces,
  isCloudContainer,
  onNavigate,
  onQuickTargetScan,
}) => {
  const activeCount = assets.filter((a) => a.state === "up").length;
  const infraCount = assets.filter((a) =>
    ["router", "switch", "firewall", "ap", "plc", "scada", "bmc", "ups"].includes(a.role)
  ).length;
  const externalNics = interfaces.filter((i) => !i.internal && i.cidr);

  return (
    <div className="space-y-8">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Infrastructure Overview
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Real-time SQLite inventory, discovered L2/L3 links, and endpoint drift telemetry.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate("credentials")}
            className="px-3 py-2 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap cursor-pointer"
          >
            Configure Credentials
          </button>
          <button
            type="button"
            onClick={() => onNavigate("cmdb")}
            className="px-3 py-2 text-xs font-medium border border-[#E2E8F0] dark:border-[#334155] bg-white dark:bg-[#1E293B] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md whitespace-nowrap cursor-pointer"
          >
            Create CMDB Site
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Discovered Assets</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {assets.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {activeCount} reachable · {assets.length - activeCount} offline
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Core & Industrial Infra</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {infraCount}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Switches, routers, PLCs, BMCs, UPS
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Topology Links</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {links.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            LLDP, CDP, Bridge FDB, Gateway
          </div>
        </div>
        <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Recorded Drift Events</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {changes.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Across {subnets.length} saved subnet(s)
          </div>
        </div>
      </div>

      {assets.length === 0 ? (
        <EmptyState
          icon={Radar}
          title="Inventory database is empty"
          description="NetVOLT never generates sample or dummy devices. Launch a real discovery scan against a subnet or configure SNMP, SSH, and WinRM credentials first."
          actionLabel="Launch Discovery Scan"
          onAction={() => onNavigate("discovery")}
          secondaryLabel="Configure Credentials"
          onSecondary={() => onNavigate("credentials")}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E2E8F0] dark:border-[#334155] flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Recent Hardware & Software Change Timeline
              </h2>
              <button
                type="button"
                onClick={() => onNavigate("assets")}
                className="text-xs font-medium text-[#2563EB] hover:underline cursor-pointer"
              >
                Inspect Inventory
              </button>
            </div>
            {changes.length === 0 ? (
              <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
                No configuration drift recorded yet. Run a second scan of an audited host to compute snapshot diffs.
              </div>
            ) : (
              <div className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
                {changes.slice(0, 8).map((ev) => (
                  <div key={ev.id} className="px-5 py-3 flex items-center justify-between gap-4 text-sm">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {ev.summary}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                        {ev.asset_hostname} ({ev.asset_ip}) · {ev.event_type}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <StatusLabel
                        tone={
                          ev.severity === "critical"
                            ? "critical"
                            : ev.severity === "warning"
                            ? "warning"
                            : "nominal"
                        }
                        label={ev.severity}
                      />
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                        {new Date(ev.created_at).toLocaleString()}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Detected Host Interfaces
            </h2>
            {isCloudContainer && (
              <p className="text-xs text-[#D97706] dark:text-amber-400">
                Running inside a cloud sandbox without direct access to private LAN subnets. Download the Local ZIP to run directly on your Windows or Linux host.
              </p>
            )}
            <div className="space-y-3">
              {(externalNics.length > 0 ? externalNics : interfaces).map((nic, idx) => (
                <div
                  key={`${nic.name}-${idx}`}
                  className="py-2 border-b border-[#E2E8F0] dark:border-[#334155] last:border-b-0 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                      {nic.name}
                    </div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                      {nic.cidr || nic.address} · {nic.mac}
                    </div>
                  </div>
                  {nic.cidr && (
                    <button
                      type="button"
                      onClick={() => onQuickTargetScan(nic.cidr!)}
                      className="px-2.5 py-1 text-xs font-medium text-[#2563EB] hover:bg-blue-50 dark:hover:bg-blue-950/60 rounded cursor-pointer whitespace-nowrap shrink-0"
                    >
                      Scan
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
