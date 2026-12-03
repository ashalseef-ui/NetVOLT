import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  Cpu,
  Download,
  KeyRound,
  Layers,
  Lock,
  Network,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { apiFetch } from "../api/client";
import {
  Asset,
  ChangeEvent,
  LocalInterfaceInfo,
  ScanTask,
  Subnet,
  TopologyLink,
  WorkspaceTab,
} from "../types/netvolt";
import { EmptyState } from "../components/common/EmptyState";
import { StatusLabel } from "../components/common/StatusLabel";
import { TopologyPulseCard } from "../components/overview/TopologyPulseCard";

interface AttentionItem {
  id: string;
  severity: "critical" | "warning" | "info";
  title: string;
  detail: string;
  timestamp: string | null;
  action: () => void;
}

interface OverviewViewProps {
  assets: Asset[];
  links: TopologyLink[];
  subnets: Subnet[];
  changes: ChangeEvent[];
  scans: ScanTask[];
  interfaces: LocalInterfaceInfo[];
  isCloudContainer: boolean;
  vaultStatus: {
    protection_mode: "master_key" | "device_cipher" | "obfuscated";
    master_unlocked: boolean;
    message: string;
  };
  userRole?: "admin" | "viewer" | null;
  onNavigate: (tab: WorkspaceTab) => void;
  onNavigateAssetsFiltered: (opts: { state?: "all" | "up" | "down"; role?: string }) => void;
  onNavigateTopologyFiltered: (opts: { health?: "all" | "up" | "down" }) => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onQuickTargetScan: (cidr: string) => void;
  onDownloadBundle: () => void;
}

const INFRA_ROLES = new Set([
  "router",
  "switch",
  "firewall",
  "ap",
  "plc",
  "scada",
  "bmc",
  "ups",
]);

export const OverviewView: React.FC<OverviewViewProps> = ({
  assets,
  links,
  subnets,
  changes,
  scans,
  interfaces,
  isCloudContainer,
  vaultStatus,
  userRole = "admin",
  onNavigate,
  onNavigateAssetsFiltered,
  onNavigateTopologyFiltered,
  onOpenAssetDrawer,
  onQuickTargetScan,
  onDownloadBundle,
}) => {
  const [driftedTwinHosts, setDriftedTwinHosts] = useState<
    Array<{ ip: string; hostname: string; cohort: string }>
  >([]);
  const [licenseShortages, setLicenseShortages] = useState<
    Array<{ id: string; pattern: string; installed: number; purchased: number }>
  >([]);

  useEffect(() => {
    if (assets.length === 0) return;
    let cancelled = false;
    void Promise.all([
      apiFetch("/api/endpoints/golden-twins").catch(() => null),
      apiFetch("/api/software").catch(() => null),
    ]).then(([twinRes, swRes]) => {
      if (cancelled) return;
      if (twinRes?.cohorts) {
        const drifted: Array<{ ip: string; hostname: string; cohort: string }> = [];
        for (const c of twinRes.cohorts) {
          for (const m of c.members || []) {
            if (m.status === "drifted") {
              drifted.push({ ip: m.ip, hostname: m.hostname || m.ip, cohort: c.label });
            }
          }
        }
        setDriftedTwinHosts(drifted.slice(0, 4));
      }
      if (swRes?.licenses) {
        const shortages = swRes.licenses
          .filter((l: any) => l.status === "Shortage")
          .map((l: any) => ({
            id: l.id,
            pattern: l.software_pattern,
            installed: l.installed_seats,
            purchased: l.purchased_seats,
          }));
        setLicenseShortages(shortages.slice(0, 4));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [assets.length]);

  const externalNics = useMemo(
    () => interfaces.filter((i) => !i.internal && i.cidr),
    [interfaces]
  );

  const runningScans = useMemo(() => scans.filter((s) => s.status === "running"), [scans]);
  const lastCompletedScan = useMemo(
    () => scans.find((s) => s.status === "completed") || null,
    [scans]
  );

  const stats = useMemo(() => {
    const activeCount = assets.filter((a) => a.state === "up").length;
    const offlineCount = assets.length - activeCount;
    const infraCount = assets.filter((a) => INFRA_ROLES.has(a.role)).length;
    const openServiceCount = assets.reduce((sum, a) => sum + a.open_ports.length, 0);

    const criticalChanges = changes.filter((c) => c.severity === "critical");
    const offlineInfraCount = assets.filter(
      (a) => (a.role === "switch" || a.role === "router" || a.role === "firewall") && a.state === "down"
    ).length;

    const linkedIds = new Set<string>();
    for (const l of links) {
      linkedIds.add(l.source_asset_id);
      linkedIds.add(l.target_asset_id);
    }
    const mappedPct =
      assets.length > 0 ? Math.round((linkedIds.size / assets.length) * 100) : 0;
    const reachablePct =
      assets.length > 0 ? Math.round((activeCount / assets.length) * 100) : 0;
    const auditedCount = assets.filter(
      (a) =>
        Boolean(a.os_version || a.kernel_version || a.snmp?.sysDescr) ||
        a.open_ports.length > 0
    ).length;
    const auditedPct =
      assets.length > 0 ? Math.round((auditedCount / assets.length) * 100) : 0;

    const tlsExpiringCount = assets.reduce((count, asset) => {
      const soon = asset.open_ports.some((p) => {
        if (!p.tlsExpiresAt) return false;
        const expMs = new Date(p.tlsExpiresAt).getTime();
        return !Number.isNaN(expMs) && expMs - Date.now() < 30 * 86400 * 1000;
      });
      return count + (soon ? 1 : 0);
    }, 0);

    return {
      activeCount,
      offlineCount,
      infraCount,
      openServiceCount,
      criticalFindingsCount:
        criticalChanges.length + offlineInfraCount + tlsExpiringCount + licenseShortages.length,
      mappedPct,
      reachablePct,
      auditedPct,
      linkedAssetCount: linkedIds.size,
      auditedCount,
    };
  }, [assets, links, changes, licenseShortages.length]);

  const attentionItems = useMemo<AttentionItem[]>(() => {
    const items: AttentionItem[] = [];

    if (!vaultStatus.master_unlocked) {
      items.push({
        id: "vault-locked",
        severity: "critical",
        title: "Credentials Vault is Locked",
        detail: "Unlock the master passphrase before scheduled or deep SSH/WinRM/SNMPv3 sweeps run.",
        timestamp: null,
        action: () => onNavigate("credentials"),
      });
    }

    for (const sw of assets.filter((a) => a.role === "switch" && a.state === "down").slice(0, 3)) {
      items.push({
        id: `sw-down-${sw.id}`,
        severity: "critical",
        title: `Switch Unreachable: ${sw.hostname || sw.ip}`,
        detail: `${sw.ip} · Verify switch uplink or power state`,
        timestamp: sw.last_seen,
        action: () => onOpenAssetDrawer(sw.ip),
      });
    }

    for (const asset of assets) {
      const expiringPort = asset.open_ports.find((p) => {
        if (!p.tlsExpiresAt) return false;
        const expMs = new Date(p.tlsExpiresAt).getTime();
        return !Number.isNaN(expMs) && expMs - Date.now() < 30 * 86400 * 1000;
      });
      if (expiringPort) {
        items.push({
          id: `tls-${asset.id}-${expiringPort.port}`,
          severity: "warning",
          title: `TLS Certificate Expiring (${asset.hostname || asset.ip})`,
          detail: `Port ${expiringPort.port} · Expires ${expiringPort.tlsExpiresAt}`,
          timestamp: asset.last_seen,
          action: () => onOpenAssetDrawer(asset.ip),
        });
      }
    }

    for (const lic of licenseShortages) {
      items.push({
        id: `lic-${lic.id}`,
        severity: "critical",
        title: `License Shortage: ${lic.pattern}`,
        detail: `${lic.installed} installed seats exceed ${lic.purchased} purchased entitlement(s)`,
        timestamp: null,
        action: () => onNavigate("software"),
      });
    }

    for (const d of driftedTwinHosts) {
      items.push({
        id: `drift-${d.ip}`,
        severity: "warning",
        title: `Endpoint Drift: ${d.hostname}`,
        detail: `${d.ip} deviates from ${d.cohort} baseline`,
        timestamp: null,
        action: () => onOpenAssetDrawer(d.ip),
      });
    }

    for (const ev of changes.slice(0, 6)) {
      items.push({
        id: `chg-${ev.id}`,
        severity: ev.severity,
        title: ev.summary,
        detail: `${ev.asset_hostname || ev.asset_ip} (${ev.asset_ip}) · ${ev.event_type}`,
        timestamp: ev.created_at,
        action: () => onOpenAssetDrawer(ev.asset_ip || ev.asset_id),
      });
    }

    return items.slice(0, 10);
  }, [
    vaultStatus.master_unlocked,
    assets,
    licenseShortages,
    driftedTwinHosts,
    changes,
    onNavigate,
    onOpenAssetDrawer,
  ]);

  const primaryLocalCidr = externalNics[0]?.cidr || externalNics[0]?.address || null;
  const isViewer = userRole === "viewer";

  if (assets.length === 0) {
    return (
      <div className="space-y-6">
        <section className="relative overflow-hidden rounded-3xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-6 md:p-8">
          <div
            className="pointer-events-none absolute inset-0 opacity-30 dark:opacity-20"
            style={{
              backgroundImage:
                "radial-gradient(circle at 85% 20%, rgba(34, 211, 238, 0.18), transparent 45%), linear-gradient(to right, rgba(148,163,184,0.08) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.08) 1px, transparent 1px)",
              backgroundSize: "100% 100%, 36px 36px, 36px 36px",
            }}
          />
          <div className="relative flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
            <div className="space-y-2 max-w-2xl">
              <div className="inline-flex items-center gap-2 text-xs font-medium text-cyan-700 dark:text-[#22D3EE]">
                <ShieldCheck className="w-4 h-4" />
                <span>Network Operations Cockpit</span>
                <span>·</span>
                <span>{isCloudContainer ? "Cloud Sandbox Runtime" : "Standalone Local Collector"}</span>
              </div>
              <h1 className="text-2xl md:text-3xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
                See your infrastructure clearly
              </h1>
              <p className="text-sm text-slate-600 dark:text-[#94A3B8]">
                NetVOLT discovers live network topology, switch ports, endpoint dependencies, and hardware drift directly from your environment.
              </p>
            </div>
          </div>
        </section>

        <EmptyState
          icon={Radar}
          title="No live devices discovered yet"
          description="NetVOLT collects live telemetry only and never invents sample devices. Connect a subnet or configure SNMP, SSH, and WinRM credentials to begin."
          steps={["Detect interface", "Scan target", "Build inventory"]}
          actionLabel={isViewer ? "Inspect Discovery" : "Launch Discovery Scan"}
          onAction={() => onNavigate("discovery")}
          secondaryLabel="Configure Vault"
          onSecondary={() => onNavigate("credentials")}
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* 1. Interactive 8-Metric Top Status Strip */}
      <section
        aria-label="Live operational status strip"
        className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2.5"
      >
        <button
          type="button"
          onClick={() => onNavigateAssetsFiltered({ state: "all", role: "all" })}
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Discovered</div>
          <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {assets.length}
          </div>
          <div className="text-[10px] text-cyan-700 dark:text-[#22D3EE] truncate">All assets</div>
        </button>

        <button
          type="button"
          onClick={() =>
            onNavigateAssetsFiltered({
              state: stats.offlineCount > 0 ? "down" : "up",
              role: "all",
            })
          }
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Online / Offline</div>
          <div className="mt-1 text-lg font-mono font-semibold tabular-nums">
            <span className="text-emerald-600 dark:text-[#34D399]">{stats.activeCount}</span>
            <span className="text-slate-400 mx-0.5">/</span>
            <span className={stats.offlineCount > 0 ? "text-rose-600 dark:text-[#FB7185]" : "text-slate-500"}>
              {stats.offlineCount}
            </span>
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
            {stats.offlineCount > 0 ? "Filter offline" : "All reachable"}
          </div>
        </button>

        <button
          type="button"
          onClick={() =>
            stats.offlineCount > 0
              ? onNavigateTopologyFiltered({ health: "down" })
              : onNavigate("reports")
          }
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-rose-400/50 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Critical Findings</div>
          <div
            className={`mt-1 text-lg font-mono font-semibold tabular-nums ${
              stats.criticalFindingsCount > 0
                ? "text-rose-600 dark:text-[#FB7185]"
                : "text-slate-900 dark:text-[#F8FAFC]"
            }`}
          >
            {stats.criticalFindingsCount}
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
            {stats.criticalFindingsCount > 0 ? "Inspect alerts" : "Nominal"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("endpoints")}
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Open Ports</div>
          <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
            {stats.openServiceCount}
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">TCP/UDP/OT</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("discovery")}
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Active Scans</div>
          <div
            className={`mt-1 text-lg font-mono font-semibold tabular-nums ${
              runningScans.length > 0
                ? "text-cyan-600 dark:text-[#22D3EE]"
                : "text-slate-900 dark:text-[#F8FAFC]"
            }`}
          >
            {runningScans.length}
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
            {runningScans.length > 0 ? `${runningScans[0].progress}% progress` : "Idle"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("discovery")}
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Last Scan</div>
          <div className="mt-1 text-sm font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC] truncate">
            {lastCompletedScan
              ? new Date(lastCompletedScan.completed_at || lastCompletedScan.created_at).toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                })
              : "None"}
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate tabular-nums">
            {lastCompletedScan ? `${lastCompletedScan.devices_found} devices` : "Launch sweep"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("credentials")}
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Vault Status</div>
          <div
            className={`mt-1 text-sm font-semibold flex items-center gap-1 truncate ${
              vaultStatus.master_unlocked
                ? "text-emerald-600 dark:text-[#34D399]"
                : "text-amber-600 dark:text-[#FBBF24]"
            }`}
          >
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{vaultStatus.master_unlocked ? "Unlocked" : "Locked"}</span>
          </div>
          <div className="text-[10px] font-mono text-slate-500 dark:text-[#64748B] truncate">
            {vaultStatus.protection_mode}
          </div>
        </button>

        <button
          type="button"
          onClick={() =>
            primaryLocalCidr && !isViewer ? onQuickTargetScan(primaryLocalCidr) : onNavigate("discovery")
          }
          className="text-left p-3.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors"
        >
          <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">Local Network</div>
          <div className="mt-1 text-xs font-mono font-semibold text-cyan-700 dark:text-[#22D3EE] truncate">
            {primaryLocalCidr || (isCloudContainer ? "Cloud Sandbox" : "No NIC")}
          </div>
          <div className="text-[10px] text-slate-500 dark:text-[#64748B] truncate">
            {primaryLocalCidr ? "Click to scan" : "Configure agent"}
          </div>
        </button>
      </section>

      {/* 2. Hero Command Banner */}
      <section className="relative overflow-hidden rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-5 md:p-6">
        <div
          className="pointer-events-none absolute inset-0 opacity-30 dark:opacity-20"
          style={{
            backgroundImage:
              "radial-gradient(circle at 88% 18%, rgba(34, 211, 238, 0.16), transparent 46%), linear-gradient(to right, rgba(148,163,184,0.06) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.06) 1px, transparent 1px)",
            backgroundSize: "100% 100%, 34px 34px, 34px 34px",
          }}
        />
        <div className="relative flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap text-xs">
              <StatusLabel
                tone={runningScans.length > 0 ? "accent" : "nominal"}
                label={
                  runningScans.length > 0
                    ? `Scanning · ${runningScans[0].progress}%`
                    : "Operations Cockpit Ready"
                }
              />
              <span className="text-slate-500 dark:text-[#94A3B8]">
                {stats.infraCount} core infrastructure · {links.length} topology links across {subnets.length || 1} subnet(s)
              </span>
              {isViewer && (
                <span className="text-amber-600 dark:text-[#FBBF24] font-medium">
                  · Read-only viewer
                </span>
              )}
            </div>
            <h1 className="text-xl md:text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
              Network Operations Command Center
            </h1>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap shrink-0">
            <button
              type="button"
              onClick={() => onNavigate("discovery")}
              className="px-4 py-2 text-xs font-semibold rounded-xl bg-cyan-600 dark:bg-[#22D3EE] text-white dark:text-[#07111F] hover:opacity-95 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Radar className="w-3.5 h-3.5" />
              <span>{isViewer ? "View Discovery" : "Launch Discovery"}</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate("topology")}
              className="px-3.5 py-2 text-xs font-medium rounded-xl border border-slate-200 dark:border-white/[0.12] bg-white/80 dark:bg-[#12263A] text-slate-800 dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Network className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE]" />
              <span>Interactive Map</span>
            </button>
          </div>
        </div>
      </section>

      {/* 3. Main Network Health Preview + Right-Side Attention Required */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7">
          <TopologyPulseCard
            assets={assets}
            links={links}
            isScanning={runningScans.length > 0}
            onExploreMap={() => onNavigate("topology")}
            onSelectAsset={(ip) => onOpenAssetDrawer(ip)}
          />
        </div>

        <section className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-white/[0.08] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-500 dark:text-[#FBBF24] shrink-0" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                  Attention Required
                </h2>
                <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
                  Actionable device, TLS, vault, drift, and license findings
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("reports")}
              className="text-xs font-medium text-cyan-600 dark:text-[#22D3EE] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Audit Log
            </button>
          </div>

          {attentionItems.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-[#94A3B8] flex-1 flex items-center justify-center text-center">
              All monitored switches, TLS certificates, entitlements, and baselines look clean. Run follow-up scans to detect drift across snapshots.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-white/[0.06] overflow-y-auto max-h-[340px]">
              {attentionItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={item.action}
                  className="w-full text-left px-5 py-3 hover:bg-slate-50 dark:hover:bg-white/[0.03] transition-colors flex items-start justify-between gap-3 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                      {item.title}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] mt-0.5 truncate">
                      {item.detail}
                    </div>
                  </div>
                  <div className="text-right shrink-0 space-y-1">
                    <StatusLabel tone={item.severity} label={item.severity} />
                    {item.timestamp && (
                      <div className="text-[10px] font-mono text-slate-400 dark:text-[#64748B]">
                        {new Date(item.timestamp).toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </div>
                    )}
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* 4. Quick Actions + Local Network + Coverage Snapshot */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">Quick Actions</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-2">
            {[
              {
                tab: "tracer" as const,
                icon: Activity,
                title: "Trace a Device",
                sub: "Follow MAC, IP, or Serial to switchport & uplink",
              },
              {
                tab: "endpoints" as const,
                icon: Cpu,
                title: "Endpoint Drift & Dependencies",
                sub: "Golden Twin comparison matrix & process maps",
              },
              {
                tab: "credentials" as const,
                icon: KeyRound,
                title: "Vault Profiles",
                sub: "AES-256-GCM SNMPv3, SSH, and WinRM HTTPS",
              },
              {
                tab: "cmdb" as const,
                icon: Layers,
                title: "CMDB Infrastructure Board",
                sub: "Drag-and-drop racks, power capacity & blast radius",
              },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.tab}
                  type="button"
                  onClick={() => onNavigate(item.tab)}
                  className="w-full text-left px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50/70 dark:bg-[#12263A]/60 hover:border-cyan-500/40 dark:hover:border-[#22D3EE]/40 flex items-center justify-between gap-3 cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Icon className="w-4 h-4 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
                        {item.title}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                        {item.sub}
                      </div>
                    </div>
                  </div>
                  <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                </button>
              );
            })}
          </div>
        </section>

        <section className="lg:col-span-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-5 space-y-3 flex flex-col justify-between">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">Local Network</h2>
              <StatusLabel
                tone={isCloudContainer ? "warning" : "nominal"}
                label={isCloudContainer ? "Cloud Container" : "Standalone Local"}
              />
            </div>

            {isCloudContainer && (
              <div className="p-3 rounded-xl border border-amber-300/60 dark:border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/10 text-xs text-amber-800 dark:text-[#FBBF24] space-y-2">
                <p>
                  Running inside a cloud container without direct Layer-2 access to private office LANs. Run the Local Collector Bundle to scan internal subnets.
                </p>
                <button
                  type="button"
                  onClick={onDownloadBundle}
                  className="inline-flex items-center gap-1.5 font-semibold underline cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Local Bundle</span>
                </button>
              </div>
            )}

            <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {(externalNics.length > 0 ? externalNics : interfaces).slice(0, 5).map((nic, idx) => (
                <div key={`${nic.name}-${idx}`} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Wifi className="w-3.5 h-3.5 text-cyan-600 dark:text-[#22D3EE] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                        {nic.name}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-[#94A3B8] truncate">
                        {nic.cidr || nic.address} · {nic.mac}
                      </div>
                    </div>
                  </div>
                  {nic.cidr && !isViewer && (
                    <button
                      type="button"
                      onClick={() => onQuickTargetScan(nic.cidr!)}
                      className="px-2.5 py-1 text-xs font-medium rounded-lg border border-cyan-500/30 dark:border-[#22D3EE]/30 text-cyan-700 dark:text-[#22D3EE] hover:bg-cyan-50 dark:hover:bg-[#22D3EE]/10 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Scan
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="text-[11px] text-slate-500 dark:text-[#64748B]">
            1-click NIC scan prefills Discovery Scope with the exact subnet CIDR.
          </div>
        </section>

        <section className="lg:col-span-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Coverage Snapshot
              </h2>
              <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-0.5">
                Telemetry completeness computed from SQLite inventory
              </p>
            </div>
            <Server className="w-4 h-4 text-slate-400 shrink-0" />
          </div>

          <div className="space-y-3.5">
            {[
              {
                label: "Reachable Hosts",
                pct: stats.reachablePct,
                detail: `${stats.activeCount} / ${assets.length} responding`,
                barClass: "bg-emerald-500 dark:bg-[#34D399]",
              },
              {
                label: "Topology Mapped",
                pct: stats.mappedPct,
                detail: `${stats.linkedAssetCount} / ${assets.length} connected via L2/L3 links`,
                barClass: "bg-cyan-500 dark:bg-[#22D3EE]",
              },
              {
                label: "Deep Endpoint & Service Audited",
                pct: stats.auditedPct,
                detail: `${stats.auditedCount} / ${assets.length} with OS, SNMP, or port probes`,
                barClass: "bg-violet-500 dark:bg-[#A78BFA]",
              },
            ].map((meter) => (
              <div key={meter.label} className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-slate-800 dark:text-[#E2E8F0]">{meter.label}</span>
                  <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
                    {meter.pct}%
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-100 dark:bg-[#12263A] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${meter.barClass}`}
                    style={{ width: `${meter.pct}%` }}
                  />
                </div>
                <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] tabular-nums">
                  {meter.detail}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};
