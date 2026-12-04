import React from "react";
import { Cpu, FolderOpen, HardDrive, MemoryStick, Monitor, ShieldCheck, Users } from "lucide-react";
import { EndpointArtifact, HardwareComponent } from "../../shared/types/netvolt";

interface EndpointTelemetrySummaryProps {
  hardware: HardwareComponent[];
  artifacts?: EndpointArtifact[];
  compact?: boolean;
}

function formatGiB(bytes: number | null | undefined): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return "0 GB";
  const gb = bytes / 1024 ** 3;
  return gb >= 100 ? `${gb.toFixed(0)} GB` : `${gb.toFixed(1)} GB`;
}

function barToneClass(pct: number): string {
  if (pct >= 90) return "bg-rose-500 dark:bg-[#FB7185]";
  if (pct >= 75) return "bg-amber-500 dark:bg-[#FBBF24]";
  return "bg-cyan-500 dark:bg-[#38BDF8]";
}

export const EndpointTelemetrySummary: React.FC<EndpointTelemetrySummaryProps> = ({
  hardware,
  artifacts = [],
  compact = false,
}) => {
  const bios = hardware.find((h) => h.component_type === "bios");
  const cpus = hardware.filter((h) => h.component_type === "cpu");
  const gpus = hardware.filter((h) => h.component_type === "gpu");
  const summaryRam = hardware.find((h) => h.component_type === "memory" && !h.details?.is_module);
  const dimms = hardware.filter((h) => h.component_type === "memory" && Boolean(h.details?.is_module));
  const logicalDisks = hardware.filter((h) => h.component_type === "disk" && !h.details?.is_physical_drive);
  const physicalDisks = hardware.filter((h) => h.component_type === "disk" && Boolean(h.details?.is_physical_drive));

  const securityControls = artifacts.filter((a) => a.artifact_kind === "security_control");
  const shares = artifacts.filter((a) => a.artifact_kind === "share");
  const localAdmins = artifacts.filter((a) => a.artifact_kind === "local_admin");

  const hasAny =
    cpus.length > 0 ||
    Boolean(summaryRam) ||
    dimms.length > 0 ||
    logicalDisks.length > 0 ||
    physicalDisks.length > 0 ||
    gpus.length > 0 ||
    securityControls.length > 0 ||
    shares.length > 0 ||
    localAdmins.length > 0;

  if (!hasAny) return null;

  const ramTotal = Number(summaryRam?.capacity_bytes || summaryRam?.details?.total_bytes || 0);
  const ramUsedRaw = summaryRam?.details?.used_bytes;
  const ramFreeRaw = summaryRam?.details?.free_bytes;
  const ramUsed =
    typeof ramUsedRaw === "number" && ramUsedRaw >= 0
      ? ramUsedRaw
      : typeof ramFreeRaw === "number" && ramTotal > 0
      ? Math.max(0, ramTotal - ramFreeRaw)
      : null;
  const ramFree =
    typeof ramFreeRaw === "number" && ramFreeRaw >= 0
      ? ramFreeRaw
      : ramUsed !== null && ramTotal > 0
      ? Math.max(0, ramTotal - ramUsed)
      : null;
  const ramPct = ramTotal > 0 && ramUsed !== null ? Math.min(100, Math.round((ramUsed / ramTotal) * 100)) : null;
  const swapTotal = typeof summaryRam?.details?.swap_total_bytes === "number" ? summaryRam.details.swap_total_bytes : null;
  const swapUsed = typeof summaryRam?.details?.swap_used_bytes === "number" ? summaryRam.details.swap_used_bytes : null;

  const loggedOnUser = bios?.details?.logged_on_user ? String(bios.details.logged_on_user) : "";
  const timezone = bios?.details?.timezone ? String(bios.details.timezone) : "";
  const sysUuid = bios?.details?.uuid ? String(bios.details.uuid) : "";

  return (
    <div className="space-y-3 text-xs">
      {/* Identity Extras if present */}
      {(loggedOnUser || timezone || sysUuid) && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/55 p-3 grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
          {loggedOnUser && (
            <div className="truncate">
              <span className="text-slate-500 dark:text-[#64748B]">Logged-On User: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC]">{loggedOnUser}</span>
            </div>
          )}
          {timezone && (
            <div className="truncate">
              <span className="text-slate-500 dark:text-[#64748B]">Timezone: </span>
              <span className="text-slate-800 dark:text-[#E2E8F0]">{timezone}</span>
            </div>
          )}
          {sysUuid && (
            <div className="sm:col-span-2 truncate">
              <span className="text-slate-500 dark:text-[#64748B]">System UUID: </span>
              <span className="font-mono text-slate-800 dark:text-[#E2E8F0]">{sysUuid}</span>
            </div>
          )}
        </div>
      )}

      {/* CPU & GPU */}
      {(cpus.length > 0 || gpus.length > 0) && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/55 p-3.5 space-y-2">
          <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
            <span>Compute &amp; Graphics</span>
          </div>
          {cpus.map((cpu) => {
            const cores = cpu.details?.cores;
            const threads = cpu.details?.threads;
            const mhz = cpu.details?.clock_mhz;
            const cache = cpu.details?.l3_cache || (cpu.details?.l3_cache_kb ? `${cpu.details.l3_cache_kb} KB L3` : null);
            return (
              <div key={cpu.id} className="text-[11px] space-y-0.5">
                <div className="font-medium text-slate-900 dark:text-[#F8FAFC]">{cpu.name}</div>
                <div className="font-mono text-slate-500 dark:text-[#94A3B8]">
                  {[
                    cores ? `${cores} cores` : null,
                    threads ? `${threads} threads` : null,
                    mhz ? `${mhz} MHz` : null,
                    cache ? String(cache) : null,
                  ]
                    .filter(Boolean)
                    .join(" · ") || cpu.manufacturer || "Processor"}
                </div>
              </div>
            );
          })}
          {gpus.map((gpu) => (
            <div key={gpu.id} className="text-[11px] flex items-center justify-between gap-2 pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <span className="inline-flex items-center gap-1.5 text-slate-800 dark:text-[#E2E8F0] truncate">
                <Monitor className="w-3 h-3 text-slate-400 shrink-0" />
                <span className="truncate">{gpu.name}</span>
              </span>
              <span className="font-mono text-slate-500 dark:text-[#94A3B8] shrink-0">
                {[
                  gpu.capacity_bytes ? formatGiB(gpu.capacity_bytes) : null,
                  gpu.details?.driver_version ? `v${gpu.details.driver_version}` : null,
                ]
                  .filter(Boolean)
                  .join(" · ") || "GPU"}
              </span>
            </div>
          ))}
        </div>
      )}

      {/* RAM Usage & DIMMs */}
      {(summaryRam || dimms.length > 0) && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/55 p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-900 dark:text-[#F8FAFC] flex items-center gap-1.5">
              <MemoryStick className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
              <span>Memory (RAM)</span>
            </span>
            <span className="font-mono text-[11px] text-slate-700 dark:text-[#E2E8F0] tabular-nums">
              {ramUsed !== null && ramTotal > 0
                ? `${formatGiB(ramUsed)} / ${formatGiB(ramTotal)} (${ramPct}%)`
                : formatGiB(ramTotal)}
            </span>
          </div>

          {ramPct !== null && (
            <div className="space-y-1">
              <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-[#050E22] overflow-hidden">
                <div className={`h-full ${barToneClass(ramPct)} transition-all`} style={{ width: `${ramPct}%` }} />
              </div>
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums">
                <span>{ramFree !== null ? `Free: ${formatGiB(ramFree)}` : ""}</span>
                {swapTotal && swapTotal > 0 ? (
                  <span>
                    Swap: {swapUsed !== null ? `${formatGiB(swapUsed)} / ` : ""}
                    {formatGiB(swapTotal)}
                  </span>
                ) : null}
              </div>
            </div>
          )}

          {dimms.length > 0 && (
            <div className="pt-1.5 border-t border-slate-200/70 dark:border-white/[0.06] grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {dimms.slice(0, compact ? 4 : 16).map((m) => (
                <div
                  key={m.id}
                  className="px-2 py-1 rounded-lg bg-white/70 dark:bg-[#050E22]/70 border border-slate-200/70 dark:border-white/[0.06] text-[10px] font-mono flex items-center justify-between gap-1.5"
                >
                  <span className="text-slate-700 dark:text-[#E2E8F0] truncate">
                    {String(m.details?.slot || m.name)} · {formatGiB(m.capacity_bytes)}
                  </span>
                  <span className="text-slate-500 dark:text-[#94A3B8] shrink-0">
                    {[m.details?.memory_type, m.details?.speed_mhz ? `${m.details.speed_mhz}MHz` : null]
                      .filter(Boolean)
                      .join(" ")}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Disk Volumes & Physical Drives */}
      {(logicalDisks.length > 0 || physicalDisks.length > 0) && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/55 p-3.5 space-y-2.5">
          <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" />
            <span>Disk Space &amp; Storage</span>
          </div>

          {logicalDisks.map((d) => {
            const total = Number(d.capacity_bytes || 0);
            const free = typeof d.details?.free_bytes === "number" ? d.details.free_bytes : null;
            const used =
              typeof d.details?.used_bytes === "number"
                ? d.details.used_bytes
                : free !== null && total > 0
                ? Math.max(0, total - free)
                : null;
            const pct = total > 0 && used !== null ? Math.min(100, Math.round((used / total) * 100)) : null;
            const fsLabel = d.details?.filesystem ? String(d.details.filesystem) : "";

            return (
              <div key={d.id} className="space-y-1 text-[11px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-medium text-slate-900 dark:text-[#F8FAFC] truncate">
                    {d.name}
                    {d.model && d.model !== d.name ? ` · ${d.model}` : ""}
                    {fsLabel ? (
                      <span className="ml-1.5 px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-[#050E22] text-[10px] text-slate-600 dark:text-[#94A3B8]">
                        {fsLabel}
                      </span>
                    ) : null}
                  </span>
                  <span className="font-mono text-slate-600 dark:text-[#94A3B8] shrink-0 tabular-nums">
                    {free !== null && total > 0
                      ? `${formatGiB(free)} free / ${formatGiB(total)}`
                      : formatGiB(total)}
                  </span>
                </div>
                {pct !== null && (
                  <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-[#050E22] overflow-hidden">
                    <div className={`h-full ${barToneClass(pct)} transition-all`} style={{ width: `${pct}%` }} />
                  </div>
                )}
              </div>
            );
          })}

          {physicalDisks.length > 0 && (
            <div className="pt-1.5 border-t border-slate-200/70 dark:border-white/[0.06] space-y-1">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:text-[#64748B]">
                Physical Drives ({physicalDisks.length})
              </div>
              {physicalDisks.map((pd) => (
                <div key={pd.id} className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-800 dark:text-[#E2E8F0] truncate">
                    {pd.name}
                  </span>
                  <span className="text-slate-500 dark:text-[#94A3B8] shrink-0">
                    {[
                      pd.details?.media_type ? String(pd.details.media_type) : null,
                      pd.details?.interface_type ? String(pd.details.interface_type) : null,
                      pd.capacity_bytes ? formatGiB(pd.capacity_bytes) : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Security Controls, Shares & Local Admins */}
      {(securityControls.length > 0 || shares.length > 0 || localAdmins.length > 0) && (
        <div className="rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/60 dark:bg-[#112654]/55 p-3.5 space-y-2">
          <div className="font-semibold text-slate-900 dark:text-[#F8FAFC] flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 dark:text-[#34D399]" />
            <span>Security Posture, Shares &amp; Accounts</span>
          </div>
          {securityControls.map((sc) => (
            <div key={sc.id} className="flex items-center justify-between gap-2 text-[11px]">
              <span className="text-slate-800 dark:text-[#E2E8F0] truncate">
                {sc.name}
                {sc.path ? ` · ${sc.path}` : ""}
              </span>
              <span className="font-mono text-emerald-700 dark:text-[#34D399] shrink-0">{sc.version}</span>
            </div>
          ))}
          {shares.length > 0 && (
            <div className="text-[11px] flex items-start gap-1.5 text-slate-600 dark:text-[#94A3B8] pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <FolderOpen className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8] shrink-0 mt-0.5" />
              <span className="font-mono break-all">
                Shares ({shares.length}): {shares.slice(0, 6).map((s) => s.name).join(", ")}
                {shares.length > 6 ? ` +${shares.length - 6}` : ""}
              </span>
            </div>
          )}
          {localAdmins.length > 0 && (
            <div className="text-[11px] flex items-start gap-1.5 text-slate-600 dark:text-[#94A3B8] pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <Users className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8] shrink-0 mt-0.5" />
              <span className="font-mono break-all">
                Admins / Accounts ({localAdmins.length}):{" "}
                {localAdmins.slice(0, 6).map((a) => a.name).join(", ")}
                {localAdmins.length > 6 ? ` +${localAdmins.length - 6}` : ""}
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
