import React, { useState } from "react";
import { TrafficActivityPoint } from "../../types/netvolt";

/* ── 1. Semi-Circular Network Health Gauge ──────────────────────────────── */

interface HealthArcGaugeProps {
  score: number;
  label: "Healthy" | "Attention" | "At Risk";
  compact?: boolean;
  onClick?: () => void;
}

export const HealthArcGauge: React.FC<HealthArcGaugeProps> = ({
  score,
  label,
  compact = false,
  onClick,
}) => {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 42;
  const circumference = Math.PI * r;
  const offset = circumference * (1 - clamped / 100);
  const textTone =
    clamped >= 85
      ? "text-emerald-600 dark:text-[#34D399]"
      : clamped >= 60
      ? "text-amber-600 dark:text-[#FBBF24]"
      : "text-rose-600 dark:text-[#FB7185]";

  if (compact) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="w-full h-full text-center px-3 py-2.5 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors flex flex-col items-center justify-center"
      >
        <svg viewBox="0 0 110 62" className="w-28 h-14 shrink-0" aria-label={`Network Health ${clamped}%`}>
          <defs>
            <linearGradient id="nv-health-grad-compact" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#34D399" />
              <stop offset="60%" stopColor="#FBBF24" />
              <stop offset="100%" stopColor="#FB7185" />
            </linearGradient>
          </defs>
          <path
            d="M 13 54 A 42 42 0 0 1 97 54"
            fill="none"
            stroke="currentColor"
            className="text-slate-200 dark:text-white/[0.1]"
            strokeWidth="10"
            strokeLinecap="round"
          />
          <path
            d="M 13 54 A 42 42 0 0 1 97 54"
            fill="none"
            stroke="url(#nv-health-grad-compact)"
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
          <text
            x="55"
            y="49"
            textAnchor="middle"
            className="fill-slate-900 dark:fill-[#F8FAFC] font-mono font-bold text-[19px]"
          >
            {clamped}%
          </text>
        </svg>
        <span className="text-[11px] font-medium text-slate-600 dark:text-[#94A3B8] -mt-0.5">
          Network Health · <span className={textTone}>{label}</span>
        </span>
      </button>
    );
  }

  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full text-left p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-white dark:bg-[#0D1B2A] hover:border-cyan-500/45 dark:hover:border-[#22D3EE]/45 cursor-pointer transition-colors flex flex-col justify-between"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-slate-800 dark:text-[#E2E8F0]">
          Network Health
        </span>
        <span className={`text-[11px] font-medium ${textTone}`}>{label}</span>
      </div>

      <div className="flex items-center justify-between gap-3 mt-1">
        <svg viewBox="0 0 110 62" className="w-28 h-16 shrink-0" aria-label={`Network Health ${clamped}%`}>
          <defs>
            <linearGradient id="nv-health-grad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#34D399" />
              <stop offset="60%" stopColor="#FBBF24" />
              <stop offset="100%" stopColor="#FB7185" />
            </linearGradient>
          </defs>
          <path
            d="M 13 54 A 42 42 0 0 1 97 54"
            fill="none"
            stroke="currentColor"
            className="text-slate-200 dark:text-white/[0.1]"
            strokeWidth="10"
            strokeLinecap="round"
          />
          <path
            d="M 13 54 A 42 42 0 0 1 97 54"
            fill="none"
            stroke="url(#nv-health-grad)"
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
          <text
            x="55"
            y="50"
            textAnchor="middle"
            className="fill-slate-900 dark:fill-[#F8FAFC] font-mono font-bold text-[18px]"
          >
            {clamped}%
          </text>
        </svg>
        <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] leading-tight">
          Computed from live uptime, topology links &amp; findings
        </div>
      </div>
    </button>
  );
};

/* ── 2. Dual-Series Network Activity SVG Area Chart ─────────────────────── */

interface NetworkActivityChartProps {
  mode: "snmp_octets" | "scan_activity";
  series: TrafficActivityPoint[];
  height?: number;
}

export const NetworkActivityChart: React.FC<NetworkActivityChartProps> = ({
  mode,
  series,
  height = 175,
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (series.length === 0) {
    return (
      <div className="h-[175px] flex items-center justify-center text-xs text-slate-500 dark:text-[#94A3B8] border border-dashed border-slate-200 dark:border-white/[0.08] rounded-xl text-center px-4">
        No traffic or scan activity sampled in this window yet. Run SNMP polls or network scans to populate real telemetry.
      </div>
    );
  }

  const w = 440;
  const h = height;
  const padL = 36;
  const padR = 12;
  const padT = 14;
  const padB = 24;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;

  const maxVal = Math.max(
    1,
    ...series.map((p) => Math.max(p.in_mbps, p.out_mbps))
  );

  const ptsIn = series.map((p, i) => {
    const x = padL + (series.length === 1 ? innerW / 2 : (i / (series.length - 1)) * innerW);
    const y = padT + innerH - (p.in_mbps / maxVal) * innerH;
    return { x, y, pt: p };
  });
  const ptsOut = series.map((p, i) => {
    const x = padL + (series.length === 1 ? innerW / 2 : (i / (series.length - 1)) * innerW);
    const y = padT + innerH - (p.out_mbps / maxVal) * innerH;
    return { x, y, pt: p };
  });

  const linePath = (pts: Array<{ x: number; y: number }>) =>
    pts.map((p, idx) => `${idx === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");

  const areaPath = (pts: Array<{ x: number; y: number }>) => {
    if (pts.length === 0) return "";
    const baseY = padT + innerH;
    return `${linePath(pts)} L ${pts[pts.length - 1].x.toFixed(1)} ${baseY} L ${pts[0].x.toFixed(1)} ${baseY} Z`;
  };

  const unitLabel = mode === "snmp_octets" ? "Mbps" : "hosts";
  const labelA = mode === "snmp_octets" ? "Traffic In" : "Devices Found";
  const labelB = mode === "snmp_octets" ? "Traffic Out" : "Hosts Probed";
  const hovered = hoverIdx !== null ? series[hoverIdx] : null;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-[11px] flex-wrap">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5 text-slate-700 dark:text-[#E2E8F0]">
            <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" />
            <span>{labelA}</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-700 dark:text-[#E2E8F0]">
            <span className="w-2.5 h-2.5 rounded-full bg-[#34D399]" />
            <span>{labelB}</span>
          </span>
        </div>
        <span className="font-mono text-slate-500 dark:text-[#94A3B8] tabular-nums">
          {hovered
            ? `${hovered.label} · ${hovered.in_mbps} / ${hovered.out_mbps} ${unitLabel}`
            : mode === "snmp_octets"
            ? "Live SNMP Counter Deltas"
            : "Live Scan & Change Activity"}
        </span>
      </div>

      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto overflow-visible">
        <defs>
          <linearGradient id="nv-grad-in" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.34" />
            <stop offset="100%" stopColor="#22D3EE" stopOpacity="0.02" />
          </linearGradient>
          <linearGradient id="nv-grad-out" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34D399" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#34D399" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {[0, 0.5, 1].map((frac) => {
          const y = padT + innerH * (1 - frac);
          const val = (maxVal * frac).toFixed(maxVal < 10 ? 1 : 0);
          return (
            <g key={frac}>
              <line
                x1={padL}
                y1={y}
                x2={w - padR}
                y2={y}
                stroke="currentColor"
                className="text-slate-200 dark:text-white/[0.08]"
                strokeDasharray="3 3"
              />
              <text
                x={padL - 5}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-400 dark:fill-[#64748B] font-mono text-[9px]"
              >
                {val}
              </text>
            </g>
          );
        })}

        <path d={areaPath(ptsIn)} fill="url(#nv-grad-in)" />
        <path d={areaPath(ptsOut)} fill="url(#nv-grad-out)" />
        <path d={linePath(ptsIn)} fill="none" stroke="#22D3EE" strokeWidth="2" strokeLinecap="round" />
        <path d={linePath(ptsOut)} fill="none" stroke="#34D399" strokeWidth="2" strokeLinecap="round" />

        {ptsIn.map((p, i) => {
          const showTick =
            series.length <= 6 || i === 0 || i === series.length - 1 || i === Math.floor(series.length / 2);
          return (
            <g key={`${p.pt.timestamp}-${i}`}>
              {showTick && (
                <text
                  x={p.x}
                  y={h - 6}
                  textAnchor="middle"
                  className="fill-slate-400 dark:fill-[#64748B] font-mono text-[9px]"
                >
                  {p.pt.label}
                </text>
              )}
              <circle
                cx={p.x}
                cy={p.y}
                r={hoverIdx === i ? 4.5 : 2.5}
                fill="#22D3EE"
                className="cursor-pointer"
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              />
              <circle
                cx={ptsOut[i].x}
                cy={ptsOut[i].y}
                r={hoverIdx === i ? 4.5 : 2.5}
                fill="#34D399"
                className="cursor-pointer"
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              />
            </g>
          );
        })}
      </svg>
    </div>
  );
};

/* ── 3. Interactive Donut Chart ─────────────────────────────────────────── */

export interface DonutSlice {
  key: string;
  label: string;
  count: number;
  pct: number;
  color: string;
}

interface DistributionDonutChartProps {
  total: number;
  centerLabel?: string;
  slices: DonutSlice[];
  onSliceClick?: (slice: DonutSlice) => void;
}

export const DistributionDonutChart: React.FC<DistributionDonutChartProps> = ({
  total,
  centerLabel = "Total",
  slices,
  onSliceClick,
}) => {
  const r = 36;
  const circ = 2 * Math.PI * r;
  const nonZero = slices.filter((s) => s.count > 0);
  const sum = Math.max(1, nonZero.reduce((acc, s) => acc + s.count, 0));

  let cumulative = 0;

  return (
    <div className="flex items-center gap-4">
      <svg viewBox="0 0 100 100" className="w-24 h-24 shrink-0" role="img" aria-label="Distribution donut chart">
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke="currentColor"
          className="text-slate-200 dark:text-white/[0.08]"
          strokeWidth="12"
        />
        {nonZero.map((slice) => {
          const frac = slice.count / sum;
          const segLen = frac * circ;
          const dashOffset = -cumulative * circ;
          cumulative += frac;
          return (
            <circle
              key={slice.key}
              cx="50"
              cy="50"
              r={r}
              fill="none"
              stroke={slice.color}
              strokeWidth="12"
              strokeDasharray={`${segLen} ${circ - segLen}`}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 50 50)"
              onClick={() => onSliceClick?.(slice)}
              className={onSliceClick ? "cursor-pointer hover:opacity-85 transition-opacity" : ""}
            />
          );
        })}
        <text
          x="50"
          y="48"
          textAnchor="middle"
          className="fill-slate-900 dark:fill-[#F8FAFC] font-mono font-bold text-[15px]"
        >
          {total}
        </text>
        <text
          x="50"
          y="61"
          textAnchor="middle"
          className="fill-slate-500 dark:fill-[#94A3B8] text-[9px]"
        >
          {centerLabel}
        </text>
      </svg>

      <div className="flex-1 min-w-0 space-y-1.5">
        {slices.map((slice) => (
          <button
            key={slice.key}
            type="button"
            onClick={() => onSliceClick?.(slice)}
            className="w-full flex items-center justify-between gap-2 text-xs hover:bg-slate-50 dark:hover:bg-white/[0.04] px-1.5 py-0.5 rounded-md cursor-pointer transition-colors"
          >
            <span className="inline-flex items-center gap-1.5 min-w-0">
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{ backgroundColor: slice.color }}
              />
              <span className="truncate text-slate-700 dark:text-[#E2E8F0]">{slice.label}</span>
            </span>
            <span className="font-mono tabular-nums text-slate-500 dark:text-[#94A3B8] shrink-0">
              {slice.pct}%
            </span>
          </button>
        ))}
      </div>
    </div>
  );
};

/* ── 4. Security Findings Ring Chart ────────────────────────────────────── */

interface SecurityFindingsRingChartProps {
  critical: number;
  warning: number;
  exposure: number;
  onClick?: () => void;
}

export const SecurityFindingsRingChart: React.FC<SecurityFindingsRingChartProps> = ({
  critical,
  warning,
  exposure,
  onClick,
}) => {
  const total = critical + warning + exposure;
  const slices: DonutSlice[] = [
    { key: "critical", label: "Critical", count: critical, pct: total ? Math.round((critical / total) * 100) : 0, color: "#FB7185" },
    { key: "warning", label: "Warning", count: warning, pct: total ? Math.round((warning / total) * 100) : 0, color: "#FBBF24" },
    { key: "exposure", label: "Exposure", count: exposure, pct: total ? Math.round((exposure / total) * 100) : 0, color: "#22D3EE" },
  ];
  const r = 36;
  const circ = 2 * Math.PI * r;
  let cumulative = 0;

  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full flex flex-col items-center justify-center gap-2 cursor-pointer group"
    >
      <svg viewBox="0 0 100 100" className="w-24 h-24 shrink-0" aria-label={`${total} security findings`}>
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke={total === 0 ? "#34D399" : "currentColor"}
          className={total === 0 ? "opacity-35" : "text-slate-200 dark:text-white/[0.08]"}
          strokeWidth="12"
        />
        {total > 0 &&
          slices
            .filter((s) => s.count > 0)
            .map((slice) => {
              const frac = slice.count / total;
              const segLen = frac * circ;
              const dashOffset = -cumulative * circ;
              cumulative += frac;
              return (
                <circle
                  key={slice.key}
                  cx="50"
                  cy="50"
                  r={r}
                  fill="none"
                  stroke={slice.color}
                  strokeWidth="12"
                  strokeDasharray={`${segLen} ${circ - segLen}`}
                  strokeDashoffset={dashOffset}
                  transform="rotate(-90 50 50)"
                />
              );
            })}
        <text
          x="50"
          y="48"
          textAnchor="middle"
          className="fill-slate-900 dark:fill-[#F8FAFC] font-mono font-bold text-[16px]"
        >
          {total}
        </text>
        <text
          x="50"
          y="61"
          textAnchor="middle"
          className="fill-slate-500 dark:fill-[#94A3B8] text-[9px]"
        >
          {total === 1 ? "Issue" : "Issues"}
        </text>
      </svg>

      <div className="flex items-center justify-center gap-3 text-[11px] font-mono tabular-nums flex-wrap">
        <span className="text-rose-600 dark:text-[#FB7185]">{critical} Crit</span>
        <span className="text-amber-600 dark:text-[#FBBF24]">{warning} Warn</span>
        <span className="text-cyan-600 dark:text-[#22D3EE]">{exposure} Exp</span>
      </div>
    </button>
  );
};

/* ── 4b. 4-Tier Security Risk Ring (Screen 2 Breakdown) ─────────────────── */

interface SecurityRiskTierRingChartProps {
  critical: number;
  high: number;
  medium: number;
  low: number;
  riskLabel: "Low Risk" | "Medium Risk" | "High Risk";
  onClick?: () => void;
}

export const SecurityRiskTierRingChart: React.FC<SecurityRiskTierRingChartProps> = ({
  critical,
  high,
  medium,
  low,
  riskLabel,
  onClick,
}) => {
  const tiers = [
    { key: "critical", label: "Critical", count: critical, color: "#FB7185" },
    { key: "high", label: "High", count: high, color: "#F97316" },
    { key: "medium", label: "Medium", count: medium, color: "#FBBF24" },
    { key: "low", label: "Low", count: low, color: "#34D399" },
  ];
  const total = critical + high + medium + low;
  const r = 36;
  const circ = 2 * Math.PI * r;
  let cumulative = 0;
  const [wordOne, wordTwo] = riskLabel.split(" ");

  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full flex items-center gap-4 text-left cursor-pointer group"
    >
      <svg viewBox="0 0 100 100" className="w-24 h-24 shrink-0" aria-label={`Security risk level: ${riskLabel}`}>
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke={total === 0 ? "#34D399" : "currentColor"}
          className={total === 0 ? "opacity-55" : "text-slate-200 dark:text-white/[0.08]"}
          strokeWidth="12"
        />
        {total > 0 &&
          tiers
            .filter((t) => t.count > 0)
            .map((tier) => {
              const frac = tier.count / total;
              const segLen = frac * circ;
              const dashOffset = -cumulative * circ;
              cumulative += frac;
              return (
                <circle
                  key={tier.key}
                  cx="50"
                  cy="50"
                  r={r}
                  fill="none"
                  stroke={tier.color}
                  strokeWidth="12"
                  strokeDasharray={`${segLen} ${circ - segLen}`}
                  strokeDashoffset={dashOffset}
                  transform="rotate(-90 50 50)"
                />
              );
            })}
        <text
          x="50"
          y="48"
          textAnchor="middle"
          className="fill-slate-900 dark:fill-[#F8FAFC] font-semibold text-[13px]"
        >
          {wordOne}
        </text>
        <text
          x="50"
          y="62"
          textAnchor="middle"
          className="fill-slate-500 dark:fill-[#94A3B8] text-[10px]"
        >
          {wordTwo}
        </text>
      </svg>

      <div className="flex-1 min-w-0 space-y-1.5 text-xs">
        {tiers.map((t) => (
          <div key={t.key} className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-slate-700 dark:text-[#E2E8F0]">
              <span className="w-2.5 h-2.5 rounded-sm shrink-0" style={{ backgroundColor: t.color }} />
              <span>{t.label}</span>
            </span>
            <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-[#F8FAFC]">
              {t.count}
            </span>
          </div>
        ))}
      </div>
    </button>
  );
};

/* ── 5. Reusable Horizontal Bar Chart ───────────────────────────────────── */

export interface HorizontalBarItem {
  key: string;
  label: string;
  value: number;
  hint?: string;
  color?: string;
}

interface HorizontalBarChartProps {
  items: HorizontalBarItem[];
  unit?: string;
  emptyLabel?: string;
  onBarClick?: (item: HorizontalBarItem) => void;
}

export const HorizontalBarChart: React.FC<HorizontalBarChartProps> = ({
  items,
  unit = "",
  emptyLabel = "No data collected yet.",
  onBarClick,
}) => {
  if (items.length === 0) {
    return (
      <div className="py-8 text-center text-xs text-slate-500 dark:text-[#94A3B8]">
        {emptyLabel}
      </div>
    );
  }
  const max = Math.max(1, ...items.map((i) => i.value));

  return (
    <div className="space-y-2.5">
      {items.map((item) => {
        const widthPct = Math.max(4, Math.round((item.value / max) * 100));
        return (
          <button
            key={item.key}
            type="button"
            onClick={() => onBarClick?.(item)}
            className="w-full text-left space-y-1 group cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-mono text-slate-800 dark:text-[#E2E8F0] group-hover:text-cyan-600 dark:group-hover:text-[#22D3EE] truncate">
                {item.label}
              </span>
              <span className="font-mono tabular-nums text-slate-500 dark:text-[#94A3B8] shrink-0">
                {item.value}
                {unit ? ` ${unit}` : ""}
                {item.hint ? ` · ${item.hint}` : ""}
              </span>
            </div>
            <div className="h-2 rounded-full bg-slate-100 dark:bg-[#12263A] overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${widthPct}%`,
                  backgroundColor: item.color || "#22D3EE",
                }}
              />
            </div>
          </button>
        );
      })}
    </div>
  );
};
