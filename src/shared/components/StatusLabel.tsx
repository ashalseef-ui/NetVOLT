import React from "react";
import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";

export type StatusTone = "nominal" | "warning" | "critical" | "neutral" | "info" | "accent";

interface StatusLabelProps {
  tone: StatusTone;
  label: string;
  showIcon?: boolean;
}

const TONE_CLASSES: Record<StatusTone, string> = {
  nominal: "text-emerald-700 dark:text-[#34D399]",
  warning: "text-amber-700 dark:text-[#FBBF24]",
  critical: "text-rose-700 dark:text-[#FB7185]",
  accent: "text-cyan-700 dark:text-[#22D3EE]",
  info: "text-violet-700 dark:text-[#A78BFA]",
  neutral: "text-slate-600 dark:text-[#94A3B8]",
};

export const StatusLabel: React.FC<StatusLabelProps> = ({
  tone,
  label,
  showIcon = true,
}) => {
  const Icon =
    tone === "nominal"
      ? CheckCircle2
      : tone === "warning"
      ? AlertTriangle
      : tone === "critical"
      ? XCircle
      : Info;

  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${TONE_CLASSES[tone]}`}
    >
      {showIcon && <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
};
