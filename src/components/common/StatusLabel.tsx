import React from "react";

export type StatusTone = "nominal" | "warning" | "critical" | "neutral";

interface StatusLabelProps {
  tone: StatusTone;
  label: string;
}

const TONE_CLASSES: Record<StatusTone, string> = {
  nominal: "text-[#16A34A] dark:text-emerald-400",
  warning: "text-[#D97706] dark:text-amber-400",
  critical: "text-[#DC2626] dark:text-red-400",
  neutral: "text-slate-600 dark:text-slate-400",
};

export const StatusLabel: React.FC<StatusLabelProps> = ({ tone, label }) => {
  return (
    <span className={`text-xs font-medium whitespace-nowrap ${TONE_CLASSES[tone]}`}>
      {label}
    </span>
  );
};
