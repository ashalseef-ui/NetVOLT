import React from "react";
import { ArrowRight, LucideIcon } from "lucide-react";

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryLabel?: string;
  onSecondary?: () => void;
  steps?: string[];
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon: Icon,
  title,
  description,
  actionLabel,
  onAction,
  secondaryLabel,
  onSecondary,
  steps,
}) => {
  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-8 md:p-10 text-center max-w-2xl mx-auto my-6">
      <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl bg-cyan-50 dark:bg-[#112654] border border-cyan-200 dark:border-[#38BDF8]/30 text-cyan-700 dark:text-[#38BDF8] mb-4">
        <Icon className="w-5 h-5" />
      </div>
      <h3 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC] mb-2">
        {title}
      </h3>
      <p className="text-sm text-slate-600 dark:text-[#94A3B8] mb-6 max-w-lg mx-auto leading-relaxed">
        {description}
      </p>

      {steps && steps.length > 0 && (
        <div className="mb-6 flex items-center justify-center gap-2 flex-wrap text-xs font-mono text-slate-600 dark:text-[#94A3B8]">
          {steps.map((step, idx) => (
            <React.Fragment key={step}>
              <span className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16] text-slate-800 dark:text-[#F8FAFC]">
                {idx + 1}. {step}
              </span>
              {idx < steps.length - 1 && (
                <ArrowRight className="w-3.5 h-3.5 text-cyan-600 dark:text-[#38BDF8]" aria-hidden="true" />
              )}
            </React.Fragment>
          ))}
        </div>
      )}

      <div className="flex items-center justify-center gap-3 flex-wrap">
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className="px-4 py-2 text-sm font-semibold text-white bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] shadow-[0_4px_14px_rgba(37,99,235,0.35)] rounded-xl transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
          >
            {actionLabel}
          </button>
        )}
        {secondaryLabel && onSecondary && (
          <button
            type="button"
            onClick={onSecondary}
            className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-[#F8FAFC] bg-slate-100 dark:bg-[#112654] hover:bg-slate-200 dark:hover:bg-[#163168] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
          >
            {secondaryLabel}
          </button>
        )}
      </div>
    </div>
  );
};
