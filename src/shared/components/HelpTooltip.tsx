import React, { useState } from "react";
import { HelpCircle } from "lucide-react";

interface HelpTooltipProps {
  title: string;
  body: string;
}

export const HelpTooltip: React.FC<HelpTooltipProps> = ({ title, body }) => {
  const [open, setOpen] = useState(false);

  return (
    <span className="relative inline-flex items-center">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        onBlur={() => window.setTimeout(() => setOpen(false), 180)}
        aria-expanded={open}
        aria-label={`Help: ${title}`}
        title={title}
        className="p-0.5 text-slate-400 hover:text-cyan-600 dark:text-[#64748B] dark:hover:text-[#22D3EE] rounded cursor-pointer focus-visible:outline-2 focus-visible:outline-[#22D3EE]"
      >
        <HelpCircle className="w-3.5 h-3.5" />
      </button>
      {open && (
        <div
          role="tooltip"
          className="absolute left-0 top-6 z-40 w-64 rounded-xl border border-slate-200 dark:border-[#22D3EE]/30 bg-white dark:bg-[#0D1B2A] shadow-xl p-3 text-left text-[11px] space-y-1"
        >
          <div className="font-semibold text-slate-900 dark:text-[#F8FAFC]">{title}</div>
          <p className="text-slate-600 dark:text-[#94A3B8] leading-relaxed">{body}</p>
        </div>
      )}
    </span>
  );
};
