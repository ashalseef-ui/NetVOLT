import React from "react";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";

export interface ToastMessage {
  id: string;
  tone: "success" | "info" | "warning" | "error";
  title: string;
  detail?: string;
}

interface ToastContainerProps {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}

export const ToastContainer: React.FC<ToastContainerProps> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      aria-label="Notifications"
      className="fixed bottom-16 md:bottom-5 right-4 z-50 flex flex-col gap-2 w-[calc(100vw-2rem)] max-w-sm pointer-events-none"
    >
      {toasts.map((toast) => {
        const Icon =
          toast.tone === "success"
            ? CheckCircle2
            : toast.tone === "warning" || toast.tone === "error"
            ? AlertTriangle
            : Info;

        const accent =
          toast.tone === "success"
            ? "text-emerald-600 dark:text-[#34D399] border-emerald-400/35"
            : toast.tone === "warning"
            ? "text-amber-600 dark:text-[#FBBF24] border-amber-400/35"
            : toast.tone === "error"
            ? "text-rose-600 dark:text-[#FB7185] border-rose-400/40"
            : "text-cyan-600 dark:text-[#22D3EE] border-cyan-400/35";

        return (
          <div
            key={toast.id}
            role="status"
            className={`pointer-events-auto rounded-xl border bg-white dark:bg-[#0D1B2A] shadow-xl px-4 py-3 flex items-start gap-3 ${accent}`}
          >
            <Icon className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold text-slate-900 dark:text-[#F8FAFC]">
                {toast.title}
              </div>
              {toast.detail && (
                <div className="text-[11px] text-slate-600 dark:text-[#94A3B8] mt-0.5 break-words">
                  {toast.detail}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              aria-label="Dismiss notification"
              className="p-1 text-slate-400 hover:text-slate-800 dark:hover:text-[#F8FAFC] rounded cursor-pointer shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
};
