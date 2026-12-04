import React from "react";

interface AiBotAvatarProps {
  size?: "sm" | "md" | "lg";
}

export const AiBotAvatar: React.FC<AiBotAvatarProps> = ({ size = "md" }) => {
  const dim =
    size === "sm" ? "w-8 h-8" : size === "lg" ? "w-14 h-14" : "w-12 h-12";
  return (
    <div
      aria-hidden="true"
      className={`${dim} rounded-2xl bg-gradient-to-br from-[#0EA5E9]/25 via-[#2563EB]/25 to-[#7C3AED]/25 border border-cyan-500/35 dark:border-[#38BDF8]/40 flex items-center justify-center shrink-0 shadow-[0_0_18px_rgba(56,189,248,0.22)]`}
    >
      <svg viewBox="0 0 48 48" className="w-[76%] h-[76%]" fill="none">
        <defs>
          <linearGradient id="nv-bot-head" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#60A5FA" />
            <stop offset="50%" stopColor="#38BDF8" />
            <stop offset="100%" stopColor="#2563EB" />
          </linearGradient>
        </defs>
        <line x1="24" y1="5" x2="24" y2="11" stroke="#38BDF8" strokeWidth="2.4" strokeLinecap="round" />
        <circle cx="24" cy="4.5" r="2.5" fill="#38BDF8" />
        <rect x="8" y="18" width="4" height="10" rx="2" fill="#2563EB" />
        <rect x="36" y="18" width="4" height="10" rx="2" fill="#2563EB" />
        <rect x="11" y="11" width="26" height="22" rx="8" fill="url(#nv-bot-head)" />
        <rect x="15" y="16" width="18" height="11" rx="4.5" fill="#07122B" />
        <circle cx="20" cy="21.5" r="2.2" fill="#38BDF8" />
        <circle cx="28" cy="21.5" r="2.2" fill="#38BDF8" />
        <path d="M18 36c0-2.5 2.7-4 6-4s6 1.5 6 4v5H18v-5z" fill="#3B82F6" />
      </svg>
    </div>
  );
};
