import React, { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { AuthState } from "../../shared/hooks/useWorkspaceData";

interface LoginGateProps {
  authState: AuthState;
  onSignIn: (username: string, password: string) => Promise<void>;
}

export const LoginGate: React.FC<LoginGateProps> = ({ authState, onSignIn }) => {
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState(false);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthSubmitting(true);
    try {
      await onSignIn(loginUser, loginPass);
      setLoginPass("");
    } catch (err: any) {
      setAuthError(err?.message || "Authentication failed");
    } finally {
      setAuthSubmitting(false);
    }
  };

  if (!authState.checked) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-3 bg-slate-50 dark:bg-[#050E22] text-slate-600 dark:text-[#94A3B8] text-sm">
        <div className="w-8 h-8 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
          <span className="w-2.5 h-2.5 rounded-sm bg-[#38BDF8] animate-pulse" aria-hidden="true" />
        </div>
        <span>Initializing NetVOLT Collector &amp; SQLite Inventory...</span>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#050E22] p-6 relative overflow-hidden">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-25 dark:opacity-35"
        style={{
          backgroundImage:
            "radial-gradient(circle at 20% 20%, rgba(34, 211, 238, 0.14), transparent 42%), linear-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.08) 1px, transparent 1px)",
          backgroundSize: "100% 100%, 36px 36px, 36px 36px",
        }}
      />
      <form
        onSubmit={handleAuthSubmit}
        className="relative w-full max-w-sm bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4 shadow-2xl"
      >
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/12 border border-cyan-500/30 flex items-center justify-center text-cyan-600 dark:text-[#38BDF8] shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-700 dark:text-[#38BDF8]">
              NetVOLT Infrastructure Cockpit
            </div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-[#F8FAFC] mt-0.5">
              {authState.needs_admin_setup ? "Initialize NetVOLT Admin" : "Master Authentication"}
            </h1>
            <p className="text-xs text-slate-500 dark:text-[#94A3B8] mt-1">
              Sign in to access live network discovery, AES-256-GCM credentials, and endpoint inventory.
            </p>
          </div>
        </div>

        {authState.using_default_password && !authState.needs_admin_setup && (
          <div className="p-3 text-xs text-slate-700 dark:text-[#E2E8F0] bg-slate-50 dark:bg-[#112654] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl">
            Default credentials: <span className="font-mono font-semibold">admin</span> /{" "}
            <span className="font-mono font-semibold">admin</span>. Rotate immediately under Settings.
          </div>
        )}

        {authError && (
          <div
            role="alert"
            className="p-3 text-xs text-rose-700 dark:text-[#FB7185] bg-rose-50 dark:bg-rose-500/10 border border-rose-300 dark:border-rose-500/30 rounded-xl"
          >
            {authError}
          </div>
        )}

        <div className="space-y-2.5">
          <div>
            <label htmlFor="login-username" className="block text-[11px] font-medium text-slate-600 dark:text-[#94A3B8] mb-1">
              Username
            </label>
            <input
              id="login-username"
              type="text"
              placeholder="Username"
              value={loginUser}
              onChange={(e) => setLoginUser(e.target.value)}
              autoComplete="username"
              disabled={authSubmitting}
              className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC] focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
            />
          </div>
          <div>
            <label htmlFor="login-password" className="block text-[11px] font-medium text-slate-600 dark:text-[#94A3B8] mb-1">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              placeholder="Password"
              value={loginPass}
              onChange={(e) => setLoginPass(e.target.value)}
              autoComplete="current-password"
              disabled={authSubmitting}
              className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC] focus-visible:outline-2 focus-visible:outline-[#38BDF8]"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={authSubmitting}
          className="w-full py-2.5 text-sm font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-[0_4px_14px_rgba(37,99,235,0.35)] rounded-xl cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed transition-colors"
        >
          {authSubmitting
            ? "Authenticating..."
            : authState.needs_admin_setup
            ? "Create Admin & Continue"
            : "Sign In to Cockpit"}
        </button>
      </form>
    </div>
  );
};
