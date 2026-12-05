import React, { useState } from "react";
import { CalendarClock } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { ScanMethod, ScanSchedule } from "../../shared/types/netvolt";

interface ScanSchedulesPanelProps {
  schedules: ScanSchedule[];
  selectedMethods: ScanMethod[];
  portsInput: string;
  selectedCredId: string;
  onRefreshAll: () => Promise<void>;
}

export const ScanSchedulesPanel: React.FC<ScanSchedulesPanelProps> = ({
  schedules,
  selectedMethods,
  portsInput,
  selectedCredId,
  onRefreshAll,
}) => {
  const [schName, setSchName] = useState("");
  const [schTarget, setSchTarget] = useState("");
  const [schInterval, setSchInterval] = useState(60);
  const [panelError, setPanelError] = useState<string | null>(null);

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schName.trim() || !schTarget.trim()) return;
    setPanelError(null);
    try {
      await apiFetch("/api/schedules", {
        method: "POST",
        body: JSON.stringify({
          name: schName,
          targets: schTarget.split(",").map((t) => t.trim()).filter(Boolean),
          methods: selectedMethods,
          ports: portsInput,
          credential_profile_id: selectedCredId || null,
          interval_minutes: Number(schInterval) || 60,
          enabled: true,
        }),
      });
      setSchName("");
      setSchTarget("");
      await onRefreshAll();
    } catch (err: any) {
      setPanelError(err?.message || "Failed to create schedule");
    }
  };

  const handleDeleteSchedule = async (id: string) => {
    setPanelError(null);
    try {
      await apiFetch(`/api/schedules/${encodeURIComponent(id)}`, { method: "DELETE" });
      await onRefreshAll();
    } catch (err: any) {
      setPanelError(err?.message || "Failed to delete schedule");
    }
  };

  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-6 space-y-4">
      <div className="flex items-center gap-2">
        <CalendarClock className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8]" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-[#F8FAFC]">
          Recurring Task Scheduler
        </h2>
      </div>
      {panelError && (
        <div className="p-2 text-xs text-rose-600 dark:text-[#FB7185] border border-rose-400/40 bg-rose-50 dark:bg-rose-500/10 rounded-lg">
          {panelError}
        </div>
      )}

      <form onSubmit={handleCreateSchedule} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 items-end">
        <div className="space-y-1">
          <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
            Schedule Name
          </label>
          <input
            type="text"
            placeholder="e.g. Hourly Core Poll"
            value={schName}
            onChange={(e) => setSchName(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
          />
        </div>
        <div className="space-y-1">
          <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
            Target CIDR / Range
          </label>
          <input
            type="text"
            placeholder="e.g. 192.168.1.0/24"
            value={schTarget}
            onChange={(e) => setSchTarget(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
          />
        </div>
        <div className="space-y-1">
          <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
            Interval (minutes)
          </label>
          <input
            type="number"
            min={5}
            value={schInterval}
            onChange={(e) => setSchInterval(Number(e.target.value))}
            placeholder="60"
            className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl text-slate-900 dark:text-[#F8FAFC]"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 text-xs font-semibold bg-gradient-to-r from-[#2563EB] to-[#0EA5E9] hover:from-[#3B82F6] hover:to-[#38BDF8] text-white shadow-sm rounded-xl cursor-pointer whitespace-nowrap"
        >
          Create Schedule
        </button>
      </form>

      {schedules.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-t border-slate-200 dark:border-[#38BDF8]/[0.16]">
            <thead>
              <tr className="text-slate-500 dark:text-[#94A3B8] border-b border-slate-200 dark:border-[#38BDF8]/[0.16]">
                <th className="py-2.5 pr-4">Name</th>
                <th className="py-2.5 pr-4">Targets</th>
                <th className="py-2.5 pr-4">Interval</th>
                <th className="py-2.5 pr-4">Next Run</th>
                <th className="py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {schedules.map((sch) => (
                <tr key={sch.id}>
                  <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-[#F8FAFC]">{sch.name}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-700 dark:text-[#E2E8F0]">{sch.targets.join(", ")}</td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums">{sch.interval_minutes} min</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-500 dark:text-[#94A3B8]">
                    {new Date(sch.next_run_at).toLocaleString()}
                  </td>
                  <td className="py-2.5">
                    <button
                      type="button"
                      onClick={() => void handleDeleteSchedule(sch.id)}
                      className="text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
