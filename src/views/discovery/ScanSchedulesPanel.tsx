import React, { useState } from "react";
import { CalendarClock } from "lucide-react";
import { apiFetch } from "../../api/client";
import { ScanMethod, ScanSchedule } from "../../types/netvolt";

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
    <div className="bg-white dark:bg-[#1E293B] border border-[#E2E8F0] dark:border-[#334155] rounded-lg p-6 space-y-4">
      <div className="flex items-center gap-2">
        <CalendarClock className="w-4 h-4 text-[#2563EB]" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Recurring Task Scheduler
        </h2>
      </div>
      {panelError && (
        <div className="p-2 text-xs text-[#DC2626] dark:text-red-300 border border-[#DC2626]/40 bg-red-50 dark:bg-red-950/30 rounded">
          {panelError}
        </div>
      )}

      <form onSubmit={handleCreateSchedule} className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <input
          type="text"
          placeholder="Schedule name (e.g. Hourly Core Poll)"
          value={schName}
          onChange={(e) => setSchName(e.target.value)}
          className="px-3 py-2 text-xs bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
        />
        <input
          type="text"
          placeholder="Target CIDR (10.10.102.0/24)"
          value={schTarget}
          onChange={(e) => setSchTarget(e.target.value)}
          className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
        />
        <input
          type="number"
          min={5}
          value={schInterval}
          onChange={(e) => setSchInterval(Number(e.target.value))}
          placeholder="Interval (min)"
          className="px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0F172A] border border-[#E2E8F0] dark:border-[#334155] rounded-md"
        />
        <button
          type="submit"
          className="px-4 py-2 text-xs font-medium bg-[#2563EB] text-white rounded-md cursor-pointer"
        >
          Create Schedule
        </button>
      </form>

      {schedules.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-t border-[#E2E8F0] dark:border-[#334155]">
            <thead>
              <tr className="text-slate-500 dark:text-slate-400 border-b border-[#E2E8F0] dark:border-[#334155]">
                <th className="py-2.5 pr-4">Name</th>
                <th className="py-2.5 pr-4">Targets</th>
                <th className="py-2.5 pr-4">Interval</th>
                <th className="py-2.5 pr-4">Next Run</th>
                <th className="py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#334155]">
              {schedules.map((sch) => (
                <tr key={sch.id}>
                  <td className="py-2.5 pr-4 font-medium">{sch.name}</td>
                  <td className="py-2.5 pr-4 font-mono">{sch.targets.join(", ")}</td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums">{sch.interval_minutes} min</td>
                  <td className="py-2.5 pr-4 font-mono">{new Date(sch.next_run_at).toLocaleString()}</td>
                  <td className="py-2.5">
                    <button
                      type="button"
                      onClick={() => void handleDeleteSchedule(sch.id)}
                      className="text-slate-400 hover:text-[#DC2626] cursor-pointer"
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
