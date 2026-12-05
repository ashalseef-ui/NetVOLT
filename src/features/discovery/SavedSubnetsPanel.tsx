import React, { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { Subnet } from "../../shared/types/netvolt";

interface SavedSubnetsPanelProps {
  subnets: Subnet[];
  onSelectCidr: (cidr: string) => void;
  onRefreshAll: () => Promise<void>;
}

export const SavedSubnetsPanel: React.FC<SavedSubnetsPanelProps> = ({
  subnets,
  onSelectCidr,
  onRefreshAll,
}) => {
  const [subnetName, setSubnetName] = useState("");
  const [subnetCidr, setSubnetCidr] = useState("");
  const [subnetVlan, setSubnetVlan] = useState("");
  const [panelError, setPanelError] = useState<string | null>(null);

  const handleCreateSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subnetName.trim() || !subnetCidr.trim()) return;
    setPanelError(null);
    try {
      await apiFetch("/api/subnets", {
        method: "POST",
        body: JSON.stringify({
          name: subnetName,
          cidr: subnetCidr,
          vlan_id: subnetVlan ? Number(subnetVlan) : null,
        }),
      });
      setSubnetName("");
      setSubnetCidr("");
      setSubnetVlan("");
      await onRefreshAll();
    } catch (err: any) {
      setPanelError(err?.message || "Failed to save subnet");
    }
  };

  const handleDeleteSubnet = async (id: string) => {
    setPanelError(null);
    try {
      await apiFetch(`/api/subnets/${encodeURIComponent(id)}`, { method: "DELETE" });
      await onRefreshAll();
    } catch (err: any) {
      setPanelError(err?.message || "Failed to delete subnet");
    }
  };

  return (
    <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-4">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
        Saved Subnets &amp; VLANs
      </h3>
      {panelError && (
        <div className="p-2 text-xs text-rose-600 dark:text-[#FB7185] border border-rose-400/40 bg-rose-50 dark:bg-rose-500/10 rounded-lg">
          {panelError}
        </div>
      )}
      <form onSubmit={handleCreateSubnet} className="space-y-2.5">
        <div className="space-y-1">
          <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
            Subnet Name
          </label>
          <input
            type="text"
            placeholder="e.g. Corp LAN"
            value={subnetName}
            onChange={(e) => setSubnetName(e.target.value)}
            className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
          />
        </div>
        <div className="flex gap-2 items-end">
          <div className="flex-1 space-y-1 min-w-0">
            <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
              Target CIDR
            </label>
            <input
              type="text"
              placeholder="e.g. 192.168.10.0/24"
              value={subnetCidr}
              onChange={(e) => setSubnetCidr(e.target.value)}
              className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
          <div className="w-32 space-y-1 shrink-0">
            <label className="block text-[11px] font-medium text-slate-500 dark:text-[#94A3B8]">
              VLAN ID (e.g. 10)
            </label>
            <input
              type="number"
              placeholder="10"
              value={subnetVlan}
              onChange={(e) => setSubnetVlan(e.target.value)}
              className="w-full px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg text-slate-900 dark:text-[#F8FAFC]"
            />
          </div>
        </div>
        <button
          type="submit"
          className="w-full py-2 text-xs font-semibold bg-slate-900 dark:bg-[#112654] border border-slate-200 dark:border-white/[0.12] text-white dark:text-[#F8FAFC] hover:border-cyan-500/40 dark:hover:border-[#38BDF8]/40 rounded-xl inline-flex items-center justify-center gap-1 cursor-pointer whitespace-nowrap"
        >
          <Plus className="w-3.5 h-3.5 text-[#38BDF8]" />
          <span>Add Subnet</span>
        </button>
      </form>

      <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
        {subnets.map((s) => (
          <div key={s.id} className="py-2.5 flex items-center justify-between gap-2 text-xs">
            <button
              type="button"
              onClick={() => onSelectCidr(s.cidr)}
              className="text-left min-w-0 flex-1 cursor-pointer group"
            >
              <div className="font-medium text-slate-900 dark:text-[#F8FAFC] group-hover:text-cyan-600 dark:group-hover:text-[#38BDF8] truncate">
                {s.name}
              </div>
              <div className="font-mono text-slate-500 dark:text-[#94A3B8]">
                {s.cidr} {s.vlan_id ? `· VLAN ${s.vlan_id}` : ""}
              </div>
            </button>
            <button
              type="button"
              onClick={() => void handleDeleteSubnet(s.id)}
              aria-label="Delete subnet"
              className="p-1 text-slate-400 hover:text-rose-500 dark:hover:text-[#FB7185] cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
};
