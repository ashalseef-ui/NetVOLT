import React, { useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  ChevronRight,
  Send,
  Share2,
  Sparkles,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import { AiQueryMatchedAsset, AiQueryResult, WorkspaceTab } from "../../shared/types/netvolt";

interface AiMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  engine?: "local" | "gemini";
  matchedAssets?: AiQueryMatchedAsset[];
  suggestedTab?: WorkspaceTab;
  highlightIds?: string[];
  followUps?: string[];
}

interface AiAssistantRailProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  activeTab: WorkspaceTab;
  selectedAssetId?: string | null;
  pendingPrompt?: string | null;
  onConsumePendingPrompt?: () => void;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onViewOnTopology: (highlightAssetIds: string[], targetTab?: WorkspaceTab) => void;
}

const STARTER_PROMPTS = [
  "Show me all unknown devices",
  "Show devices with critical security findings",
  "Which subnet contains the most devices?",
  "Explain how this network is connected",
];

export const AiAssistantRail: React.FC<AiAssistantRailProps> = ({
  collapsed,
  onToggleCollapse,
  activeTab,
  selectedAssetId,
  pendingPrompt,
  onConsumePendingPrompt,
  onOpenAssetDrawer,
  onViewOnTopology,
}) => {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<AiMessage[]>([
    {
      id: "welcome",
      role: "assistant",
      text: "Ask natural-language questions about your live topology, unknown endpoints, open risky ports, subnets, or recent drift.",
      followUps: STARTER_PROMPTS.slice(0, 3),
    },
  ]);

  const sendQuestion = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || loading) return;
    const userMsg: AiMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      text: q,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setLoading(true);
    try {
      const res = await apiFetch<AiQueryResult>("/api/ai/query", {
        method: "POST",
        body: JSON.stringify({
          question: q,
          selectedAssetId: selectedAssetId || undefined,
          activeTab,
        }),
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: "assistant",
          text: res.answer,
          engine: res.engine,
          matchedAssets: res.matched_assets,
          suggestedTab: res.suggested_tab,
          highlightIds: res.highlight_asset_ids,
          followUps: res.follow_ups,
        },
      ]);
    } catch (err: any) {
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: "assistant",
          text: err?.message || "Could not process query.",
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (pendingPrompt) {
      void sendQuestion(pendingPrompt);
      onConsumePendingPrompt?.();
    }
  }, [pendingPrompt]);

  if (collapsed) {
    return (
      <aside
        aria-label="AI Assistant Collapsed Rail"
        className="hidden xl:flex w-12 shrink-0 border-l border-slate-200 dark:border-[#38BDF8]/[0.14] bg-white dark:bg-[#0A1636] flex-col items-center py-4 gap-4"
      >
        <button
          type="button"
          onClick={onToggleCollapse}
          title="Open AI Assistant Panel"
          aria-label="Open AI Assistant Panel"
          className="w-9 h-9 rounded-xl bg-indigo-500/20 border border-indigo-400/35 text-indigo-600 dark:text-[#A78BFA] flex items-center justify-center hover:bg-indigo-500/30 cursor-pointer"
        >
          <Bot className="w-4 h-4" />
        </button>
        <span
          className="text-[11px] font-medium text-slate-400 dark:text-[#7B93B8] tracking-wide"
          style={{ writingMode: "vertical-rl" }}
        >
          AI Assistant
        </span>
      </aside>
    );
  }

  return (
    <aside
      aria-label="AI Assistant Panel"
      className="hidden xl:flex w-[300px] shrink-0 border-l border-slate-200 dark:border-[#38BDF8]/[0.16] bg-white dark:bg-gradient-to-b dark:from-[#0C1940] dark:to-[#08122E] flex-col"
    >
      {/* Header */}
      <div className="h-14 px-4 border-b border-slate-200 dark:border-[#38BDF8]/[0.14] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-[#3B82F6]/25 to-[#8B5CF6]/25 border border-indigo-400/35 flex items-center justify-center text-indigo-600 dark:text-[#38BDF8] shrink-0">
            <Bot className="w-4 h-4" />
          </div>
          <span className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC] truncate">
            AI Assistant
          </span>
        </div>
        <button
          type="button"
          onClick={onToggleCollapse}
          title="Minimize AI Assistant"
          aria-label="Minimize AI Assistant"
          className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-[#F8FAFC] hover:bg-slate-100 dark:hover:bg-[#11264D] cursor-pointer"
        >
          <ChevronRight className="w-4 h-4" />
        </button>
      </div>

      {/* Chat Messages */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
        {messages.map((m) => (
          <div key={m.id} className={m.role === "user" ? "flex justify-end" : "space-y-2"}>
            {m.role === "user" ? (
              <div className="max-w-[88%] px-3.5 py-2.5 rounded-2xl rounded-br-sm bg-gradient-to-r from-[#2563EB] to-[#3B82F6] text-white text-xs leading-relaxed shadow-[0_4px_14px_rgba(37,99,235,0.35)]">
                {m.text}
              </div>
            ) : (
              <div className="p-3 rounded-2xl rounded-tl-sm bg-slate-50 dark:bg-[#11224E]/80 border border-slate-200 dark:border-[#38BDF8]/20 space-y-2.5">
                <div className="flex items-start gap-2 text-xs text-slate-700 dark:text-[#E2E8F0] leading-relaxed">
                  {m.matchedAssets && m.matchedAssets.length > 0 ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 dark:text-[#22C55E] mt-0.5 shrink-0" />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5 text-blue-600 dark:text-[#38BDF8] mt-0.5 shrink-0" />
                  )}
                  <span>{m.text}</span>
                </div>

                {m.matchedAssets && m.matchedAssets.length > 0 && (
                  <ul className="space-y-1.5 pl-1">
                    {m.matchedAssets.slice(0, 6).map((a) => (
                      <li key={a.id}>
                        <button
                          type="button"
                          onClick={() => onOpenAssetDrawer(a.ip)}
                          className="w-full text-left px-2.5 py-1.5 rounded-lg bg-white dark:bg-[#07142D] border border-slate-200 dark:border-[#38BDF8]/[0.14] hover:border-blue-500/45 dark:hover:border-[#38BDF8]/50 cursor-pointer transition-colors"
                        >
                          <div className="text-xs font-mono font-semibold text-blue-700 dark:text-[#38BDF8] truncate">
                            {a.ip}
                            {a.hostname && a.hostname !== a.ip ? ` · ${a.hostname}` : ""}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-[#93A8C8] truncate">
                            ({a.reason || a.vendor || a.role})
                          </div>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}

                {m.highlightIds && m.highlightIds.length > 0 && (
                  <button
                    type="button"
                    onClick={() => onViewOnTopology(m.highlightIds || [], "topology")}
                    className="w-full py-2 px-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/25 bg-white dark:bg-[#132959] hover:border-blue-500/50 dark:hover:border-[#38BDF8]/55 text-xs font-medium text-slate-800 dark:text-[#F8FAFC] inline-flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Share2 className="w-3.5 h-3.5 text-blue-600 dark:text-[#38BDF8]" />
                    <span>View on Topology</span>
                  </button>
                )}

                {m.followUps && m.followUps.length > 0 && m.id === messages[messages.length - 1]?.id && (
                  <div className="pt-1 flex flex-col gap-1">
                    {m.followUps.slice(0, 3).map((fp) => (
                      <button
                        key={fp}
                        type="button"
                        onClick={() => void sendQuestion(fp)}
                        className="text-left text-[11px] text-blue-700 dark:text-[#38BDF8] hover:underline truncate cursor-pointer"
                      >
                        → {fp}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ))}

        {loading && (
          <div className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#11224E] border border-slate-200 dark:border-[#38BDF8]/15 text-xs text-slate-500 dark:text-[#93A8C8] animate-pulse">
            Analyzing SQLite inventory &amp; topology...
          </div>
        )}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuestion(input);
        }}
        className="p-3 border-t border-slate-200 dark:border-[#38BDF8]/[0.14]"
      >
        <div className="flex items-center gap-1.5 bg-slate-50 dark:bg-[#07142D] border border-slate-200 dark:border-[#38BDF8]/20 rounded-xl p-1.5 focus-within:border-blue-500 dark:focus-within:border-[#38BDF8]">
          <input
            type="text"
            aria-label="Ask AI Assistant"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask me anything..."
            className="flex-1 min-w-0 bg-transparent px-2 py-1 text-xs text-slate-900 dark:text-[#F8FAFC] placeholder:text-slate-400 dark:placeholder:text-[#7B93B8] focus:outline-none"
          />
          <button
            type="submit"
            disabled={!input.trim() || loading}
            aria-label="Send query"
            className="w-7 h-7 rounded-lg bg-gradient-to-r from-[#0EA5E9] to-[#2563EB] text-white flex items-center justify-center hover:opacity-90 disabled:opacity-40 cursor-pointer shrink-0 shadow-sm"
          >
            <Send className="w-3.5 h-3.5" />
          </button>
        </div>
      </form>
    </aside>
  );
};
