import React, { useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  Send,
  Share2,
  Sparkles,
} from "lucide-react";
import { apiFetch } from "../../shared/api/client";
import {
  AiInsightSummary,
  AiQueryMatchedAsset,
  AiQueryResult,
  Asset,
  WorkspaceTab,
} from "../../shared/types/netvolt";
import { StatusLabel } from "../../shared/components/StatusLabel";

interface AiAssistantViewProps {
  assets: Asset[];
  userRole?: "admin" | "viewer" | null;
  onOpenAssetDrawer: (ipOrId: string) => void;
  onViewOnTopology: (assetIds: string[], targetTab?: WorkspaceTab) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

interface ConversationEntry {
  id: string;
  role: "user" | "assistant";
  text: string;
  engine?: "local" | "gemini";
  matchedAssets?: AiQueryMatchedAsset[];
  highlightIds?: string[];
  suggestedTab?: WorkspaceTab;
  followUps?: string[];
}

const SUGGESTED_QUESTIONS = [
  "Show all offline switches",
  "Show me all unknown devices",
  "Which subnet contains the most devices?",
  "Show devices with critical security findings",
  "What changed since the last discovery?",
  "Explain how this network is connected",
];

export const AiAssistantView: React.FC<AiAssistantViewProps> = ({
  assets,
  userRole = "admin",
  onOpenAssetDrawer,
  onViewOnTopology,
  onNavigate,
}) => {
  const [contextAssetId, setContextAssetId] = useState<string>("");
  const [insights, setInsights] = useState<AiInsightSummary[]>([]);
  const [aiConfig, setAiConfig] = useState<{
    enabled: boolean;
    model: string;
    local_nl_ready: boolean;
  }>({
    enabled: false,
    model: "gemini-4-hydrogen",
    local_nl_ready: true,
  });
  const [messages, setMessages] = useState<ConversationEntry[]>([
    {
      id: "init",
      role: "assistant",
      text: "Ask natural-language questions about your live NetVOLT SQLite topology, unknown devices, risky open ports, subnets, or configuration drift.",
      followUps: SUGGESTED_QUESTIONS.slice(0, 4),
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [auditOutput, setAuditOutput] = useState("");
  const [auditLoading, setAuditLoading] = useState(false);

  useEffect(() => {
    void Promise.all([
      apiFetch<{ enabled: boolean; model: string; local_nl_ready: boolean }>("/api/ai/status").catch(
        () => null
      ),
      apiFetch<{ insights: AiInsightSummary[] }>("/api/ai/insights").catch(() => null),
    ]).then(([cfg, ins]) => {
      if (cfg) setAiConfig(cfg);
      if (ins?.insights) setInsights(ins.insights);
    });
  }, [assets.length]);

  const submitQuestion = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || loading) return;
    setMessages((prev) => [...prev, { id: `u-${Date.now()}`, role: "user", text: q }]);
    setInput("");
    setLoading(true);
    try {
      const res = await apiFetch<AiQueryResult>("/api/ai/query", {
        method: "POST",
        body: JSON.stringify({
          question: q,
          selectedAssetId: contextAssetId || undefined,
          activeTab: "ai",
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
          highlightIds: res.highlight_asset_ids,
          suggestedTab: res.suggested_tab,
          followUps: res.follow_ups,
        },
      ]);
    } catch (err: any) {
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          role: "assistant",
          text: err?.message || "Failed to execute query",
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleFullAudit = async () => {
    if (userRole === "viewer" || auditLoading) return;
    setAuditLoading(true);
    setAuditOutput("");
    try {
      const res = await apiFetch<{ analysis: string }>("/api/ai/analyze", { method: "POST" });
      setAuditOutput(res.analysis);
    } catch (err: any) {
      setAuditOutput(err?.message || "Gemini analysis unavailable");
    } finally {
      setAuditLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-[#F8FAFC]">
            AI Network Intelligence
          </h1>
          <p className="text-sm text-slate-600 dark:text-[#94A3B8] mt-0.5">
            Offline deterministic natural-language engine over SQLite inventory, with optional {aiConfig.model} posture enrichment.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <StatusLabel
            tone={aiConfig.enabled ? "accent" : "nominal"}
            label={aiConfig.enabled ? `Local NL + ${aiConfig.model}` : "100% Offline NL Engine"}
          />
          {aiConfig.enabled && userRole !== "viewer" && (
            <button
              type="button"
              disabled={auditLoading}
              onClick={() => void handleFullAudit()}
              className="px-3.5 py-2 text-xs font-semibold rounded-xl bg-violet-600 dark:bg-[#A78BFA] text-white dark:text-[#040B1C] cursor-pointer disabled:opacity-60 inline-flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>{auditLoading ? "Running Posture Audit..." : "Generate Full AI Posture Report"}</span>
            </button>
          )}
        </div>
      </div>

      {auditOutput && (
        <div className="bg-white dark:bg-[#0A1838] border border-violet-400/40 rounded-2xl p-5 space-y-2">
          <div className="text-xs font-semibold text-violet-700 dark:text-[#A78BFA]">
            Gemini Topology &amp; Security Posture Brief
          </div>
          <pre className="text-xs text-slate-700 dark:text-[#E2E8F0] whitespace-pre-wrap max-h-72 overflow-y-auto font-sans leading-relaxed">
            {auditOutput}
          </pre>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Main Conversation Workspace */}
        <div className="lg:col-span-2 bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl flex flex-col min-h-[540px]">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-white/[0.06] flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-indigo-600 dark:text-[#A78BFA]" />
              <span className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
                Conversational Infrastructure Explorer
              </span>
            </div>
            <select
              aria-label="Context device for AI query"
              value={contextAssetId}
              onChange={(e) => setContextAssetId(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-lg max-w-[240px]"
            >
              <option value="">Context: Entire Network ({assets.length})</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.hostname || a.ip} ({a.ip})
                </option>
              ))}
            </select>
          </div>

          <div className="flex-1 overflow-y-auto p-5 space-y-4">
            {messages.map((m) => (
              <div key={m.id} className={m.role === "user" ? "flex justify-end" : "space-y-2.5"}>
                {m.role === "user" ? (
                  <div className="max-w-[78%] px-4 py-2.5 rounded-2xl rounded-br-sm bg-blue-600 dark:bg-[#2563EB] text-white text-xs leading-relaxed">
                    {m.text}
                  </div>
                ) : (
                  <div className="p-4 rounded-2xl rounded-tl-sm bg-slate-50 dark:bg-[#0F1E36] border border-slate-200 dark:border-[#38BDF8]/[0.16] space-y-3">
                    <div className="flex items-start gap-2.5 text-xs text-slate-800 dark:text-[#E2E8F0] leading-relaxed">
                      {m.matchedAssets && m.matchedAssets.length > 0 ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-500 dark:text-[#34D399] mt-0.5 shrink-0" />
                      ) : (
                        <Sparkles className="w-4 h-4 text-cyan-600 dark:text-[#38BDF8] mt-0.5 shrink-0" />
                      )}
                      <span className="whitespace-pre-wrap">{m.text}</span>
                    </div>

                    {m.matchedAssets && m.matchedAssets.length > 0 && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                        {m.matchedAssets.slice(0, 8).map((a) => (
                          <button
                            key={a.id}
                            type="button"
                            onClick={() => onOpenAssetDrawer(a.ip)}
                            className="text-left p-2.5 rounded-xl bg-white dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] hover:border-cyan-500/45 dark:hover:border-[#38BDF8]/45 cursor-pointer transition-colors"
                          >
                            <div className="text-xs font-mono font-semibold text-cyan-700 dark:text-[#38BDF8] truncate">
                              {a.ip} {a.hostname && a.hostname !== a.ip ? `· ${a.hostname}` : ""}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-[#94A3B8] truncate">
                              {a.reason || `${a.vendor} · ${a.os}`}
                            </div>
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="flex items-center gap-2 flex-wrap">
                      {m.highlightIds && m.highlightIds.length > 0 && (
                        <button
                          type="button"
                          onClick={() => onViewOnTopology(m.highlightIds || [], "topology")}
                          className="px-3 py-1.5 rounded-xl border border-cyan-500/40 bg-white dark:bg-[#112654] text-xs font-medium text-cyan-700 dark:text-[#38BDF8] inline-flex items-center gap-1.5 cursor-pointer"
                        >
                          <Share2 className="w-3.5 h-3.5" />
                          <span>View on Topology ({m.highlightIds.length})</span>
                        </button>
                      )}
                      {m.suggestedTab && m.suggestedTab !== "ai" && m.suggestedTab !== "topology" && (
                        <button
                          type="button"
                          onClick={() => onNavigate(m.suggestedTab!)}
                          className="px-3 py-1.5 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.18] bg-white dark:bg-[#112654] text-xs font-medium text-slate-700 dark:text-[#E2E8F0] cursor-pointer"
                        >
                          Open {m.suggestedTab}
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            ))}
            {loading && (
              <div className="text-xs text-slate-500 dark:text-[#94A3B8] animate-pulse">
                Querying local inventory, links, FDB, and change events...
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void submitQuestion(input);
            }}
            className="p-4 border-t border-slate-200 dark:border-white/[0.06]"
          >
            <div className="flex items-center gap-2 bg-slate-50 dark:bg-[#050E22] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-xl p-1.5 focus-within:border-cyan-500 dark:focus-within:border-[#38BDF8]">
              <input
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Ask a question about switches, unknown endpoints, subnets, risky ports, or drift..."
                className="flex-1 bg-transparent px-2.5 py-1.5 text-xs text-slate-900 dark:text-[#F8FAFC] focus:outline-none"
              />
              <button
                type="submit"
                disabled={!input.trim() || loading}
                className="px-3.5 py-2 rounded-lg bg-blue-600 dark:bg-[#2563EB] text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
              >
                <Send className="w-3.5 h-3.5" />
                <span>Ask</span>
              </button>
            </div>
          </form>
        </div>

        {/* Right: Suggested Prompts & Proactive Network Insights */}
        <div className="space-y-5">
          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Suggested Questions
            </h2>
            <div className="space-y-1.5">
              {SUGGESTED_QUESTIONS.map((q) => (
                <button
                  key={q}
                  type="button"
                  onClick={() => void submitQuestion(q)}
                  className="w-full text-left px-3 py-2 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#050E22] hover:border-cyan-500/45 text-xs text-slate-700 dark:text-[#E2E8F0] cursor-pointer transition-colors"
                >
                  {q}
                </button>
              ))}
            </div>
          </div>

          <div className="bg-white dark:bg-[#0A1838] border border-slate-200 dark:border-[#38BDF8]/[0.16] rounded-2xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-[#F8FAFC]">
              Live Network Insights ({insights.length})
            </h2>
            {insights.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-[#94A3B8]">
                No anomalies flagged yet. Run discovery sweeps to generate live topology and security recommendations.
              </p>
            ) : (
              <div className="space-y-2.5">
                {insights.map((ins) => (
                  <div
                    key={ins.id}
                    className="p-3 rounded-xl border border-slate-200 dark:border-[#38BDF8]/[0.16] bg-slate-50/70 dark:bg-[#050E22] space-y-1.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900 dark:text-[#F8FAFC]">
                        {ins.title}
                      </span>
                      <StatusLabel
                        tone={
                          ins.severity === "critical"
                            ? "critical"
                            : ins.severity === "warning"
                            ? "warning"
                            : "nominal"
                        }
                        label={ins.severity}
                      />
                    </div>
                    <p className="text-[11px] text-slate-600 dark:text-[#94A3B8]">{ins.summary}</p>
                    <button
                      type="button"
                      onClick={() => {
                        if (ins.highlight_asset_ids?.length) {
                          onViewOnTopology(ins.highlight_asset_ids, ins.target_tab || "topology");
                        } else if (ins.target_tab) {
                          onNavigate(ins.target_tab);
                        }
                      }}
                      className="text-[11px] font-medium text-cyan-700 dark:text-[#38BDF8] hover:underline cursor-pointer"
                    >
                      {ins.action_label || "Investigate"} →
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
