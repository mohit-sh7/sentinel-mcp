import { useMemo, useState } from "react";
import {
  ShieldCheck,
  Send,
  FileText,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Edit3,
  Upload,
} from "lucide-react";
import { decodeJwtClaims, streamSse } from "./sse";

interface ChatMessage {
  id: string;
  role: "user" | "assistant" | "system";
  text: string;
  citations?: string[];
  traceparent?: string;
}

interface HitlPending {
  thread_id: string;
  tenant_id: string;
  proposed_action: {
    tool: string;
    arguments: Record<string, unknown>;
  };
  citations: string[];
}

const API_BASE = "/api";

export default function App() {
  const [jwtToken, setJwtToken] = useState("");
  const [approverJwt, setApproverJwt] = useState("");
  const [prompt, setPrompt] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [pendingHitl, setPendingHitl] = useState<HitlPending | null>(null);
  const [editAmount, setEditAmount] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [selectedCitation, setSelectedCitation] = useState<string | null>(null);
  const [citationDetail, setCitationDetail] = useState<string>("");
  const [policyDocId, setPolicyDocId] = useState("refund_policy_v1");
  const [policyText, setPolicyText] = useState("");
  const [ingestStatus, setIngestStatus] = useState("");

  const claims = useMemo(() => decodeJwtClaims(jwtToken), [jwtToken]);

  async function handleSend() {
    if (!prompt.trim() || !jwtToken.trim() || streaming) return;
    const tenantPrefix = claims.tenant_id || "tenant-a";
    const threadId = `${tenantPrefix}:${crypto.randomUUID()}`;
    const userMsg: ChatMessage = { id: crypto.randomUUID(), role: "user", text: prompt };
    setMessages((prev) => [...prev, userMsg]);
    setPrompt("");
    setStreaming(true);

    let traceparent = "";
    try {
      await streamSse(
        `${API_BASE}/v1/chat/stream`,
        jwtToken.trim(),
        { thread_id: threadId, message: userMsg.text },
        ({ event, data }) => {
          if (event === "meta") {
            traceparent = String(data.traceparent ?? "");
          } else if (event === "tool_start") {
            setMessages((prev) => [
              ...prev,
              { id: crypto.randomUUID(), role: "system", text: `Calling ${data.server}...` },
            ]);
          } else if (event === "token") {
            setMessages((prev) => [
              ...prev,
              {
                id: crypto.randomUUID(),
                role: "assistant",
                text: String(data.text ?? ""),
                citations: Array.isArray(data.citations) ? (data.citations as string[]) : [],
                traceparent,
              },
            ]);
          } else if (event === "hitl_interrupt") {
            setPendingHitl(data as unknown as HitlPending);
            const amt = (data.proposed_action as { arguments?: { amount?: number } })?.arguments?.amount;
            if (amt !== undefined) setEditAmount(String(amt));
          } else if (event === "error") {
            setMessages((prev) => [
              ...prev,
              { id: crypto.randomUUID(), role: "system", text: `Error: ${data.message ?? data.error ?? "Unknown"}` },
            ]);
          }
        }
      );
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { id: crypto.randomUUID(), role: "system", text: (err as Error).message },
      ]);
    } finally {
      setStreaming(false);
    }
  }

  async function handleHitlDecision(decision: "approve" | "edit_amount" | "reject") {
    if (!pendingHitl) return;
    const tokenForResume = (approverJwt || jwtToken).trim();
    if (!tokenForResume) return;

    const payload: Record<string, unknown> = {
      decision,
      approver_jwt: tokenForResume,
      approver_decision_id: crypto.randomUUID(),
    };
    if (decision === "edit_amount") {
      payload.edit_amount = Number(editAmount);
    }
    if (decision === "reject" && rejectReason.trim()) {
      payload.reason = rejectReason.trim();
    }

    try {
      await streamSse(
        `${API_BASE}/v1/hitl/${encodeURIComponent(pendingHitl.thread_id)}/resume`,
        jwtToken.trim(),
        payload,
        ({ event, data }) => {
          if (event === "tool_result") {
            setMessages((prev) => [
              ...prev,
              {
                id: crypto.randomUUID(),
                role: "assistant",
                text: `Action executed: ${JSON.stringify(data)}`,
              },
            ]);
          } else if (event === "audit_complete") {
            setMessages((prev) => [
              ...prev,
              {
                id: crypto.randomUUID(),
                role: "system",
                text: `Audit logged (${data.audit_status}) for thread ${data.thread_id}`,
              },
            ]);
            setPendingHitl(null);
          } else if (event === "error") {
            setMessages((prev) => [
              ...prev,
              {
                id: crypto.randomUUID(),
                role: "system",
                text: `BLOCKED_AUTH / Error: ${JSON.stringify(data)}`,
              },
            ]);
            setPendingHitl(null);
          }
        }
      );
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { id: crypto.randomUUID(), role: "system", text: (err as Error).message },
      ]);
    }
  }

  async function handleInspectCitation(cite: string) {
    setSelectedCitation(cite);
    setCitationDetail("Loading policy chunk...");
    try {
      const res = await fetch(`${API_BASE}/v1/rag/search`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${jwtToken.trim()}`,
        },
        body: JSON.stringify({ query: cite, top_k: 3 }),
      });
      const data = await res.json();
      const first = data.chunks?.[0];
      setCitationDetail(
        first
          ? `${first.citation} (score: ${first.reranker_score})\n\n${first.content}`
          : "No matching chunk returned (abstained or insufficient evidence)."
      );
    } catch (err) {
      setCitationDetail((err as Error).message);
    }
  }

  async function handleIngestPolicy() {
    if (!policyText.trim() || !jwtToken.trim()) return;
    setIngestStatus("Ingesting & redacting PII...");
    try {
      const res = await fetch(`${API_BASE}/v1/policies/ingest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${jwtToken.trim()}`,
        },
        body: JSON.stringify({
          doc_id: policyDocId,
          pages: [[1, policyText]],
        }),
      });
      const data = await res.json();
      setIngestStatus(
        res.ok
          ? `Prepared ${data.chunks_count} chunk(s); redacted: ${(data.redacted_entities || []).join(", ") || "none"}`
          : `Error ${res.status}: ${JSON.stringify(data)}`
      );
    } catch (err) {
      setIngestStatus((err as Error).message);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800 bg-slate-900/70 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-6 h-6 text-emerald-400" />
          <div>
            <h1 className="text-lg font-semibold tracking-tight">SentinelMCP</h1>
            <p className="text-xs text-slate-400">Governed Agentic RAG &amp; HITL Operations Copilot</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="password"
            value={jwtToken}
            onChange={(e) => setJwtToken(e.target.value)}
            placeholder="Paste AuthX 15m Bearer JWT..."
            className="w-72 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          {claims.tenant_id && (
            <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-3 py-1 text-xs text-emerald-300">
              tenant: {claims.tenant_id} · role: {claims.role ?? "viewer"}
            </span>
          )}
        </div>
      </header>

      <main className="flex-1 grid grid-cols-1 lg:grid-cols-3 gap-6 p-6 max-w-7xl w-full mx-auto">
        <section className="lg:col-span-2 flex flex-col rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden">
          <div className="border-b border-slate-800 px-4 py-3 text-sm font-medium text-slate-300">
            SSE Copilot Chat
          </div>
          <div className="flex-1 p-4 space-y-4 overflow-y-auto min-h-[380px] max-h-[540px]">
            {messages.length === 0 && (
              <p className="text-sm text-slate-500">
                Paste an AuthX JWT above and ask a policy question or propose a refund (e.g. &quot;Please issue refund of 750 for txn_1042&quot;).
              </p>
            )}
            {messages.map((m) => (
              <div
                key={m.id}
                className={`rounded-lg p-3 text-sm ${
                  m.role === "user"
                    ? "bg-emerald-600/20 border border-emerald-500/30 ml-12"
                    : m.role === "system"
                      ? "bg-slate-800/70 text-slate-400 text-xs"
                      : "bg-slate-800 border border-slate-700 mr-12"
                }`}
              >
                <p className="whitespace-pre-wrap">{m.text}</p>
                {m.citations && m.citations.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {m.citations.map((c) => (
                      <button
                        key={c}
                        onClick={() => handleInspectCitation(c)}
                        className="inline-flex items-center gap-1 rounded-md bg-sky-500/15 border border-sky-500/30 px-2 py-0.5 text-xs text-sky-300 hover:bg-sky-500/25"
                      >
                        <FileText className="w-3 h-3" />
                        {c}
                      </button>
                    ))}
                  </div>
                )}
                {m.traceparent && (
                  <p className="mt-1 text-[10px] text-slate-500 font-mono">trace: {m.traceparent}</p>
                )}
              </div>
            ))}
          </div>
          <div className="border-t border-slate-800 p-3 flex gap-2">
            <input
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSend()}
              placeholder="Ask policy KB or propose governed action..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
            />
            <button
              onClick={handleSend}
              disabled={streaming || !jwtToken.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
            >
              <Send className="w-4 h-4" />
              Send
            </button>
          </div>
        </section>

        <aside className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-medium text-amber-300">
              <AlertTriangle className="w-4 h-4" />
              HITL Approval Queue
            </div>
            {!pendingHitl ? (
              <p className="text-xs text-slate-500">No pending write actions awaiting human approval.</p>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono space-y-1">
                  <div>tool: {pendingHitl.proposed_action.tool}</div>
                  <div>thread: {pendingHitl.thread_id}</div>
                  <pre className="text-slate-300 overflow-x-auto">
                    {JSON.stringify(pendingHitl.proposed_action.arguments, null, 2)}
                  </pre>
                </div>
                <input
                  type="password"
                  value={approverJwt}
                  onChange={(e) => setApproverJwt(e.target.value)}
                  placeholder="Fresh approver_jwt (optional if same)"
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                />
                <div className="flex gap-2">
                  <input
                    type="number"
                    value={editAmount}
                    onChange={(e) => setEditAmount(e.target.value)}
                    placeholder="Amount"
                    className="w-24 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs"
                  />
                  <input
                    value={rejectReason}
                    onChange={(e) => setRejectReason(e.target.value)}
                    placeholder="Reject reason"
                    className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs"
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => handleHitlDecision("approve")}
                    className="inline-flex items-center gap-1 rounded bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                  </button>
                  <button
                    onClick={() => handleHitlDecision("edit_amount")}
                    className="inline-flex items-center gap-1 rounded bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-500"
                  >
                    <Edit3 className="w-3.5 h-3.5" /> Edit Amount
                  </button>
                  <button
                    onClick={() => handleHitlDecision("reject")}
                    className="inline-flex items-center gap-1 rounded bg-rose-600 px-3 py-1.5 font-medium text-white hover:bg-rose-500"
                  >
                    <XCircle className="w-3.5 h-3.5" /> Reject
                  </button>
                </div>
              </div>
            )}
          </div>

          {selectedCitation && (
            <div className="rounded-xl border border-sky-500/30 bg-slate-900/60 p-4 space-y-2">
              <div className="flex items-center justify-between text-xs font-medium text-sky-300">
                <span>Citation Evidence: {selectedCitation}</span>
                <button onClick={() => setSelectedCitation(null)} className="text-slate-400 hover:text-white">
                  Close
                </button>
              </div>
              <pre className="text-xs text-slate-300 whitespace-pre-wrap">{citationDetail}</pre>
            </div>
          )}

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
              <Upload className="w-4 h-4 text-sky-400" />
              Policy Upload (Presidio PII Redacted)
            </div>
            <input
              value={policyDocId}
              onChange={(e) => setPolicyDocId(e.target.value)}
              placeholder="doc_id"
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
            />
            <textarea
              rows={3}
              value={policyText}
              onChange={(e) => setPolicyText(e.target.value)}
              placeholder="Paste policy page text (emails/cards/phones auto-redacted)..."
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
            />
            <button
              onClick={handleIngestPolicy}
              disabled={!jwtToken.trim() || !policyText.trim()}
              className="w-full rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
            >
              Ingest &amp; Redact PII
            </button>
            {ingestStatus && <p className="text-xs text-slate-400">{ingestStatus}</p>}
          </div>
        </aside>
      </main>
    </div>
  );
}
