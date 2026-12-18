"""ledger_mcp: Read-Only Stateless Streamable HTTP MCP v2 Server (4 tools)."""
from __future__ import annotations

import os
from typing import Any

from apps.api.authx_middleware import AuthContext
from mcp_servers.common import McpToolSpec, create_stateless_mcp_app, scan_prompt_injection, wrap_untrusted_record
from services.rag_engine.retriever import HybridRagEngine

READ_ROLES = ("analyst", "approver", "admin")
_rag_engine = HybridRagEngine()


def _db_url() -> str | None:
    return os.getenv("SENTINEL_DATABASE_URL")


async def get_transaction_details(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    txn_id = str(args.get("txn_id") or "").strip()
    if not txn_id:
        raise ValueError("txn_id is required")
    db_url = _db_url()
    if db_url:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT txn_id, customer_id, merchant_id, amount, currency,
                       status, customer_notes, created_at
                FROM disputes_ledger
                WHERE tenant_id = %(tenant_id)s AND txn_id = %(txn_id)s
                ORDER BY created_at DESC LIMIT 1
                """,
                {"tenant_id": ctx.tenant_id, "txn_id": txn_id},
            )
            row = cur.fetchone()
            if row:
                notes = row[6] or ""
                inj, _ = scan_prompt_injection(notes)
                return {
                    "found": True,
                    "txn_id": row[0],
                    "customer_id": row[1],
                    "merchant_id": row[2],
                    "amount": float(row[3]),
                    "currency": row[4],
                    "status": row[5],
                    "customer_notes": wrap_untrusted_record(notes),
                    "injection_detected": inj,
                    "created_at": row[7].isoformat() if row[7] else None,
                }
    return {"found": False, "txn_id": txn_id, "customer_notes": wrap_untrusted_record(""), "injection_detected": False}


async def list_customer_disputes(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    customer_id = str(args.get("customer_id") or "").strip()
    if not customer_id:
        raise ValueError("customer_id is required")
    limit = min(max(int(args.get("limit", 10)), 1), 50)
    disputes: list[dict[str, Any]] = []
    db_url = _db_url()
    if db_url:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, txn_id, merchant_id, amount, currency, status, created_at
                FROM disputes_ledger
                WHERE tenant_id = %(tenant_id)s AND customer_id = %(customer_id)s
                  AND created_at >= now() - interval '90 days'
                ORDER BY created_at DESC LIMIT %(limit)s
                """,
                {"tenant_id": ctx.tenant_id, "customer_id": customer_id, "limit": limit},
            )
            for row in cur.fetchall():
                disputes.append(
                    {
                        "dispute_id": str(row[0]),
                        "txn_id": row[1],
                        "merchant_id": row[2],
                        "amount": float(row[3]),
                        "currency": row[4],
                        "status": row[5],
                        "created_at": row[6].isoformat() if row[6] else None,
                    }
                )
    return {"customer_id": customer_id, "disputes_90d_count": len(disputes), "disputes": disputes}


async def get_merchant_sla(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    merchant_id = str(args.get("merchant_id") or "").strip()
    if not merchant_id:
        raise ValueError("merchant_id is required")
    return {
        "merchant_id": merchant_id,
        "refund_window_days": 30,
        "auto_approve_threshold_usd": 500.0,
        "approver_escalation_threshold_usd": 500.0,
        "currency": "USD",
    }


async def search_policy_kb(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        raise ValueError("query is required")
    result = _rag_engine.retrieve(
        tenant_id=ctx.tenant_id,
        role=ctx.role,
        query=query,
        jurisdiction=args.get("jurisdiction"),
        language=args.get("language"),
        top_k=5,
    )
    return {
        "abstained": result.abstained,
        "reason": result.reason,
        "max_reranker_score": result.max_reranker_score,
        "citations": result.citations,
        "chunks": [
            {"doc_id": c.doc_id, "page_num": c.page_num, "citation": c.citation, "reranker_score": c.reranker_score, "content": c.content}
            for c in result.chunks
        ],
    }


LEDGER_TOOLS = [
    McpToolSpec(
        name="get_transaction_details",
        description="Fetches settlement status, merchant metadata, amount, currency, and <untrusted_record> wrapped notes.",
        input_schema={"type": "object", "properties": {"txn_id": {"type": "string"}}, "required": ["txn_id"], "additionalProperties": False},
        allowed_roles=READ_ROLES,
        handler=get_transaction_details,
    ),
    McpToolSpec(
        name="list_customer_disputes",
        description="Retrieves recent chargebacks and 90-day dispute frequency for a customer.",
        input_schema={"type": "object", "properties": {"customer_id": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}}, "required": ["customer_id"], "additionalProperties": False},
        allowed_roles=READ_ROLES,
        handler=list_customer_disputes,
    ),
    McpToolSpec(
        name="get_merchant_sla",
        description="Returns merchant refund windows and tenant auto-approval vs. approver-escalation thresholds.",
        input_schema={"type": "object", "properties": {"merchant_id": {"type": "string"}}, "required": ["merchant_id"], "additionalProperties": False},
        allowed_roles=READ_ROLES,
        handler=get_merchant_sla,
    ),
    McpToolSpec(
        name="search_policy_kb",
        description="Executes tenant/role-scoped Hybrid RAG + reranking; returns cited chunks and confidence.",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}, "jurisdiction": {"type": "string"}, "language": {"type": "string"}}, "required": ["query"], "additionalProperties": False},
        allowed_roles=READ_ROLES,
        handler=search_policy_kb,
    ),
]

app = create_stateless_mcp_app(server_name="ledger_mcp", tools=LEDGER_TOOLS)
