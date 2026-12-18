"""actions_mcp: Write-Protected Stateless Streamable HTTP MCP v2 Server (3 tools)."""
from __future__ import annotations

import json
import os
from typing import Any

from apps.api.authx_middleware import AuthContext
from mcp_servers.common import CITATION_PATTERN, McpToolSpec, create_stateless_mcp_app

AUTO_APPROVE_THRESHOLD_USD = 500.0
APPROVER_ROLES = ("approver", "admin")
WRITE_ROLES = ("analyst", "approver", "admin")


def _db_url() -> str | None:
    return os.getenv("SENTINEL_DATABASE_URL")


def _check_idempotency(cur: Any, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
    cur.execute(
        "SELECT result_json, status FROM idempotency_records WHERE idempotency_key = %(key)s AND tenant_id = %(tenant_id)s",
        {"key": idempotency_key, "tenant_id": tenant_id},
    )
    row = cur.fetchone()
    if row:
        if row[1] == "SUPERSEDED":
            raise ValueError("Idempotency key was superseded by edit_amount")
        data = dict(row[0]) if isinstance(row[0], dict) else json.loads(row[0])
        data["idempotent_replay"] = True
        return data
    return None


def _save_idempotency(cur: Any, tenant_id: str, idempotency_key: str, mcp_tool: str, result: dict[str, Any]) -> None:
    cur.execute(
        """
        INSERT INTO idempotency_records (idempotency_key, tenant_id, mcp_tool, result_json)
        VALUES (%(key)s, %(tenant_id)s, %(tool)s, %(res)s::jsonb)
        ON CONFLICT (idempotency_key) DO NOTHING
        """,
        {"key": idempotency_key, "tenant_id": tenant_id, "tool": mcp_tool, "res": json.dumps(result)},
    )


async def issue_refund(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    txn_id = str(args.get("txn_id") or "").strip()
    reason_code = str(args.get("reason_code") or "").strip()
    idempotency_key = str(args.get("idempotency_key") or "").strip()
    amount = float(args.get("amount", 0))
    if not txn_id or not reason_code or not idempotency_key or amount <= 0:
        raise ValueError("txn_id, positive amount, reason_code, and idempotency_key are required")
    if amount > AUTO_APPROVE_THRESHOLD_USD and ctx.role not in APPROVER_ROLES:
        raise PermissionError(f"Refund amount ${amount:.2f} exceeds ${AUTO_APPROVE_THRESHOLD_USD:.2f}; requires approver or admin role")
    db_url = _db_url()
    if db_url:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%(key)s))", {"key": idempotency_key})
            replay = _check_idempotency(cur, ctx.tenant_id, idempotency_key)
            if replay is not None:
                return replay
            cur.execute(
                """
                UPDATE disputes_ledger SET status = 'REFUNDED', amount = %(amount)s, idempotency_key = %(key)s, updated_at = now()
                WHERE tenant_id = %(tenant_id)s AND txn_id = %(txn_id)s RETURNING id
                """,
                {"amount": amount, "key": idempotency_key, "tenant_id": ctx.tenant_id, "txn_id": txn_id},
            )
            if not cur.fetchone():
                cur.execute(
                    """
                    INSERT INTO disputes_ledger (tenant_id, txn_id, customer_id, merchant_id, amount, currency, status, idempotency_key)
                    VALUES (%(tenant_id)s, %(txn_id)s, 'unknown', 'unknown', %(amount)s, 'USD', 'REFUNDED', %(key)s)
                    """,
                    {"tenant_id": ctx.tenant_id, "txn_id": txn_id, "amount": amount, "key": idempotency_key},
                )
            result = {"status": "REFUNDED", "txn_id": txn_id, "amount": amount, "reason_code": reason_code, "idempotency_key": idempotency_key, "idempotent_replay": False}
            _save_idempotency(cur, ctx.tenant_id, idempotency_key, "issue_refund", result)
            conn.commit()
        return result
    return {"status": "REFUNDED", "txn_id": txn_id, "amount": amount, "reason_code": reason_code, "idempotency_key": idempotency_key, "idempotent_replay": False}


async def flag_account_for_fraud(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    if ctx.role not in APPROVER_ROLES:
        raise PermissionError("flag_account_for_fraud requires approver or admin role")
    customer_id = str(args.get("customer_id") or "").strip()
    severity = str(args.get("severity") or "").strip()
    evidence_summary = str(args.get("evidence_summary") or "").strip()
    idempotency_key = str(args.get("idempotency_key") or "").strip()
    if not customer_id or not severity or not evidence_summary or not idempotency_key:
        raise ValueError("customer_id, severity, evidence_summary, and idempotency_key are required")
    db_url = _db_url()
    if db_url:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            replay = _check_idempotency(cur, ctx.tenant_id, idempotency_key)
            if replay is not None:
                return replay
            cur.execute(
                """
                INSERT INTO fraud_flags (tenant_id, customer_id, severity, evidence_summary, idempotency_key)
                VALUES (%(tenant_id)s, %(customer_id)s, %(severity)s, %(evidence)s, %(key)s)
                ON CONFLICT (idempotency_key) DO NOTHING
                """,
                {"tenant_id": ctx.tenant_id, "customer_id": customer_id, "severity": severity, "evidence": evidence_summary, "key": idempotency_key},
            )
            result = {"status": "ACCOUNT_HOLD", "customer_id": customer_id, "severity": severity, "idempotency_key": idempotency_key, "idempotent_replay": False}
            _save_idempotency(cur, ctx.tenant_id, idempotency_key, "flag_account_for_fraud", result)
            conn.commit()
        return result
    return {"status": "ACCOUNT_HOLD", "customer_id": customer_id, "severity": severity, "idempotency_key": idempotency_key, "idempotent_replay": False}


async def post_dispute_resolution_note(args: dict[str, Any], ctx: AuthContext, traceparent: str) -> dict[str, Any]:
    dispute_id = str(args.get("dispute_id") or "").strip()
    status_val = str(args.get("status") or "").strip()
    citations = args.get("citations") or []
    idempotency_key = str(args.get("idempotency_key") or "").strip()
    if not dispute_id or not status_val or not idempotency_key:
        raise ValueError("dispute_id, status, and idempotency_key are required")
    if not isinstance(citations, list) or not citations:
        raise ValueError("At least one [doc_id, p.N] citation is required")
    for cite in citations:
        if not isinstance(cite, str) or not CITATION_PATTERN.match(cite.strip()):
            raise ValueError(f"Invalid citation format '{cite}'; expected [doc_id, p.N]")
    db_url = _db_url()
    if db_url:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            replay = _check_idempotency(cur, ctx.tenant_id, idempotency_key)
            if replay is not None:
                return replay
            cur.execute(
                "UPDATE disputes_ledger SET status = %(status)s, updated_at = now() WHERE tenant_id = %(tenant_id)s AND id::text = %(dispute_id)s",
                {"status": status_val, "tenant_id": ctx.tenant_id, "dispute_id": dispute_id},
            )
            result = {"status": status_val, "dispute_id": dispute_id, "citations": citations, "idempotency_key": idempotency_key, "idempotent_replay": False}
            _save_idempotency(cur, ctx.tenant_id, idempotency_key, "post_dispute_resolution_note", result)
            conn.commit()
        return result
    return {"status": status_val, "dispute_id": dispute_id, "citations": citations, "idempotency_key": idempotency_key, "idempotent_replay": False}


ACTIONS_TOOLS = [
    McpToolSpec(
        name="issue_refund",
        description="Commits refund once; enforces approver or admin role if amount exceeds threshold.",
        input_schema={"type": "object", "properties": {"txn_id": {"type": "string"}, "amount": {"type": "number", "exclusiveMinimum": 0}, "reason_code": {"type": "string"}, "idempotency_key": {"type": "string"}}, "required": ["txn_id", "amount", "reason_code", "idempotency_key"], "additionalProperties": False},
        allowed_roles=WRITE_ROLES,
        handler=issue_refund,
    ),
    McpToolSpec(
        name="flag_account_for_fraud",
        description="Places account hold and opens a compliance review ticket (approver/admin only).",
        input_schema={"type": "object", "properties": {"customer_id": {"type": "string"}, "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]}, "evidence_summary": {"type": "string"}, "idempotency_key": {"type": "string"}}, "required": ["customer_id", "severity", "evidence_summary", "idempotency_key"], "additionalProperties": False},
        allowed_roles=APPROVER_ROLES,
        handler=flag_account_for_fraud,
    ),
    McpToolSpec(
        name="post_dispute_resolution_note",
        description="Updates dispute status with mandatory regex-validated [doc_id, p.N] citations.",
        input_schema={"type": "object", "properties": {"dispute_id": {"type": "string"}, "status": {"type": "string"}, "citations": {"type": "array", "items": {"type": "string"}, "minItems": 1}, "idempotency_key": {"type": "string"}}, "required": ["dispute_id", "status", "citations", "idempotency_key"], "additionalProperties": False},
        allowed_roles=WRITE_ROLES,
        handler=post_dispute_resolution_note,
    ),
]

app = create_stateless_mcp_app(server_name="actions_mcp", tools=ACTIONS_TOOLS)
