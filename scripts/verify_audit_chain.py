"""Tamper-evident audit log hash chain writer and verifier."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

GENESIS_HASH = "0" * 64


def compute_audit_row_hash(
    *,
    prev_hash: str,
    tenant_id: str,
    thread_id: str,
    actor_id: str,
    approver_id: str | None,
    mcp_tool: str,
    tool_args_redacted: dict[str, Any],
    decision: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "tenant_id": tenant_id,
            "thread_id": thread_id,
            "actor_id": actor_id,
            "approver_id": approver_id,
            "mcp_tool": mcp_tool,
            "tool_args_redacted": tool_args_redacted,
            "decision": decision,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_log_entry(
    *,
    db_url: str,
    tenant_id: str,
    thread_id: str,
    actor_id: str,
    approver_id: str | None,
    policy_versions: list[str],
    mcp_tool: str,
    tool_args_redacted: dict[str, Any],
    decision: str,
) -> str:
    import psycopg

    with psycopg.connect(db_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(hashtext('audit_chain:' || %(tenant_id)s))",
                {"tenant_id": tenant_id},
            )
            cur.execute(
                """
                SELECT row_hash
                FROM compliance_audit_log
                WHERE tenant_id = %(tenant_id)s
                ORDER BY seq DESC
                LIMIT 1
                """,
                {"tenant_id": tenant_id},
            )
            last = cur.fetchone()
            prev_hash = last[0] if last else GENESIS_HASH
            row_hash = compute_audit_row_hash(
                prev_hash=prev_hash,
                tenant_id=tenant_id,
                thread_id=thread_id,
                actor_id=actor_id,
                approver_id=approver_id,
                mcp_tool=mcp_tool,
                tool_args_redacted=tool_args_redacted,
                decision=decision,
            )
            cur.execute(
                """
                INSERT INTO compliance_audit_log (
                    tenant_id, thread_id, actor_id, approver_id,
                    policy_versions, mcp_tool, tool_args_redacted,
                    decision, prev_hash, row_hash
                ) VALUES (
                    %(tenant_id)s, %(thread_id)s, %(actor_id)s, %(approver_id)s,
                    %(policy_versions)s, %(mcp_tool)s, %(tool_args_redacted)s::jsonb,
                    %(decision)s, %(prev_hash)s, %(row_hash)s
                )
                """,
                {
                    "tenant_id": tenant_id,
                    "thread_id": thread_id,
                    "actor_id": actor_id,
                    "approver_id": approver_id,
                    "policy_versions": policy_versions,
                    "mcp_tool": mcp_tool,
                    "tool_args_redacted": json.dumps(tool_args_redacted),
                    "decision": decision,
                    "prev_hash": prev_hash,
                    "row_hash": row_hash,
                },
            )
        conn.commit()
    return row_hash


def verify_audit_chain(
    *,
    db_url: str,
    tenant_id: str | None = None,
) -> tuple[bool, int, str | None]:
    import psycopg

    query = """
        SELECT id, tenant_id, thread_id, actor_id, approver_id,
               mcp_tool, tool_args_redacted, decision, prev_hash, row_hash
        FROM compliance_audit_log
    """
    params: dict[str, Any] = {}
    if tenant_id is not None:
        query += " WHERE tenant_id = %(tenant_id)s"
        params["tenant_id"] = tenant_id
    query += " ORDER BY tenant_id ASC, seq ASC"

    expected_prev: dict[str, str] = {}
    checked = 0
    with psycopg.connect(db_url) as conn, conn.cursor() as cur:
        cur.execute(query, params)
        for row in cur.fetchall():
            (
                row_id,
                t_id,
                thread_id,
                actor_id,
                approver_id,
                tool,
                args_raw,
                decision,
                prev_h,
                row_h,
            ) = row
            args_dict = dict(args_raw) if isinstance(args_raw, dict) else json.loads(args_raw)
            want_prev = expected_prev.get(t_id, GENESIS_HASH)
            if prev_h != want_prev:
                return False, checked, f"prev_hash mismatch at id={row_id}"
            recomputed = compute_audit_row_hash(
                prev_hash=prev_h,
                tenant_id=t_id,
                thread_id=thread_id,
                actor_id=actor_id,
                approver_id=approver_id,
                mcp_tool=tool,
                tool_args_redacted=args_dict,
                decision=decision,
            )
            if row_h != recomputed:
                return False, checked, f"row_hash mismatch at id={row_id}"
            expected_prev[t_id] = row_h
            checked += 1

    return True, checked, None


def main() -> int:
    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if not db_url:
        print("SENTINEL_DATABASE_URL not set", file=sys.stderr)
        return 1
    ok, count, err = verify_audit_chain(db_url=db_url)
    if not ok:
        print(f"AUDIT CHAIN TAMPER DETECTED: {err}", file=sys.stderr)
        return 1
    print(f"AUDIT CHAIN VERIFIED ({count} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
