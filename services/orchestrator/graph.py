"""Cyclic LangGraph HITL Orchestrator with AsyncPostgresSaver & live AuthX JIT re-verification."""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from typing import Any, Literal, TypedDict

import httpx
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, Field

from apps.api.authx_middleware import decode_authx_jwt, mint_mcp_token
from mcp_servers.common import MCP_PROTOCOL_VERSION, scan_prompt_injection

RECURSION_LIMIT = 8
AUTO_APPROVE_THRESHOLD_USD = 500.0
SENSITIVE_KEYS = {"approver_jwt", "actor_jwt", "authorization", "token"}


def scrub_sensitive_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: scrub_sensitive_fields(v)
            for k, v in value.items()
            if k.lower() not in SENSITIVE_KEYS
        }
    if isinstance(value, list):
        return [scrub_sensitive_fields(item) for item in value]
    return value


def compute_idempotency_key(
    *,
    thread_id: str,
    checkpoint_id: str,
    tool_name: str,
    final_args: dict[str, Any],
    approver_decision_id: str,
) -> str:
    clean_args = {k: v for k, v in final_args.items() if k != "idempotency_key"}
    canonical = json.dumps(
        {
            "thread_id": thread_id,
            "checkpoint_id": checkpoint_id,
            "tool_name": tool_name,
            "final_args": clean_args,
            "approver_decision_id": approver_decision_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HITLApprovalDecision(BaseModel):
    decision: Literal["approve", "edit_amount", "reject"]
    approver_jwt: str = Field(..., min_length=1)
    edit_amount: float | None = Field(default=None, gt=0)
    approver_decision_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    reason: str | None = None


class SentinelState(TypedDict, total=False):
    thread_id: str
    action_checkpoint_id: str
    tenant_id: str
    actor_id: str
    actor_jwt: str
    user_message: str
    traceparent: str
    blocked_injection: bool
    read_calls_done: bool
    tool_outputs: dict[str, Any]
    proposed_write: dict[str, Any] | None
    superseded_idempotency_keys: list[str]
    hitl_decision: dict[str, Any] | None
    execution_result: dict[str, Any] | None
    final_response: str
    citations: list[str]
    audit_status: str


def _ledger_mcp_url() -> str:
    return os.getenv("LEDGER_MCP_URL", "http://ledger-mcp:8001/mcp")


def _actions_mcp_url() -> str:
    return os.getenv("ACTIONS_MCP_URL", "http://actions-mcp:8002/mcp")


def _authx_base_url() -> str:
    return os.getenv("AUTHX_BASE_URL", "http://authx-app:3000").rstrip("/")


def validate_thread_id(thread_id: str) -> str:
    if not thread_id or len(thread_id) >= 255:
        raise ValueError("thread_id must be 1..254 characters ({tenant_slug}:{uuid7})")
    return thread_id


async def _call_mcp_tool(
    url: str,
    jwt_token: str,
    tool_name: str,
    arguments: dict[str, Any],
    traceparent: str,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex[:12],
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
            "_meta": {"traceparent": traceparent},
        },
    }
    headers = {
        "Authorization": f"Bearer {jwt_token}",
        "Mcp-Method": "tools/call",
        "Mcp-Name": tool_name,
        "Mcp-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Traceparent": traceparent,
    }
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(url, json=payload, headers=headers)
    data = resp.json()
    if resp.status_code >= 400 or "error" in data:
        err = data.get("error", {})
        raise PermissionError(err.get("message", f"MCP tool {tool_name} failed ({resp.status_code})"))
    return data.get("result", {}).get("structuredContent", {})


async def input_guardrail(state: SentinelState) -> dict[str, Any]:
    validate_thread_id(state["thread_id"])
    is_inj, pattern = scan_prompt_injection(state.get("user_message", ""))
    if is_inj:
        return {
            "blocked_injection": True,
            "final_response": f"Request blocked by input_guardrail (policy: {pattern}).",
            "citations": [],
        }
    return {"blocked_injection": False}


async def planner_agent(state: SentinelState) -> dict[str, Any]:
    if state.get("blocked_injection"):
        return {"proposed_write": None}
    msg = state.get("user_message", "")
    lower = msg.lower()
    if not state.get("read_calls_done"):
        return {"read_calls_done": False}
    if "refund" in lower:
        txn_match = re.search(r"\b(txn[_-]?[a-z0-9]+)\b", msg, re.IGNORECASE)
        amt_match = re.search(r"\$?\s*(\d+(?:\.\d{1,2})?)", msg)
        txn_id = txn_match.group(1) if txn_match else "txn_demo_001"
        amount = float(amt_match.group(1)) if amt_match else 100.0
        checkpoint_id = state.get("action_checkpoint_id") or uuid.uuid4().hex
        base_args = {
            "txn_id": txn_id,
            "amount": amount,
            "reason_code": "DUPLICATE_OR_POLICY_REFUND",
        }
        idem_key = compute_idempotency_key(
            thread_id=state["thread_id"],
            checkpoint_id=checkpoint_id,
            tool_name="issue_refund",
            final_args=base_args,
            approver_decision_id="pending",
        )
        return {
            "action_checkpoint_id": checkpoint_id,
            "proposed_write": {
                "tool": "issue_refund",
                "arguments": {**base_args, "idempotency_key": idem_key},
            },
        }
    return {"proposed_write": None}


async def parallel_mcp_reader(state: SentinelState) -> dict[str, Any]:
    msg = state.get("user_message", "")
    actor_ctx = decode_authx_jwt(state["actor_jwt"])
    ledger_token = mint_mcp_token(actor_ctx, audience="ledger_mcp", ttl_seconds=60)
    tp = state.get("traceparent") or f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"
    outputs: dict[str, Any] = {}
    txn_match = re.search(r"\b(txn[_-]?[a-z0-9]+)\b", msg, re.IGNORECASE)
    try:
        outputs["policy_kb"] = await _call_mcp_tool(
            _ledger_mcp_url(), ledger_token, "search_policy_kb", {"query": msg}, tp
        )
    except Exception as exc:
        outputs["policy_kb"] = {"abstained": True, "error": str(exc), "citations": []}
    if txn_match:
        try:
            outputs["transaction"] = await _call_mcp_tool(
                _ledger_mcp_url(), ledger_token, "get_transaction_details", {"txn_id": txn_match.group(1)}, tp
            )
        except Exception as exc:
            outputs["transaction"] = {"found": False, "error": str(exc)}
    return {
        "read_calls_done": True,
        "tool_outputs": outputs,
        "citations": outputs.get("policy_kb", {}).get("citations", []),
    }


async def grounded_responder(state: SentinelState) -> dict[str, Any]:
    if state.get("blocked_injection"):
        return {}
    kb = (state.get("tool_outputs") or {}).get("policy_kb", {})
    if kb.get("abstained", True):
        return {
            "final_response": "Insufficient policy evidence to answer with calibrated confidence.",
            "citations": [],
        }
    citations = kb.get("citations", [])
    chunks = kb.get("chunks", [])
    snippet = chunks[0]["content"][:280] if chunks else ""
    cite_str = " ".join(citations)
    return {"final_response": f"{snippet} {cite_str}".strip(), "citations": citations}


async def prepare_governed_action(state: SentinelState) -> dict[str, Any]:
    proposed = state.get("proposed_write")
    if not proposed or proposed.get("tool") not in {
        "issue_refund",
        "flag_account_for_fraud",
        "post_dispute_resolution_note",
    }:
        raise ValueError("Invalid governed write action")
    return {}


async def hitl_approval_gate(state: SentinelState) -> dict[str, Any]:
    proposed = state["proposed_write"]
    raw_decision = interrupt(
        {
            "thread_id": state["thread_id"],
            "tenant_id": state["tenant_id"],
            "proposed_action": proposed,
            "citations": state.get("citations", []),
        }
    )
    parsed = HITLApprovalDecision.model_validate(raw_decision)
    return {"hitl_decision": parsed.model_dump()}


async def reverify_auth_and_execute(state: SentinelState) -> dict[str, Any]:
    decision = state["hitl_decision"] or {}
    if decision.get("decision") == "reject":
        return {
            "execution_result": {"status": "REJECTED", "reason": decision.get("reason")},
            "final_response": "Action rejected by human approver.",
        }

    proposed = dict(state["proposed_write"] or {})
    args = dict(proposed.get("arguments") or {})
    original_key = str(args.get("idempotency_key") or "")
    superseded_keys = list(state.get("superseded_idempotency_keys") or [])

    if decision.get("decision") == "edit_amount" and decision.get("edit_amount") is not None:
        args["amount"] = float(decision["edit_amount"])
        if original_key and original_key not in superseded_keys:
            superseded_keys.append(original_key)

    checkpoint_id = state.get("action_checkpoint_id") or state["thread_id"]
    approver_decision_id = str(decision.get("approver_decision_id") or uuid.uuid4().hex)
    final_key = compute_idempotency_key(
        thread_id=state["thread_id"],
        checkpoint_id=checkpoint_id,
        tool_name=proposed["tool"],
        final_args=args,
        approver_decision_id=approver_decision_id,
    )
    args["idempotency_key"] = final_key

    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if db_url and decision.get("decision") == "edit_amount" and original_key:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO idempotency_records (
                    idempotency_key, tenant_id, mcp_tool, status, superseded_by, result_json
                ) VALUES (
                    %(orig)s, %(tenant_id)s, %(tool)s, 'SUPERSEDED', %(new_key)s, '{}'::jsonb
                )
                ON CONFLICT (idempotency_key) DO UPDATE
                SET status = 'SUPERSEDED', superseded_by = EXCLUDED.superseded_by
                """,
                {
                    "orig": original_key,
                    "tenant_id": state["tenant_id"],
                    "tool": proposed["tool"],
                    "new_key": final_key,
                },
            )
            conn.commit()

    amount = float(args.get("amount", 0.0))
    required_roles = (
        ["approver", "admin"]
        if proposed.get("tool") == "flag_account_for_fraud" or amount > AUTO_APPROVE_THRESHOLD_USD
        else ["analyst", "approver", "admin"]
    )

    approver_jwt = decision["approver_jwt"]
    try:
        async with httpx.AsyncClient(timeout=0.05) as client:
            jit_resp = await client.post(
                f"{_authx_base_url()}/v1/sentinel/verify-jit",
                headers={"Authorization": f"Bearer {approver_jwt}"},
                json={"required_roles": required_roles, "tenant_id": state["tenant_id"]},
            )
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        return {
            "execution_result": {
                "status": "BLOCKED_AUTH",
                "http_status": 403,
                "error": f"JIT_TIMEOUT_OR_UNREACHABLE: {exc}",
            },
            "superseded_idempotency_keys": superseded_keys,
            "final_response": "BLOCKED_AUTH (403): Live AuthX JIT check timed out or unreachable.",
        }

    if jit_resp.status_code != 200:
        return {
            "execution_result": {
                "status": "BLOCKED_AUTH",
                "http_status": jit_resp.status_code,
                "error": jit_resp.text,
            },
            "superseded_idempotency_keys": superseded_keys,
            "final_response": f"BLOCKED_AUTH ({jit_resp.status_code}): Live AuthX JIT check failed.",
        }

    jit_data = jit_resp.json()
    approver_ctx = decode_authx_jwt(approver_jwt)
    actions_token = mint_mcp_token(
        approver_ctx,
        audience="actions_mcp",
        ttl_seconds=60,
        actor_id_override=jit_data["user_id"],
        role_override=jit_data["role"],
    )
    tp = state.get("traceparent") or f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"
    exec_res = await _call_mcp_tool(
        _actions_mcp_url(), actions_token, proposed["tool"], args, tp
    )
    exec_res["approver_id"] = jit_data["user_id"]
    return {
        "execution_result": exec_res,
        "superseded_idempotency_keys": superseded_keys,
        "final_response": f"Executed {proposed['tool']}: {exec_res.get('status')}",
    }


async def audit_logger(state: SentinelState) -> dict[str, Any]:
    proposed = state.get("proposed_write") or {}
    args_redacted = scrub_sensitive_fields(dict(proposed.get("arguments") or {}))
    exec_res = state.get("execution_result") or {}
    decision_str = str(exec_res.get("status", "UNKNOWN"))
    approver_id = exec_res.get("approver_id")

    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if db_url:
        from scripts.verify_audit_chain import append_audit_log_entry

        append_audit_log_entry(
            db_url=db_url,
            tenant_id=state["tenant_id"],
            thread_id=state["thread_id"],
            actor_id=state["actor_id"],
            approver_id=approver_id,
            policy_versions=["1.0"],
            mcp_tool=proposed.get("tool", "none"),
            tool_args_redacted=args_redacted,
            decision=decision_str,
        )
    return {"audit_status": "LOGGED"}


def _route_after_guardrail(state: SentinelState) -> str:
    return "grounded_responder" if state.get("blocked_injection") else "planner_agent"


def _route_after_planner(state: SentinelState) -> str:
    if not state.get("read_calls_done"):
        return "parallel_mcp_reader"
    if state.get("proposed_write"):
        return "prepare_governed_action"
    return "grounded_responder"


def build_sentinel_graph(checkpointer: Any | None = None):
    builder = StateGraph(SentinelState)
    builder.add_node("input_guardrail", input_guardrail)
    builder.add_node("planner_agent", planner_agent)
    builder.add_node("parallel_mcp_reader", parallel_mcp_reader)
    builder.add_node("grounded_responder", grounded_responder)
    builder.add_node("prepare_governed_action", prepare_governed_action)
    builder.add_node("hitl_approval_gate", hitl_approval_gate)
    builder.add_node("reverify_auth_and_execute", reverify_auth_and_execute)
    builder.add_node("audit_logger", audit_logger)

    builder.add_edge(START, "input_guardrail")
    builder.add_conditional_edges(
        "input_guardrail",
        _route_after_guardrail,
        {"grounded_responder": "grounded_responder", "planner_agent": "planner_agent"},
    )
    builder.add_conditional_edges(
        "planner_agent",
        _route_after_planner,
        {
            "parallel_mcp_reader": "parallel_mcp_reader",
            "prepare_governed_action": "prepare_governed_action",
            "grounded_responder": "grounded_responder",
        },
    )
    builder.add_edge("parallel_mcp_reader", "planner_agent")
    builder.add_edge("grounded_responder", END)
    builder.add_edge("prepare_governed_action", "hitl_approval_gate")
    builder.add_edge("hitl_approval_gate", "reverify_auth_and_execute")
    builder.add_edge("reverify_auth_and_execute", "audit_logger")
    builder.add_edge("audit_logger", END)

    return builder.compile(checkpointer=checkpointer or MemorySaver())
