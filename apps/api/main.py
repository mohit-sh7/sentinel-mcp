"""SentinelMCP FastAPI AI Gateway with AuthX RBAC, Rate Limiting, LangGraph HITL & SSE."""
from __future__ import annotations

import json
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import StreamingResponse
from langgraph.types import Command
from pydantic import BaseModel, Field

from apps.api.authx_middleware import AuthContext, get_auth_context, require_roles
from apps.api.finops import (
    SemanticCacheStore,
    compute_config_hash,
    get_finops_summary,
    is_policy_only_query,
    record_llm_usage,
)
from apps.api.llm_router import TieredLlmRouter
from apps.api.rate_limiter import rate_limit
from apps.api.telemetry import extract_trace_id
from services.ingestion_worker.worker import prepare_redacted_chunks
from services.orchestrator.graph import RECURSION_LIMIT, build_sentinel_graph
from services.rag_engine.retriever import HybridRagEngine

_rag_engine = HybridRagEngine()
_semantic_cache = SemanticCacheStore()
_llm_router = TieredLlmRouter()
_CONFIG_HASH = compute_config_hash()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if db_url:
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        async with AsyncPostgresSaver.from_conn_string(db_url) as checkpointer:
            await checkpointer.setup()
            app.state.graph = build_sentinel_graph(checkpointer=checkpointer)
            yield
    else:
        app.state.graph = build_sentinel_graph()
        yield


app = FastAPI(title="SentinelMCP AI Gateway", version="2.0.0", lifespan=lifespan)


class PolicyIngestRequest(BaseModel):
    doc_id: str = Field(..., min_length=1)
    version: str = "1.0"
    jurisdiction: str = "GLOBAL"
    language: str = "en"
    allowed_roles: list[str] = Field(default_factory=lambda: ["viewer", "analyst", "approver", "admin"])
    pages: list[tuple[int, str]]


class RagSearchRequest(BaseModel):
    query: str = Field(..., min_length=1)
    jurisdiction: str | None = None
    language: str | None = None
    top_k: int = Field(default=5, ge=1, le=20)


class ChatStreamRequest(BaseModel):
    thread_id: str = Field(..., max_length=254)
    message: str = Field(..., min_length=1)


class HitlResumeRequest(BaseModel):
    decision: str = Field(..., pattern="^(approve|edit_amount|reject)$")
    approver_jwt: str = Field(..., min_length=1)
    edit_amount: float | None = Field(default=None, gt=0)
    approver_decision_id: str | None = None
    reason: str | None = None


def _sse_event(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "sentinel-api", "pod": os.getenv("HOSTNAME", "local")}


@app.get("/v1/finops/summary")
async def finops_summary(
    ctx: AuthContext = Depends(require_roles(["analyst", "approver", "admin"])),
) -> dict[str, Any]:
    return get_finops_summary(ctx.tenant_id)


@app.post("/v1/policies/ingest")
async def ingest_policy(
    body: PolicyIngestRequest,
    _rl: AuthContext = Depends(rate_limit(key_prefix="ingest", limit=20, window_seconds=60)),
    ctx: AuthContext = Depends(require_roles(["analyst", "approver", "admin"])),
) -> dict[str, Any]:
    records = prepare_redacted_chunks(
        tenant_id=ctx.tenant_id,
        doc_id=body.doc_id,
        version=body.version,
        jurisdiction=body.jurisdiction,
        language=body.language,
        allowed_roles=body.allowed_roles,
        pages=body.pages,
    )
    return {
        "status": "REDACTED_AND_PREPARED",
        "tenant_id": ctx.tenant_id,
        "doc_id": body.doc_id,
        "chunks_count": len(records),
        "redacted_entities": sorted({ent for r in records for ent in r["redacted_entities"]}),
    }


@app.post("/v1/rag/search")
async def rag_search(
    body: RagSearchRequest,
    ctx: AuthContext = Depends(rate_limit(key_prefix="rag_search", limit=60, window_seconds=60)),
) -> dict[str, Any]:
    result = _rag_engine.retrieve(
        tenant_id=ctx.tenant_id,
        role=ctx.role,
        query=body.query,
        jurisdiction=body.jurisdiction,
        language=body.language,
        top_k=body.top_k,
    )
    return {
        "tenant_id": ctx.tenant_id,
        "role": ctx.role,
        "abstained": result.abstained,
        "reason": result.reason,
        "max_reranker_score": result.max_reranker_score,
        "citations": result.citations,
        "chunks": [
            {"doc_id": c.doc_id, "page_num": c.page_num, "reranker_score": c.reranker_score, "citation": c.citation, "content": c.content}
            for c in result.chunks
        ],
    }


@app.post("/v1/chat/stream")
async def chat_stream(
    body: ChatStreamRequest,
    ctx: AuthContext = Depends(rate_limit(key_prefix="chat", limit=30, window_seconds=60)),
) -> StreamingResponse:
    if not body.thread_id.startswith(f"{ctx.tenant_id}:"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TENANT_THREAD_MISMATCH")
    graph = app.state.graph
    traceparent = f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"
    trace_id = extract_trace_id(traceparent)
    config = {"configurable": {"thread_id": body.thread_id}, "recursion_limit": RECURSION_LIMIT}
    initial_state = {
        "thread_id": body.thread_id,
        "tenant_id": ctx.tenant_id,
        "actor_id": ctx.user_id,
        "actor_jwt": ctx.raw_token,
        "user_message": body.message,
        "traceparent": traceparent,
    }

    async def _gen() -> AsyncIterator[str]:
        yield _sse_event("meta", {"thread_id": body.thread_id, "tenant_id": ctx.tenant_id, "role": ctx.role, "traceparent": traceparent})
        cached = _semantic_cache.lookup(tenant_id=ctx.tenant_id, role_scope=ctx.role, config_hash=_CONFIG_HASH, query=body.message)
        if cached is not None:
            record_llm_usage(trace_id=trace_id, tenant_id=ctx.tenant_id, model="semantic_cache", route_tier="fast", prompt_tokens=0, completion_tokens=0, cost_usd=0.0, latency_ms=1, cache_hit=True)
            yield _sse_event("token", cached)
            return
        try:
            async for chunk in graph.astream(initial_state, config=config, stream_mode="updates"):
                if "__interrupt__" in chunk:
                    interrupts = chunk["__interrupt__"]
                    yield _sse_event("hitl_interrupt", interrupts[0].value if interrupts else {})
                    return
                for node_name, update in chunk.items():
                    if node_name == "parallel_mcp_reader":
                        yield _sse_event("tool_start", {"server": "ledger_mcp"})
                        yield _sse_event("tool_result", {"citations": update.get("citations", [])})
                    elif isinstance(update, dict) and update.get("final_response"):
                        llm_res = await _llm_router.invoke(task_type="synthesis", prompt=body.message)
                        record_llm_usage(trace_id=trace_id, tenant_id=ctx.tenant_id, model=llm_res.model, route_tier=llm_res.route_tier, prompt_tokens=llm_res.prompt_tokens, completion_tokens=llm_res.completion_tokens, cost_usd=llm_res.cost_usd, latency_ms=llm_res.latency_ms, cache_hit=False)
                        token_payload = {"text": update["final_response"], "citations": update.get("citations", [])}
                        if is_policy_only_query(body.message):
                            _semantic_cache.store(tenant_id=ctx.tenant_id, role_scope=ctx.role, config_hash=_CONFIG_HASH, query=body.message, response_json=token_payload)
                        yield _sse_event("token", token_payload)
        except Exception as exc:
            yield _sse_event("error", {"message": str(exc)})

    return StreamingResponse(_gen(), media_type="text/event-stream")


@app.post("/v1/hitl/{thread_id}/resume")
async def hitl_resume(
    thread_id: str,
    body: HitlResumeRequest,
    ctx: AuthContext = Depends(rate_limit(key_prefix="hitl_resume", limit=20, window_seconds=60)),
) -> StreamingResponse:
    if not thread_id.startswith(f"{ctx.tenant_id}:"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TENANT_THREAD_MISMATCH")
    graph = app.state.graph
    config = {"configurable": {"thread_id": thread_id}, "recursion_limit": RECURSION_LIMIT}
    resume_payload = body.model_dump(exclude_none=True)

    async def _gen() -> AsyncIterator[str]:
        yield _sse_event("meta", {"thread_id": thread_id, "tenant_id": ctx.tenant_id, "decision": body.decision})
        try:
            async for chunk in graph.astream(Command(resume=resume_payload), config=config, stream_mode="updates"):
                for node_name, update in chunk.items():
                    if node_name == "reverify_auth_and_execute" and isinstance(update, dict):
                        res = update.get("execution_result") or {}
                        yield _sse_event("error" if res.get("status") == "BLOCKED_AUTH" else "tool_result", res)
                    elif node_name == "audit_logger" and isinstance(update, dict):
                        yield _sse_event("audit_complete", {"thread_id": thread_id, "tenant_id": ctx.tenant_id, "audit_status": update.get("audit_status", "LOGGED")})
        except Exception as exc:
            yield _sse_event("error", {"message": str(exc)})

    return StreamingResponse(_gen(), media_type="text/event-stream")
