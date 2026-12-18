"""config_hash Semantic Cache (policy-only, entity-fingerprinted, cosine >= 0.95) & FinOps."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from services.ingestion_worker.chunker import deterministic_embedding

SEMANTIC_CACHE_THRESHOLD = 0.95
_ENTITY_ID_RE = re.compile(r"\b(?:txn|cust|customer|dispute|merchant)[_-]?[a-z0-9]+\b", re.IGNORECASE)
_NUM_ID_RE = re.compile(r"\b\d{3,}\b")
_AMOUNT_RE = re.compile(
    r"(?:\$|€|£|aed|usd|eur|gbp|inr)\s*\d+(?:\.\d{1,2})?|\b\d+(?:\.\d{1,2})?\s*(?:usd|aed|eur|gbp|inr)\b",
    re.IGNORECASE,
)
_WRITE_ACTION_RE = re.compile(
    r"\b(?:issue\s+(?:a\s+)?refund|process\s+(?:a\s+)?refund|flag\s+account|freeze\s+account|approve\b|reject\b)\b",
    re.IGNORECASE,
)


def extract_entity_fingerprint(query: str) -> str:
    tokens: list[str] = []
    tokens.extend(m.lower() for m in _ENTITY_ID_RE.findall(query))
    tokens.extend(m.lower() for m in _AMOUNT_RE.findall(query))
    tokens.extend(m for m in _NUM_ID_RE.findall(query))
    if not tokens:
        return "policy_only"
    return hashlib.sha256("|".join(sorted(set(tokens))).encode("utf-8")).hexdigest()[:16]


def is_policy_only_query(query: str) -> bool:
    if _ENTITY_ID_RE.search(query) or _AMOUNT_RE.search(query) or _WRITE_ACTION_RE.search(query):
        return False
    return extract_entity_fingerprint(query) == "policy_only"


def compute_config_hash(*, prompt_version: str = "v1.0", chunker_version: str = "v1.0", model_id: str = "gpt-4o") -> str:
    return hashlib.sha256(f"{prompt_version}:{chunker_version}:{model_id}".encode("utf-8")).hexdigest()[:16]


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class SemanticCacheStore:
    def __init__(self, threshold: float = SEMANTIC_CACHE_THRESHOLD) -> None:
        self.threshold = threshold
        self._memory: list[dict[str, Any]] = []

    def lookup(
        self,
        *,
        tenant_id: str,
        role_scope: str,
        config_hash: str,
        query: str,
        enforce_policy_only: bool = True,
    ) -> dict[str, Any] | None:
        if enforce_policy_only and not is_policy_only_query(query):
            return None
        effective_hash = f"{config_hash}:{extract_entity_fingerprint(query)}"
        query_vec = deterministic_embedding(query, dim=1024)
        db_url = os.getenv("SENTINEL_DATABASE_URL")
        if db_url:
            import psycopg

            vec_literal = "[" + ",".join(str(x) for x in query_vec) + "]"
            with psycopg.connect(db_url) as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT response_json, 1 - (query_embedding <=> %(emb)s::vector) AS similarity
                    FROM semantic_cache
                    WHERE tenant_id = %(tenant_id)s AND role_scope = %(role_scope)s
                      AND config_hash = %(config_hash)s AND expires_at > now()
                    ORDER BY query_embedding <=> %(emb)s::vector LIMIT 1
                    """,
                    {"emb": vec_literal, "tenant_id": tenant_id, "role_scope": role_scope, "config_hash": effective_hash},
                )
                row = cur.fetchone()
                if row and float(row[1]) >= self.threshold:
                    return dict(row[0]) if isinstance(row[0], dict) else json.loads(row[0])
            return None
        now = datetime.now(timezone.utc)
        best: dict[str, Any] | None = None
        best_sim = -1.0
        for entry in self._memory:
            if (
                entry["tenant_id"] == tenant_id
                and entry["role_scope"] == role_scope
                and entry["config_hash"] == effective_hash
                and entry["expires_at"] > now
            ):
                sim = _cosine(query_vec, entry["query_embedding"])
                if sim >= self.threshold and sim > best_sim:
                    best_sim = sim
                    best = entry["response_json"]
        return best

    def store(
        self,
        *,
        tenant_id: str,
        role_scope: str,
        config_hash: str,
        query: str,
        response_json: dict[str, Any],
        ttl_seconds: int = 3600,
        enforce_policy_only: bool = True,
    ) -> None:
        if enforce_policy_only and not is_policy_only_query(query):
            return
        effective_hash = f"{config_hash}:{extract_entity_fingerprint(query)}"
        query_vec = deterministic_embedding(query, dim=1024)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        db_url = os.getenv("SENTINEL_DATABASE_URL")
        if db_url:
            import psycopg

            vec_literal = "[" + ",".join(str(x) for x in query_vec) + "]"
            with psycopg.connect(db_url) as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO semantic_cache (tenant_id, role_scope, config_hash, query_embedding, response_json, expires_at)
                    VALUES (%(tenant_id)s, %(role_scope)s, %(config_hash)s, %(emb)s::vector, %(resp)s::jsonb, %(expires_at)s)
                    """,
                    {"tenant_id": tenant_id, "role_scope": role_scope, "config_hash": effective_hash, "emb": vec_literal, "resp": json.dumps(response_json), "expires_at": expires_at},
                )
                conn.commit()
            return
        self._memory.append({"tenant_id": tenant_id, "role_scope": role_scope, "config_hash": effective_hash, "query_embedding": query_vec, "response_json": response_json, "expires_at": expires_at})


def record_llm_usage(*, trace_id: str, tenant_id: str, model: str, route_tier: str, prompt_tokens: int, completion_tokens: int, cost_usd: float, latency_ms: int, cache_hit: bool) -> None:
    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if not db_url:
        return
    import psycopg

    with psycopg.connect(db_url) as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO llm_usage_ledger (trace_id, tenant_id, model, route_tier, prompt_tokens, completion_tokens, cost_usd, latency_ms, cache_hit)
            VALUES (%(trace_id)s, %(tenant_id)s, %(model)s, %(route_tier)s, %(prompt_tokens)s, %(completion_tokens)s, %(cost_usd)s, %(latency_ms)s, %(cache_hit)s)
            """,
            {"trace_id": trace_id, "tenant_id": tenant_id, "model": model, "route_tier": route_tier, "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "cost_usd": cost_usd, "latency_ms": latency_ms, "cache_hit": cache_hit},
        )
        conn.commit()


def get_finops_summary(tenant_id: str) -> dict[str, Any]:
    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if not db_url:
        return {"tenant_id": tenant_id, "total_calls": 0, "cache_hits": 0, "total_cost_usd": 0.0, "p95_latency_ms": 0.0}
    import psycopg

    with psycopg.connect(db_url) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*)::int, COUNT(*) FILTER (WHERE cache_hit)::int,
                   COALESCE(SUM(cost_usd), 0)::float,
                   COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms), 0)::float
            FROM llm_usage_ledger WHERE tenant_id = %(tenant_id)s
            """,
            {"tenant_id": tenant_id},
        )
        row = cur.fetchone()
    return {"tenant_id": tenant_id, "total_calls": row[0] if row else 0, "cache_hits": row[1] if row else 0, "total_cost_usd": round(float(row[2]), 6) if row else 0.0, "p95_latency_ms": round(float(row[3]), 2) if row else 0.0}
