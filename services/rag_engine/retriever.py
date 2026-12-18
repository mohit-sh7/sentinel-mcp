"""4-Stage Hybrid RAG Engine: pgvector HNSW + PostgreSQL FTS -> RRF -> Reranker + MMR -> Calibrated Abstention."""
from __future__ import annotations

import math
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from typing import Any, Callable

from services.ingestion_worker.chunker import deterministic_embedding

HYBRID_RRF_SQL = """
WITH vector_hits AS (
    SELECT
        id, doc_id, version, jurisdiction, language, content, page_num, embedding,
        ROW_NUMBER() OVER (ORDER BY embedding <=> %(query_embedding)s::vector) AS v_rank
    FROM policy_chunks
    WHERE tenant_id = %(tenant_id)s
      AND %(role)s = ANY(allowed_roles)
      AND (%(jurisdiction)s IS NULL OR jurisdiction = %(jurisdiction)s)
      AND (%(language)s IS NULL OR language = %(language)s)
    ORDER BY embedding <=> %(query_embedding)s::vector
    LIMIT 30
),
fts_hits AS (
    SELECT
        id, doc_id, version, jurisdiction, language, content, page_num, embedding,
        ROW_NUMBER() OVER (
            ORDER BY ts_rank_cd(tsv, plainto_tsquery('simple', %(query_text)s)) DESC
        ) AS f_rank
    FROM policy_chunks
    WHERE tenant_id = %(tenant_id)s
      AND %(role)s = ANY(allowed_roles)
      AND (%(jurisdiction)s IS NULL OR jurisdiction = %(jurisdiction)s)
      AND (%(language)s IS NULL OR language = %(language)s)
      AND tsv @@ plainto_tsquery('simple', %(query_text)s)
    ORDER BY ts_rank_cd(tsv, plainto_tsquery('simple', %(query_text)s)) DESC
    LIMIT 30
),
rrf AS (
    SELECT
        COALESCE(v.id, f.id) AS id,
        COALESCE(v.doc_id, f.doc_id) AS doc_id,
        COALESCE(v.version, f.version) AS version,
        COALESCE(v.jurisdiction, f.jurisdiction) AS jurisdiction,
        COALESCE(v.language, f.language) AS language,
        COALESCE(v.content, f.content) AS content,
        COALESCE(v.page_num, f.page_num) AS page_num,
        COALESCE(1.0 / (60.0 + v.v_rank), 0.0) + COALESCE(1.0 / (60.0 + f.f_rank), 0.0) AS rrf_score
    FROM vector_hits v
    FULL OUTER JOIN fts_hits f ON v.id = f.id
)
SELECT id, doc_id, version, jurisdiction, language, content, page_num, rrf_score
FROM rrf
ORDER BY rrf_score DESC
LIMIT 20;
"""


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: str
    doc_id: str
    page_num: int
    content: str
    rrf_score: float = 0.0
    reranker_score: float = 0.0
    version: str = "1.0"
    jurisdiction: str = "GLOBAL"
    language: str = "en"
    embedding: list[float] = field(default_factory=list)

    @property
    def citation(self) -> str:
        return f"[{self.doc_id}, p.{self.page_num}]"


@dataclass(frozen=True)
class RetrievalResponse:
    abstained: bool
    reason: str | None
    max_reranker_score: float
    chunks: list[RetrievedChunk]
    citations: list[str]
    reranker_fallback_used: bool = False
    reranker_latency_ms: float = 0.0


def compute_rrf(
    vector_ids: list[str],
    fts_ids: list[str],
    k: int = 60,
    top_n: int = 20,
) -> list[tuple[str, float]]:
    scores: dict[str, float] = {}
    for rank, item_id in enumerate(vector_ids, start=1):
        scores[item_id] = scores.get(item_id, 0.0) + 1.0 / (k + rank)
    for rank, item_id in enumerate(fts_ids, start=1):
        scores[item_id] = scores.get(item_id, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda x: x[1], reverse=True)[:top_n]


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"\w+", text.lower()))


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def rerank_and_mmr(
    query: str,
    candidates: list[RetrievedChunk],
    top_k: int = 5,
    lambda_mult: float = 0.7,
) -> list[RetrievedChunk]:
    if not candidates:
        return []
    q_tokens = _tokenize(query)
    scored: list[RetrievedChunk] = []
    for c in candidates:
        c_tokens = _tokenize(c.content)
        overlap = len(q_tokens & c_tokens) / max(len(q_tokens), 1)
        rerank_score = min(1.0, 0.75 * overlap + 0.25 * min(1.0, c.rrf_score * 30.0))
        emb = c.embedding or deterministic_embedding(c.content, dim=64)
        scored.append(
            RetrievedChunk(
                chunk_id=c.chunk_id,
                doc_id=c.doc_id,
                page_num=c.page_num,
                content=c.content,
                rrf_score=c.rrf_score,
                reranker_score=round(rerank_score, 4),
                version=c.version,
                jurisdiction=c.jurisdiction,
                language=c.language,
                embedding=emb,
            )
        )
    scored.sort(key=lambda x: x.reranker_score, reverse=True)
    selected: list[RetrievedChunk] = []
    remaining = list(scored)
    while remaining and len(selected) < top_k:
        if not selected:
            selected.append(remaining.pop(0))
            continue
        best_idx = 0
        best_mmr = -float("inf")
        for idx, cand in enumerate(remaining):
            max_sim = max(_cosine(cand.embedding, s.embedding) for s in selected)
            mmr = lambda_mult * cand.reranker_score - (1.0 - lambda_mult) * max_sim
            if mmr > best_mmr:
                best_mmr = mmr
                best_idx = idx
        selected.append(remaining.pop(best_idx))
    return selected


class HybridRagEngine:
    def __init__(self, abstention_threshold: float = 0.25) -> None:
        self.abstention_threshold = abstention_threshold

    def retrieve_from_candidates(
        self,
        *,
        query: str,
        candidates: list[RetrievedChunk],
        top_k: int = 5,
        reranker_timeout_ms: float = 250.0,
        rerank_fn: Callable[..., list[RetrievedChunk]] | None = None,
    ) -> RetrievalResponse:
        fn = rerank_fn or rerank_and_mmr
        t0 = time.perf_counter()
        fallback_used = False
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(
            fn, query=query, candidates=candidates, top_k=top_k, lambda_mult=0.7
        )
        try:
            reranked = future.result(timeout=max(reranker_timeout_ms, 1.0) / 1000.0)
        except (FuturesTimeoutError, Exception):
            fallback_used = True
            rrf_sorted = sorted(candidates, key=lambda c: c.rrf_score, reverse=True)[:top_k]
            reranked = [
                RetrievedChunk(
                    chunk_id=c.chunk_id,
                    doc_id=c.doc_id,
                    page_num=c.page_num,
                    content=c.content,
                    rrf_score=c.rrf_score,
                    reranker_score=round(min(1.0, c.rrf_score * 30.0), 4),
                    version=c.version,
                    jurisdiction=c.jurisdiction,
                    language=c.language,
                    embedding=c.embedding,
                )
                for c in rrf_sorted
            ]
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        max_score = max((c.reranker_score for c in reranked), default=0.0)
        if not reranked or max_score < self.abstention_threshold:
            return RetrievalResponse(
                abstained=True,
                reason="Insufficient policy evidence above calibrated reranker threshold.",
                max_reranker_score=max_score,
                chunks=[],
                citations=[],
                reranker_fallback_used=fallback_used,
                reranker_latency_ms=latency_ms,
            )
        citations = list(dict.fromkeys(c.citation for c in reranked))
        return RetrievalResponse(
            abstained=False,
            reason=None,
            max_reranker_score=max_score,
            chunks=reranked,
            citations=citations,
            reranker_fallback_used=fallback_used,
            reranker_latency_ms=latency_ms,
        )

    def retrieve(
        self,
        *,
        tenant_id: str,
        role: str,
        query: str,
        jurisdiction: str | None = None,
        language: str | None = None,
        top_k: int = 5,
    ) -> RetrievalResponse:
        db_url = os.getenv("SENTINEL_DATABASE_URL")
        if not db_url:
            return RetrievalResponse(
                abstained=True,
                reason="SENTINEL_DATABASE_URL not configured.",
                max_reranker_score=0.0,
                chunks=[],
                citations=[],
            )
        import psycopg

        query_vec = deterministic_embedding(query, dim=1024)
        vec_literal = "[" + ",".join(str(x) for x in query_vec) + "]"
        candidates: list[RetrievedChunk] = []
        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            cur.execute(
                HYBRID_RRF_SQL,
                {
                    "tenant_id": tenant_id,
                    "role": role,
                    "jurisdiction": jurisdiction,
                    "language": language,
                    "query_text": query,
                    "query_embedding": vec_literal,
                },
            )
            for row in cur.fetchall():
                candidates.append(
                    RetrievedChunk(
                        chunk_id=str(row[0]),
                        doc_id=row[1],
                        version=row[2],
                        jurisdiction=row[3],
                        language=row[4],
                        content=row[5],
                        page_num=int(row[6]),
                        rrf_score=float(row[7]),
                    )
                )
        return self.retrieve_from_candidates(query=query, candidates=candidates, top_k=top_k)
