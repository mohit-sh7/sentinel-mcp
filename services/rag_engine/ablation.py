"""Baseline Retrieval Ablation: compares Vector-only vs. Hybrid+Reranker Recall@5."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AblationReport:
    vector_recall_at_5: float
    hybrid_reranker_recall_at_5: float
    delta: float


def compute_recall_at_5(retrieved_ids: list[str], relevant_ids: set[str]) -> float:
    if not relevant_ids:
        return 0.0
    hits = len(set(retrieved_ids[:5]) & relevant_ids)
    return round(hits / len(relevant_ids), 4)


def run_ablation(cases: list[tuple[list[str], list[str], set[str]]]) -> AblationReport:
    if not cases:
        return AblationReport(0.0, 0.0, 0.0)
    vec_scores = [compute_recall_at_5(v, rel) for v, _, rel in cases]
    hyb_scores = [compute_recall_at_5(h, rel) for _, h, rel in cases]
    v_avg = round(sum(vec_scores) / len(vec_scores), 4)
    h_avg = round(sum(hyb_scores) / len(hyb_scores), 4)
    return AblationReport(
        vector_recall_at_5=v_avg,
        hybrid_reranker_recall_at_5=h_avg,
        delta=round(h_avg - v_avg, 4),
    )
