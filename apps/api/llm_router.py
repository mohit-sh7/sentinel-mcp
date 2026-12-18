"""Tiered AI Gateway LLM Router with exponential backoff (max 2 retries) and 429/5xx failover."""
from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Literal

RouteTier = Literal["fast", "frontier", "fallback"]

MODEL_PRICING_PER_1K: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.00015, 0.00060),
    "gpt-4o": (0.00250, 0.01000),
    "claude-3-5-sonnet": (0.00300, 0.01500),
    "gemini-2.5-flash": (0.00010, 0.00040),
}


@dataclass(frozen=True)
class LlmCallResult:
    content: str
    model: str
    route_tier: RouteTier
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    latency_ms: int
    retries: int = 0


class UpstreamLlmError(RuntimeError):
    def __init__(self, status_code: int, message: str = "Upstream LLM error") -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    in_rate, out_rate = MODEL_PRICING_PER_1K.get(model, (0.0005, 0.0015))
    return round((prompt_tokens / 1000.0) * in_rate + (completion_tokens / 1000.0) * out_rate, 6)


def select_model_for_task(task_type: Literal["rewrite", "intent", "injection", "synthesis"]) -> tuple[str, RouteTier]:
    if task_type in {"rewrite", "intent", "injection"}:
        return os.getenv("FAST_MODEL_NAME", "gpt-4o-mini"), "fast"
    return os.getenv("FRONTIER_MODEL_NAME", "gpt-4o"), "frontier"


class TieredLlmRouter:
    def __init__(self, *, max_retries: int = 2, base_backoff_s: float = 0.05, fallback_model: str | None = None) -> None:
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.fallback_model = fallback_model or os.getenv("FALLBACK_MODEL_NAME", "claude-3-5-sonnet")

    async def invoke(
        self,
        *,
        task_type: Literal["rewrite", "intent", "injection", "synthesis"],
        prompt: str,
        transport: Callable[[str, str], Awaitable[tuple[str, int, int]]] | None = None,
    ) -> LlmCallResult:
        primary_model, primary_tier = select_model_for_task(task_type)
        call_fn = transport or self._default_transport
        t0 = time.perf_counter()
        retries = 0
        for attempt in range(self.max_retries + 1):
            try:
                text, p_tok, c_tok = await call_fn(primary_model, prompt)
                return LlmCallResult(
                    content=text, model=primary_model, route_tier=primary_tier,
                    prompt_tokens=p_tok, completion_tokens=c_tok,
                    cost_usd=estimate_cost_usd(primary_model, p_tok, c_tok),
                    latency_ms=int((time.perf_counter() - t0) * 1000), retries=retries,
                )
            except UpstreamLlmError as exc:
                if exc.status_code not in {429, 500, 502, 503, 504}:
                    raise
                if attempt < self.max_retries:
                    retries += 1
                    await asyncio.sleep(self.base_backoff_s * (2**attempt))
                    continue
                text, p_tok, c_tok = await call_fn(self.fallback_model, prompt)
                return LlmCallResult(
                    content=text, model=self.fallback_model, route_tier="fallback",
                    prompt_tokens=p_tok, completion_tokens=c_tok,
                    cost_usd=estimate_cost_usd(self.fallback_model, p_tok, c_tok),
                    latency_ms=int((time.perf_counter() - t0) * 1000), retries=retries,
                )
        raise RuntimeError("Unreachable router state")

    async def _default_transport(self, model: str, prompt: str) -> tuple[str, int, int]:
        return f"[{model}] Synthesized governed response.", max(1, len(prompt.split())), 24
