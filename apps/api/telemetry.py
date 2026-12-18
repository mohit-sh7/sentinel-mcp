"""Langfuse v5 W3C OpenTelemetry trace & PII-scrubbed score wrapper."""
from __future__ import annotations

import os
from typing import Any, Callable

from services.ingestion_worker.pii_redactor import PiiRedactor

_trace_redactor = PiiRedactor(use_presidio=False)


def scrub_trace_payload(value: Any) -> Any:
    if isinstance(value, str):
        return _trace_redactor.redact(value).redacted_text
    if isinstance(value, dict):
        return {k: scrub_trace_payload(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_trace_payload(item) for item in value]
    return value


def extract_trace_id(traceparent: str | None) -> str:
    if traceparent and traceparent.startswith("00-"):
        parts = traceparent.split("-")
        if len(parts) >= 2 and len(parts[1]) == 32:
            return parts[1]
    return "0" * 32


def observe_span(name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    if os.getenv("LANGFUSE_PUBLIC_KEY") and os.getenv("LANGFUSE_SECRET_KEY"):
        try:
            from langfuse import observe

            return observe(name=name)
        except Exception:
            pass

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        return fn

    return _decorator


def record_langfuse_score(*, trace_id: str, name: str, value: float, comment: str | None = None) -> bool:
    if not (os.getenv("LANGFUSE_PUBLIC_KEY") and os.getenv("LANGFUSE_SECRET_KEY")):
        return False
    try:
        from langfuse import get_client

        client = get_client()
        client.api.scores.create(
            trace_id=trace_id, name=name, value=value, comment=scrub_trace_payload(comment) if comment else None
        )
        return True
    except Exception:
        return False
