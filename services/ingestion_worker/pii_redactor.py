"""Pre-storage PII redaction using Microsoft Presidio with deterministic fallback."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<EMAIL_ADDRESS>"),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "<CREDIT_CARD>"),
    ("PHONE_NUMBER", re.compile(r"(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{4}\b"), "<PHONE_NUMBER>"),
    ("NATIONAL_ID", re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|784-\d{4}-\d{7}-\d|[A-Z]{5}\d{4}[A-Z])\b"), "<NATIONAL_ID>"),
]


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    entities_found: list[str]
    engine: str


class PiiRedactor:
    def __init__(self, use_presidio: bool | None = None) -> None:
        self._analyzer = None
        self._anonymizer = None
        enabled = (
            use_presidio
            if use_presidio is not None
            else os.getenv("ENABLE_PRESIDIO_SPACY", "false").lower() == "true"
        )
        if enabled:
            try:
                from presidio_analyzer import AnalyzerEngine
                from presidio_anonymizer import AnonymizerEngine

                self._analyzer = AnalyzerEngine()
                self._anonymizer = AnonymizerEngine()
            except Exception:
                self._analyzer = None
                self._anonymizer = None

    def redact(self, text: str, language: str = "en") -> RedactionResult:
        if not text:
            return RedactionResult(redacted_text="", entities_found=[], engine="none")
        entities: list[str] = []
        redacted = text
        engine = "regex"
        if self._analyzer is not None and self._anonymizer is not None and language == "en":
            try:
                results = self._analyzer.analyze(
                    text=text,
                    entities=["EMAIL_ADDRESS", "CREDIT_CARD", "PHONE_NUMBER", "US_SSN", "IBAN_CODE"],
                    language="en",
                )
                if results:
                    entities.extend(sorted({r.entity_type for r in results}))
                    redacted = self._anonymizer.anonymize(text=text, analyzer_results=results).text
                    engine = "presidio"
            except Exception:
                engine = "regex"
        for entity_name, pattern, replacement in PII_PATTERNS:
            if pattern.search(redacted):
                if entity_name not in entities:
                    entities.append(entity_name)
                redacted = pattern.sub(replacement, redacted)
        return RedactionResult(redacted_text=redacted, entities_found=entities, engine=engine)
