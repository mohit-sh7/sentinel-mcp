"""ARQ async ingestion worker: PDF layout parse -> Presidio PII redaction -> pgvector."""
from __future__ import annotations

import os
from typing import Any

from arq.connections import RedisSettings

from services.ingestion_worker.chunker import chunk_pages, deterministic_embedding, extract_pdf_pages
from services.ingestion_worker.pii_redactor import PiiRedactor

_redactor = PiiRedactor()


def prepare_redacted_chunks(
    *,
    tenant_id: str,
    doc_id: str,
    version: str,
    jurisdiction: str,
    language: str,
    allowed_roles: list[str],
    pages: list[tuple[int, str]],
) -> list[dict[str, Any]]:
    raw_chunks = chunk_pages(pages=pages, doc_id=doc_id)
    prepared: list[dict[str, Any]] = []
    for chunk in raw_chunks:
        redaction = _redactor.redact(chunk.content, language=language)
        embedding = deterministic_embedding(redaction.redacted_text, dim=1024)
        prepared.append(
            {
                "tenant_id": tenant_id,
                "doc_id": doc_id,
                "version": version,
                "jurisdiction": jurisdiction,
                "language": language,
                "allowed_roles": allowed_roles,
                "content": redaction.redacted_text,
                "embedding": embedding,
                "page_num": chunk.page_num,
                "redacted_entities": redaction.entities_found,
            }
        )
    return prepared


async def ingest_policy_document(
    ctx: dict[str, Any],
    *,
    tenant_id: str,
    doc_id: str,
    version: str = "1.0",
    jurisdiction: str = "GLOBAL",
    language: str = "en",
    allowed_roles: list[str] | None = None,
    pdf_bytes: bytes | None = None,
    pages: list[tuple[int, str]] | None = None,
) -> dict[str, Any]:
    roles = allowed_roles or ["viewer", "analyst", "approver", "admin"]
    doc_pages = pages if pages is not None else extract_pdf_pages(pdf_bytes or b"")
    records = prepare_redacted_chunks(
        tenant_id=tenant_id,
        doc_id=doc_id,
        version=version,
        jurisdiction=jurisdiction,
        language=language,
        allowed_roles=roles,
        pages=doc_pages,
    )
    db_url = os.getenv("SENTINEL_DATABASE_URL")
    if db_url and records:
        import psycopg

        with psycopg.connect(db_url) as conn, conn.cursor() as cur:
            for rec in records:
                vec_literal = "[" + ",".join(str(x) for x in rec["embedding"]) + "]"
                cur.execute(
                    """
                    INSERT INTO policy_chunks (
                        tenant_id, doc_id, version, jurisdiction, language,
                        allowed_roles, content, embedding, page_num
                    ) VALUES (
                        %(tenant_id)s, %(doc_id)s, %(version)s, %(jurisdiction)s,
                        %(language)s, %(allowed_roles)s, %(content)s,
                        %(embedding)s::vector, %(page_num)s
                    )
                    """,
                    {
                        "tenant_id": rec["tenant_id"],
                        "doc_id": rec["doc_id"],
                        "version": rec["version"],
                        "jurisdiction": rec["jurisdiction"],
                        "language": rec["language"],
                        "allowed_roles": rec["allowed_roles"],
                        "content": rec["content"],
                        "embedding": vec_literal,
                        "page_num": rec["page_num"],
                    },
                )
            conn.commit()
    return {"tenant_id": tenant_id, "doc_id": doc_id, "chunks_indexed": len(records)}


class WorkerSettings:
    functions = [ingest_policy_document]
    redis_settings = RedisSettings.from_dsn(
        os.getenv("SENTINEL_REDIS_URL", "redis://localhost:6379")
    )
