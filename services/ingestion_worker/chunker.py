"""Layout-aware policy document chunker preserving 1-indexed page_num and sections."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from io import BytesIO

EMBEDDING_MODEL_NAME = "BAAI/bge-m3"
EMBEDDING_DIM = 1024


@dataclass(frozen=True)
class PolicyChunk:
    doc_id: str
    page_num: int
    chunk_index: int
    content: str


def chunk_pages(
    pages: list[tuple[int, str]],
    doc_id: str,
    max_chars: int = 1200,
    overlap_chars: int = 150,
) -> list[PolicyChunk]:
    chunks: list[PolicyChunk] = []
    chunk_idx = 0
    for page_num, raw_text in pages:
        if page_num < 1:
            raise ValueError(f"page_num must be >= 1, got {page_num}")
        cleaned = re.sub(r"\n{3,}", "\n\n", raw_text.strip())
        if not cleaned:
            continue
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", cleaned) if p.strip()]
        buffer = ""
        for para in paragraphs:
            if len(buffer) + len(para) + 2 <= max_chars:
                buffer = f"{buffer}\n\n{para}".strip()
            else:
                if buffer:
                    chunks.append(PolicyChunk(doc_id=doc_id, page_num=page_num, chunk_index=chunk_idx, content=buffer))
                    chunk_idx += 1
                tail = buffer[-overlap_chars:] if buffer and overlap_chars > 0 else ""
                buffer = f"{tail}\n\n{para}".strip() if tail else para
        if buffer:
            chunks.append(PolicyChunk(doc_id=doc_id, page_num=page_num, chunk_index=chunk_idx, content=buffer))
            chunk_idx += 1
    return chunks


def extract_pdf_pages(pdf_bytes: bytes) -> list[tuple[int, str]]:
    from pypdf import PdfReader

    reader = PdfReader(BytesIO(pdf_bytes))
    return [(idx + 1, page.extract_text() or "") for idx, page in enumerate(reader.pages)]


def deterministic_embedding(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    values: list[float] = []
    seed = digest
    while len(values) < dim:
        seed = hashlib.sha256(seed).digest()
        for byte in seed:
            values.append((byte / 127.5) - 1.0)
            if len(values) == dim:
                break
    norm = sum(v * v for v in values) ** 0.5 or 1.0
    return [round(v / norm, 6) for v in values]
