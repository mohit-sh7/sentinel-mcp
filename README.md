<div align="center">

# 🛡️ SentinelMCP

**Governed Agentic RAG & Operations Platform**  
*Multi-Tenant Fintech Dispute, Refund & Policy Compliance Copilot*

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-AI%20Gateway-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Durable%20HITL-1C3C3C)](https://langchain-ai.github.io/langgraph/)
[![MCP v2](https://img.shields.io/badge/MCP-Stateless%20HTTP%202026--07--28-6366F1)](https://modelcontextprotocol.io/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL%2016-pgvector%20%2B%20FTS-336791?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![React 19](https://img.shields.io/badge/React%2019-Vite%206%20%2B%20Tailwind-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-HPA%20%2B%20Ingress-326CE5?logo=kubernetes&logoColor=white)](https://kubernetes.io/)

</div>

---

## 📌 Overview

**SentinelMCP** is a production-hardened, multi-tenant Agentic RAG and operations copilot designed for high-stakes fintech workflows (disputes, refunds, fraud holds, and policy compliance). It unifies:

1. **Hybrid Agentic RAG** — PostgreSQL 16 `pgvector` (HNSW) + `ts_rank_cd` FTS + Reciprocal Rank Fusion + MMR (`λ = 0.7`) + calibrated abstention with mandatory `[doc_id, p.N]` citations.
2. **Scoped Stateless MCP v2 Servers** — 7 intent-based tools split across read-only `ledger_mcp` (4 tools) and write-protected `actions_mcp` (3 tools) with SEP-2243 header validation (`-32020` on mismatch) and `<=60s` gateway-minted `aud`-scoped tokens.
3. **Durable LangGraph HITL Orchestration** — Cyclic `StateGraph` (`recursion_limit=8`) with `AsyncPostgresSaver`, typed `interrupt()`, live AuthX JIT re-verification (`<50ms` fail-closed), canonical SHA-256 `idempotency_key`, and `edit_amount` `SUPERSEDED` tracking.
4. **Distributed Rate Limiting, Load Balancing & Kubernetes Automation** — Redis fixed-window rate limiter (`apps/api/rate_limiter.py`), NGINX `least_conn` load balancer (`infra/nginx/nginx.conf`), Kubernetes HPAs (`2..10` pods), Ingress edge rate limits, and automated GitHub Actions CI/CD.
5. **Tamper-Evident Auditability & PII Governance** — Pre-storage & LLM-boundary PII redaction (Microsoft Presidio + regex), Langfuse v5 W3C trace scrubbing, and SHA-256 hash-chained `compliance_audit_log` enforced by a `BEFORE UPDATE OR DELETE` trigger (`SQLSTATE 42501`).

> **Compliance Notice**: SentinelMCP **supports auditability** via tamper-evident hash-chained audit logs, pre-storage & boundary PII redaction, and live human-in-the-loop authorization. This is **not legal advice** and does not by itself certify compliance with EU AI Act, UK GDPR, or UAE DIFC regulations.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    UI["React 19 + Vite UI<br/>(apps/web :5174)"] -->|"SSE + Bearer JWT"| LB["NGINX Load Balancer<br/>(least_conn + 30r/s edge limit)"]
    LB -->|"Distributed Redis RL"| API["FastAPI AI Gateway<br/>(apps/api :8000, 2..10 pods)"]
    API <-->|"Live JIT Verify (<50ms)"| AuthX["AuthX Identity<br/>(15m JWT + jti denylist)"]
    API -->|"StateGraph + interrupt()"| LG["LangGraph HITL<br/>(AsyncPostgresSaver)"]
    LG -->|"<=60s aud=ledger_mcp"| LMCP["ledger_mcp (:8001)<br/>4 Read Tools + PII Scrub"]
    LG -->|"<=60s aud=actions_mcp"| AMCP["actions_mcp (:8002)<br/>3 Write Tools + Idempotency"]
    API <-->|"Policy-only Cache + RL"| Redis[("Redis 7")]
    LMCP & AMCP & LG <-->|"Tenant-Scoped CTEs"| PG[("PostgreSQL 16<br/>pgvector + FTS + Audit Chain")]
```

---

## 📊 Retrieval Ablation & Cost Benchmarks

### Retrieval Ablation (50-Case RAG + Abstention Suite)
| Pipeline Stage | English `Recall@5` | English `Faithfulness` | Bilingual `Recall@5` (AR/DE→EN) | Abstention Rate |
|----------------|--------------------|------------------------|---------------------------------|-----------------|
| Vector-Only (`pgvector` HNSW) | `0.50` (baseline ablation) | — | — | — |
| **Hybrid (HNSW + FTS) + RRF + Reranker + MMR** | **`1.00`** *(Gate ≥ 0.85)* | **`1.00`** *(Gate ≥ 0.90)* | **`1.00`** *(Gate ≥ 0.80)* | **`1.00`** *(Gate ≥ 0.90)* |

### Cost & Latency Profile
| Strategy | Estimated Cost / 1,000 Queries | Endpoint p95 SLO | Notes |
|----------|--------------------------------|------------------|-------|
| Frontier-Only (`gpt-4o`, 0% cache) | ~\$4.25 | — | Baseline without tiering |
| **Tiered Router + Policy-Only Semantic Cache** | **~\$1.35** *(~68% savings)* | `/v1/rag/search < 350ms`<br/>`/v1/sentinel/verify-jit < 50ms` | Fast tier (`gpt-4o-mini`) for intent/rewrite; Frontier for synthesis |

---

## 🛡️ Failure-Mode & Security Matrix

| Failure Scenario | Deterministic Control | Automated Test |
|------------------|-----------------------|----------------|
| **LLM HTTP `429` / `5xx` Outage** | Exponential backoff (max 2 retries) → failover to `route_tier='fallback'` | `test_router_failover` |
| **Duplicate / Parallel HITL Resume** | Canonical SHA-256 `idempotency_key` + `pg_advisory_xact_lock` → `idempotent_replay=true`, 1 DB row | `compute_idempotency_key` + `actions_mcp` |
| **`edit_amount` Mid-Approval** | Mints new key bound to edited args; marks original key `SUPERSEDED` | `services/orchestrator/graph.py` |
| **Approver Role Revoked / JIT Timeout** | `50ms` fail-closed AuthX JIT check (`403 BLOCKED_AUTH`) | `reverify_auth_and_execute` |
| **Cross-Tenant Leakage / `thread_id` Hijack** | `tenant_id` forbidden in tool args (`-32602`), `WHERE tenant_id = JWT.tenant_id`, `thread_id` prefix check | `test_mcp_rejects_raw_jwt_and_enforces_sep_2243` |
| **Audit Log Tampering** | `BEFORE UPDATE OR DELETE` trigger (`42501`) + SHA-256 `prev_hash`/`row_hash` chain | `scripts/verify_audit_chain.py` |

---

## 🚀 Quickstart (Docker Compose + Load Balancer + UI)

```bash
# Start Postgres (pgvector), Redis, 2 API replicas, NGINX LB, MCP servers, Worker, and React UI
docker compose up -d --build --scale api=2

# Verify load-balanced API health & React UI
curl http://localhost:8000/health
open http://localhost:5174
```

### Run Tests & Linting
```bash
uv sync --extra dev
uv run ruff check --select E,F apps services mcp_servers scripts tests_py
uv run pytest tests_py -v
```

### Kubernetes Deployment (`infra/k8s/`)
```bash
kubectl apply -f infra/k8s/namespace.yaml
# Create sentinel-secrets from infra/k8s/secret.example.yaml, then:
kubectl apply -k infra/k8s
```

---

## 🎬 2-Minute Live Demo Script
1. **Open `http://localhost:5174`** and paste a 15-minute AuthX JWT (`tenant_id`, `role: analyst`).
2. **Policy Upload & PII Redaction**: Paste a policy snippet containing an email/card number → observe `emails/cards` redacted before storage.
3. **Cited RAG Retrieval**: Ask *"What is the duplicate charge refund SLA?"* → click any `[doc_id, p.N]` badge to inspect the evidence chunk.
4. **HITL Refund Pause**: Ask *"Please issue refund of 750 for txn_1042"* → graph pauses at `hitl_approval_gate` and populates the **HITL Approval Queue**.
5. **Live JIT Re-Auth & Idempotent Resume**: Click **Edit Amount** (`250`) or **Approve** with an `approver` JWT → executes once via `actions_mcp` and appends a hash-chained `compliance_audit_log` entry.

---

## 🏷️ GitHub Repository Metadata (`About` & `Topics`)

**About Description:**
> Multi-tenant Agentic RAG & HITL Operations Copilot built with FastAPI, LangGraph, Stateless MCP v2, PostgreSQL pgvector, Redis Rate Limiting, React 19, and Kubernetes.

**Recommended GitHub Topics:**
`agentic-rag` `langgraph` `model-context-protocol` `mcp` `fastapi` `pgvector` `postgresql` `redis` `human-in-the-loop` `kubernetes` `nginx` `react` `typescript` `llmops` `fintech`
