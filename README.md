# SentinelMCP — Governed Agentic RAG & Operations Platform

Multi-tenant fintech dispute, refund, and policy compliance copilot with:
- **FastAPI AI Gateway** (`apps/api/`) with distributed Redis rate limiting (`apps/api/rate_limiter.py`), tiered LLM routing + 429/5xx failover, policy-only entity-fingerprinted `semantic_cache`, and FinOps telemetry.
- **Scoped Stateless MCP v2 Servers** (`mcp_servers/ledger_mcp/`, `mcp_servers/actions_mcp/`) with SEP-2243 `Mcp-Method`/`Mcp-Name` validation (`-32020`), `<=60s` gateway-minted `aud`-scoped tokens, and LLM-boundary PII redaction.
- **Cyclic LangGraph HITL Orchestrator** (`services/orchestrator/graph.py`) with `AsyncPostgresSaver`, canonical SHA-256 `idempotency_key`, `edit_amount` `SUPERSEDED` tracking, `<50ms` fail-closed AuthX JIT re-verification, and SHA-256 hash-chained `compliance_audit_log`.
- **NGINX Load Balancer + Kubernetes Automation** (`infra/nginx/nginx.conf`, `infra/k8s/`, `.github/workflows/k8s-deploy.yml`) with HPAs (`2..10` pods) and Ingress edge rate limits.

> **Compliance Notice**: SentinelMCP **supports auditability** via tamper-evident hash-chained audit logs, pre-storage & boundary PII redaction, and live HITL authorization. This is **not legal advice** and does not by itself certify regulatory compliance.

## Quickstart (Docker Compose + Load Balancer)
```bash
docker compose up -d --build --scale api=2
curl http://localhost:8000/health
```

## Kubernetes Deployment
```bash
kubectl apply -f infra/k8s/namespace.yaml
# Create sentinel-secrets from infra/k8s/secret.example.yaml, then:
kubectl apply -k infra/k8s
```
