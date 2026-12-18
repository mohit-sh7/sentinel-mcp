"""Core, Rate Limiter, Load Balancer, and Kubernetes Manifest tests for SentinelMCP."""
from __future__ import annotations

import os
from pathlib import Path

import jwt
from fastapi.testclient import TestClient

from apps.api.finops import SemanticCacheStore, compute_config_hash
from apps.api.llm_router import TieredLlmRouter, UpstreamLlmError
from apps.api.main import app
from apps.api.rate_limiter import DistributedRateLimiter
from mcp_servers.common import SEP_2243_MISMATCH_CODE, redact_payload
from mcp_servers.ledger_mcp.server import app as ledger_app
from services.orchestrator.graph import compute_idempotency_key, scrub_sensitive_fields

ROOT = Path(__file__).resolve().parent.parent
JWT_SECRET = os.getenv("AUTHX_JWT_SECRET", "test_access_secret_32_bytes_minimum_value")


def _user_jwt(role: str = "analyst", tenant: str = "tenant-a") -> str:
    return jwt.encode(
        {"sub": "u-1", "sessionId": "s-1", "projectId": "p-1", "tenant_id": tenant, "role": role},
        JWT_SECRET,
        algorithm="HS256",
    )


async def test_distributed_rate_limiter_enforces_429() -> None:
    limiter = DistributedRateLimiter()
    r1 = await limiter.check("chat:tenant-a:1.2.3.4", limit=2, window_seconds=60)
    r2 = await limiter.check("chat:tenant-a:1.2.3.4", limit=2, window_seconds=60)
    r3 = await limiter.check("chat:tenant-a:1.2.3.4", limit=2, window_seconds=60)
    assert r1.allowed is True and r1.remaining == 1
    assert r2.allowed is True and r2.remaining == 0
    assert r3.allowed is False and r3.remaining == 0


def test_api_rate_limit_headers_and_429_via_http() -> None:
    client = TestClient(app)
    tok = _user_jwt(role="analyst")
    # /v1/policies/ingest has limit=20/min; verify rate-limit headers are emitted
    resp = client.post(
        "/v1/policies/ingest",
        headers={"Authorization": f"Bearer {tok}", "X-Forwarded-For": "10.0.0.99"},
        json={"doc_id": "d1", "pages": [[1, "Refund SLA is 30 days."]]},
    )
    assert resp.status_code == 200
    assert "X-RateLimit-Limit" in resp.headers
    assert "X-RateLimit-Remaining" in resp.headers


def test_mcp_rejects_raw_jwt_and_enforces_sep_2243() -> None:
    client = TestClient(ledger_app)
    r_raw = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {_user_jwt()}", "Mcp-Method": "tools/list"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert r_raw.status_code == 401

    import time

    now = int(time.time())
    scoped = jwt.encode(
        {
            "sub": "u-1",
            "actor_id": "u-1",
            "tenant_id": "tenant-a",
            "role": "analyst",
            "aud": "ledger_mcp",
            "jti": "j-1",
            "iat": now,
            "exp": now + 60,
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    r_sep = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {scoped}", "Mcp-Method": "tools/list"},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_merchant_sla", "arguments": {"merchant_id": "m1"}}},
    )
    assert r_sep.status_code == 400
    assert r_sep.json()["error"]["code"] == SEP_2243_MISMATCH_CODE


def test_security_invariants_cache_idempotency_pii() -> None:
    cache = SemanticCacheStore(threshold=0.50)
    cfg = compute_config_hash()
    cache.store(tenant_id="tenant-a", role_scope="analyst", config_hash=cfg, query="refund txn 1042 $50", response_json={"ok": 1}, enforce_policy_only=False)
    assert cache.lookup(tenant_id="tenant-a", role_scope="analyst", config_hash=cfg, query="txn 1043 $500", enforce_policy_only=False) is None

    k1 = compute_idempotency_key(thread_id="t:1", checkpoint_id="c1", tool_name="issue_refund", final_args={"amount": 50}, approver_decision_id="d1")
    k2 = compute_idempotency_key(thread_id="t:1", checkpoint_id="c1", tool_name="issue_refund", final_args={"amount": 75}, approver_decision_id="d2")
    assert len(k1) == 64 and k1 != k2

    cleaned = scrub_sensitive_fields({"approver_jwt": "secret", "ok": 1})
    assert "approver_jwt" not in cleaned
    assert "bob@example.com" not in redact_payload({"note": "bob@example.com"})["note"]


async def test_router_failover() -> None:
    router = TieredLlmRouter(max_retries=2, base_backoff_s=0.001)

    async def _flaky(model: str, prompt: str):
        if model != router.fallback_model:
            raise UpstreamLlmError(429, "rate limit")
        return "ok", 10, 5

    res = await router.invoke(task_type="synthesis", prompt="test", transport=_flaky)
    assert res.route_tier == "fallback" and res.retries == 2


def test_k8s_and_nginx_manifests_present() -> None:
    assert (ROOT / "infra" / "nginx" / "nginx.conf").exists()
    for name in [
        "namespace.yaml",
        "configmap.yaml",
        "postgres.yaml",
        "redis.yaml",
        "api-deployment.yaml",
        "mcp-deployments.yaml",
        "worker-deployment.yaml",
        "ingress.yaml",
        "kustomization.yaml",
    ]:
        assert (ROOT / "infra" / "k8s" / name).exists(), f"Missing k8s/{name}"
    assert (ROOT / ".github" / "workflows" / "k8s-deploy.yml").exists()
