# SentinelMCP Workspace Invariants

- **Python Execution**: Always run Python tools via `uv run` (`uv run pytest`, `uv run ruff check .`, `uv run uvicorn`, `uv run deepeval test run`).
- **AuthX Integration**: Connects to external AuthX (`AUTHX_BASE_URL`, `AUTHX_JWT_SECRET`) for 15-min JWTs (`tenant_id`, `role`, `jti`) and live JIT re-verification (`POST /v1/sentinel/verify-jit`).
- **Scoped MCP Tokens**: Gateway mints `<=60s` audience-scoped tokens (`aud`, `jti`, `actor_id`, `tenant_id`, `role`); never forward raw user JWTs to MCP servers.
- **Tenant Isolation**: Never expose `tenant_id` as an LLM tool argument; always bind `WHERE tenant_id = JWT.tenant_id`.
- **Audit Immutability**: `compliance_audit_log` uses trigger-enforced append-only (`SQLSTATE 42501`) + SHA-256 hash chain (`prev_hash`, `row_hash`).
