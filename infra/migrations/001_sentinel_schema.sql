CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS policy_chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '1.0',
    jurisdiction TEXT NOT NULL DEFAULT 'GLOBAL',
    language TEXT NOT NULL DEFAULT 'en',
    allowed_roles TEXT[] NOT NULL DEFAULT ARRAY['viewer', 'analyst', 'approver', 'admin'],
    content TEXT NOT NULL,
    embedding vector(1024) NOT NULL,
    tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple', content)) STORED,
    page_num INTEGER NOT NULL CHECK (page_num >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_policy_chunks_tenant_doc
    ON policy_chunks (tenant_id, doc_id, version);
CREATE INDEX IF NOT EXISTS idx_policy_chunks_allowed_roles_gin
    ON policy_chunks USING GIN (allowed_roles);
CREATE INDEX IF NOT EXISTS idx_policy_chunks_tsv_gin
    ON policy_chunks USING GIN (tsv);
CREATE INDEX IF NOT EXISTS idx_policy_chunks_embedding_hnsw
    ON policy_chunks USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS semantic_cache (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    role_scope TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    query_embedding vector(1024) NOT NULL,
    response_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_semantic_cache_lookup
    ON semantic_cache (tenant_id, role_scope, config_hash, expires_at);
CREATE INDEX IF NOT EXISTS idx_semantic_cache_embedding_hnsw
    ON semantic_cache USING hnsw (query_embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS disputes_ledger (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    txn_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    merchant_id TEXT NOT NULL,
    amount NUMERIC(12, 2) NOT NULL,
    currency VARCHAR(8) NOT NULL DEFAULT 'USD',
    status TEXT NOT NULL DEFAULT 'OPEN',
    idempotency_key TEXT UNIQUE,
    customer_notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_disputes_ledger_tenant_txn
    ON disputes_ledger (tenant_id, txn_id);
CREATE INDEX IF NOT EXISTS idx_disputes_ledger_tenant_customer
    ON disputes_ledger (tenant_id, customer_id);

CREATE TABLE IF NOT EXISTS llm_usage_ledger (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    model TEXT NOT NULL,
    route_tier TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd NUMERIC(10, 6) NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_llm_usage_ledger_tenant_created
    ON llm_usage_ledger (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS compliance_audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    seq BIGSERIAL,
    tenant_id TEXT NOT NULL,
    thread_id VARCHAR(255) NOT NULL,
    actor_id TEXT NOT NULL,
    approver_id TEXT,
    policy_versions TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    mcp_tool TEXT NOT NULL,
    tool_args_redacted JSONB NOT NULL DEFAULT '{}'::jsonb,
    decision TEXT NOT NULL,
    prev_hash TEXT NOT NULL DEFAULT repeat('0', 64),
    row_hash TEXT NOT NULL DEFAULT repeat('0', 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_compliance_audit_tenant_thread
    ON compliance_audit_log (tenant_id, thread_id);
CREATE INDEX IF NOT EXISTS idx_compliance_audit_tenant_seq
    ON compliance_audit_log (tenant_id, seq ASC);

CREATE OR REPLACE FUNCTION prevent_compliance_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'compliance_audit_log is append-only: % is forbidden', TG_OP
        USING ERRCODE = '42501';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_compliance_audit_append_only ON compliance_audit_log;
CREATE TRIGGER trg_compliance_audit_append_only
    BEFORE UPDATE OR DELETE ON compliance_audit_log
    FOR EACH ROW
    EXECUTE FUNCTION prevent_compliance_audit_mutation();

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_reader') THEN
        CREATE ROLE mcp_reader NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 3;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
        CREATE ROLE sentinel_app NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

ALTER ROLE mcp_reader SET default_transaction_read_only = on;
ALTER ROLE mcp_reader SET statement_timeout = '30s';
GRANT USAGE ON SCHEMA public TO mcp_reader, sentinel_app;
GRANT SELECT ON policy_chunks, semantic_cache, disputes_ledger, llm_usage_ledger, compliance_audit_log TO mcp_reader;
GRANT pg_read_all_stats TO mcp_reader;
GRANT SELECT, INSERT ON compliance_audit_log TO sentinel_app;
REVOKE UPDATE, DELETE, TRUNCATE ON compliance_audit_log FROM sentinel_app;
GRANT SELECT, INSERT, UPDATE ON policy_chunks, semantic_cache, disputes_ledger, llm_usage_ledger TO sentinel_app;
