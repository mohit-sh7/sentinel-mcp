CREATE TABLE IF NOT EXISTS idempotency_records (
    idempotency_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    mcp_tool TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'COMMITTED',
    superseded_by TEXT,
    result_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS fraud_flags (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence_summary TEXT NOT NULL,
    idempotency_key TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACCOUNT_HOLD',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
