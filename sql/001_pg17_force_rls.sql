-- PostgreSQL 17 Fail-Closed Multi-Tenant Kernel Isolation & Physical Vault Separation
-- Author: Eng. Ibrahim Ali Al-Saeedi (https://alsaeedisoft.com/engineering/multi-tenant-rls-cryptography/)

CREATE SCHEMA IF NOT EXISTS sovereign;

CREATE TABLE IF NOT EXISTS sovereign.tenant_ledger_entries (
    entry_id        UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    account_code    TEXT NOT NULL,
    sealed_amount   BYTEA NOT NULL, -- AES-256-GCM ciphertext bound to tenant_id AAD
    nonce           BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce RLS even for table owners (FORCE ROW LEVEL SECURITY)
ALTER TABLE sovereign.tenant_ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE sovereign.tenant_ledger_entries FORCE ROW LEVEL SECURITY;

-- Fail-closed policy: missing app.tenant_id raises error / evaluates NULL -> zero rows leaked
CREATE POLICY tenant_kernel_isolation_policy ON sovereign.tenant_ledger_entries
    AS RESTRICTIVE
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
