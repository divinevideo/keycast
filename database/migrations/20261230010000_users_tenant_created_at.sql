-- no-transaction
-- Bound signup discovery by tenant and registration window. The caller still
-- checks later updates, including verifications of earlier signups.
-- Fail on a leftover index after interruption (see docs/DEPLOYMENT.md).
CREATE INDEX CONCURRENTLY idx_users_tenant_created_at
    ON public.users (tenant_id, created_at);
