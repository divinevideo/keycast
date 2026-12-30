-- no-transaction
-- Narrow the legacy cleanup scan until #377. The query must still check
-- the moving cutoff and exclude linked identities in the same tenant.
-- Fail on a leftover index after interruption (see docs/DEPLOYMENT.md).
CREATE INDEX CONCURRENTLY idx_users_legacy_signup_created_at
    ON public.users (created_at)
    WHERE password_hash IS NULL AND vine_id IS NULL AND email IS NOT NULL;
