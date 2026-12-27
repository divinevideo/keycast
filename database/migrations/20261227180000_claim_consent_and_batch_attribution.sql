-- Capture email-marketing consent during account claim staging and allow optional
-- source/batch attribution on generated claim tokens.
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.account_claim_tokens
    ADD COLUMN pending_email_marketing_consent TEXT NOT NULL DEFAULT 'never_asked'
        CHECK (pending_email_marketing_consent IN ('never_asked', 'declined', 'opted_in')),
    ADD COLUMN source TEXT,
    ADD COLUMN batch_id TEXT;

CREATE INDEX idx_account_claim_tokens_batch_id
    ON public.account_claim_tokens (tenant_id, batch_id)
    WHERE batch_id IS NOT NULL;

-- Classified readable: mirrors oauth_codes.pending_email_marketing_consent and
-- carries only non-secret campaign/batch attribution tags.
GRANT SELECT (pending_email_marketing_consent, source, batch_id)
    ON public.account_claim_tokens TO support_reader;
