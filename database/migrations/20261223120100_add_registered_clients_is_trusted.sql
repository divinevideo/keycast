-- Allow registered OAuth clients to be marked as trusted first-party apps
-- that can auto-approve valid policy scopes for already-authenticated users.
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.registered_clients
    ADD COLUMN is_trusted BOOLEAN NOT NULL DEFAULT FALSE;

-- Classified readable: carries no secret or personal data.
GRANT SELECT (is_trusted) ON public.registered_clients TO support_reader;
