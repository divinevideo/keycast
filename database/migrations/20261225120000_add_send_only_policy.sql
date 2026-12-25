-- Add a public `send-only` policy for apps that only send messages as an account.
--
-- An app can send NIP-17 private messages (it signs the kind 13 seal; the gift
-- wrap is signed by a throwaway key) and post NIP-22 comments (kind 1111). It
-- can sign nothing else and cannot decrypt, so it can't read the account's inbox.
--
-- Both limits sit in one permission whose identifier starts with `allowed_kinds`.
-- Migrations run before the new release serves, and an identifier the serving
-- release doesn't know makes the whole public policy list fail to load. A release
-- without `deny_decrypt` support ignores that field and enforces only the kinds, so
-- don't grant this policy until the new release serves, and revoke its grants
-- before rolling back past it.
INSERT INTO permissions (identifier, config, created_at, updated_at)
SELECT 'allowed_kinds_send_only', '{"allowed_kinds": [13, 1111], "deny_decrypt": true}', NOW(), NOW()
WHERE NOT EXISTS (
    SELECT 1 FROM permissions WHERE identifier = 'allowed_kinds_send_only'
);

INSERT INTO policies (name, team_id, slug, display_name, description, created_at, updated_at)
VALUES (
    'Send Only',
    NULL,
    'send-only',
    'Send Only',
    'Send private messages and post comments. Cannot read private messages or do anything else.',
    NOW(),
    NOW()
)
ON CONFLICT DO NOTHING;

INSERT INTO policy_permissions (policy_id, permission_id, created_at, updated_at)
SELECT p.id, perm.id, NOW(), NOW()
FROM policies p
CROSS JOIN permissions perm
WHERE p.slug = 'send-only'
  AND p.team_id IS NULL
  AND perm.identifier = 'allowed_kinds_send_only'
ON CONFLICT DO NOTHING;
