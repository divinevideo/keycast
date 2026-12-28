-- Let apps on the social policy publish NIP-22 comments (kind 1111).
--
-- Apps using Divine OAuth with `policy:social` for NIP-22 comments (kind 1111)
-- were refused because `allowed_kinds_social_messaging` (used by `policies.slug
-- = 'social'`) and `allowed_kinds_social` did not include kind 1111.
--
-- The kind is added to the existing permission rather than through a second
-- permission: a policy allows an event only when every one of its permissions
-- does, so a second allowed-kinds permission would refuse every kind, because no
-- kind would be on both lists.
--
-- Only a row that holds a list of kinds is touched, and only once. A missing or
-- null `allowed_kinds` means any kind is allowed, so such a row is left as it is.
-- `config` is stored as text.
UPDATE permissions
SET config = jsonb_set(
        config::jsonb,
        '{allowed_kinds}',
        (config::jsonb -> 'allowed_kinds') || '[1111]'::jsonb
    )::text,
    updated_at = NOW()
WHERE identifier IN ('allowed_kinds_social_messaging', 'allowed_kinds_social')
  AND jsonb_typeof(config::jsonb -> 'allowed_kinds') = 'array'
  AND NOT (config::jsonb -> 'allowed_kinds') @> '[1111]'::jsonb;
