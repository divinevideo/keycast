-- A TikTok subject includes the app key because open_id is scoped to the app.
ALTER TABLE user_identities
  DROP CONSTRAINT user_identities_provider_check,
  ADD CONSTRAINT user_identities_provider_check CHECK (provider IN ('google', 'apple', 'tiktok'));
CREATE UNIQUE INDEX user_identities_one_tiktok_per_account
  ON user_identities (tenant_id, user_pubkey) WHERE provider = 'tiktok';
