# Sign in to an existing account with TikTok

The hosted authorize screen can offer Login Kit for a previously linked account. It requests only user.info.basic. A display name appears on the confirmation page. Only the client key and open_id identify the account within a tenant. Neither a public profile link nor permission to post establishes a login.

Apply the database migration through the normal migration job. Leave TIKTOK_LOGIN_ENABLED unset until testing in an isolated tenant with Redis. Configure TIKTOK_LOGIN_ORIGIN as the exact HTTPS tenant origin without a trailing slash, TIKTOK_LOGIN_CLIENT_KEY and TIKTOK_LOGIN_CLIENT_SECRET through managed settings. Register the origin plus /api/oauth/tiktok/callback as a Web callback. Use a dedicated Login Kit client. Never reuse posting tokens.

Set TIKTOK_LOGIN_ENABLED=true on the test tenant. Check Account & Security with an active password account and verified recovery email. Check cancellation, a wrong password, owner confirmation after the provider returns, a duplicate link on another account and switching Divine accounts during consent. Sign out, then use the hosted authorize page to return to the original public key with the original OAuth client, state and PKCE. Unlink, then check a new login cannot use the removed subject. An unlinked subject must never create or merge accounts. The native ID-token endpoints continue to serve Apple and Google.

Disabling the switch hides the option and rejects new attempts and callbacks. Existing sessions follow normal expiration. The migration leaves existing sign-in methods intact.
