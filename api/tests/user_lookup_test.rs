// ABOUTME: HTTP-handler tests for the support-admin user-lookup endpoint (get_user_lookup)
// ABOUTME: Locks the response contract for minor/age-review terminal status + the auth gate (#309),
// ABOUTME: and that Last active counts revoked authorizations (#422)

#![cfg(feature = "integration-tests")]

mod common;

use axum::extract::{Query, State};
use chrono::Utc;
use keycast_api::{
    api::{
        extractors::UcanAuth,
        http::{
            admin::{get_user_lookup, UserLookupQuery},
            routes::AuthState,
        },
        tenant::{Tenant, TenantExtractor},
    },
    handlers::http_rpc_handler::new_http_handler_cache,
    state::KeycastState,
    BcryptAdmission,
};
use keycast_core::{
    encryption::{KeyManager, KeyManagerError},
    repositories::AdminUserMatchKind,
    secret_pool::SecretPool,
};
use moka::future::Cache;
use nostr_sdk::{Keys, ToBech32};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const TENANT_ID: i64 = 1;

// -----------------------------------------------------------------------------
// Fixtures (mirror registered_clients_admin_http_test: inject tenant + UcanAuth
// directly instead of resolving them from request headers + global state).
// -----------------------------------------------------------------------------

#[derive(Clone)]
struct AuthConfig {
    pubkey: String,
    admin_role: Option<String>,
}

impl AuthConfig {
    fn full_admin() -> Self {
        Self {
            pubkey: Keys::generate().public_key().to_hex(),
            admin_role: Some("full".to_string()),
        }
    }

    fn support_admin() -> Self {
        Self {
            pubkey: Keys::generate().public_key().to_hex(),
            admin_role: Some("support".to_string()),
        }
    }

    fn non_admin() -> Self {
        Self {
            pubkey: Keys::generate().public_key().to_hex(),
            admin_role: None,
        }
    }

    fn into_auth(self) -> UcanAuth {
        UcanAuth {
            pubkey: self.pubkey,
            admin_role: self.admin_role,
        }
    }
}

fn create_test_tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: TENANT_ID,
        domain: "localhost".to_string(),
        name: "Test Tenant".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

struct TestKeyManager;

#[async_trait::async_trait]
impl KeyManager for TestKeyManager {
    async fn encrypt(&self, plaintext_bytes: &[u8]) -> Result<Vec<u8>, KeyManagerError> {
        Ok(plaintext_bytes.to_vec())
    }

    async fn decrypt(
        &self,
        ciphertext_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyManagerError> {
        Ok(Zeroizing::new(ciphertext_bytes.to_vec()))
    }
}

fn create_test_auth_state(pool: PgPool) -> AuthState {
    let bcrypt = BcryptAdmission::new(1, std::time::Duration::from_secs(1));
    let secret_pool = SecretPool::new(1);
    let tenant_cache = Cache::builder().max_capacity(10).build();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(TestKeyManager));

    AuthState {
        state: Arc::new(KeycastState {
            db: pool,
            key_manager,
            signer_handlers: None,
            http_handler_cache: new_http_handler_cache(),
            account_status_cache: keycast_api::state::new_account_status_cache(),
            moderation_pubkeys: keycast_core::moderation_dm::moderation_pubkeys().into(),
            server_keys: Keys::generate(),
            tenant_cache,
            bcrypt: bcrypt.clone(),
            redis: None,
            secret_pool: secret_pool.receiver(),
            activity_logger: keycast_api::activity_log::ActivityLogger::disabled(),
        }),
        auth_tx: None,
    }
}

async fn cleanup_user(pool: &PgPool, pubkey: &str) {
    sqlx::query("DELETE FROM users WHERE pubkey = $1")
        .bind(pubkey)
        .execute(pool)
        .await
        .unwrap();
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn lookup_surfaces_verified_minor() {
    let pool = common::setup_test_db().await;
    let pubkey = Keys::generate().public_key().to_hex();
    let username = format!("minoruser{}", Uuid::new_v4().simple());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, username, verified_minor, verified_minor_at, created_at, updated_at) \
         VALUES ($1, $2, $3, TRUE, NOW(), NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(&username)
    .execute(&pool)
    .await
    .unwrap();

    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::full_admin().into_auth(),
        Query(UserLookupQuery {
            q: username.clone(),
            exact: false,
        }),
    )
    .await
    .expect("full admin lookup should succeed")
    .0;

    assert_eq!(
        resp.results.len(),
        1,
        "should find the seeded minor account"
    );
    let user = &resp.results[0];
    assert_eq!(user.pubkey, pubkey);
    assert!(
        user.verified_minor,
        "verified_minor must be surfaced in the lookup response (#309)"
    );
    assert!(user.verified_minor_at.is_some());
    assert_eq!(user.status, "active");

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_surfaces_suspended_status_and_reason() {
    let pool = common::setup_test_db().await;
    let pubkey = Keys::generate().public_key().to_hex();
    let username = format!("suspended{}", Uuid::new_v4().simple());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, username, status, suspended_reason, suspended_at, created_at, updated_at) \
         VALUES ($1, $2, $3, 'suspended', 'age_review', NOW(), NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(&username)
    .execute(&pool)
    .await
    .unwrap();

    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::full_admin().into_auth(),
        Query(UserLookupQuery {
            q: username.clone(),
            exact: false,
        }),
    )
    .await
    .expect("full admin lookup should succeed")
    .0;

    assert_eq!(resp.results.len(), 1);
    let user = &resp.results[0];
    assert_eq!(user.status, "suspended");
    assert_eq!(user.suspended_reason.as_deref(), Some("age_review"));
    assert!(!user.verified_minor);

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_suggestions_carry_verified_minor() {
    // verified_minor must ride the shared enrich helper onto the "did you mean" suggestion
    // path too, not only exact results. Relies on pg_trgm (created by the email-trgm migration).
    let pool = common::setup_test_db().await;
    let pubkey = Keys::generate().public_key().to_hex();
    let unique = Uuid::new_v4().simple().to_string();
    let email = format!("verifiedminor-{}@example.com", unique);
    // A one-char typo (.com -> .con): no exact/substring match, but trigram-close, so the
    // account can only come back through the suggestion path.
    let typo = format!("verifiedminor-{}@example.con", unique);

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, verified_minor, verified_minor_at, created_at, updated_at) \
         VALUES ($1, $2, $3, TRUE, TRUE, NOW(), NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::full_admin().into_auth(),
        Query(UserLookupQuery {
            q: typo,
            exact: false,
        }),
    )
    .await
    .expect("full admin lookup should succeed")
    .0;

    assert!(
        resp.results.iter().all(|u| u.pubkey != pubkey),
        "the typo email should not be an exact/substring result"
    );
    let suggestion = resp
        .suggestions
        .iter()
        .find(|u| u.pubkey == pubkey)
        .expect("verified-minor account should surface as a did-you-mean suggestion");
    assert!(
        suggestion.verified_minor,
        "verified_minor must be carried on the suggestion path, not only exact results"
    );

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_returns_literal_and_fuzzy_email_matches_together() {
    let pool = common::setup_test_db().await;
    let suffix = Uuid::new_v4().simple().to_string()[..8].to_string();
    let query = format!("publish{suffix}");
    let partial_pubkey = Keys::generate().public_key().to_hex();
    let fuzzy_pubkey = Keys::generate().public_key().to_hex();

    sqlx::query(
        "INSERT INTO users
            (pubkey, tenant_id, email, email_verified, created_at, updated_at)
         VALUES ($1, $2, $3, TRUE, NOW(), NOW())",
    )
    .bind(&partial_pubkey)
    .bind(TENANT_ID)
    .bind(format!("social{query}llc@gmail.com"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users
            (pubkey, tenant_id, email, email_verified, status, suspended_reason,
             suspended_at, verified_minor, verified_minor_at, created_at, updated_at)
         VALUES ($1, $2, $3, TRUE, 'suspended', 'age_review', NOW(), TRUE, NOW(), NOW(), NOW())",
    )
    .bind(&fuzzy_pubkey)
    .bind(TENANT_ID)
    .bind(format!("socialpulish{suffix}llc@gmail.com"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oauth_authorizations
            (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays,
             tenant_id, handle_expires_at, last_activity, activity_count, created_at, updated_at)
         VALUES ($1, 'https://lookup.test', 'Lookup test', $2, 'hash', '[]',
                 $3, NOW() + INTERVAL '30 days', NOW(), 2, NOW(), NOW())",
    )
    .bind(&fuzzy_pubkey)
    .bind(Keys::generate().public_key().to_hex())
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::full_admin().into_auth(),
        Query(UserLookupQuery {
            q: query,
            exact: false,
        }),
    )
    .await
    .expect("full admin lookup should return mixed match tiers")
    .0;

    let partial = resp
        .results
        .iter()
        .find(|user| user.pubkey == partial_pubkey)
        .expect("literal email fragment should remain a primary result");
    assert_eq!(partial.match_kind, AdminUserMatchKind::Partial);
    assert!(!partial.authoritative);
    // Activity for every account comes from one query, matched back by pubkey. This account has
    // no authorizations while the suggestion below does, so it must not borrow the suggestion's.
    assert!(partial.last_active.is_none());

    let fuzzy = resp
        .suggestions
        .iter()
        .find(|user| user.pubkey == fuzzy_pubkey)
        .expect("typo-near email fragment should accompany the literal result");
    assert_eq!(fuzzy.match_kind, AdminUserMatchKind::Fuzzy);
    assert!(!fuzzy.authoritative);
    assert!(fuzzy.verified_minor);
    assert_eq!(fuzzy.status, "suspended");
    assert_eq!(fuzzy.suspended_reason.as_deref(), Some("age_review"));
    assert_eq!(fuzzy.active_sessions, 1);
    assert!(fuzzy.last_active.is_some());

    assert!(!resp.authoritative_match);
    assert_eq!(resp.authoritative_count, 0);
    assert_eq!(resp.total, resp.results.len());
    assert!(!resp.suggestions.iter().any(|user| resp
        .results
        .iter()
        .any(|result| result.pubkey == user.pubkey)));

    cleanup_user(&pool, &partial_pubkey).await;
    cleanup_user(&pool, &fuzzy_pubkey).await;
}

#[tokio::test]
async fn lookup_keeps_identity_matches_authoritative_and_first() {
    let pool = common::setup_test_db().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    let npub = keys.public_key().to_bech32().unwrap();
    let email = format!("authoritative-{suffix}@lookup.test");
    let username = format!("authoritative{suffix}");
    let vine_id = format!("vine-{suffix}");

    sqlx::query(
        "INSERT INTO users
            (pubkey, tenant_id, email, email_verified, username, vine_id, created_at, updated_at)
         VALUES ($1, $2, $3, TRUE, $4, $5, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(&email)
    .bind(&username)
    .bind(&vine_id)
    .execute(&pool)
    .await
    .unwrap();

    for query in [&email, &username, &vine_id, &pubkey, &npub] {
        let resp = get_user_lookup(
            create_test_tenant(),
            State(create_test_auth_state(pool.clone())),
            AuthConfig::full_admin().into_auth(),
            Query(UserLookupQuery {
                q: query.to_string(),
                exact: false,
            }),
        )
        .await
        .expect("identity lookup should remain authoritative")
        .0;

        assert_eq!(resp.results[0].pubkey, pubkey);
        assert!(resp.results[0].authoritative);
        assert_eq!(
            resp.results[0].match_kind,
            AdminUserMatchKind::Authoritative
        );
        assert!(resp.authoritative_match);
        assert_eq!(resp.authoritative_count, 1);
        assert_eq!(resp.total, 1);
        assert!(resp.suggestions.is_empty());
    }

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn support_admin_lookup_remains_tenant_scoped() {
    let pool = common::setup_test_db().await;
    let suffix = Uuid::new_v4().simple().to_string()[..8].to_string();
    let query = format!("tenantlookup{suffix}");
    let local_pubkey = Keys::generate().public_key().to_hex();
    let foreign_pubkey = Keys::generate().public_key().to_hex();
    let foreign_tenant_id: i64 = sqlx::query_scalar(
        "INSERT INTO tenants (domain, name, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind(format!("admin-lookup-{suffix}.test"))
    .bind(format!("Admin lookup {suffix}"))
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO users
            (pubkey, tenant_id, email, email_verified, created_at, updated_at)
         VALUES ($1, $2, $3, TRUE, NOW(), NOW()),
                ($4, $5, $6, TRUE, NOW(), NOW())",
    )
    .bind(&local_pubkey)
    .bind(TENANT_ID)
    .bind(format!("local-{query}@lookup.test"))
    .bind(&foreign_pubkey)
    .bind(foreign_tenant_id)
    .bind(format!("foreign-{query}@lookup.test"))
    .execute(&pool)
    .await
    .unwrap();

    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::support_admin().into_auth(),
        Query(UserLookupQuery {
            q: query,
            exact: false,
        }),
    )
    .await
    .expect("support admin lookup should succeed")
    .0;

    assert!(resp.results.iter().any(|user| user.pubkey == local_pubkey));
    assert!(!resp
        .results
        .iter()
        .chain(&resp.suggestions)
        .any(|user| user.pubkey == foreign_pubkey));

    cleanup_user(&pool, &local_pubkey).await;
    cleanup_user(&pool, &foreign_pubkey).await;
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(foreign_tenant_id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn lookup_rejects_non_admin() {
    let pool = common::setup_test_db().await;

    let result = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::non_admin().into_auth(),
        Query(UserLookupQuery {
            q: "anyone".to_string(),
            exact: false,
        }),
    )
    .await;

    assert!(result.is_err(), "non-admin must be denied the user lookup");
}

// -----------------------------------------------------------------------------
// Last active (#422)
// -----------------------------------------------------------------------------

/// A user found by username, with nothing else attached.
async fn seed_user(pool: &PgPool, username: &str) -> String {
    let pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, username, created_at, updated_at) \
         VALUES ($1, $2, $3, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(username)
    .execute(pool)
    .await
    .unwrap();
    pubkey
}

/// An authorization last used `last_activity_days_ago` days ago, or never when `None`. Revoked
/// and expired are independent, because keycast produces both routinely: re-authorizing with a
/// stored handle revokes the old row, and people who stop using the app let theirs expire.
async fn seed_authorization(
    pool: &PgPool,
    user_pubkey: &str,
    last_activity_days_ago: Option<i64>,
    revoked: bool,
    expired: bool,
) {
    sqlx::query(
        "INSERT INTO oauth_authorizations
            (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays,
             tenant_id, handle_expires_at, expires_at, last_activity, activity_count, revoked_at,
             created_at, updated_at)
         VALUES ($1, 'https://lookup.test', 'Lookup test', $2, 'hash', '[]', $3,
                 CASE WHEN $6 THEN NOW() - INTERVAL '1 day' ELSE NOW() + INTERVAL '30 days' END,
                 CASE WHEN $6 THEN NOW() - INTERVAL '1 day' ELSE NULL END,
                 NOW() - ($4::bigint * INTERVAL '1 day'),
                 CASE WHEN $4::bigint IS NULL THEN 0 ELSE 3 END,
                 CASE WHEN $5 THEN NOW() ELSE NULL END,
                 NOW(), NOW())",
    )
    .bind(user_pubkey)
    .bind(Keys::generate().public_key().to_hex())
    .bind(TENANT_ID)
    .bind(last_activity_days_ago)
    .bind(revoked)
    .bind(expired)
    .execute(pool)
    .await
    .unwrap();
}

async fn lookup_by_username(
    pool: &PgPool,
    username: &str,
) -> keycast_api::api::http::admin::UserLookupDetails {
    let resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::support_admin().into_auth(),
        Query(UserLookupQuery {
            q: username.to_string(),
            exact: false,
        }),
    )
    .await
    .expect("support admin lookup should succeed")
    .0;
    resp.results
        .into_iter()
        .next()
        .expect("the seeded user should be a result")
}

fn days_since(last_active: &str) -> i64 {
    let at = chrono::DateTime::parse_from_rfc3339(last_active)
        .expect("last_active should be an RFC 3339 timestamp, like created_at");
    (Utc::now() - at.with_timezone(&Utc)).num_days()
}

#[tokio::test]
async fn lookup_last_active_counts_a_revoked_authorization() {
    // Re-authorizing with a stored handle revokes the old authorization, which carries the
    // activity history, and starts a new one with none. Reading only unrevoked authorizations
    // showed "Last active: Never" for somebody who had used the app, which is what #422 fixes.
    let pool = common::setup_test_db().await;
    let username = format!("revokeduser{}", Uuid::new_v4().simple());
    let pubkey = seed_user(&pool, &username).await;
    seed_authorization(&pool, &pubkey, Some(10), true, false).await;

    let user = lookup_by_username(&pool, &username).await;

    let last_active = user
        .last_active
        .as_deref()
        .expect("a revoked authorization's activity is still activity");
    let days = days_since(last_active);
    assert!(
        (9..=11).contains(&days),
        "expected about 10 days ago, got {days}"
    );
    assert_eq!(
        user.active_sessions, 0,
        "the active-sessions count still excludes revoked authorizations"
    );

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_last_active_survives_reauthorization() {
    // The case #422 was filed for: a client re-authorized, so the old authorization with the
    // history is revoked and a live one with no activity replaces it. The account has one live
    // session and must still show when it was last used.
    let pool = common::setup_test_db().await;
    let username = format!("reauthuser{}", Uuid::new_v4().simple());
    let pubkey = seed_user(&pool, &username).await;
    seed_authorization(&pool, &pubkey, Some(10), true, false).await;
    seed_authorization(&pool, &pubkey, None, false, false).await;

    let user = lookup_by_username(&pool, &username).await;

    let last_active = user
        .last_active
        .as_deref()
        .expect("the revoked authorization's history must survive re-authorization");
    let days = days_since(last_active);
    assert!(
        (9..=11).contains(&days),
        "expected about 10 days ago, got {days}"
    );
    assert_eq!(user.active_sessions, 1);

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_last_active_counts_an_expired_authorization() {
    // Somebody who stopped using the app has an authorization that expired. The old query already
    // counted expired rows; this guards against a later filter on expiry dropping the person
    // support most needs to see a date for.
    let pool = common::setup_test_db().await;
    let username = format!("expireduser{}", Uuid::new_v4().simple());
    let pubkey = seed_user(&pool, &username).await;
    seed_authorization(&pool, &pubkey, Some(20), false, true).await;

    let user = lookup_by_username(&pool, &username).await;

    let last_active = user
        .last_active
        .as_deref()
        .expect("an expired authorization's activity is still activity");
    let days = days_since(last_active);
    assert!(
        (19..=21).contains(&days),
        "expected about 20 days ago, got {days}"
    );

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_last_active_is_absent_when_nothing_was_ever_signed() {
    // "Never" must still mean never: an authorization that exists but has not signed anything
    // has no activity to report.
    let pool = common::setup_test_db().await;
    let username = format!("unuseduser{}", Uuid::new_v4().simple());
    let pubkey = seed_user(&pool, &username).await;
    seed_authorization(&pool, &pubkey, None, false, false).await;

    let user = lookup_by_username(&pool, &username).await;

    assert!(user.last_active.is_none());
    assert_eq!(user.active_sessions, 1);

    cleanup_user(&pool, &pubkey).await;
}

#[tokio::test]
async fn lookup_exact_skips_partial_email_and_fuzzy_suggestions() {
    let pool = common::setup_test_db().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let exact_pubkey = Keys::generate().public_key().to_hex();
    let partial_pubkey = Keys::generate().public_key().to_hex();
    let email = format!("exact-handler-{suffix}@lookup.test");

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at)
         VALUES ($1, $2, $3, TRUE, NOW(), NOW()),
                ($4, $2, $5, TRUE, NOW(), NOW())",
    )
    .bind(&exact_pubkey)
    .bind(TENANT_ID)
    .bind(&email)
    .bind(&partial_pubkey)
    .bind(format!("prefix-{email}"))
    .execute(&pool)
    .await
    .unwrap();

    let exact_resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::support_admin().into_auth(),
        Query(UserLookupQuery {
            q: email.clone(),
            exact: true,
        }),
    )
    .await
    .expect("exact lookup should succeed")
    .0;

    assert_eq!(exact_resp.results.len(), 1);
    assert_eq!(exact_resp.results[0].pubkey, exact_pubkey);
    assert!(exact_resp.authoritative_match);
    assert!(exact_resp.suggestions.is_empty());

    let typo = format!("exact-handler-{suffix}@lookup.tesz");
    let miss_resp = get_user_lookup(
        create_test_tenant(),
        State(create_test_auth_state(pool.clone())),
        AuthConfig::support_admin().into_auth(),
        Query(UserLookupQuery {
            q: typo,
            exact: true,
        }),
    )
    .await
    .expect("exact lookup miss should succeed")
    .0;

    assert!(miss_resp.results.is_empty());
    assert!(miss_resp.suggestions.is_empty());
    assert!(!miss_resp.authoritative_match);

    cleanup_user(&pool, &exact_pubkey).await;
    cleanup_user(&pool, &partial_pubkey).await;
}
