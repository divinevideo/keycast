#![cfg(feature = "integration-tests")]

// ABOUTME: Integration tests for POST /api/admin/claim-tokens/reset (full-admin Vine claim reversal)
// ABOUTME: Verifies full-admin boundary, atomic session/identity revocation, personal_keys preservation, and token reissue

mod common;

use axum::{extract::State, Json};
use chrono::{Duration, Utc};
use keycast_api::api::{
    extractors::UcanAuth,
    http::admin::{self, ResetVineClaimRequest},
    tenant::{Tenant, TenantExtractor},
};
use keycast_core::repositories::{AdminAuditEventRepository, ClaimTokenRepository, UserRepository};
use keycast_core::types::claim_token::ClaimTokenState;
use nostr_sdk::Keys;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

const TENANT_ID: i64 = 1;

fn tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: TENANT_ID,
        domain: "localhost".to_string(),
        name: "Test".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

fn full_admin_auth(actor: &str) -> UcanAuth {
    UcanAuth {
        pubkey: actor.to_string(),
        admin_role: Some("full".to_string()),
    }
}

fn support_admin_auth(actor: &str) -> UcanAuth {
    UcanAuth {
        pubkey: actor.to_string(),
        admin_role: Some("support".to_string()),
    }
}

#[sqlx::test(migrations = "../database/migrations")]
async fn support_admin_cannot_reset_vine_claim(pool: PgPool) {
    common::assert_test_database_url();
    let actor = Keys::generate().public_key().to_hex();
    let (state, _producer) = common::create_test_auth_state(pool);

    let err = admin::reset_vine_claim(
        tenant(),
        State(state),
        support_admin_auth(&actor),
        Json(ResetVineClaimRequest {
            vine_id: "any-vine-id".to_string(),
            reason: "disputed claim".to_string(),
            issue_new_token: false,
            source: None,
            batch_id: None,
        }),
    )
    .await
    .expect_err("support admin must not be allowed to reset claimed Vine accounts");

    assert!(err.to_string().contains("Full admin access required"));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn reset_refuses_unclaimed_vine_account_and_non_vine_account(pool: PgPool) {
    common::assert_test_database_url();
    let actor = Keys::generate().public_key().to_hex();
    let user_repo = UserRepository::new(pool.clone());

    // 1. Unclaimed Vine account -> 409 conflict
    let unclaimed_pk = Keys::generate().public_key().to_hex();
    user_repo
        .create_preloaded_user(
            &unclaimed_pk,
            TENANT_ID,
            "vine-unclaimed-1",
            "unclaimed_creator",
            Some("Unclaimed Creator"),
            b"synthetic-key",
        )
        .await
        .unwrap();

    // 2. Non-Vine claimed account -> direct repository refusal
    let non_vine_pk = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at)
         VALUES ($1, $2, $3, 'hash', true, NOW(), NOW())",
    )
    .bind(&non_vine_pk)
    .bind(TENANT_ID)
    .bind(format!("nonvine-{}@example.com", Uuid::new_v4()))
    .execute(&pool)
    .await
    .unwrap();

    let repo_outcome = user_repo
        .reset_claimed_vine_account(
            &non_vine_pk,
            TENANT_ID,
            &actor,
            "should fail",
            None,
            Default::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        repo_outcome,
        keycast_core::repositories::ResetVineClaimOutcome::NotVineAccount
    ));

    let (state, _producer) = common::create_test_auth_state(pool);
    let err = admin::reset_vine_claim(
        tenant(),
        State(state),
        full_admin_auth(&actor),
        Json(ResetVineClaimRequest {
            vine_id: "vine-unclaimed-1".to_string(),
            reason: "cannot reset unclaimed".to_string(),
            issue_new_token: false,
            source: None,
            batch_id: None,
        }),
    )
    .await
    .expect_err("unclaimed account reset must fail with conflict");
    assert!(err.to_string().contains("account_unclaimed"));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn full_admin_resets_claimed_vine_account_revokes_sessions_preserves_key_and_reissues_token(
    pool: PgPool,
) {
    common::assert_test_database_url();
    let actor = Keys::generate().public_key().to_hex();
    let user_pk = Keys::generate().public_key().to_hex();
    let bunker_pk = Keys::generate().public_key().to_hex();
    let wrong_email = format!("wrong-claimant-{}@example.com", Uuid::new_v4());
    let vine_id = "vine-reset-999";

    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .create_preloaded_user(
            &user_pk,
            TENANT_ID,
            vine_id,
            "og_viner_handle",
            Some("OG Viner"),
            b"preserved-encrypted-secret",
        )
        .await
        .unwrap();

    // Simulate a claimed Vine account with opted-in marketing consent.
    sqlx::query(
        "UPDATE users
         SET email = $1,
             password_hash = 'wrong-claimant-hash',
             email_verified = true,
             email_marketing_consent = 'opted_in',
             email_marketing_consent_at = NOW(),
             email_marketing_consent_source = 'account_claim'
         WHERE pubkey = $2 AND tenant_id = $3",
    )
    .bind(&wrong_email)
    .bind(&user_pk)
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    // Seed active OAuth authorization, device session, linked Google identity, and password reset token.
    sqlx::query(
        "INSERT INTO oauth_authorizations
            (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays, tenant_id, handle_expires_at, created_at, updated_at)
         VALUES ($1, 'https://divine.video', 'divine-web', $2, 'secret-hash', '[]', $3, NOW() + INTERVAL '24 hours', NOW(), NOW())",
    )
    .bind(&user_pk)
    .bind(&bunker_pk)
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO oauth_device_sessions (id, tenant_id, user_pubkey, refresh_token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(format!("dev-{}", Uuid::new_v4()))
    .bind(TENANT_ID)
    .bind(&user_pk)
    .bind(format!("hash-{}", Uuid::new_v4()))
    .bind(Utc::now() + Duration::hours(24))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO user_identities (tenant_id, user_pubkey, provider, subject, email)
         VALUES ($1, $2, 'google', $3, $4)",
    )
    .bind(TENANT_ID)
    .bind(&user_pk)
    .bind(format!("sub-{}", Uuid::new_v4()))
    .bind(&wrong_email)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO password_reset_tokens (id, user_pubkey, token_hash, expires_at, used, created_at)
         VALUES ($1, $2, $3, $4, false, NOW())",
    )
    .bind(format!("prt-{}", Uuid::new_v4()))
    .bind(&user_pk)
    .bind(format!("reset-hash-{}", Uuid::new_v4()))
    .bind(Utc::now() + Duration::hours(1))
    .execute(&pool)
    .await
    .unwrap();

    let (state, _producer) = common::create_test_auth_state(pool.clone());
    let resp = admin::reset_vine_claim(
        tenant(),
        State(state),
        full_admin_auth(&actor),
        Json(ResetVineClaimRequest {
            vine_id: vine_id.to_string(),
            reason: "verified real creator disputed prior claim".to_string(),
            issue_new_token: true,
            source: Some("claim_dispute_recovery".to_string()),
            batch_id: Some("2026-12-28".to_string()),
        }),
    )
    .await
    .expect("full admin claim reset should succeed")
    .0;

    assert_eq!(resp.pubkey, user_pk);
    assert_eq!(resp.vine_id, vine_id);
    assert_eq!(resp.oauth_authorizations_revoked, 1);
    assert_eq!(resp.device_sessions_revoked, 1);
    assert_eq!(resp.social_identities_removed, 1);
    let claim_url = resp.claim_url.expect("new claim link should be issued");
    let new_token = claim_url
        .split("token=")
        .nth(1)
        .expect("claim URL should contain token");
    assert!(resp.expires_at.is_some());

    // User row is back to clean unclaimed preloaded state while preserving Vine identity.
    let (email, has_password, email_verified, consent, username, stored_vine_id, status_version): (
        Option<String>,
        bool,
        bool,
        String,
        Option<String>,
        Option<String>,
        i64,
    ) = sqlx::query_as(
        "SELECT email, (password_hash IS NOT NULL), email_verified, email_marketing_consent,
                username, vine_id, status_version
         FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&user_pk)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(email.is_none());
    assert!(!has_password);
    assert!(!email_verified);
    assert_eq!(consent, "never_asked");
    assert_eq!(username.as_deref(), Some("og_viner_handle"));
    assert_eq!(stored_vine_id.as_deref(), Some(vine_id));
    assert!(status_version >= 1);

    // Personal key is intact!
    let key_bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1 AND tenant_id = $2",
    )
    .bind(&user_pk)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(key_bytes, b"preserved-encrypted-secret");

    // All sessions, social links, and reset tokens are cleared/revoked.
    let oauth_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_authorizations WHERE user_pubkey = $1")
            .bind(&user_pk)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(oauth_count, 0);

    let active_device_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_device_sessions WHERE user_pubkey = $1 AND revoked_at IS NULL",
    )
    .bind(&user_pk)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_device_count, 0);

    let identity_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_identities WHERE user_pubkey = $1")
            .bind(&user_pk)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(identity_count, 0);

    let reset_tok_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE user_pubkey = $1")
            .bind(&user_pk)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reset_tok_count, 0);

    // Previous claimant's opted-in marketing email was tombstoned for unsubscribe sync.
    let deletion_recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM email_marketing_deletions WHERE tenant_id = $1 AND email = $2)",
    )
    .bind(TENANT_ID)
    .bind(&wrong_email)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(deletion_recorded);

    // Newly issued claim token classifies as Valid with requested attribution tags.
    let state_after = ClaimTokenRepository::new(pool.clone())
        .classify(new_token, TENANT_ID)
        .await
        .unwrap();
    match state_after {
        ClaimTokenState::Valid(ct) => {
            assert_eq!(ct.user_pubkey, user_pk);
            assert_eq!(ct.source.as_deref(), Some("claim_dispute_recovery"));
            assert_eq!(ct.batch_id.as_deref(), Some("2026-12-28"));
        }
        other => panic!("expected Valid replacement token, got {other:?}"),
    }

    // Audit event recorded without leaking email or token string.
    let events = AdminAuditEventRepository::new(pool)
        .list_recent(TENANT_ID, 10)
        .await
        .unwrap();
    let reset_event = events
        .iter()
        .find(|e| e.action == "vine_claim_reset")
        .expect("vine_claim_reset audit event should be recorded");
    assert_eq!(reset_event.actor_pubkey, actor);
    assert_eq!(
        reset_event.target_resource_id.as_deref(),
        Some(user_pk.as_str())
    );
    assert_eq!(
        reset_event
            .metadata_json
            .get("vine_id")
            .and_then(|v| v.as_str()),
        Some(vine_id)
    );
    assert!(reset_event.metadata_json.get("email").is_none());
    assert!(reset_event.metadata_json.get("token").is_none());
}
