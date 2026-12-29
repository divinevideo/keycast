// ABOUTME: HTTP-layer tests for the service-token admin user status endpoints
// ABOUTME: Tests GET/PUT /admin/users/:pubkey/status with auth validation

#![cfg(feature = "integration-tests")]

mod common;

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    routing::get,
    Json, Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use keycast_api::{
    api::http::{
        admin::{
            get_user_status_admin, set_user_status_admin, SetUserStatusRequest, UserStatusResponse,
        },
        routes::AuthState,
    },
    handlers::http_rpc_handler::new_http_handler_cache,
    state::KeycastState,
    BcryptAdmission,
};
use keycast_core::{
    encryption::{KeyManager, KeyManagerError},
    repositories::UserRepository,
    secret_pool::SecretPool,
};
use moka::future::Cache;
use nostr_sdk::Keys;
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;
use zeroize::Zeroizing;

const TENANT_ID: i64 = 1;
const SERVICE_TOKEN: &str = "test-service-token-secret";
const DELETION_SERVICE_TOKEN: &str = "test-deletion-service-token-secret";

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

fn build_app(auth_state: AuthState) -> Router {
    use keycast_api::api::tenant::{Tenant, TenantExtractor};

    let get_state = auth_state.clone();
    let put_state = auth_state.clone();

    Router::new().route(
        "/admin/users/:pubkey/status",
        get(
            move |axum::extract::Path(pubkey): axum::extract::Path<String>,
                  headers: axum::http::HeaderMap| {
                let state = get_state.clone();
                let tenant = TenantExtractor(Arc::new(Tenant {
                    id: TENANT_ID,
                    domain: "localhost".to_string(),
                    name: "Test".to_string(),
                    settings: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                }));
                async move {
                    get_user_status_admin(
                        tenant,
                        State(state),
                        headers,
                        axum::extract::Path(pubkey),
                    )
                    .await
                }
            },
        )
        .put(
            move |axum::extract::Path(pubkey): axum::extract::Path<String>,
                  headers: axum::http::HeaderMap,
                  Json(body): Json<SetUserStatusRequest>| {
                let state = put_state.clone();
                let tenant = TenantExtractor(Arc::new(Tenant {
                    id: TENANT_ID,
                    domain: "localhost".to_string(),
                    name: "Test".to_string(),
                    settings: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                }));
                async move {
                    set_user_status_admin(
                        tenant,
                        State(state),
                        headers,
                        axum::extract::Path(pubkey),
                        Json(body),
                    )
                    .await
                }
            },
        ),
    )
}

async fn create_test_user(pool: &PgPool) -> String {
    let pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, $2, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .execute(pool)
    .await
    .expect("Failed to create test user");
    pubkey
}

#[tokio::test]
async fn test_get_user_status_returns_active_by_default() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::get(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.status, "active");
    assert!(status.suspended_reason.is_none());
    assert!(status.suspended_at.is_none());
}

#[tokio::test]
async fn deletion_service_token_cannot_read_admin_user_status() {
    common::assert_test_database_url();
    unsafe {
        std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN);
        std::env::set_var("KEYCAST_DELETION_SERVICE_TOKEN", DELETION_SERVICE_TOKEN);
    }
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;

    let response = build_app(create_test_auth_state(pool))
        .oneshot(
            Request::get(format!("/admin/users/{pubkey}/status"))
                .header("authorization", format!("Bearer {DELETION_SERVICE_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_set_user_status_suspended() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.status, "suspended");
    assert_eq!(status.suspended_reason.as_deref(), Some("age_review"));
    assert!(status.suspended_at.is_some());
}

#[tokio::test]
async fn test_set_user_status_unsuspend() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());

    let pubkey = create_test_user(&pool).await;

    // Suspend first
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .unwrap();

    // Now unsuspend via HTTP
    let app = build_app(auth_state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "active"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.status, "active");
    assert!(status.suspended_reason.is_none());
    assert!(status.suspended_at.is_none());
}

#[tokio::test]
async fn test_set_user_status_invalid_status() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "invalid_value",
                        "reason": "test"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_set_user_status_missing_reason() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_set_user_status_missing_auth() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "test"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_set_user_status_wrong_token() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", "Bearer wrong-token")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "test"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_set_user_status_user_not_found() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let fake_pubkey = Keys::generate().public_key().to_hex();

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", fake_pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "test"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_get_user_status_user_not_found() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let fake_pubkey = Keys::generate().public_key().to_hex();

    let resp = app
        .oneshot(
            Request::get(format!("/admin/users/{}/status", fake_pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_escalate_suspended_to_banned_preserves_suspended_at() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());

    let pubkey = create_test_user(&pool).await;

    // Suspend first
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .unwrap();

    // Read the original suspended_at
    let (_, _, original_suspended_at) = user_repo
        .get_user_status(&pubkey, TENANT_ID)
        .await
        .unwrap()
        .unwrap();
    let original_ts = original_suspended_at.expect("suspended_at should be set");

    // Small delay so timestamps differ if overwritten
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Escalate to banned via HTTP
    let app = build_app(auth_state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "banned",
                        "reason": "policy_violation"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.status, "banned");
    assert_eq!(status.suspended_reason.as_deref(), Some("policy_violation"));
    // suspended_at should be preserved from the original suspension, not overwritten
    let banned_ts = status
        .suspended_at
        .expect("suspended_at should still be set");
    assert_eq!(banned_ts, original_ts);
}

#[tokio::test]
async fn test_set_user_status_whitespace_only_reason_rejected() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());
    let app = build_app(auth_state);

    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "   "
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_reactivate_from_banned_clears_suspended_at() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let auth_state = create_test_auth_state(pool.clone());

    let pubkey = create_test_user(&pool).await;

    // Ban user directly
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Banned,
            Some("policy_violation"),
        )
        .await
        .unwrap();

    // Reactivate via HTTP
    let app = build_app(auth_state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "active"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.status, "active");
    assert!(status.suspended_reason.is_none());
    assert!(status.suspended_at.is_none());
}

// --- Durable admin_audit_events for status changes (keycast#279) ---

#[derive(sqlx::FromRow)]
struct AuditRow {
    actor_pubkey: String,
    action: String,
    target_resource_type: String,
    target_resource_id: Option<String>,
    metadata_json: serde_json::Value,
}

/// Reads the `set_user_status` audit rows for one target user. Scoping by the
/// (random) target pubkey keeps the read isolated from other tests sharing the DB.
async fn read_status_audit_rows(pool: &PgPool, target_pubkey: &str) -> Vec<AuditRow> {
    sqlx::query_as::<_, AuditRow>(
        "SELECT actor_pubkey, action, target_resource_type, target_resource_id, metadata_json \
         FROM admin_audit_events \
         WHERE tenant_id = $1 AND target_resource_id = $2 AND action = 'set_user_status' \
         ORDER BY id",
    )
    .bind(TENANT_ID)
    .bind(target_pubkey)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Suspend with an actor writes exactly one durable audit row carrying the
/// old/new status and reason, consistent with clear-verified_minor.
#[tokio::test]
async fn test_set_user_status_with_actor_writes_audit_row() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review",
                        "actor": actor,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let rows = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "set_user_status");
    assert_eq!(rows[0].actor_pubkey, actor);
    assert_eq!(rows[0].target_resource_type, "user");
    assert_eq!(rows[0].target_resource_id.as_deref(), Some(pubkey.as_str()));
    assert_eq!(rows[0].metadata_json["old_status"], "active");
    assert_eq!(rows[0].metadata_json["new_status"], "suspended");
    assert_eq!(rows[0].metadata_json["reason"], "age_review");
}

/// No actor -> log-only (actor_pubkey is NOT NULL), so no audit row.
#[tokio::test]
async fn test_set_user_status_without_actor_writes_no_audit_row() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));
    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

/// A no-op call (status unchanged) with an actor writes no row: gating on a real
/// transition keeps a relay-manager retry from appending a phantom state change.
#[tokio::test]
async fn test_set_user_status_noop_writes_no_audit_row() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();

    // Pre-suspend directly (no audit row) so the HTTP call is a same-status no-op.
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .unwrap();

    let app = build_app(create_test_auth_state(pool.clone()));
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review",
                        "actor": actor,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

/// A malformed actor 400s (the T&S action never silently loses its audit trail)
/// and leaves the account status untouched.
#[tokio::test]
async fn test_set_user_status_malformed_actor_rejected() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));
    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review",
                        "actor": "not-a-hex-pubkey",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let row: (String,) = sqlx::query_as("SELECT status FROM users WHERE pubkey = $1")
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.0, "active");
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

/// The reason is sanitized (control/bidi/zero-width stripped) before it reaches
/// BOTH the persisted `suspended_reason` column and the audit metadata.
#[tokio::test]
async fn test_set_user_status_reason_sanitized_in_audit_and_column() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();

    // Bidi override (U+202E) + zero-width space (U+200B) embedded in the reason.
    let dirty_reason = "ban\u{202E}\u{200B}ned";

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "banned",
                        "reason": dirty_reason,
                        "actor": actor,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: UserStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.suspended_reason.as_deref(), Some("banned"));

    let rows = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata_json["reason"], "banned");
}

/// A reason that is entirely control/bidi/zero-width characters sanitizes to
/// nothing, so a suspend/ban with it is rejected as a missing reason.
#[tokio::test]
async fn test_set_user_status_control_only_reason_rejected() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));
    let pubkey = create_test_user(&pool).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "\u{202E}\u{200B}\u{0007}",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// Unsuspend (suspended -> active) with an actor is a real transition and writes
/// an audit row; the cleared reason is recorded as null.
#[tokio::test]
async fn test_set_user_status_unsuspend_with_actor_writes_audit_row() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();

    // Pre-suspend directly so the HTTP call is a suspended -> active transition.
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .unwrap();

    let app = build_app(create_test_auth_state(pool.clone()));
    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "active",
                        "actor": actor,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let rows = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].actor_pubkey, actor);
    assert_eq!(rows[0].metadata_json["old_status"], "suspended");
    assert_eq!(rows[0].metadata_json["new_status"], "active");
    assert!(rows[0].metadata_json["reason"].is_null());
}

// --- expected_status: conditional (compare-and-set) status writes ---

/// PUT /admin/users/:pubkey/status with an arbitrary JSON body; returns the
/// status code and parsed JSON body.
async fn put_status(
    pool: &PgPool,
    pubkey: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    put_status_with(create_test_auth_state(pool.clone()), pubkey, body).await
}

/// Like [`put_status`] but on a caller-supplied state, so a test can share one
/// account-status cache with the request and inspect it afterwards.
async fn put_status_with(
    auth_state: AuthState,
    pubkey: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let resp = build_app(auth_state)
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn suspend_directly(pool: &PgPool, pubkey: &str) {
    UserRepository::new(pool.clone())
        .set_user_status(
            pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .unwrap();
}

/// The write applies when the stored status is the expected one, with the same
/// result, audit row and reason handling as an unconditional write.
#[tokio::test]
async fn test_expected_status_match_applies_the_write() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();
    suspend_directly(&pool, &pubkey).await;

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({"status": "active", "expected_status": "suspended", "actor": actor}),
    )
    .await;

    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["status"], "active");
    assert!(body.get("suspended_reason").is_none());
    let audit = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].metadata_json["old_status"], "suspended");
    assert_eq!(audit[0].metadata_json["new_status"], "active");
}

/// A stale expectation answers 409 with the machine-readable status_mismatch
/// code, and nothing happens: row untouched, no audit row.
#[tokio::test]
async fn test_expected_status_mismatch_conflicts_and_changes_nothing() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();
    // The caller last read "suspended", but a moderator has since banned the
    // account: the expectation is stale.
    UserRepository::new(pool.clone())
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Banned,
            Some("moderation"),
        )
        .await
        .unwrap();
    // Any UPDATE writes a new row version with a new xmin, whatever it sets and
    // whatever the clock says. (Backdating updated_at would not help: the
    // users_update_trigger resets it to NOW() on every UPDATE.)
    let (version_before, updated_before): (String, chrono::DateTime<Utc>) = sqlx::query_as(
        "SELECT xmin::text, updated_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({"status": "active", "expected_status": "suspended", "actor": actor}),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(
        body["error"],
        "status_mismatch: account status is not the expected_status"
    );
    let (status, reason, suspended_at): (String, Option<String>, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT status, suspended_reason, suspended_at FROM users \
             WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(&pubkey)
        .bind(TENANT_ID)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "banned");
    assert_eq!(reason.as_deref(), Some("moderation"));
    assert!(suspended_at.is_some());
    // The UPDATE matched no row at all: the row version and updated_at are
    // both unchanged.
    let (version_after, updated_after): (String, chrono::DateTime<Utc>) = sqlx::query_as(
        "SELECT xmin::text, updated_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(version_after, version_before, "the row was rewritten");
    assert_eq!(updated_after, updated_before);
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

async fn warm_cache_entry(auth_state: &AuthState, pubkey: &str, status: &str) {
    auth_state
        .state
        .account_status_cache
        .insert(
            (TENANT_ID, pubkey.to_string()),
            keycast_api::state::AccountGateState::Present {
                status: status.to_string(),
                verified_minor: false,
            },
        )
        .await;
}

/// A 409 wrote nothing, so a warm account-status cache entry must survive it.
#[tokio::test]
async fn test_expected_status_mismatch_keeps_the_account_status_cache_entry() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    UserRepository::new(pool.clone())
        .set_user_status(
            &pubkey,
            TENANT_ID,
            &keycast_core::types::user::UserStatus::Banned,
            Some("moderation"),
        )
        .await
        .unwrap();
    let auth_state = create_test_auth_state(pool.clone());
    warm_cache_entry(&auth_state, &pubkey, "banned").await;

    let (code, _) = put_status_with(
        auth_state.clone(),
        &pubkey,
        serde_json::json!({"status": "active", "expected_status": "suspended"}),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT);
    assert!(
        auth_state
            .state
            .account_status_cache
            .get(&(TENANT_ID, pubkey.clone()))
            .await
            .is_some(),
        "a 409 must not invalidate the cached account status"
    );
}

/// Converse: a conditional write that applies still invalidates the cache entry.
#[tokio::test]
async fn test_expected_status_match_invalidates_the_account_status_cache_entry() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;
    let auth_state = create_test_auth_state(pool.clone());
    warm_cache_entry(&auth_state, &pubkey, "suspended").await;

    let (code, _) = put_status_with(
        auth_state.clone(),
        &pubkey,
        serde_json::json!({"status": "active", "expected_status": "suspended"}),
    )
    .await;

    assert_eq!(code, StatusCode::OK);
    assert!(
        auth_state
            .state
            .account_status_cache
            .get(&(TENANT_ID, pubkey.clone()))
            .await
            .is_none(),
        "an applied conditional write must invalidate the cached account status"
    );
}

/// Without expected_status the write stays unconditional.
#[tokio::test]
async fn test_expected_status_absent_still_overwrites_any_status() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;

    let (code, body) = put_status(&pool, &pubkey, serde_json::json!({"status": "active"})).await;

    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["status"], "active");
}

/// An expected_status outside the known set is rejected like an unknown
/// status, before touching the database.
#[tokio::test]
async fn test_expected_status_unknown_value_rejected() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({"status": "active", "expected_status": "frozen"}),
    )
    .await;

    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("expected_status"));
    let (status,): (String,) =
        sqlx::query_as("SELECT status FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(&pubkey)
            .bind(TENANT_ID)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "suspended");
}

/// A missing account stays a 404 (not a 409) when expected_status is present,
/// so callers can still tell "not applicable" from "changed under you".
#[tokio::test]
async fn test_expected_status_unknown_user_is_not_found() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let fake_pubkey = Keys::generate().public_key().to_hex();

    let (code, _) = put_status(
        &pool,
        &fake_pubkey,
        serde_json::json!({"status": "active", "expected_status": "suspended"}),
    )
    .await;

    assert_eq!(code, StatusCode::NOT_FOUND);
}

/// Poll `pg_stat_activity` until some backend is waiting on a lock held by
/// `blocker_pid`, so a test knows the spawned request's UPDATE is parked
/// behind the open transaction. The blocker only holds a row lock on the
/// test's own account, so the only backend it can block is that request.
/// Fails the test if that never happens (or if the request finished without
/// ever blocking).
async fn wait_until_blocked_by<T>(
    pool: &PgPool,
    blocker_pid: i32,
    request: &tokio::task::JoinHandle<T>,
) {
    for _ in 0..500 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(blocker_pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return;
        }
        assert!(
            !request.is_finished(),
            "the request finished without waiting on the row lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no backend waited on the row lock within 5s");
}

/// The race this field exists for, forced deterministically: a moderator's ban
/// holds the row lock (committed status still "suspended") while the lift
/// `{active, expected suspended}` arrives and waits on that lock. When the ban
/// commits, the lift's compare re-checks the new row, matches nothing, and
/// answers 409; the ban stands. A read-then-write implementation would read
/// "suspended", then overwrite the ban once the lock is released.
#[tokio::test]
async fn test_expected_status_lift_waiting_on_a_ban_loses_to_it() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;

    let mut ban = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *ban)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET status = 'banned', suspended_reason = 'moderation' \
         WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .execute(&mut *ban)
    .await
    .unwrap();

    let lift = tokio::spawn({
        let pool = pool.clone();
        let pubkey = pubkey.clone();
        async move {
            put_status(
                &pool,
                &pubkey,
                serde_json::json!({"status": "active", "expected_status": "suspended"}),
            )
            .await
        }
    });
    wait_until_blocked_by(&pool, blocker_pid, &lift).await;
    ban.commit().await.unwrap();

    let (code, body) = lift.await.unwrap();
    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .starts_with("status_mismatch:"),
        "unexpected body: {body}"
    );
    let (status, reason): (String, Option<String>) = sqlx::query_as(
        "SELECT status, suspended_reason FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "banned");
    assert_eq!(reason.as_deref(), Some("moderation"));
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

/// A conditional write that waited behind a committed re-suspend (status still
/// "suspended", new suspended_at) applies, and the escalation preserves the
/// suspended_at that was committed while it waited, not the one in force when
/// the statement started.
#[tokio::test]
async fn test_expected_status_escalation_preserves_suspended_at_committed_while_waiting() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();
    suspend_directly(&pool, &pubkey).await;
    sqlx::query(
        "UPDATE users SET suspended_at = NOW() - INTERVAL '1 hour' \
         WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    let mut resuspend = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *resuspend)
        .await
        .unwrap();
    let resuspended_at: chrono::DateTime<Utc> = sqlx::query_scalar(
        "UPDATE users SET suspended_at = NOW() - INTERVAL '1 minute' \
         WHERE pubkey = $1 AND tenant_id = $2 RETURNING suspended_at",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&mut *resuspend)
    .await
    .unwrap();

    let escalate = tokio::spawn({
        let pool = pool.clone();
        let pubkey = pubkey.clone();
        async move {
            put_status(
                &pool,
                &pubkey,
                serde_json::json!({
                    "status": "banned",
                    "reason": "moderation",
                    "expected_status": "suspended",
                    "actor": actor
                }),
            )
            .await
        }
    });
    wait_until_blocked_by(&pool, blocker_pid, &escalate).await;
    resuspend.commit().await.unwrap();

    let (code, body) = escalate.await.unwrap();
    assert_eq!(code, StatusCode::OK, "unexpected body: {body}");
    let (status, suspended_at): (String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT status, suspended_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "banned");
    assert_eq!(suspended_at, Some(resuspended_at));
    let audit = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].metadata_json["old_status"], "suspended");
    assert_eq!(audit[0].metadata_json["new_status"], "banned");
}

/// The old-Keycast probe's contract: an invalid expected_status for a pubkey
/// that is not an account is a 400 naming expected_status, because validation
/// runs before any database access. (An older Keycast ignores the field and
/// answers 404 for the missing account.) Neither build writes anything.
#[tokio::test]
async fn test_expected_status_invalid_value_on_missing_account_is_rejected_before_lookup() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let missing_pubkey = Keys::generate().public_key().to_hex();

    let (code, body) = put_status(
        &pool,
        &missing_pubkey,
        serde_json::json!({"status": "active", "expected_status": "probe"}),
    )
    .await;

    assert_eq!(code, StatusCode::BAD_REQUEST, "unexpected body: {body}");
    assert!(
        body["error"].as_str().unwrap().contains("expected_status"),
        "unexpected body: {body}"
    );
}

async fn create_test_user_with_email_state(pool: &PgPool, email_verified: Option<bool>) -> String {
    let pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(format!("{}@example.test", &pubkey[..16]))
    .bind(email_verified)
    .execute(pool)
    .await
    .expect("Failed to create test user");
    pubkey
}

async fn get_status_json(app: Router, pubkey: &str) -> serde_json::Value {
    let resp = app
        .oneshot(
            Request::get(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn test_get_user_status_reports_email_unconfirmed() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));

    let unconfirmed = create_test_user_with_email_state(&pool, Some(false)).await;
    let confirmed = create_test_user_with_email_state(&pool, Some(true)).await;
    let legacy_null = create_test_user_with_email_state(&pool, None).await;
    let no_email = create_test_user(&pool).await;

    // Raw JSON: the field must always be serialized as a plain bool.
    let json = get_status_json(app.clone(), &unconfirmed).await;
    assert_eq!(json["email_unconfirmed"], serde_json::json!(true));
    let json = get_status_json(app.clone(), &confirmed).await;
    assert_eq!(json["email_unconfirmed"], serde_json::json!(false));
    let json = get_status_json(app.clone(), &legacy_null).await;
    assert_eq!(json["email_unconfirmed"], serde_json::json!(false));
    let json = get_status_json(app, &no_email).await;
    assert_eq!(json["email_unconfirmed"], serde_json::json!(false));
}

#[tokio::test]
async fn test_set_user_status_response_carries_email_unconfirmed() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let app = build_app(create_test_auth_state(pool.clone()));

    let pubkey = create_test_user_with_email_state(&pool, Some(false)).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/admin/users/{}/status", pubkey))
                .header("authorization", format!("Bearer {}", SERVICE_TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "status": "suspended",
                        "reason": "age_review"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "suspended");
    assert_eq!(json["email_unconfirmed"], serde_json::json!(true));
}

// --- expected_status_version: compare-and-set on the status-write counter ---

/// The account's status, counter and updated_at, straight from the row.
async fn read_version_row(pool: &PgPool, pubkey: &str) -> (String, i64, chrono::DateTime<Utc>) {
    sqlx::query_as(
        "SELECT status, status_version, updated_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(pubkey)
    .bind(TENANT_ID)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// GET reports the counter, and a status write moves it.
#[tokio::test]
async fn test_get_status_reports_status_version() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;

    let body = get_status_json(build_app(create_test_auth_state(pool.clone())), &pubkey).await;
    assert_eq!(body["status_version"], serde_json::json!(0));

    suspend_directly(&pool, &pubkey).await;
    let body = get_status_json(build_app(create_test_auth_state(pool.clone())), &pubkey).await;
    assert_eq!(body["status_version"], serde_json::json!(1));
}

/// The race this field exists for. An automatic reactivation read the account
/// as suspended at version v; a moderator then re-suspended it (same status,
/// so `expected_status` alone still matches). The reactivation must lose:
/// 409, nothing written, no audit row.
#[tokio::test]
async fn test_expected_version_resuspend_race_conflicts() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();
    suspend_directly(&pool, &pubkey).await;
    let read = get_status_json(build_app(create_test_auth_state(pool.clone())), &pubkey).await;
    let stale = read["status_version"].as_i64().unwrap();

    suspend_directly(&pool, &pubkey).await;
    let before = read_version_row(&pool, &pubkey).await;
    assert_eq!(before.0, "suspended");
    assert_eq!(before.1, stale + 1);

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({
            "status": "active",
            "expected_status": "suspended",
            "expected_status_version": stale,
            "actor": actor
        }),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    let error = body["error"].as_str().unwrap();
    assert!(
        error.starts_with("status_mismatch:"),
        "unexpected body: {body}"
    );
    assert!(
        error.contains("expected_status_version"),
        "unexpected body: {body}"
    );
    assert_eq!(read_version_row(&pool, &pubkey).await, before);
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

/// The same race during a rolling deploy: the migration has run, but the
/// re-suspend is served by an instance from before `status_version`, whose
/// statement does not bump the counter. It must still move, so the reactivation
/// holding the earlier version loses.
#[tokio::test]
async fn test_expected_version_resuspend_by_old_instance_conflicts() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;
    let read = get_status_json(build_app(create_test_auth_state(pool.clone())), &pubkey).await;
    let stale = read["status_version"].as_i64().unwrap();

    // The statement set_user_status_if ran before the column existed.
    let resuspended = sqlx::query(
        "WITH old AS (SELECT status, suspended_at FROM users WHERE pubkey = $5 AND tenant_id = $6) \
         UPDATE users SET status = $1, suspended_reason = $2, \
           suspended_at = CASE WHEN $1 = 'active' THEN NULL \
                               WHEN users.suspended_at IS NOT NULL THEN users.suspended_at \
                               ELSE $3 END, \
           updated_at = $4 \
         WHERE pubkey = $5 AND tenant_id = $6 AND ($7::text IS NULL OR status = $7) \
         RETURNING (SELECT status FROM old), users.status, users.suspended_reason, users.suspended_at",
    )
    .bind("suspended")
    .bind("moderation")
    .bind(Utc::now())
    .bind(Utc::now())
    .bind(&pubkey)
    .bind(TENANT_ID)
    .bind(None::<&str>)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(resuspended.len(), 1);
    let before = read_version_row(&pool, &pubkey).await;

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({
            "status": "active",
            "expected_status": "suspended",
            "expected_status_version": stale
        }),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    let after = read_version_row(&pool, &pubkey).await;
    assert_eq!(after, before);
    assert_eq!(after.0, "suspended");
    assert_eq!(after.1, stale + 1);
}

/// A current version does not excuse a wrong expected_status: 409, nothing
/// written. The message must not claim the status changed, because it did not.
#[tokio::test]
async fn test_expected_version_current_with_wrong_expected_status_conflicts() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;
    let before = read_version_row(&pool, &pubkey).await;

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({
            "status": "active",
            "expected_status": "banned",
            "expected_status_version": before.1
        }),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    assert_eq!(
        body["error"],
        "status_mismatch: expected_status or expected_status_version does not match the account"
    );
    assert_eq!(read_version_row(&pool, &pubkey).await, before);
    assert_eq!(before.0, "suspended");
}

/// A 409 on a stale version wrote nothing, so a warm cache entry survives it.
#[tokio::test]
async fn test_expected_version_mismatch_keeps_cache_entry() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;
    let stale = read_version_row(&pool, &pubkey).await.1;
    suspend_directly(&pool, &pubkey).await;
    let auth_state = create_test_auth_state(pool.clone());
    warm_cache_entry(&auth_state, &pubkey, "suspended").await;

    let (code, body) = put_status_with(
        auth_state.clone(),
        &pubkey,
        serde_json::json!({"status": "active", "expected_status_version": stale}),
    )
    .await;

    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    assert!(
        auth_state
            .state
            .account_status_cache
            .get(&(TENANT_ID, pubkey.clone()))
            .await
            .is_some(),
        "a 409 must not invalidate the cached account status"
    );
}

/// A current version applies; the response carries the write's own new counter.
#[tokio::test]
async fn test_expected_version_match_applies_and_returns_next() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    let actor = Keys::generate().public_key().to_hex();
    suspend_directly(&pool, &pubkey).await;
    let current = read_version_row(&pool, &pubkey).await.1;

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({
            "status": "active",
            "expected_status": "suspended",
            "expected_status_version": current,
            "actor": actor
        }),
    )
    .await;

    assert_eq!(code, StatusCode::OK, "unexpected body: {body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["status_version"], serde_json::json!(current + 1));
    let audit = read_status_audit_rows(&pool, &pubkey).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor_pubkey, actor);
}

/// Absent or null expected_status_version keeps the write unconditional.
#[tokio::test]
async fn test_expected_version_absent_is_unconditional() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;

    for body in [
        serde_json::json!({"status": "active"}),
        serde_json::json!({"status": "active", "expected_status_version": null}),
    ] {
        let pubkey = create_test_user(&pool).await;
        suspend_directly(&pool, &pubkey).await;
        suspend_directly(&pool, &pubkey).await;

        let (code, response) = put_status(&pool, &pubkey, body.clone()).await;

        assert_eq!(code, StatusCode::OK, "body {body} answered {response}");
        assert_eq!(response["status"], "active");
    }
}

/// A non-integer expected_status_version is a 400 naming the field, before any
/// database access: the pubkey is not an account, so a lookup would say 404.
#[tokio::test]
async fn test_expected_version_bad_type_rejected_before_lookup() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let missing_pubkey = Keys::generate().public_key().to_hex();

    for bad in [
        serde_json::json!("5"),
        serde_json::json!(1.5),
        serde_json::json!(true),
        serde_json::json!({}),
    ] {
        let (code, body) = put_status(
            &pool,
            &missing_pubkey,
            serde_json::json!({"status": "active", "expected_status_version": bad}),
        )
        .await;

        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad} answered {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("expected_status_version"),
            "{bad} answered {body}"
        );
    }
}

/// A write that is not a status write (here the verified-minor flag) must not
/// move the counter, or a correct reactivation would be refused.
#[tokio::test]
async fn test_unrelated_write_does_not_refuse_reactivation() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user_with_email_state(&pool, Some(true)).await;
    suspend_directly(&pool, &pubkey).await;
    let version = read_version_row(&pool, &pubkey).await.1;
    UserRepository::new(pool.clone())
        .set_verified_minor(&pubkey, TENANT_ID)
        .await
        .unwrap();

    let (code, body) = put_status(
        &pool,
        &pubkey,
        serde_json::json!({
            "status": "active",
            "expected_status": "suspended",
            "expected_status_version": version
        }),
    )
    .await;

    assert_eq!(code, StatusCode::OK, "unexpected body: {body}");
    assert_eq!(body["status_version"], serde_json::json!(version + 1));
}

/// The re-suspend race forced deterministically: a moderator's re-suspend
/// holds the row lock (status stays "suspended", counter moves) while the
/// reactivation `{active, expected suspended, expected_status_version v}`
/// waits on it. When the re-suspend commits, the reactivation re-checks the
/// committed row, sees the counter moved, and answers 409; the re-suspend
/// stands. A read-then-write implementation would read v before the lock and
/// overwrite the re-suspend once it is released.
#[tokio::test]
async fn test_expected_version_lift_waiting_on_a_resuspend_loses_to_it() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;
    let pubkey = create_test_user(&pool).await;
    suspend_directly(&pool, &pubkey).await;
    let read = get_status_json(build_app(create_test_auth_state(pool.clone())), &pubkey).await;
    let version = read["status_version"].as_i64().unwrap();

    let mut resuspend = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *resuspend)
        .await
        .unwrap();
    // The explicit bump, as the repository writes it.
    sqlx::query(
        "UPDATE users SET status = 'suspended', suspended_reason = 'moderation', \
         status_version = status_version + 1 \
         WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .execute(&mut *resuspend)
    .await
    .unwrap();

    let lift = tokio::spawn({
        let pool = pool.clone();
        let pubkey = pubkey.clone();
        async move {
            put_status(
                &pool,
                &pubkey,
                serde_json::json!({
                    "status": "active",
                    "expected_status": "suspended",
                    "expected_status_version": version
                }),
            )
            .await
        }
    });
    wait_until_blocked_by(&pool, blocker_pid, &lift).await;
    resuspend.commit().await.unwrap();

    let (code, body) = lift.await.unwrap();
    assert_eq!(code, StatusCode::CONFLICT, "unexpected body: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .starts_with("status_mismatch:"),
        "unexpected body: {body}"
    );
    let (status, status_version, _) = read_version_row(&pool, &pubkey).await;
    assert_eq!(status, "suspended");
    assert_eq!(status_version, version + 1);
    assert!(read_status_audit_rows(&pool, &pubkey).await.is_empty());
}

#[tokio::test]
async fn test_status_read_reports_account_claim_state() {
    common::assert_test_database_url();
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let pool = common::setup_test_db().await;

    // 1. Archived Vine account (no email, no password_hash, hosted personal_key) -> unclaimed
    let vine_pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, username, vine_id, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, NOW(), NOW())",
    )
    .bind(&vine_pubkey)
    .bind(TENANT_ID)
    .bind(format!("vine-{}", &vine_pubkey[..12]))
    .bind(format!("vine-id-{}", &vine_pubkey[..8]))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at) \
         VALUES ($1, $2, $3, NOW(), NOW())",
    )
    .bind(&vine_pubkey)
    .bind(b"test-encrypted-key".as_slice())
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Unclaimed approved minor account (no email, no password_hash, hosted personal_key, verified_minor = true) -> unclaimed
    let minor_pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, username, verified_minor, verified_minor_at, created_at, updated_at) \
         VALUES ($1, $2, $3, TRUE, NOW(), NOW(), NOW())",
    )
    .bind(&minor_pubkey)
    .bind(TENANT_ID)
    .bind(format!("minor-{}", &minor_pubkey[..12]))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at) \
         VALUES ($1, $2, $3, NOW(), NOW())",
    )
    .bind(&minor_pubkey)
    .bind(b"test-encrypted-key".as_slice())
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Claimed email/password account -> claimed
    let claimed_pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, TRUE, NOW(), NOW())",
    )
    .bind(&claimed_pubkey)
    .bind(TENANT_ID)
    .bind(format!("claimed-{}@example.com", &claimed_pubkey[..12]))
    .bind("$2b$04$dummyhashvaluefortest000000000000000000000000000000000")
    .execute(&pool)
    .await
    .unwrap();

    // 4. Social-login account (email set, password_hash NULL) -> claimed
    let social_pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at) \
         VALUES ($1, $2, $3, TRUE, NOW(), NOW())",
    )
    .bind(&social_pubkey)
    .bind(TENANT_ID)
    .bind(format!("social-{}@example.com", &social_pubkey[..12]))
    .execute(&pool)
    .await
    .unwrap();

    // 5. Orphaned old pubkey after key change (email/password cleared, personal_keys deleted,
    //    vine_id/verified_minor left on the old row) -> claimed (human controlled it)
    let rotated_pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, vine_id, verified_minor, verified_minor_at, created_at, updated_at) \
         VALUES ($1, $2, $3, TRUE, NOW(), NOW(), NOW())",
    )
    .bind(&rotated_pubkey)
    .bind(TENANT_ID)
    .bind(format!("rotated-vine-{}", &rotated_pubkey[..8]))
    .execute(&pool)
    .await
    .unwrap();

    // 6. Self-custody pubkey added to a team via find_or_create (no email, no password_hash,
    //    no personal_keys row) -> claimed (owner holds their own key)
    let team_keys = Keys::generate();
    let team_pubkey = team_keys.public_key().to_hex();
    UserRepository::new(pool.clone())
        .find_or_create(TENANT_ID, &team_keys.public_key())
        .await
        .unwrap();

    let app = build_app(create_test_auth_state(pool.clone()));

    let vine_body = get_status_json(app.clone(), &vine_pubkey).await;
    assert_eq!(vine_body["account_state"], "unclaimed");

    let minor_body = get_status_json(app.clone(), &minor_pubkey).await;
    assert_eq!(minor_body["account_state"], "unclaimed");
    assert_eq!(minor_body["verified_minor"], true);

    let claimed_body = get_status_json(app.clone(), &claimed_pubkey).await;
    assert_eq!(claimed_body["account_state"], "claimed");

    let social_body = get_status_json(app.clone(), &social_pubkey).await;
    assert_eq!(social_body["account_state"], "claimed");

    let rotated_body = get_status_json(app.clone(), &rotated_pubkey).await;
    assert_eq!(rotated_body["account_state"], "claimed");

    let team_body = get_status_json(app.clone(), &team_pubkey).await;
    assert_eq!(team_body["account_state"], "claimed");

    // Status write response carries account_state too.
    let (code, put_body) = put_status(
        &pool,
        &vine_pubkey,
        serde_json::json!({ "status": "suspended", "reason": "moderation" }),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(put_body["account_state"], "unclaimed");
}
