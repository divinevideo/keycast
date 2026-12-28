#![cfg(feature = "integration-tests")]

// ABOUTME: Integration tests for blocking raw-key egress (export-key / change-key) on recovered Vine accounts
// ABOUTME: Ensures recovered Vine accounts (users.vine_id IS NOT NULL) stay under Keycast custody

mod common;

use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use keycast_api::api::{
    http::{
        auth::{change_key, export_key, AuthError, ChangeKeyRequest},
        routes::AuthState,
    },
    tenant::{Tenant, TenantExtractor},
};
use keycast_api::handlers::http_rpc_handler::new_http_handler_cache;
use keycast_api::state::KeycastState;
use keycast_api::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
use keycast_api::BcryptAdmission;
use keycast_api::PrefixedRedis;
use keycast_core::encryption::file_key_manager::FileKeyManager;
use keycast_core::encryption::KeyManager;
use keycast_core::secret_pool::SecretPool;
use moka::future::Cache;
use nostr_sdk::prelude::*;
use serde_json::json;
use serial_test::serial;
use sqlx::PgPool;
use std::sync::Arc;
use ucan::builder::UcanBuilder;
use uuid::Uuid;

const TENANT_ID: i64 = 1;
const DENIED_MSG: &str = "Operation denied by policy";
const DENIED_CODE: &str = "KEY_EGRESS_DENIED";

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should be readable");
    serde_json::from_slice(&body).expect("response body should be JSON")
}

async fn assert_key_egress_denied_wire_shape() {
    let response = axum::response::IntoResponse::into_response(AuthError::KeyEgressDenied);
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    let body = response_json(response).await;
    assert_eq!(body["error"], DENIED_MSG);
    assert_eq!(body["code"], DENIED_CODE);
}

async fn setup_pool() -> PgPool {
    common::assert_test_database_url();
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast_test".to_string());
    let pool = PgPool::connect(&database_url)
        .await
        .expect("Failed to connect to database");
    sqlx::migrate!("../database/migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations");
    pool
}

fn create_test_tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: TENANT_ID,
        domain: "login.divine.video".to_string(),
        name: "Vine Key Egress Test Tenant".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

async fn create_test_auth_state(pool: PgPool, key_manager: Arc<Box<dyn KeyManager>>) -> AuthState {
    let redis_url =
        std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must name dedicated Redis");
    let client = redis::Client::open(redis_url).expect("valid Redis URL");
    let connection = redis::aio::ConnectionManager::new(client)
        .await
        .expect("connect to dedicated Redis");
    let prefix = format!("keycast-vine-key-egress:{}", Uuid::new_v4());
    let bcrypt = BcryptAdmission::new(1, std::time::Duration::from_secs(1));
    let secret_pool = SecretPool::new(1);
    let tenant_cache = Cache::builder().max_capacity(10).build();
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
            bcrypt,
            redis: Some(PrefixedRedis::new(connection, Some(prefix))),
            secret_pool: secret_pool.receiver(),
            activity_logger: keycast_api::activity_log::ActivityLogger::disabled(),
        }),
        auth_tx: None,
    }
}

async fn insert_user(
    pool: &PgPool,
    pubkey: &str,
    email: &str,
    password: &str,
    vine_id: Option<&str>,
) {
    let password_hash = bcrypt::hash(password, 4).expect("hash password");
    sqlx::query(
        "INSERT INTO users
            (pubkey, tenant_id, email, password_hash, email_verified, vine_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, true, $5, NOW(), NOW())",
    )
    .bind(pubkey)
    .bind(TENANT_ID)
    .bind(email)
    .bind(&password_hash)
    .bind(vine_id)
    .execute(pool)
    .await
    .expect("insert user");
}

async fn create_personal_key(
    pool: &PgPool,
    user_pubkey: &str,
    user_keys: &Keys,
    km: &dyn KeyManager,
) {
    let encrypted = km
        .encrypt(&user_keys.secret_key().secret_bytes())
        .await
        .expect("encrypt user secret");
    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id) VALUES ($1, $2, $3)",
    )
    .bind(user_pubkey)
    .bind(&encrypted)
    .bind(TENANT_ID)
    .execute(pool)
    .await
    .expect("create personal key");
}

async fn bearer_for(keys: &Keys) -> String {
    let key_material = NostrKeyMaterial::from_keys(keys.clone());
    let did = nostr_pubkey_to_did(&keys.public_key());
    let ucan = UcanBuilder::default()
        .issued_by(&key_material)
        .for_audience(&did)
        .with_lifetime(3600)
        .with_fact(json!({
            "tenant_id": TENANT_ID,
            "email": "vine-egress-test@example.com",
            "redirect_origin": "https://login.divine.video",
        }))
        .build()
        .expect("build ucan")
        .sign()
        .await
        .expect("sign ucan");
    format!("Bearer {}", ucan.encode().expect("encode ucan"))
}

fn auth_headers(bearer: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", bearer.parse().expect("valid header"));
    headers.insert("host", "login.divine.video".parse().expect("valid host"));
    headers.insert("x-forwarded-proto", "https".parse().expect("valid proto"));
    headers.insert(
        "origin",
        "https://login.divine.video".parse().expect("valid origin"),
    );
    headers
}

fn unique_email() -> String {
    format!("vine-egress-{}@example.com", Uuid::new_v4())
}

fn km_arc(km: FileKeyManager) -> Arc<Box<dyn KeyManager>> {
    Arc::new(Box::new(km))
}

#[tokio::test]
#[serial]
async fn vine_account_export_key_refused_and_audited() {
    let pool = setup_pool().await;
    let km = FileKeyManager::new().expect("key manager");
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    let vine_id = format!("vine-{}", Uuid::new_v4());
    insert_user(
        &pool,
        &pubkey,
        &unique_email(),
        "correct-horse",
        Some(&vine_id),
    )
    .await;
    create_personal_key(&pool, &pubkey, &keys, &km).await;
    let auth_state = create_test_auth_state(pool.clone(), km_arc(km)).await;

    let err = export_key(
        create_test_tenant(),
        State(auth_state),
        auth_headers(&bearer_for(&keys).await),
        Json(json!({ "password": "correct-horse", "format": "nsec" })),
    )
    .await
    .expect_err("recovered Vine account export-key must be refused");

    match err {
        AuthError::KeyEgressDenied => assert_key_egress_denied_wire_shape().await,
        other => panic!("expected KeyEgressDenied, got: {other:?}"),
    }

    let reason: Option<String> = sqlx::query_scalar(
        "SELECT reason_code FROM auth_events
         WHERE pubkey = $1 AND endpoint = '/api/user/export-key'
         ORDER BY occurred_at DESC LIMIT 1",
    )
    .bind(&pubkey)
    .fetch_one(&pool)
    .await
    .expect("audit event should exist");
    assert_eq!(reason.as_deref(), Some("policy_denied"));
}

#[tokio::test]
#[serial]
async fn vine_account_export_key_refused_before_password_check() {
    let pool = setup_pool().await;
    let km = FileKeyManager::new().expect("key manager");
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    let vine_id = format!("vine-{}", Uuid::new_v4());
    insert_user(
        &pool,
        &pubkey,
        &unique_email(),
        "correct-horse",
        Some(&vine_id),
    )
    .await;
    create_personal_key(&pool, &pubkey, &keys, &km).await;
    let auth_state = create_test_auth_state(pool.clone(), km_arc(km)).await;

    let err = export_key(
        create_test_tenant(),
        State(auth_state),
        auth_headers(&bearer_for(&keys).await),
        Json(json!({ "password": "WRONG-password", "format": "nsec" })),
    )
    .await
    .expect_err("recovered Vine account export-key must be refused regardless of password");

    match err {
        AuthError::KeyEgressDenied => assert_key_egress_denied_wire_shape().await,
        other => panic!("expected KeyEgressDenied before password check, got: {other:?}"),
    }
}

#[tokio::test]
#[serial]
async fn vine_account_change_key_refused_and_personal_key_preserved() {
    let pool = setup_pool().await;
    let km = FileKeyManager::new().expect("key manager");
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    let email = unique_email();
    let vine_id = format!("vine-{}", Uuid::new_v4());
    insert_user(&pool, &pubkey, &email, "correct-horse", Some(&vine_id)).await;
    create_personal_key(&pool, &pubkey, &keys, &km).await;
    let auth_state = create_test_auth_state(pool.clone(), km_arc(km)).await;

    let replacement = Keys::generate();
    let err = change_key(
        create_test_tenant(),
        State(auth_state),
        auth_headers(&bearer_for(&keys).await),
        Json(ChangeKeyRequest {
            password: "correct-horse".to_string(),
            nsec: Some(replacement.secret_key().to_bech32().unwrap()),
        }),
    )
    .await
    .expect_err("recovered Vine account change-key must be refused");

    match err {
        AuthError::KeyEgressDenied => assert_key_egress_denied_wire_shape().await,
        other => panic!("expected KeyEgressDenied, got: {other:?}"),
    }

    // Confirm the Vine account's personal_keys row and email binding were untouched.
    let key_still_present: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM personal_keys WHERE user_pubkey = $1 AND tenant_id = $2)",
    )
    .bind(&pubkey)
    .bind(TENANT_ID)
    .fetch_one(&pool)
    .await
    .expect("check personal_keys");
    assert!(
        key_still_present,
        "recovered Vine personal_keys must remain intact"
    );

    let stored_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(&pubkey)
            .bind(TENANT_ID)
            .fetch_one(&pool)
            .await
            .expect("check email");
    assert_eq!(stored_email.as_deref(), Some(email.as_str()));
}

#[tokio::test]
#[serial]
async fn non_vine_account_export_key_still_succeeds() {
    let pool = setup_pool().await;
    let km = FileKeyManager::new().expect("key manager");
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    insert_user(&pool, &pubkey, &unique_email(), "correct-horse", None).await;
    create_personal_key(&pool, &pubkey, &keys, &km).await;
    let auth_state = create_test_auth_state(pool.clone(), km_arc(km)).await;

    let Json(resp) = export_key(
        create_test_tenant(),
        State(auth_state),
        auth_headers(&bearer_for(&keys).await),
        Json(json!({ "password": "correct-horse", "format": "nsec" })),
    )
    .await
    .expect("non-Vine account export-key must succeed");

    assert!(resp.key.starts_with("nsec1"));
}
