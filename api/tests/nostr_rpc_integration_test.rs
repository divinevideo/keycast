#![cfg(feature = "integration-tests")]

// ABOUTME: Integration tests for nostr_rpc signing endpoint
// ABOUTME: Tests the full sign_event code path including handler loading

mod common;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{Duration, Utc};
use keycast_api::activity_log::ActivityLogger;
use keycast_api::api::{
    http::{
        admin::{set_user_status_admin, SetUserStatusRequest},
        auth::{generate_server_signed_ucan, sign_event, AuthError, SignEventRequest},
        nostr_rpc::{nostr_rpc, NostrRpcRequest, NostrRpcResponse, RpcError},
        routes::AuthState,
        service_deletion::{delete_account_service, ServiceAccountDeletionRequest},
    },
    tenant::{Tenant, TenantExtractor},
};
use keycast_api::handlers::http_rpc_handler::{new_http_handler_cache, HttpRpcHandler};
use keycast_api::state::KeycastState;
use keycast_api::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
use keycast_api::BcryptAdmission;
use keycast_core::encryption::file_key_manager::FileKeyManager;
use keycast_core::encryption::KeyManager;
use keycast_core::repositories::OAuthAuthorizationRepository;
use keycast_core::request_bounds::{HTTP_RPC_HANDLER_TIMEOUT, SQLX_ACQUIRE_TIMEOUT};
use keycast_core::secret_pool::SecretPool;
use keycast_core::signing_session::{parse_cache_key, SigningSession};
use moka::future::Cache;
use nostr_sdk::prelude::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use serial_test::serial;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::sync::Arc;
use std::time::Instant;
use ucan::builder::UcanBuilder;
use uuid::Uuid;

// ============================================================================
// Test Helpers
// ============================================================================

async fn setup_db() -> PgPool {
    common::assert_test_database_url();

    let pool = PgPool::connect(&test_database_url())
        .await
        .expect("Failed to connect to database");

    prepare_test_db(&pool).await;
    pool
}

async fn setup_single_connection_db() -> PgPool {
    common::assert_test_database_url();

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(SQLX_ACQUIRE_TIMEOUT)
        .connect(&test_database_url())
        .await
        .expect("Failed to connect single-connection database pool");

    prepare_test_db(&pool).await;
    pool
}

fn test_database_url() -> String {
    std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast_test".to_string())
}

async fn prepare_test_db(pool: &PgPool) {
    // Run migrations
    sqlx::migrate!("../database/migrations")
        .run(pool)
        .await
        .expect("Failed to run migrations");

    // Clean up test data from previous runs (preserve tenant ID 1 which is seeded)
    sqlx::query("DELETE FROM oauth_authorizations WHERE tenant_id > 1")
        .execute(pool)
        .await
        .ok();
    sqlx::query("DELETE FROM personal_keys WHERE tenant_id > 1")
        .execute(pool)
        .await
        .ok();
    sqlx::query("DELETE FROM users WHERE tenant_id > 1")
        .execute(pool)
        .await
        .ok();
    sqlx::query("DELETE FROM tenants WHERE id > 1")
        .execute(pool)
        .await
        .ok();

    // Reset tenant sequence to ensure no conflicts
    sqlx::query(
        "SELECT setval('tenants_id_seq', (SELECT COALESCE(MAX(id), 1) FROM tenants), true)",
    )
    .execute(pool)
    .await
    .ok();
}

async fn create_test_tenant(pool: &PgPool) -> i64 {
    let domain = format!("test-rpc-{}.example.com", Uuid::new_v4());
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO tenants (domain, name, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         ON CONFLICT (domain) DO UPDATE SET updated_at = NOW()
         RETURNING id",
    )
    .bind(&domain)
    .bind("Test Tenant")
    .fetch_one(pool)
    .await
    .expect("Failed to create test tenant")
}

fn create_test_tenant_extractor(tenant_id: i64) -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: tenant_id,
        domain: "login.divine.video".to_string(),
        name: "Integration Test Tenant".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

/// The moderation account these tests hold the key for. Injected into every
/// test state in place of the production constant, so tests can author
/// moderation messages.
fn test_moderation_keys() -> &'static Keys {
    static KEYS: std::sync::LazyLock<Keys> = std::sync::LazyLock::new(Keys::generate);
    &KEYS
}

fn create_test_auth_state(pool: PgPool, key_manager: Arc<Box<dyn KeyManager>>) -> AuthState {
    create_test_auth_state_with_activity_logger(pool, key_manager, ActivityLogger::disabled())
}

fn create_test_auth_state_with_activity_logger(
    pool: PgPool,
    key_manager: Arc<Box<dyn KeyManager>>,
    activity_logger: ActivityLogger,
) -> AuthState {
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
            moderation_pubkeys: vec![test_moderation_keys().public_key()].into(),
            server_keys: Keys::generate(),
            tenant_cache,
            bcrypt: bcrypt.clone(),
            redis: None,
            secret_pool: secret_pool.receiver(),
            activity_logger,
        }),
        auth_tx: None,
    }
}

fn create_test_user() -> (Keys, String) {
    let keys = Keys::generate();
    let pubkey_hex = keys.public_key().to_hex();
    (keys, pubkey_hex)
}

async fn insert_user(pool: &PgPool, tenant_id: i64, pubkey: &str) {
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         ON CONFLICT (pubkey) DO NOTHING",
    )
    .bind(pubkey)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to insert user");
}

async fn create_personal_key(
    pool: &PgPool,
    tenant_id: i64,
    user_pubkey: &str,
    user_keys: &Keys,
    key_manager: &dyn KeyManager,
) {
    let user_secret = user_keys.secret_key().secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&user_secret)
        .await
        .expect("Failed to encrypt user secret");

    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id)
         VALUES ($1, $2, $3)",
    )
    .bind(user_pubkey)
    .bind(&encrypted_secret)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to create personal key");
}

/// Create oauth_authorization and return (auth_id, bunker_public_key)
#[allow(clippy::too_many_arguments)]
async fn create_test_oauth_authorization(
    pool: &PgPool,
    tenant_id: i64,
    user_pubkey: &str,
    redirect_origin: &str,
    policy_id: Option<i32>,
    expires_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
) -> (i32, String) {
    let bunker_keys = Keys::generate();
    let bunker_pubkey = bunker_keys.public_key().to_hex();
    let auth_handle = hex::encode(rand::random::<[u8; 32]>());

    let auth_id: i32 = sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, bunker_public_key, secret_hash, relays, policy_id, tenant_id, expires_at, revoked_at, authorization_handle, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, 'test_hash', $4, $5, $6, $7, $8, $9, NOW() + INTERVAL '30 days', NOW(), NOW())
         RETURNING id"
    )
    .bind(user_pubkey)
    .bind(redirect_origin)
    .bind(&bunker_pubkey)
    .bind(json!(["wss://relay.example.com"]).to_string())
    .bind(policy_id)
    .bind(tenant_id)
    .bind(expires_at)
    .bind(revoked_at)
    .bind(&auth_handle)
    .fetch_one(pool)
    .await
    .expect("Failed to create oauth authorization");

    (auth_id, bunker_pubkey)
}

#[allow(clippy::too_many_arguments)]
async fn create_test_oauth_authorization_with_bunker(
    pool: &PgPool,
    tenant_id: i64,
    user_pubkey: &str,
    redirect_origin: &str,
    bunker_pubkey: &str,
    policy_id: Option<i32>,
    expires_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
) -> i32 {
    let auth_handle = hex::encode(rand::random::<[u8; 32]>());

    sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, bunker_public_key, secret_hash, relays, policy_id, tenant_id, expires_at, revoked_at, authorization_handle, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, 'test_hash', $4, $5, $6, $7, $8, $9, NOW() + INTERVAL '30 days', NOW(), NOW())
         RETURNING id",
    )
    .bind(user_pubkey)
    .bind(redirect_origin)
    .bind(bunker_pubkey)
    .bind(json!(["wss://relay.example.com"]).to_string())
    .bind(policy_id)
    .bind(tenant_id)
    .bind(expires_at)
    .bind(revoked_at)
    .bind(&auth_handle)
    .fetch_one(pool)
    .await
    .expect("Failed to create oauth authorization with custom bunker pubkey")
}

async fn build_dpop_bound_ucan(
    user_keys: &Keys,
    tenant_id: i64,
    email: &str,
    redirect_origin: &str,
    bunker_pubkey: &str,
    dpop_jkt: &str,
) -> String {
    let user_did = nostr_pubkey_to_did(&user_keys.public_key());
    let key_material = NostrKeyMaterial::from_keys(user_keys.clone());
    let facts = json!({
        "tenant_id": tenant_id,
        "email": email,
        "redirect_origin": redirect_origin,
        "bunker_pubkey": bunker_pubkey,
        "cnf": {
            "jkt": dpop_jkt
        }
    });

    let ucan = UcanBuilder::default()
        .issued_by(&key_material)
        .for_audience(&user_did)
        .with_lifetime(3600)
        .with_fact(facts)
        .build()
        .expect("Failed to build DPoP-bound UCAN")
        .sign()
        .await
        .expect("Failed to sign DPoP-bound UCAN");

    ucan.encode().expect("Failed to encode DPoP-bound UCAN")
}

fn dpop_thumbprint(signing_key: &SigningKey) -> String {
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let jwk_map: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate")),
        "y": URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate")),
    }))
    .expect("valid JWK map");

    keycast_api::ucan_auth::dpop::jwk_thumbprint(&jwk_map).expect("jwk thumbprint")
}

fn create_dpop_proof(signing_key: &SigningKey, method: &str, htu: &str, jti: &str) -> String {
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate"));
    let y = URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate"));
    let iat = Utc::now().timestamp();

    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y
        }
    });
    let payload = json!({
        "htm": method,
        "htu": htu,
        "iat": iat,
        "jti": jti
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload json"));
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let signature: P256Signature = signing_key.sign(signing_input.as_bytes());
    let (r_bytes, s_bytes) = signature.split_bytes();
    let mut sig_raw = Vec::with_capacity(64);
    sig_raw.extend_from_slice(&r_bytes);
    sig_raw.extend_from_slice(&s_bytes);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_raw);

    format!("{}.{}.{}", header_b64, payload_b64, sig_b64)
}

fn get_public_key_request() -> NostrRpcRequest {
    NostrRpcRequest {
        method: "get_public_key".to_string(),
        params: vec![],
    }
}

async fn invoke_nostr_rpc(
    tenant: TenantExtractor,
    auth_state: AuthState,
    auth_header: &str,
    dpop_proof: Option<&str>,
    request: NostrRpcRequest,
) -> Result<NostrRpcResponse, RpcError> {
    let body = serde_json::to_vec(&request).expect("RPC request should serialize");
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/api/nostr")
        .header("Authorization", auth_header)
        .header("Content-Type", "application/json")
        .header("host", "login.divine.video")
        .header("x-forwarded-proto", "https");
    if let Some(proof) = dpop_proof {
        builder = builder.header("DPoP", proof);
    }
    let http_request = builder
        .body(axum::body::Body::from(body))
        .expect("HTTP request should build");

    let Json(response) = nostr_rpc(tenant, State(auth_state), http_request).await?;
    Ok(response)
}

/// Create a policy with allowed_kinds restriction
async fn create_kind_restricted_policy(pool: &PgPool, allowed_kinds: Vec<u16>) -> i32 {
    let policy_id: i32 = sqlx::query_scalar(
        "INSERT INTO policies (name, created_at, updated_at)
         VALUES ($1, NOW(), NOW())
         RETURNING id",
    )
    .bind(format!("Test Policy {}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("Failed to create policy");

    let permission_id: i32 = sqlx::query_scalar(
        "INSERT INTO permissions (identifier, config, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind("allowed_kinds")
    .bind(json!({"allowed_kinds": allowed_kinds}))
    .fetch_one(pool)
    .await
    .expect("Failed to create permission");

    sqlx::query(
        "INSERT INTO policy_permissions (policy_id, permission_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())",
    )
    .bind(policy_id)
    .bind(permission_id)
    .execute(pool)
    .await
    .expect("Failed to link permission to policy");

    policy_id
}

async fn policy_id_by_slug(pool: &PgPool, slug: &str) -> i32 {
    sqlx::query_scalar("SELECT id FROM policies WHERE slug = $1")
        .bind(slug)
        .fetch_one(pool)
        .await
        .expect("seeded policy should exist")
}

fn creator_binding_payload(pubkey: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": 1,
        "pubkey": pubkey,
        "sig_alg": "nostr.secp256k1",
        "created_at": "2026-04-29T00:00:00Z",
        "claims": {
            "nip05": "creator@example.com",
            "website": "https://example.com"
        },
        // divine-mobile sends a sorted list of assertion label strings.
        "referenced_assertions": ["c2pa.actions.v2", "cawg.training-mining"],
        "hard_binding": {
            "alg": "sha256",
            "value": "39341a12a2f77007d6e72841f667523d39463a825d82c6c98981881283fb7ed0"
        }
    }))
    .expect("valid creator-binding JSON")
}

/// Simulates load_handler_on_demand - loads user keys from DB and creates HttpRpcHandler
/// Note: This loads regardless of expiration/revocation - caller should check is_valid()
async fn load_handler_from_db(
    pool: &PgPool,
    bunker_pubkey_hex: &str,
    key_manager: &dyn KeyManager,
) -> Result<Arc<HttpRpcHandler>, String> {
    // Query oauth_authorization for this bunker_pubkey (including expires_at, revoked_at)
    #[allow(clippy::type_complexity)]
    let auth_data: Option<(
        i32,
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    )> = sqlx::query_as(
        "SELECT id, user_pubkey, authorization_handle, expires_at, revoked_at
         FROM oauth_authorizations
         WHERE bunker_public_key = $1",
    )
    .bind(bunker_pubkey_hex)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("Database error: {}", e))?;

    let (auth_id, user_pubkey, auth_handle_opt, expires_at, revoked_at) =
        auth_data.ok_or_else(|| "No authorization found".to_string())?;

    // Get user's encrypted secret key
    let encrypted_secret: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
            .bind(&user_pubkey)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("Database error: {}", e))?;

    // Decrypt the secret key
    let decrypted_secret = key_manager
        .decrypt(&encrypted_secret)
        .await
        .map_err(|e| format!("Decryption failed: {}", e))?;

    let secret_key = nostr_sdk::secp256k1::SecretKey::from_slice(&decrypted_secret)
        .map_err(|e| format!("Invalid secret key bytes: {}", e))?;
    let user_keys = Keys::new(secret_key.into());

    // Parse cache keys
    let bunker_key =
        parse_cache_key(bunker_pubkey_hex).map_err(|e| format!("Invalid bunker_pubkey: {}", e))?;

    let auth_handle = if let Some(ref handle) = auth_handle_opt {
        parse_cache_key(handle).map_err(|e| format!("Invalid authorization_handle: {}", e))?
    } else {
        bunker_key
    };

    // Create signing session (pure crypto - just keys)
    let session = Arc::new(SigningSession::new(user_keys));

    // Create handler with cached metadata and cache keys (no permissions = full access)
    Ok(Arc::new(HttpRpcHandler::new(
        session,
        auth_id as i64,
        expires_at,
        revoked_at,
        vec![], // No permissions = full access (permissive default)
        true,   // OAuth authorization
        bunker_key,
        auth_handle,
        None,
    )))
}

// ============================================================================
// Test 1: Valid sign_event returns signed event
// ============================================================================

#[tokio::test]
#[serial]
async fn test_sign_event_returns_valid_signature() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Setup: user, personal_key, and oauth_authorization
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://sign-test-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None, // No policy = full access
        None, // No expiration
        None, // Not revoked
    )
    .await;

    // Load handler from DB (simulates what nostr_rpc does)
    let handler = load_handler_from_db(&pool, &bunker_pubkey, &key_manager)
        .await
        .expect("Failed to load handler");

    // Verify handler is valid (not expired/revoked)
    assert!(handler.is_valid(), "Handler should be valid");

    // Verify keys loaded correctly
    assert_eq!(handler.keys().public_key().to_hex(), pubkey);
    assert_eq!(handler.user_pubkey_hex(), pubkey);

    // Create and sign an event
    let unsigned =
        EventBuilder::text_note("Hello from integration test").build(handler.keys().public_key());

    let signed = handler
        .sign_event(unsigned.clone())
        .await
        .expect("Signing should succeed");

    // Verify the signature
    assert_eq!(signed.kind.as_u16(), 1);
    assert_eq!(signed.content, "Hello from integration test");
    assert_eq!(signed.pubkey.to_hex(), pubkey);

    // Verify signature is valid
    signed.verify().expect("Signature should be valid");
}

// ============================================================================
// Test 2: Expired authorization - handler loads but is_valid() returns false
// ============================================================================

#[tokio::test]
#[serial]
async fn test_expired_authorization_handler_not_valid() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Setup user and personal_key
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://expired-{}.example.com", Uuid::new_v4());

    // Create EXPIRED authorization
    let expired_at = Utc::now() - Duration::hours(1);
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        Some(expired_at), // Expired 1 hour ago
        None,
    )
    .await;

    // Handler loads successfully (new behavior - no DB filtering)
    let handler = load_handler_from_db(&pool, &bunker_pubkey, &key_manager)
        .await
        .expect("Handler should load even for expired auth");

    // But is_valid() returns false for expired authorization
    assert!(
        !handler.is_valid(),
        "Handler should NOT be valid for expired authorization"
    );

    // Signing should fail for expired handler
    let unsigned = EventBuilder::text_note("test").build(handler.keys().public_key());

    let result = handler.sign_event(unsigned).await;
    assert!(
        result.is_err(),
        "Signing should fail for expired authorization"
    );
}

// ============================================================================
// Test 3: Revoked authorization - handler loads but is_valid() returns false
// ============================================================================

#[tokio::test]
#[serial]
async fn test_revoked_authorization_handler_not_valid() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Setup user and personal_key
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://revoked-{}.example.com", Uuid::new_v4());

    // Create REVOKED authorization
    let revoked_at = Utc::now() - Duration::minutes(30);
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        Some(revoked_at), // Revoked 30 minutes ago
    )
    .await;

    // Handler loads successfully (new behavior - no DB filtering)
    let handler = load_handler_from_db(&pool, &bunker_pubkey, &key_manager)
        .await
        .expect("Handler should load even for revoked auth");

    // But is_valid() returns false for revoked authorization
    assert!(
        !handler.is_valid(),
        "Handler should NOT be valid for revoked authorization"
    );

    // Signing should fail for revoked handler
    let unsigned = EventBuilder::text_note("test").build(handler.keys().public_key());

    let result = handler.sign_event(unsigned).await;
    assert!(
        result.is_err(),
        "Signing should fail for revoked authorization"
    );
}

// ============================================================================
// Test 4: Handler caching works correctly
// ============================================================================

#[tokio::test]
#[serial]
async fn test_handler_cache_stores_and_retrieves() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Setup
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://cache-test-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // Create a handler cache
    let cache = new_http_handler_cache();

    // Load handler
    let handler = load_handler_from_db(&pool, &bunker_pubkey, &key_manager)
        .await
        .expect("Failed to load handler");

    // Insert into cache using dual-key pattern
    let bunker_key = parse_cache_key(&bunker_pubkey).expect("Invalid bunker pubkey");
    cache.insert(bunker_key, handler.clone()).await;

    // Verify cache retrieval
    let cached = cache.get(&bunker_key).await;
    assert!(cached.is_some(), "Handler should be in cache");

    let cached_handler = cached.unwrap();
    assert!(cached_handler.is_valid(), "Cached handler should be valid");
    assert_eq!(cached_handler.user_pubkey_hex(), pubkey);
    assert_eq!(cached_handler.keys().public_key().to_hex(), pubkey);
}

// ============================================================================
// Test 5: Permission validation blocks unauthorized signing
// ============================================================================

#[tokio::test]
#[serial]
async fn test_sign_event_blocked_by_policy() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Setup
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    // Create policy that only allows kind 1
    let policy_id = create_kind_restricted_policy(&pool, vec![1]).await;

    let redirect_origin = format!("https://policy-test-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id), // Restricted to kind 1 only
        None,
        None,
    )
    .await;

    // Load handler successfully
    let handler = load_handler_from_db(&pool, &bunker_pubkey, &key_manager)
        .await
        .expect("Failed to load handler");

    assert!(handler.is_valid(), "Handler should be valid");

    // Create kind 4 event (encrypted DM - not in allowed list)
    let unsigned_kind4 = EventBuilder::new(Kind::EncryptedDirectMessage, "Secret")
        .build(handler.keys().public_key());

    // Permission validation should fail
    let result = keycast_api::api::http::auth::validate_signing_permissions(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        &unsigned_kind4,
    )
    .await;

    assert!(
        result.is_err(),
        "Kind 4 should be blocked by policy that only allows kind 1"
    );

    // Create kind 1 event (text note - in allowed list)
    let unsigned_kind1 = EventBuilder::text_note("Allowed").build(handler.keys().public_key());

    // Permission validation should succeed for kind 1
    let result = keycast_api::api::http::auth::validate_signing_permissions(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        &unsigned_kind1,
    )
    .await;

    assert!(
        result.is_ok(),
        "Kind 1 should be allowed by policy: {:?}",
        result
    );

    // And signing should work (via handler)
    let signed = handler
        .sign_event(unsigned_kind1)
        .await
        .expect("Signing allowed event should succeed");

    signed.verify().expect("Signature should be valid");
}

#[tokio::test]
#[serial]
async fn test_sign_canonical_returns_hex_signature_for_profile_policy() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let policy_id = create_kind_restricted_policy(&pool, vec![0]).await;
    let redirect_origin = format!("https://canonical-ok-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id),
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);
    let payload = creator_binding_payload(&pubkey);

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_canonical".to_string(),
            params: vec![Value::String(STANDARD.encode(payload))],
        },
    )
    .await
    .expect("sign_canonical should succeed");

    let signature = response
        .result
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .expect("signature result");
    assert_eq!(signature.len(), 128);
    assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
}

#[tokio::test]
#[serial]
async fn test_sign_canonical_rejects_invalid_payload_without_unsupported_latch_text() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let policy_id = create_kind_restricted_policy(&pool, vec![0]).await;
    let redirect_origin = format!("https://canonical-invalid-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id),
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_canonical".to_string(),
            params: vec![Value::String(
                STANDARD.encode("divine-creator-binding-test"),
            )],
        },
    )
    .await
    .expect_err("bare string payload should be rejected");

    match err {
        RpcError::InvalidParams(message) => {
            let lower = message.to_lowercase();
            assert!(!lower.contains("unsupported method"));
            assert!(!lower.contains("method not found"));
        }
        other => panic!("expected InvalidParams, got {other:?}"),
    }
}

#[tokio::test]
#[serial]
async fn test_sign_canonical_denied_by_non_profile_policy() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let policy_id = create_kind_restricted_policy(&pool, vec![1]).await;
    let redirect_origin = format!("https://canonical-policy-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id),
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_canonical".to_string(),
            params: vec![Value::String(
                STANDARD.encode(creator_binding_payload(&pubkey)),
            )],
        },
    )
    .await
    .expect_err("kind 1 policy should deny creator-binding signing");

    match err {
        RpcError::Auth(AuthError::Forbidden(message)) => {
            assert_eq!(message, "Operation denied by policy");
        }
        other => panic!("expected Forbidden, got {other:?}"),
    }
}

#[tokio::test]
#[serial]
async fn test_sign_canonical_denied_by_readonly_policy() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let policy_id = policy_id_by_slug(&pool, "readonly").await;
    let redirect_origin = format!("https://canonical-readonly-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id),
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_canonical".to_string(),
            params: vec![Value::String(
                STANDARD.encode(creator_binding_payload(&pubkey)),
            )],
        },
    )
    .await
    .expect_err("readonly policy should deny creator-binding signing");

    match err {
        RpcError::Auth(AuthError::Forbidden(message)) => {
            assert_eq!(message, "Operation denied by policy");
        }
        other => panic!("expected Forbidden, got {other:?}"),
    }
}

#[tokio::test]
#[serial]
async fn test_suspended_user_denied_nostr_rpc_sign_canonical() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let policy_id = create_kind_restricted_policy(&pool, vec![0]).await;
    let redirect_origin = format!("https://canonical-suspend-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        Some(policy_id),
        None,
        None,
    )
    .await;
    suspend_user(&pool, &pubkey, tenant_id).await;

    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    // sign_canonical stays gated (keycast#373). It signs a creator-binding
    // payload, which is a Divine-hosted capability rather than the generic
    // event signing an account needs to export itself or republish elsewhere.
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_canonical".to_string(),
            params: vec![Value::String(
                STANDARD.encode(creator_binding_payload(&pubkey)),
            )],
        },
    )
    .await
    .expect_err("suspended user should be denied creator-binding signing");

    match err {
        RpcError::AccountSuspended(message) => {
            assert_eq!(message, "Account restricted");
        }
        other => panic!("expected AccountSuspended, got {other:?}"),
    }
}

// ============================================================================
// Test 6: Cache-hit DPoP enforcement with DPoP-bound UCAN
// ============================================================================

#[tokio::test]
#[serial]
async fn test_cache_hit_dpop_bound_ucan_enforced_end_to_end() {
    // Integration tests run without Redis in CI, so explicitly enable
    // degraded replay-cache fallback for this end-to-end DPoP flow.
    std::env::set_var("DPOP_REPLAY_FAIL_OPEN", "true");

    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));
    let redirect_origin = format!("https://dpop-cache-hit-{}.example.com", Uuid::new_v4());
    let bunker_pubkey = Keys::generate().public_key().to_hex();
    let auth_state = create_test_auth_state(pool.clone(), key_manager.clone());
    let htu = "https://login.divine.video/api/nostr";

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;
    create_test_oauth_authorization_with_bunker(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        &bunker_pubkey,
        None,
        None,
        None,
    )
    .await;

    let valid_dpop_key = SigningKey::random(&mut OsRng);
    let expected_jkt = dpop_thumbprint(&valid_dpop_key);
    let token = build_dpop_bound_ucan(
        &user_keys,
        tenant_id,
        "dpop-cache-hit@example.com",
        &redirect_origin,
        &bunker_pubkey,
        &expected_jkt,
    )
    .await;
    let auth_header = format!("Bearer {}", token);
    let token_cache_key = *blake3::hash(token.as_bytes()).as_bytes();

    // Request 1: cache miss with valid DPoP proof must succeed and populate cache.
    let proof_1 = create_dpop_proof(
        &valid_dpop_key,
        "POST",
        htu,
        &format!("cache-miss-{}", Uuid::new_v4()),
    );
    let response_1 = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        Some(&proof_1),
        get_public_key_request(),
    )
    .await
    .expect("Initial DPoP-bound request should succeed");
    assert_eq!(response_1.result, Some(Value::String(pubkey.clone())));
    assert!(
        auth_state
            .state
            .http_handler_cache
            .get(&token_cache_key)
            .await
            .is_some(),
        "Cache should contain token-keyed handler after first request"
    );

    // Request 2: cache hit with missing DPoP proof must be rejected.
    let err_missing = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("Missing DPoP proof on cache hit must be rejected");
    assert!(matches!(
        err_missing,
        RpcError::Auth(AuthError::InvalidToken)
    ));

    // Request 3: cache hit with invalid DPoP proof (wrong key) must be rejected.
    let wrong_key = SigningKey::random(&mut OsRng);
    let wrong_proof = create_dpop_proof(
        &wrong_key,
        "POST",
        htu,
        &format!("cache-hit-invalid-{}", Uuid::new_v4()),
    );
    let err_invalid = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        Some(&wrong_proof),
        get_public_key_request(),
    )
    .await
    .expect_err("Invalid DPoP proof on cache hit must be rejected");
    assert!(matches!(
        err_invalid,
        RpcError::Auth(AuthError::InvalidToken)
    ));

    // Request 4: cache hit with a fresh, valid DPoP proof must succeed.
    let proof_2 = create_dpop_proof(
        &valid_dpop_key,
        "POST",
        htu,
        &format!("cache-hit-valid-{}", Uuid::new_v4()),
    );
    let response_4 = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &auth_header,
        Some(&proof_2),
        get_public_key_request(),
    )
    .await
    .expect("Valid DPoP proof on cache hit should succeed");
    assert_eq!(response_4.result, Some(Value::String(pubkey)));
}

// ============================================================================
// Preload UCAN regression tests (PR #232 / Daniel review feedback)
// ============================================================================

/// Build a preload UCAN (server-signed, redirect_origin: "preload", no bunker_pubkey).
/// Mirrors `generate_preload_ucan` in admin.rs.
async fn build_preload_ucan_with_lifetime(
    user_pubkey: &nostr_sdk::PublicKey,
    tenant_id: i64,
    server_keys: &Keys,
    lifetime_secs: u64,
) -> String {
    let server_key_material = NostrKeyMaterial::from_keys(server_keys.clone());
    let user_did = nostr_pubkey_to_did(user_pubkey);

    let facts = json!({
        "tenant_id": tenant_id,
        "redirect_origin": "preload",
        "issued_by_admin": "deadbeef".to_string(),
    });

    let ucan = UcanBuilder::default()
        .issued_by(&server_key_material)
        .for_audience(&user_did)
        .with_lifetime(lifetime_secs)
        .with_fact(facts)
        .build()
        .expect("Failed to build preload UCAN")
        .sign()
        .await
        .expect("Failed to sign preload UCAN");

    ucan.encode().expect("Failed to encode preload UCAN")
}

/// Build a server-signed UCAN with a non-"preload" redirect_origin.
/// Should be rejected by the signing path even though it's server-signed.
async fn build_server_signed_non_preload_ucan(
    user_pubkey: &nostr_sdk::PublicKey,
    tenant_id: i64,
    server_keys: &Keys,
) -> String {
    let server_key_material = NostrKeyMaterial::from_keys(server_keys.clone());
    let user_did = nostr_pubkey_to_did(user_pubkey);

    let facts = json!({
        "tenant_id": tenant_id,
        "redirect_origin": "admin",
        "admin": true,
        "admin_role": "full",
    });

    let ucan = UcanBuilder::default()
        .issued_by(&server_key_material)
        .for_audience(&user_did)
        .with_lifetime(3600)
        .with_fact(facts)
        .build()
        .expect("Failed to build admin UCAN")
        .sign()
        .await
        .expect("Failed to sign admin UCAN");

    ucan.encode().expect("Failed to encode admin UCAN")
}

/// Daniel review: cached preload handlers must stop at UCAN expiry.
///
/// Before the fix, `load_preloaded_user_handler` passed `expires_at: None` to
/// the cached handler. On cache hit, `get_handler` short-circuits UCAN
/// validation and only checks `handler.is_valid()`, so a warm cache entry kept
/// signing past the UCAN's lifetime until idle eviction.
///
/// This test mints a preload UCAN with a 2-second lifetime, exercises a
/// successful sign to populate the cache, sleeps past expiry, and asserts the
/// second call (cache hit) is rejected and the entry evicted.
#[tokio::test]
#[serial]
async fn test_warm_cache_preload_handler_rejected_after_ucan_expiry() {
    // Server keys must match SERVER_NSEC env (read by validate_ucan_token /
    // is_server_signed); set both to the same value.
    let server_keys = Keys::generate();
    std::env::set_var(
        "SERVER_NSEC",
        server_keys
            .secret_key()
            .to_bech32()
            .expect("server nsec bech32"),
    );

    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey_hex) = create_test_user();
    let pubkey = user_keys.public_key();
    let key_manager: Arc<Box<dyn KeyManager>> =
        Arc::new(Box::new(FileKeyManager::new().expect("key manager")));

    insert_user(&pool, tenant_id, &pubkey_hex).await;
    create_personal_key(&pool, tenant_id, &pubkey_hex, &user_keys, &**key_manager).await;

    // Build AuthState whose state.server_keys matches SERVER_NSEC so behavior is
    // consistent across the request lifecycle.
    let auth_state = {
        let bcrypt = BcryptAdmission::new(1, std::time::Duration::from_secs(1));
        let secret_pool = SecretPool::new(1);
        let tenant_cache = Cache::builder().max_capacity(10).build();
        AuthState {
            state: Arc::new(KeycastState {
                db: pool.clone(),
                key_manager: key_manager.clone(),
                signer_handlers: None,
                http_handler_cache: new_http_handler_cache(),
                account_status_cache: keycast_api::state::new_account_status_cache(),
                moderation_pubkeys: vec![test_moderation_keys().public_key()].into(),
                server_keys: server_keys.clone(),
                tenant_cache,
                bcrypt: bcrypt.clone(),
                redis: None,
                secret_pool: secret_pool.receiver(),
                activity_logger: keycast_api::activity_log::ActivityLogger::disabled(),
            }),
            auth_tx: None,
        }
    };

    // Preload UCAN with 2s lifetime — long enough to validate on first request,
    // short enough for the test to wait it out.
    let token = build_preload_ucan_with_lifetime(&pubkey, tenant_id, &server_keys, 2).await;
    let auth_header = format!("Bearer {}", token);
    let cache_key = *blake3::hash(token.as_bytes()).as_bytes();

    // First call: cache miss → UCAN validates → handler cached.
    let response_1 = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect("First preload request should succeed");
    assert_eq!(response_1.result, Some(Value::String(pubkey_hex.clone())));

    // Cache should now contain the handler with expires_at carried from UCAN.
    let cached = auth_state
        .state
        .http_handler_cache
        .get(&cache_key)
        .await
        .expect("Handler should be in cache after first request");
    assert!(
        cached.is_valid(),
        "Cached handler should still be valid before UCAN expiry"
    );

    // Wait past the UCAN's 2-second lifetime.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    // Cached handler should now report invalid (expires_at < now).
    assert!(
        !cached.is_valid(),
        "Cached handler should be invalid once UCAN exp has passed"
    );

    // Second call: cache hit → handler.is_valid() returns false → InvalidToken.
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("Cached request after UCAN expiry must be rejected");
    match err {
        RpcError::Auth(AuthError::InvalidToken) => {}
        other => panic!("expected InvalidToken, got: {:?}", other),
    }

    // Cache entry must be evicted so subsequent requests don't keep hitting it.
    assert!(
        auth_state
            .state
            .http_handler_cache
            .get(&cache_key)
            .await
            .is_none(),
        "Invalid cached handler must be evicted"
    );
}

/// A cached OAuth handler stops at the UCAN's exp, not only at the
/// authorization's expiry. OAuth authorizations are created without an
/// expires_at, so the token exp is the only lifetime a cache hit can check.
#[tokio::test]
#[serial]
async fn test_warm_cache_oauth_handler_rejected_after_ucan_expiry() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey_hex) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> =
        Arc::new(Box::new(FileKeyManager::new().expect("key manager")));

    insert_user(&pool, tenant_id, &pubkey_hex).await;
    create_personal_key(&pool, tenant_id, &pubkey_hex, &user_keys, &**key_manager).await;

    let redirect_origin = format!("https://ucan-exp-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey_hex,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // 2s lifetime: valid for the first request, short enough to wait out.
    let token = build_self_signed_ucan_with_lifetime(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
        2,
    )
    .await;
    let auth_header = format!("Bearer {}", token);
    let cache_key = *blake3::hash(token.as_bytes()).as_bytes();
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    // First call: cache miss -> UCAN validates -> handler cached.
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect("First OAuth request should succeed");
    assert_eq!(response.result, Some(Value::String(pubkey_hex.clone())));

    let cached = auth_state
        .state
        .http_handler_cache
        .get(&cache_key)
        .await
        .expect("Handler should be in cache after first request");
    assert!(
        cached.is_valid(),
        "Cached handler should still be valid before UCAN expiry"
    );

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    assert!(
        !cached.is_valid(),
        "Cached handler should be invalid once UCAN exp has passed"
    );

    // Second call: cache hit -> handler.is_valid() is false -> InvalidToken.
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("Cached request after UCAN expiry must be rejected");
    match err {
        RpcError::Auth(AuthError::InvalidToken) => {}
        other => panic!("expected InvalidToken, got: {:?}", other),
    }

    assert!(
        auth_state
            .state
            .http_handler_cache
            .get(&cache_key)
            .await
            .is_none(),
        "Invalid cached handler must be evicted"
    );
}

/// A revoked or expired authorization is rejected before its key is loaded.
/// The user has no personal key row, so reaching the key lookup would fail
/// with an internal error rather than InvalidToken.
#[tokio::test]
#[serial]
async fn test_inactive_authorization_rejected_before_key_load() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey_hex) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> =
        Arc::new(Box::new(FileKeyManager::new().expect("key manager")));
    insert_user(&pool, tenant_id, &pubkey_hex).await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    let cases = [
        ("revoked", None, Some(Utc::now() - Duration::minutes(1))),
        ("expired", Some(Utc::now() - Duration::minutes(1)), None),
    ];
    for (label, expires_at, revoked_at) in cases {
        let redirect_origin = format!("https://{}-{}.example.com", label, Uuid::new_v4());
        let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
            &pool,
            tenant_id,
            &pubkey_hex,
            &redirect_origin,
            None,
            expires_at,
            revoked_at,
        )
        .await;
        let token = build_self_signed_ucan(
            &user_keys,
            tenant_id,
            &redirect_origin,
            Some(&bunker_pubkey),
        )
        .await;

        let err = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &format!("Bearer {}", token),
            None,
            get_public_key_request(),
        )
        .await
        .expect_err("an inactive authorization must be rejected");
        match err {
            RpcError::Auth(AuthError::InvalidToken) => {}
            other => panic!("{label}: expected InvalidToken, got: {:?}", other),
        }
    }
}

/// A cached OAuth handler stops working once its authorization is revoked,
/// without waiting for the cache entry to go idle.
#[tokio::test]
#[serial]
async fn test_warm_cache_oauth_handler_rejected_after_revocation() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey_hex) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> =
        Arc::new(Box::new(FileKeyManager::new().expect("key manager")));

    insert_user(&pool, tenant_id, &pubkey_hex).await;
    create_personal_key(&pool, tenant_id, &pubkey_hex, &user_keys, &**key_manager).await;

    let redirect_origin = format!("https://revoke-{}.example.com", Uuid::new_v4());
    let (auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey_hex,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_header = format!("Bearer {}", token);
    let cache_key = *blake3::hash(token.as_bytes()).as_bytes();
    let auth_state = create_test_auth_state(pool.clone(), key_manager);

    let call = || {
        invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &auth_header,
            None,
            get_public_key_request(),
        )
    };

    call().await.expect("first request should succeed");
    let cached = auth_state
        .state
        .http_handler_cache
        .get(&cache_key)
        .await
        .expect("Handler should be in cache after first request");

    // The recheck passes while the authorization is active.
    cached.mark_authorization_recheck_due();
    call()
        .await
        .expect("cached request should succeed while the authorization is active");

    OAuthAuthorizationRepository::new(pool.clone())
        .revoke(auth_id)
        .await
        .expect("revoke authorization");

    // The next recheck sees the revocation.
    cached.mark_authorization_recheck_due();
    let err = call()
        .await
        .expect_err("cached request after revocation must be rejected");
    match err {
        RpcError::Auth(AuthError::InvalidToken) => {}
        other => panic!("expected InvalidToken, got: {:?}", other),
    }

    assert!(
        auth_state
            .state
            .http_handler_cache
            .get(&cache_key)
            .await
            .is_none(),
        "Revoked cached handler must be evicted"
    );
}

/// Daniel review: signing path must accept *real* preload UCANs only.
///
/// Before the fix, MODE 2 routed any server-signed UCAN without a bunker_pubkey
/// to `load_preloaded_user_handler`, which would happily decrypt the user's
/// nsec and sign. That meant an admin-session UCAN (`redirect_origin: "admin"`)
/// could be used to sign as any user.
///
/// This test mints a server-signed UCAN with `redirect_origin: "admin"` and
/// verifies the signing path rejects it before touching the user's key.
#[tokio::test]
#[serial]
async fn test_server_signed_non_preload_redirect_origin_rejected() {
    let server_keys = Keys::generate();
    std::env::set_var(
        "SERVER_NSEC",
        server_keys
            .secret_key()
            .to_bech32()
            .expect("server nsec bech32"),
    );

    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey_hex) = create_test_user();
    let pubkey = user_keys.public_key();
    let key_manager: Arc<Box<dyn KeyManager>> =
        Arc::new(Box::new(FileKeyManager::new().expect("key manager")));

    insert_user(&pool, tenant_id, &pubkey_hex).await;
    create_personal_key(&pool, tenant_id, &pubkey_hex, &user_keys, &**key_manager).await;

    let auth_state = {
        let bcrypt = BcryptAdmission::new(1, std::time::Duration::from_secs(1));
        let secret_pool = SecretPool::new(1);
        let tenant_cache = Cache::builder().max_capacity(10).build();
        AuthState {
            state: Arc::new(KeycastState {
                db: pool.clone(),
                key_manager: key_manager.clone(),
                signer_handlers: None,
                http_handler_cache: new_http_handler_cache(),
                account_status_cache: keycast_api::state::new_account_status_cache(),
                moderation_pubkeys: vec![test_moderation_keys().public_key()].into(),
                server_keys: server_keys.clone(),
                tenant_cache,
                bcrypt: bcrypt.clone(),
                redis: None,
                secret_pool: secret_pool.receiver(),
                activity_logger: keycast_api::activity_log::ActivityLogger::disabled(),
            }),
            auth_tx: None,
        }
    };

    // UCAN is server-signed but redirect_origin = "admin" (not "preload").
    let token = build_server_signed_non_preload_ucan(&pubkey, tenant_id, &server_keys).await;
    let auth_header = format!("Bearer {}", token);

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("Server-signed non-preload UCAN must not sign for users");
    match err {
        RpcError::Auth(AuthError::InvalidToken) => {}
        other => panic!("expected InvalidToken, got: {:?}", other),
    }
}

// ============================================================================
// Account suspension tests
// ============================================================================

async fn build_self_signed_ucan(
    user_keys: &Keys,
    tenant_id: i64,
    redirect_origin: &str,
    bunker_pubkey: Option<&str>,
) -> String {
    build_self_signed_ucan_with_lifetime(user_keys, tenant_id, redirect_origin, bunker_pubkey, 3600)
        .await
}

async fn build_self_signed_ucan_with_lifetime(
    user_keys: &Keys,
    tenant_id: i64,
    redirect_origin: &str,
    bunker_pubkey: Option<&str>,
    lifetime_secs: u64,
) -> String {
    let user_did = nostr_pubkey_to_did(&user_keys.public_key());
    let key_material = NostrKeyMaterial::from_keys(user_keys.clone());
    let mut facts = json!({
        "tenant_id": tenant_id,
        "email": "test@example.com",
        "redirect_origin": redirect_origin,
    });
    if let Some(bpk) = bunker_pubkey {
        facts["bunker_pubkey"] = json!(bpk);
    }

    let ucan = UcanBuilder::default()
        .issued_by(&key_material)
        .for_audience(&user_did)
        .with_lifetime(lifetime_secs)
        .with_fact(facts)
        .build()
        .expect("Failed to build UCAN")
        .sign()
        .await
        .expect("Failed to sign UCAN");

    ucan.encode().expect("Failed to encode UCAN")
}

async fn suspend_user(pool: &PgPool, pubkey: &str, tenant_id: i64) {
    use keycast_core::repositories::UserRepository;
    use keycast_core::types::user::UserStatus;
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(
            pubkey,
            tenant_id,
            &UserStatus::Suspended,
            Some("age_review"),
        )
        .await
        .expect("Failed to suspend user");
}

async fn ban_user(pool: &PgPool, pubkey: &str, tenant_id: i64) {
    use keycast_core::repositories::UserRepository;
    use keycast_core::types::user::UserStatus;
    let user_repo = UserRepository::new(pool.clone());
    user_repo
        .set_user_status(pubkey, tenant_id, &UserStatus::Banned, Some("test_ban"))
        .await
        .expect("Failed to ban user");
}

/// Test: suspended user may still sign via the HTTP endpoint (keycast#373, covers slow path)
#[tokio::test]
#[serial]
async fn test_suspended_user_allowed_sign_event() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://suspend-sign-{}.example.com", Uuid::new_v4());
    create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // Suspend the user
    suspend_user(&pool, &pubkey, tenant_id).await;

    // Build UCAN and call sign_event (no cached handler → slow path)
    // sign_event extracts user from UCAN audience, doesn't need bunker_pubkey
    let token = build_self_signed_ucan(&user_keys, tenant_id, &redirect_origin, None).await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    let unsigned = EventBuilder::text_note("should be denied").build(user_keys.public_key());
    let event_json = serde_json::to_value(&unsigned).expect("Failed to serialize unsigned event");

    let mut headers = HeaderMap::new();
    headers.insert(
        "Authorization",
        format!("Bearer {}", token).parse().unwrap(),
    );
    headers.insert("host", "login.divine.video".parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());

    let result = sign_event(
        create_test_tenant_extractor(tenant_id),
        State(auth_state),
        headers,
        Json(SignEventRequest { event: event_json }),
    )
    .await;

    assert!(
        result.is_ok(),
        "suspended user should still be able to sign (keycast#373), got: {:?}",
        result.err()
    );
}

/// Test: banned user may still sign, so a banned account can export and
/// republish elsewhere (keycast#373).
#[tokio::test]
#[serial]
async fn test_banned_user_allowed_sign_event() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://ban-sign-{}.example.com", Uuid::new_v4());
    create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // Ban the user
    ban_user(&pool, &pubkey, tenant_id).await;

    // Build UCAN and call sign_event (no cached handler → slow path)
    // sign_event extracts user from UCAN audience, doesn't need bunker_pubkey
    let token = build_self_signed_ucan(&user_keys, tenant_id, &redirect_origin, None).await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    let unsigned = EventBuilder::text_note("should be denied").build(user_keys.public_key());
    let event_json = serde_json::to_value(&unsigned).expect("Failed to serialize unsigned event");

    let mut headers = HeaderMap::new();
    headers.insert(
        "Authorization",
        format!("Bearer {}", token).parse().unwrap(),
    );
    headers.insert("host", "login.divine.video".parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());

    let result = sign_event(
        create_test_tenant_extractor(tenant_id),
        State(auth_state),
        headers,
        Json(SignEventRequest { event: event_json }),
    )
    .await;

    assert!(
        result.is_ok(),
        "banned user should still be able to sign (keycast#373), got: {:?}",
        result.err()
    );
}

/// Test: suspended user may still sign via nostr_rpc (keycast#373)
#[tokio::test]
#[serial]
async fn test_suspended_user_allowed_nostr_rpc_sign() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://suspend-rpc-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // Suspend the user
    suspend_user(&pool, &pubkey, tenant_id).await;

    // Include bunker_pubkey so nostr_rpc routes through Mode 1 (OAuth handler path)
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    let unsigned = EventBuilder::text_note("should be denied").build(user_keys.public_key());
    let event_json = serde_json::to_value(&unsigned).expect("Failed to serialize unsigned event");

    invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![event_json],
        },
    )
    .await
    .expect("suspended user should still be able to sign via RPC (keycast#373)");
}

/// Cache misses fail closed, then warm mutating RPCs bypass the saturated pool.
#[tokio::test]
#[serial]
async fn account_status_cache_removes_the_warm_pool_dependency() {
    const SERVICE_TOKEN: &str = "status-cache-invalidation-test-token";
    const DELETION_SERVICE_TOKEN: &str = "status-cache-deletion-test-token";
    unsafe {
        std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN);
        std::env::set_var("KEYCAST_DELETION_SERVICE_TOKEN", DELETION_SERVICE_TOKEN);
    };

    let pool = setup_single_connection_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://pool-saturated-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );
    let auth_header = format!("Bearer {}", token);

    invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        get_public_key_request(),
    )
    .await
    .expect("warm-up request should cache only the handler");

    let held_connection = pool
        .acquire()
        .await
        .expect("single connection should be available before the cache miss");
    let started = Instant::now();
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![serde_json::to_value(
                EventBuilder::text_note("uncached status").build(user_keys.public_key()),
            )
            .expect("serialize unsigned event")],
        },
    )
    .await
    .expect_err("an uncached status must not authorize when Postgres is unavailable");
    let elapsed = started.elapsed();
    assert!(
        elapsed < HTTP_RPC_HANDLER_TIMEOUT,
        "pool acquire must fail before the handler timeout, took {elapsed:?}"
    );
    // The lower bound proves this was the configured pool-acquire timeout,
    // rather than an unrelated path that happened to return 503 immediately.
    assert!(
        elapsed >= SQLX_ACQUIRE_TIMEOUT,
        "uncached status check did not wait for the configured acquire timeout"
    );
    assert_eq!(
        err.into_response().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(held_connection);

    let unsigned = EventBuilder::text_note("warm account status").build(user_keys.public_key());
    let event_json = serde_json::to_value(&unsigned).expect("serialize unsigned event");
    invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![event_json],
        },
    )
    .await
    .expect("successful status load should fill the account cache");

    let mut admin_headers = HeaderMap::new();
    admin_headers.insert(
        "Authorization",
        format!("Bearer {SERVICE_TOKEN}")
            .parse()
            .expect("valid service authorization header"),
    );
    let suspended = set_user_status_admin(
        create_test_tenant_extractor(tenant_id),
        State(auth_state.clone()),
        admin_headers.clone(),
        Path(pubkey.clone()),
        Json(SetUserStatusRequest {
            status: "suspended".to_string(),
            reason: Some("cache invalidation test".to_string()),
            actor: None,
            expected_status: None,
            expected_status_version: None,
        }),
    )
    .await
    .expect("suspending the user should invalidate the local account cache");
    assert_eq!(suspended.0.status, "suspended");

    let recipient = Keys::generate();
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        NostrRpcRequest {
            method: "nip44_encrypt".to_string(),
            params: vec![json!(recipient.public_key().to_hex()), json!("denied")],
        },
    )
    .await
    .expect_err("local invalidation must make suspension effective immediately");
    assert!(matches!(err, RpcError::AccountSuspended(_)));

    let active = set_user_status_admin(
        create_test_tenant_extractor(tenant_id),
        State(auth_state.clone()),
        admin_headers,
        Path(pubkey.clone()),
        Json(SetUserStatusRequest {
            status: "active".to_string(),
            reason: None,
            actor: None,
            expected_status: None,
            expected_status_version: None,
        }),
    )
    .await
    .expect("reactivating the user should invalidate the restricted cache entry");
    assert_eq!(active.0.status, "active");
    invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &auth_header,
        None,
        NostrRpcRequest {
            method: "nip44_encrypt".to_string(),
            params: vec![
                json!(recipient.public_key().to_hex()),
                json!("allowed again"),
            ],
        },
    )
    .await
    .expect("local invalidation must make reactivation effective immediately");

    let sender = Keys::generate();
    let ciphertext = nip44::encrypt(
        sender.secret_key(),
        &user_keys.public_key(),
        "pool-independent decrypt",
        nip44::Version::V2,
    )
    .expect("sender-side encryption");

    let held_connection = pool
        .acquire()
        .await
        .expect("single connection should be available before warm RPCs start");

    let requests = [
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![serde_json::to_value(
                EventBuilder::text_note("pool saturated").build(user_keys.public_key()),
            )
            .expect("serialize unsigned event")],
        },
        NostrRpcRequest {
            method: "nip44_encrypt".to_string(),
            params: vec![
                json!(sender.public_key().to_hex()),
                json!("pool-independent encrypt"),
            ],
        },
        NostrRpcRequest {
            method: "nip44_decrypt".to_string(),
            params: vec![json!(sender.public_key().to_hex()), json!(ciphertext)],
        },
    ];

    for request in requests {
        let method = request.method.clone();
        let started = Instant::now();
        invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &auth_header,
            None,
            request,
        )
        .await
        .unwrap_or_else(|error| panic!("warm {method} should not need the DB pool: {error:?}"));
        assert!(
            started.elapsed() < SQLX_ACQUIRE_TIMEOUT,
            "warm {method} waited long enough to attempt a pool checkout"
        );
    }

    drop(held_connection);
    let mut deletion_headers = HeaderMap::new();
    deletion_headers.insert(
        "Authorization",
        format!("Bearer {DELETION_SERVICE_TOKEN}")
            .parse()
            .expect("valid deletion authorization header"),
    );
    let _deletion = delete_account_service(
        create_test_tenant_extractor(tenant_id),
        State(auth_state.clone()),
        deletion_headers,
        Path(pubkey),
        Json(ServiceAccountDeletionRequest {
            deletion_request_id: format!("status-cache-delete-{}", Uuid::new_v4()),
        }),
    )
    .await
    .expect("account deletion should commit and invalidate local status state");

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &auth_header,
        None,
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![serde_json::to_value(
                EventBuilder::text_note("must not sign after deletion")
                    .build(user_keys.public_key()),
            )
            .expect("serialize unsigned event")],
        },
    )
    .await
    .expect_err("a warm RPC must refuse immediately after account deletion");
    assert!(matches!(err, RpcError::Auth(AuthError::InvalidToken)));
}

/// Test: suspended user can still call get_public_key via nostr_rpc
#[tokio::test]
#[serial]
async fn test_suspended_user_allowed_get_public_key() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://suspend-gpk-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    // Suspend the user
    suspend_user(&pool, &pubkey, tenant_id).await;

    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        get_public_key_request(),
    )
    .await
    .expect("Suspended user should still be able to get_public_key");

    let result_pubkey = response
        .result
        .as_ref()
        .and_then(|v| v.as_str())
        .expect("result should be a string");
    assert_eq!(result_pubkey, pubkey);
}

// ============================================================================
// nip17_unwrap_batch (NIP-59 gift-wrap unwrap)
// ============================================================================

/// Build a kind:1059 gift wrap (from `sender` to `receiver`) carrying a kind:14
/// DM rumor, serialized to its JSON event value for an RPC param.
async fn gift_wrap_param(sender: &Keys, receiver: &PublicKey, text: &str) -> Value {
    let rumor = EventBuilder::private_msg_rumor(*receiver, text).build(sender.public_key());
    let wrap = EventBuilder::gift_wrap(sender, receiver, rumor, Vec::<Tag>::new())
        .await
        .expect("gift wrap should build");
    serde_json::to_value(&wrap).expect("serialize gift wrap")
}

fn wrap_rumor_param(sender: &Keys, receiver: &PublicKey, text: &str) -> Value {
    let rumor = EventBuilder::private_msg_rumor(*receiver, text).build(sender.public_key());
    serde_json::to_value(rumor).expect("serialize rumor")
}

fn assert_gift_wrap_has_recipient_p_tag(slot: &Value, recipient: &PublicKey) {
    let recipient_hex = recipient.to_hex();
    let tags = slot["gift_wrap"]["tags"]
        .as_array()
        .expect("gift wrap has tags");
    assert!(
        tags.iter().any(|tag| {
            let Some(parts) = tag.as_array() else {
                return false;
            };
            parts.first().and_then(Value::as_str) == Some("p")
                && parts.get(1).and_then(Value::as_str) == Some(recipient_hex.as_str())
        }),
        "gift wrap must include recipient p tag"
    );
}

struct WrapRpcAccount {
    user_keys: Keys,
    pubkey: String,
    auth_id: i32,
    redirect_origin: String,
    bunker_pubkey: String,
    token: String,
    auth_state: AuthState,
}

async fn setup_wrap_rpc_account(
    pool: &PgPool,
    tenant_id: i64,
    expires_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
) -> WrapRpcAccount {
    setup_wrap_rpc_account_with_activity_logger(
        pool,
        tenant_id,
        expires_at,
        revoked_at,
        ActivityLogger::disabled(),
    )
    .await
}

async fn setup_wrap_rpc_account_with_activity_logger(
    pool: &PgPool,
    tenant_id: i64,
    expires_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
    activity_logger: ActivityLogger,
) -> WrapRpcAccount {
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");
    insert_user(pool, tenant_id, &pubkey).await;
    create_personal_key(pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://wrap-{}.example.com", Uuid::new_v4());
    let (auth_id, bunker_pubkey) = create_test_oauth_authorization(
        pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        expires_at,
        revoked_at,
    )
    .await;
    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state_with_activity_logger(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
        activity_logger,
    );

    WrapRpcAccount {
        user_keys,
        pubkey,
        auth_id,
        redirect_origin,
        bunker_pubkey,
        token,
        auth_state,
    }
}

/// Happy path + partial failure: a batch with one decryptable wrap, one
/// non-gift-wrap event, one wrap for a different recipient, and one unparseable
/// item returns four ordered, index-aligned slots (success / per-item errors).
#[tokio::test]
#[serial]
async fn test_nip17_unwrap_batch_happy_path_and_partial_failure() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://unwrap-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    let receiver = user_keys.public_key();
    let sender_a = Keys::generate();
    let sender_b = Keys::generate();
    let other_receiver = Keys::generate();

    // 0: valid wrap to the user; 1: non-gift-wrap (kind 1); 2: wrap addressed to
    // someone else (undecryptable); 3: not an event at all.
    let valid = gift_wrap_param(&sender_a, &receiver, "hello from A").await;
    let non_wrap = serde_json::to_value(
        EventBuilder::text_note("plain note")
            .sign_with_keys(&sender_b)
            .expect("sign"),
    )
    .expect("serialize note");
    let wrong_recipient =
        gift_wrap_param(&sender_b, &other_receiver.public_key(), "not for you").await;
    let garbage = json!({ "not": "an event" });

    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "nip17_unwrap_batch".to_string(),
            params: vec![valid, non_wrap, wrong_recipient, garbage],
        },
    )
    .await
    .expect("batch unwrap should return success");

    let results = response
        .result
        .as_ref()
        .and_then(|v| v.as_array())
        .expect("result should be an array");
    assert_eq!(results.len(), 4, "one ordered slot per input");

    // 0: success — rumor content + authenticated sender (the seal signer).
    assert!(results[0].get("error").is_none());
    assert_eq!(
        results[0]["sender"].as_str().unwrap(),
        sender_a.public_key().to_hex()
    );
    assert_eq!(
        results[0]["rumor"]["content"].as_str().unwrap(),
        "hello from A"
    );

    // 1-3: per-item errors, in order.
    assert_eq!(results[1]["error"].as_str().unwrap(), "not_gift_wrap");
    assert_eq!(results[2]["error"].as_str().unwrap(), "decrypt_failed");
    assert_eq!(results[3]["error"].as_str().unwrap(), "invalid_event");
}

/// A batch over the `MAX_UNWRAP_BATCH` cap is rejected before any per-item work.
#[tokio::test]
#[serial]
async fn test_nip17_unwrap_batch_size_cap_rejected() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &user_keys, &key_manager).await;

    let redirect_origin = format!("https://unwrap-cap-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;

    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );

    // 101 trivial params: the cap check fires before any unwrap work.
    let params: Vec<Value> = (0..101).map(|_| json!({})).collect();

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", token),
        None,
        NostrRpcRequest {
            method: "nip17_unwrap_batch".to_string(),
            params,
        },
    )
    .await
    .expect_err("over-cap batch should be rejected");

    match err {
        RpcError::InvalidParams(msg) => assert!(msg.contains("Maximum")),
        other => panic!("expected InvalidParams, got: {:?}", other),
    }
}

/// Guards the RestrictedPolicy refactor: every single-layer crypto method and
/// sign_canonical stays refused for a restricted account.
#[tokio::test]
#[serial]
async fn test_suspended_user_still_denied_single_layer_crypto() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (user_keys, pubkey) = create_test_user();
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(
        FileKeyManager::new().expect("Failed to create key manager"),
    ));

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(
        &pool,
        tenant_id,
        &pubkey,
        &user_keys,
        key_manager.as_ref().as_ref(),
    )
    .await;

    let redirect_origin = format!("https://crypto-suspend-{}.example.com", Uuid::new_v4());
    let (_auth_id, bunker_pubkey) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &redirect_origin,
        None,
        None,
        None,
    )
    .await;
    suspend_user(&pool, &pubkey, tenant_id).await;

    let token = build_self_signed_ucan(
        &user_keys,
        tenant_id,
        &redirect_origin,
        Some(&bunker_pubkey),
    )
    .await;
    let auth_state = create_test_auth_state(pool.clone(), key_manager);
    let other = Keys::generate().public_key().to_hex();

    let calls: Vec<(&str, Vec<Value>)> = vec![
        (
            "nip44_decrypt",
            vec![Value::String(other.clone()), Value::String("x".into())],
        ),
        (
            "nip44_encrypt",
            vec![Value::String(other.clone()), Value::String("x".into())],
        ),
        (
            "nip04_decrypt",
            vec![Value::String(other.clone()), Value::String("x".into())],
        ),
        (
            "sign_canonical",
            vec![Value::String(
                STANDARD.encode(creator_binding_payload(&pubkey)),
            )],
        ),
    ];
    for (method, params) in calls {
        let err = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &format!("Bearer {}", token),
            None,
            NostrRpcRequest {
                method: method.to_string(),
                params,
            },
        )
        .await
        .expect_err("restricted account should be denied");
        match err {
            RpcError::AccountSuspended(msg) => {
                assert_eq!(msg, "Account restricted", "method {method}")
            }
            other => panic!("{method}: expected AccountSuspended, got: {:?}", other),
        }
    }
}

/// Gift wrap `rumor` from `sender` to `receiver`, serialized for an RPC param.
async fn gift_wrap_rumor_param(
    sender: &Keys,
    receiver: &PublicKey,
    mut rumor: UnsignedEvent,
) -> Value {
    rumor.ensure_id();
    let wrap = EventBuilder::gift_wrap(sender, receiver, rumor, Vec::<Tag>::new())
        .await
        .expect("gift wrap should build");
    serde_json::to_value(&wrap).expect("serialize gift wrap")
}

/// A kind 14 rumor by `author` carrying exactly `tags`.
fn dm_rumor(author: &PublicKey, kind: Kind, text: &str, tags: Vec<Tag>) -> UnsignedEvent {
    let mut rumor = EventBuilder::new(kind, text).tags(tags).build(*author);
    rumor.ensure_id();
    rumor
}

/// A rumor by `author` carrying exactly `tags`, set directly: `EventBuilder`
/// drops a `p` tag naming the author, and divine-web's shape needs one.
fn dm_rumor_exact_tags(author: &PublicKey, text: &str, tags: Vec<Tag>) -> UnsignedEvent {
    let mut rumor = EventBuilder::new(Kind::PrivateDirectMessage, text).build(*author);
    rumor.tags = Tags::from_list(tags);
    rumor.id = None;
    rumor.ensure_id();
    rumor
}

/// The six-slot batch used by the restricted and active unwrap tests:
/// 0 moderation -> user; 1 third party -> user; 2 the user's own copy of a
/// reply to moderation; 3 the user's own copy of a message to the third party;
/// 4 a group message from moderation to the user and the third party; 5 a wrap
/// addressed to someone else, which fails to decrypt.
async fn moderation_conversation_batch(user: &Keys, third: &Keys) -> Vec<Value> {
    let moderation = test_moderation_keys();
    let (m, u, t) = (
        moderation.public_key(),
        user.public_key(),
        third.public_key(),
    );
    vec![
        gift_wrap_param(moderation, &u, "from moderation").await,
        gift_wrap_param(third, &u, "from a third party").await,
        gift_wrap_rumor_param(
            user,
            &u,
            dm_rumor(
                &u,
                Kind::PrivateDirectMessage,
                "reply to moderation",
                vec![Tag::public_key(m)],
            ),
        )
        .await,
        gift_wrap_rumor_param(
            user,
            &u,
            dm_rumor(
                &u,
                Kind::PrivateDirectMessage,
                "to a third party",
                vec![Tag::public_key(t)],
            ),
        )
        .await,
        gift_wrap_rumor_param(
            moderation,
            &u,
            dm_rumor(
                &m,
                Kind::PrivateDirectMessage,
                "group",
                vec![Tag::public_key(u), Tag::public_key(t)],
            ),
        )
        .await,
        gift_wrap_param(third, &Keys::generate().public_key(), "not for you").await,
    ]
}

async fn unwrap_batch_slots(
    account: WrapRpcAccount,
    tenant_id: i64,
    params: Vec<Value>,
) -> Vec<Value> {
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state,
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_unwrap_batch".to_string(),
            params,
        },
    )
    .await
    .expect("batch unwrap should return slots");
    response
        .result
        .as_ref()
        .and_then(Value::as_array)
        .expect("result should be an array")
        .clone()
}

/// A suspended account reads only its conversation with moderation: moderation's
/// messages and its own copies of replies to moderation. Every other slot,
/// whatever the reason, is exactly `{"error":"not_allowed"}`.
#[tokio::test]
#[serial]
async fn test_suspended_user_reads_only_moderation_conversation() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    suspend_user(&pool, &account.pubkey, tenant_id).await;
    let third = Keys::generate();
    let params = moderation_conversation_batch(&account.user_keys, &third).await;
    let user = account.user_keys.public_key();

    let results = unwrap_batch_slots(account, tenant_id, params).await;
    assert_eq!(results.len(), 6, "one ordered slot per input");

    assert_eq!(
        results[0]["sender"].as_str(),
        Some(test_moderation_keys().public_key().to_hex().as_str())
    );
    assert_eq!(
        results[0]["rumor"]["content"].as_str(),
        Some("from moderation")
    );
    assert_eq!(results[2]["sender"].as_str(), Some(user.to_hex().as_str()));
    assert_eq!(
        results[2]["rumor"]["content"].as_str(),
        Some("reply to moderation")
    );
    for idx in [1usize, 3, 4, 5] {
        assert_eq!(
            results[idx],
            json!({ "error": "not_allowed" }),
            "slot {idx}"
        );
    }
}

/// The same batch for an active account returns today's results: every
/// decryptable slot succeeds and the undecryptable one is `decrypt_failed`.
#[tokio::test]
#[serial]
async fn test_active_user_unwrap_unchanged() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    let third = Keys::generate();
    let params = moderation_conversation_batch(&account.user_keys, &third).await;
    let user = account.user_keys.public_key().to_hex();
    let moderation = test_moderation_keys().public_key().to_hex();
    let third_hex = third.public_key().to_hex();

    let results = unwrap_batch_slots(account, tenant_id, params).await;
    assert_eq!(results.len(), 6);
    for (idx, sender, content) in [
        (0usize, &moderation, "from moderation"),
        (1, &third_hex, "from a third party"),
        (2, &user, "reply to moderation"),
        (3, &user, "to a third party"),
        (4, &moderation, "group"),
    ] {
        assert_eq!(
            results[idx]["sender"].as_str(),
            Some(sender.as_str()),
            "slot {idx}"
        );
        assert_eq!(
            results[idx]["rumor"]["content"].as_str(),
            Some(content),
            "slot {idx}"
        );
    }
    assert_eq!(results[5], json!({ "error": "decrypt_failed" }));
}

/// Gift wrap a moderation -> `user` kind 14 rumor whose seal is NOT kind 13 but
/// is otherwise valid: signed by moderation, encrypted to `user`, inside a
/// well-formed kind 1059 from an ephemeral key. Built by hand because
/// `EventBuilder::gift_wrap` always makes a kind 13 seal.
fn gift_wrap_with_seal_kind(user: &PublicKey, seal_kind: Kind, text: &str) -> Value {
    let moderation = test_moderation_keys();
    let rumor = dm_rumor_exact_tags(&moderation.public_key(), text, vec![Tag::public_key(*user)]);
    let seal_content = nip44::encrypt(
        moderation.secret_key(),
        user,
        rumor.as_json(),
        nip44::Version::default(),
    )
    .expect("encrypt rumor");
    let seal = EventBuilder::new(seal_kind, seal_content)
        .sign_with_keys(moderation)
        .expect("sign seal");
    let ephemeral = Keys::generate();
    let wrap_content = nip44::encrypt(
        ephemeral.secret_key(),
        user,
        seal.as_json(),
        nip44::Version::default(),
    )
    .expect("encrypt seal");
    let wrap = EventBuilder::new(Kind::GiftWrap, wrap_content)
        .tag(Tag::public_key(*user))
        .sign_with_keys(&ephemeral)
        .expect("sign gift wrap");
    serde_json::to_value(&wrap).expect("serialize gift wrap")
}

/// The restricted filter requires a kind 13 seal, and the unwrap hands the real
/// seal kind to it. A moderation message whose seal is kind 1 (otherwise valid)
/// opens for an active account, so only the seal kind is what refuses it for a
/// suspended one.
#[tokio::test]
#[serial]
async fn test_suspended_user_unwrap_refuses_non_seal_kind() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;

    let active = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    let active_user = active.user_keys.public_key();
    let active_params = vec![
        gift_wrap_with_seal_kind(&active_user, Kind::TextNote, "not a seal"),
        gift_wrap_with_seal_kind(&active_user, Kind::Seal, "a seal"),
    ];
    let active_results = unwrap_batch_slots(active, tenant_id, active_params).await;
    assert_eq!(
        active_results[0]["rumor"]["content"].as_str(),
        Some("not a seal"),
        "an active account opens the kind 1 seal, so the wrap is otherwise valid"
    );
    assert_eq!(
        active_results[1]["rumor"]["content"].as_str(),
        Some("a seal")
    );

    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    suspend_user(&pool, &account.pubkey, tenant_id).await;
    let user = account.user_keys.public_key();
    let params = vec![
        gift_wrap_with_seal_kind(&user, Kind::TextNote, "not a seal"),
        gift_wrap_with_seal_kind(&user, Kind::Seal, "a seal"),
    ];
    let results = unwrap_batch_slots(account, tenant_id, params).await;
    assert_eq!(results[0], json!({ "error": "not_allowed" }));
    assert_eq!(
        results[1]["rumor"]["content"].as_str(),
        Some("a seal"),
        "the same message in a kind 13 seal is admitted"
    );
}

// ============================================================================
// nip17_wrap_batch (NIP-59 gift-wrap creation)
// ============================================================================

#[tokio::test]
#[serial]
async fn test_nip17_wrap_batch_happy_path_order_duplicates_partial_failure_and_activity() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (activity_logger, activity_worker) =
        ActivityLogger::with_config(pool.clone(), 16, std::time::Duration::from_millis(10), 16);
    let activity_shutdown = Arc::new(tokio::sync::Notify::new());
    let activity_worker_shutdown = activity_shutdown.clone();
    let activity_worker = tokio::spawn(async move {
        activity_worker
            .run_until_shutdown(activity_worker_shutdown)
            .await;
    });
    let account =
        setup_wrap_rpc_account_with_activity_logger(&pool, tenant_id, None, None, activity_logger)
            .await;
    let recipient = Keys::generate();
    let rumor = wrap_rumor_param(
        &account.user_keys,
        &recipient.public_key(),
        "one shared rumor",
    );

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state,
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![
                rumor,
                json!([
                    recipient.public_key().to_hex(),
                    "not-a-recipient",
                    account.pubkey,
                    recipient.public_key().to_hex()
                ]),
            ],
        },
    )
    .await
    .expect("batch wrap should return ordered slots");

    let results = response
        .result
        .as_ref()
        .and_then(Value::as_array)
        .expect("result array");
    assert_eq!(results.len(), 4);
    assert_eq!(results[1]["error"].as_str(), Some("invalid_recipient"));

    let mut rumor_ids = Vec::new();
    for (idx, receiver) in [
        (0usize, &recipient),
        (2usize, &account.user_keys),
        (3usize, &recipient),
    ] {
        assert_gift_wrap_has_recipient_p_tag(&results[idx], &receiver.public_key());
        let gift_wrap: Event = serde_json::from_value(results[idx]["gift_wrap"].clone())
            .expect("successful slot contains gift wrap");
        let unwrapped = UnwrappedGift::from_gift_wrap(receiver, &gift_wrap)
            .await
            .expect("intended recipient unwraps");
        assert_eq!(unwrapped.sender, account.user_keys.public_key());
        assert_eq!(unwrapped.rumor.content, "one shared rumor");
        rumor_ids.push(unwrapped.rumor.id.expect("server ensures rumor id"));
    }
    assert!(
        rumor_ids.windows(2).all(|pair| pair[0] == pair[1]),
        "every slot must carry the same durable rumor id"
    );
    assert_ne!(
        results[0]["gift_wrap"]["id"], results[3]["gift_wrap"]["id"],
        "duplicate recipients retain separate ephemeral gift wraps"
    );

    let mut activity_count = 0;
    for _ in 0..100 {
        activity_count = sqlx::query_scalar::<_, i32>(
            "SELECT activity_count FROM oauth_authorizations WHERE id = $1",
        )
        .bind(account.auth_id)
        .fetch_one(&pool)
        .await
        .expect("read activity count");
        if activity_count == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        activity_count, 1,
        "the whole batch records exactly one coalesced activity update"
    );

    activity_shutdown.notify_one();
    activity_worker
        .await
        .expect("activity worker exits after shutdown");
}

#[tokio::test]
#[serial]
async fn test_nip17_wrap_batch_rejects_malformed_common_shape_empty_and_cap() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    let recipient = Keys::generate();
    let valid_rumor = wrap_rumor_param(&account.user_keys, &recipient.public_key(), "valid shape");

    let malformed = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![
                json!({ "kind": 14 }),
                json!([recipient.public_key().to_hex()]),
            ],
        },
    )
    .await
    .expect_err("malformed shared rumor is request-level invalid params");
    assert!(matches!(malformed, RpcError::InvalidParams(_)));

    let wrong_author = Keys::generate();
    let wrong_author_rumor =
        wrap_rumor_param(&wrong_author, &recipient.public_key(), "wrong author");
    let wrong_author_err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![wrong_author_rumor, json!([recipient.public_key().to_hex()])],
        },
    )
    .await
    .expect_err("shared rumor author mismatch is request-level invalid params");
    assert!(matches!(wrong_author_err, RpcError::InvalidParams(_)));

    let empty = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![valid_rumor.clone(), json!([])],
        },
    )
    .await
    .expect_err("empty recipient list is rejected");
    assert!(matches!(empty, RpcError::InvalidParams(_)));

    let recipients = vec![recipient.public_key().to_hex(); 101];
    let over_cap = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state,
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![valid_rumor, serde_json::to_value(recipients).unwrap()],
        },
    )
    .await
    .expect_err("over-cap recipient list is rejected");
    assert!(matches!(over_cap, RpcError::InvalidParams(_)));
}

/// A suspended account may answer moderation: the reply is wrapped for
/// moderation and for the account's own copy.
#[tokio::test]
#[serial]
async fn test_suspended_user_reply_to_moderation_wraps() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    suspend_user(&pool, &account.pubkey, tenant_id).await;
    let moderation = test_moderation_keys();
    let reply = wrap_rumor_param(&account.user_keys, &moderation.public_key(), "my reply");

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state,
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![
                reply,
                json!([moderation.public_key().to_hex(), account.pubkey]),
            ],
        },
    )
    .await
    .expect("a reply to moderation wraps");

    let results = response
        .result
        .as_ref()
        .and_then(Value::as_array)
        .expect("result array");
    assert_eq!(results.len(), 2);
    for (idx, receiver) in [(0usize, moderation), (1usize, &account.user_keys)] {
        assert_gift_wrap_has_recipient_p_tag(&results[idx], &receiver.public_key());
        let gift_wrap: Event = serde_json::from_value(results[idx]["gift_wrap"].clone())
            .expect("slot contains a gift wrap");
        let unwrapped = UnwrappedGift::from_gift_wrap(receiver, &gift_wrap)
            .await
            .expect("intended recipient unwraps");
        assert_eq!(unwrapped.sender, account.user_keys.public_key());
        assert_eq!(unwrapped.rumor.content, "my reply");
    }
}

/// The rumors Divine clients actually build are accepted for a suspended
/// account: divine-mobile's `p` = [moderation] plus a `batch` tag, divine-web's
/// `p` = [user, moderation], and the account's own copy alone with `e` and
/// `subject` tags.
#[tokio::test]
#[serial]
async fn test_suspended_user_send_accepts_client_shapes() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    suspend_user(&pool, &account.pubkey, tenant_id).await;
    let user = account.user_keys.public_key();
    let moderation = test_moderation_keys();
    let m = moderation.public_key();

    let cases: Vec<(&str, UnsignedEvent, Vec<&Keys>)> = vec![
        (
            "mobile shape",
            dm_rumor_exact_tags(
                &user,
                "mobile reply",
                vec![
                    Tag::public_key(m),
                    Tag::custom(TagKind::custom("batch"), ["7d1e0c94a2b3f586".to_string()]),
                ],
            ),
            vec![moderation, &account.user_keys],
        ),
        (
            "web shape",
            dm_rumor_exact_tags(
                &user,
                "web reply",
                vec![Tag::public_key(user), Tag::public_key(m)],
            ),
            vec![moderation, &account.user_keys],
        ),
        (
            "self copy with e and subject",
            dm_rumor_exact_tags(
                &user,
                "self copy",
                vec![
                    Tag::public_key(m),
                    Tag::custom(TagKind::custom("e"), ["e".repeat(64)]),
                    Tag::custom(TagKind::custom("subject"), ["Appeal".to_string()]),
                ],
            ),
            vec![&account.user_keys],
        ),
    ];
    for (case, rumor, receivers) in cases {
        let recipients: Vec<String> = receivers
            .iter()
            .map(|keys| keys.public_key().to_hex())
            .collect();
        let response = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            account.auth_state.clone(),
            &format!("Bearer {}", account.token),
            None,
            NostrRpcRequest {
                method: "nip17_wrap_batch".to_string(),
                params: vec![
                    serde_json::to_value(&rumor).expect("serialize rumor"),
                    json!(recipients),
                ],
            },
        )
        .await
        .unwrap_or_else(|err| panic!("{case}: expected wraps, got {err:?}"));
        let results = response
            .result
            .as_ref()
            .and_then(Value::as_array)
            .expect("result array");
        assert_eq!(results.len(), receivers.len(), "{case}");
        for (slot, receiver) in results.iter().zip(receivers) {
            let gift_wrap: Event = serde_json::from_value(slot["gift_wrap"].clone())
                .unwrap_or_else(|_| panic!("{case}: slot contains a gift wrap"));
            let unwrapped = UnwrappedGift::from_gift_wrap(receiver, &gift_wrap)
                .await
                .expect("intended recipient unwraps");
            assert_eq!(unwrapped.rumor.content, rumor.content, "{case}");
            assert_eq!(unwrapped.rumor.tags, rumor.tags, "{case}");
        }
    }
}

/// A suspended account cannot send anything but a plain reply to moderation.
/// Each refusal is the uniform 403 and happens before any crypto, so no
/// activity is recorded for it.
#[tokio::test]
#[serial]
async fn test_suspended_user_wrap_refused_before_crypto() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (activity_logger, activity_worker) =
        ActivityLogger::with_config(pool.clone(), 16, std::time::Duration::from_millis(10), 16);
    let activity_shutdown = Arc::new(tokio::sync::Notify::new());
    let activity_worker_shutdown = activity_shutdown.clone();
    let activity_worker = tokio::spawn(async move {
        activity_worker
            .run_until_shutdown(activity_worker_shutdown)
            .await;
    });
    let account =
        setup_wrap_rpc_account_with_activity_logger(&pool, tenant_id, None, None, activity_logger)
            .await;
    suspend_user(&pool, &account.pubkey, tenant_id).await;
    let user = account.user_keys.public_key();
    let m = test_moderation_keys().public_key();
    let t = Keys::generate().public_key();
    let rumor_value = |rumor: UnsignedEvent| serde_json::to_value(rumor).expect("serialize rumor");
    let plain = dm_rumor(
        &user,
        Kind::PrivateDirectMessage,
        "reply",
        vec![Tag::public_key(m)],
    );

    let cases: Vec<(&str, Value, Value)> = vec![
        (
            "third-party recipient",
            rumor_value(plain.clone()),
            json!([m.to_hex(), t.to_hex()]),
        ),
        (
            "malformed recipient",
            rumor_value(plain.clone()),
            json!([m.to_hex(), "not-a-recipient"]),
        ),
        (
            "extra p tag",
            rumor_value(dm_rumor(
                &user,
                Kind::PrivateDirectMessage,
                "reply",
                vec![Tag::public_key(m), Tag::public_key(t)],
            )),
            json!([m.to_hex()]),
        ),
        (
            "self-only p tag",
            rumor_value(dm_rumor_exact_tags(
                &user,
                "reply",
                vec![Tag::public_key(user)],
            )),
            json!([m.to_hex()]),
        ),
        (
            "report_type tag",
            rumor_value(dm_rumor(
                &user,
                Kind::PrivateDirectMessage,
                "reply",
                vec![
                    Tag::public_key(m),
                    Tag::custom(TagKind::custom("report_type"), ["spam".to_string()]),
                ],
            )),
            json!([m.to_hex()]),
        ),
        (
            "kind 15",
            rumor_value(dm_rumor(
                &user,
                Kind::from(15),
                "file",
                vec![Tag::public_key(m)],
            )),
            json!([m.to_hex()]),
        ),
    ];
    for (case, rumor, recipients) in cases {
        let err = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            account.auth_state.clone(),
            &format!("Bearer {}", account.token),
            None,
            NostrRpcRequest {
                method: "nip17_wrap_batch".to_string(),
                params: vec![rumor, recipients],
            },
        )
        .await
        .expect_err(case);
        match err {
            RpcError::Auth(AuthError::Forbidden(msg)) => {
                assert_eq!(msg, "Operation denied by policy", "{case}")
            }
            other => panic!("{case}: expected Forbidden, got: {other:?}"),
        }
    }

    // One allowed reply afterwards: once the logger has written it, the count
    // must be exactly one, so none of the refusals above recorded activity.
    invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![rumor_value(plain), json!([m.to_hex()])],
        },
    )
    .await
    .expect("allowed reply wraps");
    let mut activity_count = 0;
    for _ in 0..100 {
        activity_count = sqlx::query_scalar::<_, i32>(
            "SELECT activity_count FROM oauth_authorizations WHERE id = $1",
        )
        .bind(account.auth_id)
        .fetch_one(&pool)
        .await
        .expect("read activity count");
        if activity_count >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let activity_count_settled = sqlx::query_scalar::<_, i32>(
        "SELECT activity_count FROM oauth_authorizations WHERE id = $1",
    )
    .bind(account.auth_id)
    .fetch_one(&pool)
    .await
    .expect("read activity count");
    assert_eq!(activity_count, 1, "refused calls record no activity");
    assert_eq!(
        activity_count_settled, 1,
        "refused calls record no activity"
    );

    activity_shutdown.notify_one();
    activity_worker
        .await
        .expect("activity worker exits after shutdown");
}

#[tokio::test]
#[serial]
async fn test_revoked_authorization_denied_nip17_wrap_batch() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(
        &pool,
        tenant_id,
        None,
        Some(Utc::now() - Duration::minutes(1)),
    )
    .await;
    let recipient = Keys::generate();

    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state,
        &format!("Bearer {}", account.token),
        None,
        NostrRpcRequest {
            method: "nip17_wrap_batch".to_string(),
            params: vec![
                wrap_rumor_param(&account.user_keys, &recipient.public_key(), "revoked"),
                json!([recipient.public_key().to_hex()]),
            ],
        },
    )
    .await
    .expect_err("revoked authorization cannot wrap a batch");

    assert!(matches!(err, RpcError::Auth(AuthError::InvalidToken)));
}

/// A bunker token is served only when its authorization belongs to the token
/// subject. A token for another user of the same app that names this
/// bunker_pubkey gets the same InvalidToken as an unknown bunker_pubkey for
/// get_public_key, sign_event and nip44_decrypt, and is not cached.
#[tokio::test]
#[serial]
async fn test_bunker_token_requires_authorization_owner() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let owner = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    let other = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    // The other account has also authorized the owner's app.
    create_test_oauth_authorization(
        &pool,
        tenant_id,
        &other.pubkey,
        &owner.redirect_origin,
        None,
        None,
        None,
    )
    .await;
    let auth_state = owner.auth_state.clone();

    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &format!("Bearer {}", owner.token),
        None,
        get_public_key_request(),
    )
    .await
    .expect("the owner's token is served");
    assert_eq!(response.result, Some(Value::String(owner.pubkey.clone())));

    // The token's subject is the other account; its bunker_pubkey names the
    // owner's authorization.
    let other_token = build_self_signed_ucan(
        &other.user_keys,
        tenant_id,
        &owner.redirect_origin,
        Some(&owner.bunker_pubkey),
    )
    .await;
    let other_header = format!("Bearer {}", other_token);
    let sender = Keys::generate();
    let ciphertext = nip44::encrypt(
        sender.secret_key(),
        &owner.user_keys.public_key(),
        "addressed to the owner",
        nip44::Version::V2,
    )
    .expect("sender-side encryption");
    let requests = [
        get_public_key_request(),
        NostrRpcRequest {
            method: "sign_event".to_string(),
            params: vec![serde_json::to_value(
                EventBuilder::text_note("not from the owner").build(owner.user_keys.public_key()),
            )
            .expect("serialize unsigned event")],
        },
        NostrRpcRequest {
            method: "nip44_decrypt".to_string(),
            params: vec![json!(sender.public_key().to_hex()), json!(ciphertext)],
        },
    ];
    for request in requests {
        let method = request.method.clone();
        let err = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &other_header,
            None,
            request,
        )
        .await
        .expect_err("a token for another account must not use this authorization");
        assert!(
            matches!(err, RpcError::Auth(AuthError::InvalidToken)),
            "{method}: expected InvalidToken, got {err:?}"
        );
    }
    let other_cache_key = *blake3::hash(other_token.as_bytes()).as_bytes();
    assert!(
        auth_state
            .state
            .http_handler_cache
            .get(&other_cache_key)
            .await
            .is_none(),
        "a rejected token must not be cached"
    );

    let unknown_bunker_token = build_self_signed_ucan(
        &other.user_keys,
        tenant_id,
        &owner.redirect_origin,
        Some(&Keys::generate().public_key().to_hex()),
    )
    .await;
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state,
        &format!("Bearer {}", unknown_bunker_token),
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("an unknown bunker_pubkey must be rejected");
    assert!(
        matches!(err, RpcError::Auth(AuthError::InvalidToken)),
        "expected InvalidToken, got {err:?}"
    );
}

/// Bunker tokens from the OAuth code exchange and refresh grant are server-signed
/// with the authorization owner as audience. They are served for the owner and
/// rejected when the audience is another account.
#[tokio::test]
#[serial]
async fn test_server_signed_bunker_token_requires_authorization_owner() {
    // Server keys must match SERVER_NSEC, which validate_ucan_token reads.
    let server_keys = Keys::generate();
    std::env::set_var(
        "SERVER_NSEC",
        server_keys
            .secret_key()
            .to_bech32()
            .expect("server nsec bech32"),
    );

    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let owner = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    let other = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;
    // The other account has also authorized the owner's app.
    create_test_oauth_authorization(
        &pool,
        tenant_id,
        &other.pubkey,
        &owner.redirect_origin,
        None,
        None,
        None,
    )
    .await;

    let owner_token = generate_server_signed_ucan(
        &owner.user_keys.public_key(),
        tenant_id,
        "owner@example.com",
        &owner.redirect_origin,
        Some(&owner.bunker_pubkey),
        &server_keys,
        false,
        None,
        None,
    )
    .await
    .expect("mint the owner's access token");
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        owner.auth_state.clone(),
        &format!("Bearer {}", owner_token),
        None,
        get_public_key_request(),
    )
    .await
    .expect("a server-signed token for the owner is served");
    assert_eq!(response.result, Some(Value::String(owner.pubkey.clone())));

    let other_token = generate_server_signed_ucan(
        &other.user_keys.public_key(),
        tenant_id,
        "other@example.com",
        &owner.redirect_origin,
        Some(&owner.bunker_pubkey),
        &server_keys,
        false,
        None,
        None,
    )
    .await
    .expect("mint a token for the other account");
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        owner.auth_state.clone(),
        &format!("Bearer {}", other_token),
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("a token for another account must not use this authorization");
    assert!(
        matches!(err, RpcError::Auth(AuthError::InvalidToken)),
        "expected InvalidToken, got {err:?}"
    );
}

/// Replace the payload `iss` of an encoded token, keeping its header and signature.
fn with_issuer(token: &str, issuer: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    let mut payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload base64"))
            .expect("payload JSON");
    payload["iss"] = Value::String(issuer.to_string());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload JSON"));
    format!("{}.{}.{}", parts[0], payload, parts[2])
}

#[tokio::test]
#[serial]
async fn test_malformed_token_fields_rejected_on_cache_miss() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let account = setup_wrap_rpc_account(&pool, tenant_id, None, None).await;

    // The unmodified token is served, so the rejections below come from the
    // malformed field rather than from the account setup.
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", account.token),
        None,
        get_public_key_request(),
    )
    .await
    .expect("the unmodified token is served");
    assert_eq!(response.result, Some(Value::String(account.pubkey.clone())));

    for issuer in ["did:key:z", "did:key:z2"] {
        let err = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            account.auth_state.clone(),
            &format!("Bearer {}", with_issuer(&account.token, issuer)),
            None,
            get_public_key_request(),
        )
        .await
        .expect_err("a token with a malformed issuer must be rejected");
        assert!(
            matches!(err, RpcError::Auth(AuthError::InvalidToken)),
            "issuer {issuer:?}: expected InvalidToken, got {err:?}"
        );
    }

    // A non-ASCII thumbprint. Install a subscriber so log lines are formatted.
    let subscriber = tracing_subscriber::fmt().with_test_writer().finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let bound_token = build_dpop_bound_ucan(
        &account.user_keys,
        tenant_id,
        "non-ascii-jkt@example.com",
        &account.redirect_origin,
        &account.bunker_pubkey,
        "aaaaaaa€bbbb",
    )
    .await;
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", bound_token),
        None,
        get_public_key_request(),
    )
    .await
    .expect_err("a DPoP-bound token without a proof must be rejected");
    assert!(
        matches!(err, RpcError::Auth(AuthError::InvalidToken)),
        "expected InvalidToken, got {err:?}"
    );

    let short_coordinate_proof = dpop_proof_with_jwk(
        json!({ "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA" }),
        "https://login.divine.video/api/nostr",
    );
    let err = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        account.auth_state.clone(),
        &format!("Bearer {}", bound_token),
        Some(&short_coordinate_proof),
        get_public_key_request(),
    )
    .await
    .expect_err("a proof with a malformed key must be rejected");
    assert!(
        matches!(err, RpcError::Auth(AuthError::InvalidToken)),
        "expected InvalidToken, got {err:?}"
    );
}

/// A DPoP proof for `htu` whose header carries `jwk`, signed with arbitrary bytes.
fn dpop_proof_with_jwk(jwk: Value, htu: &str) -> String {
    let header = json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": jwk });
    let payload = json!({
        "htm": "POST",
        "htu": htu,
        "iat": Utc::now().timestamp(),
        "jti": format!("jwk-{}", Uuid::new_v4()),
    });
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
        URL_SAFE_NO_PAD.encode([1u8; 64])
    )
}

// Exercise actual permission conversion during handler construction and consent loading.
#[tokio::test]
#[serial]
async fn challenge_policy_loading_rejects_unknown_and_invalid_permissions() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().unwrap();
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &keys, &key_manager).await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );
    for (identifier, config) in [
        ("unknown_permission", json!({})),
        ("allowed_kinds", json!({"allowed_kinds":"invalid"})),
        ("challenge_actions", json!({"unknown":true})),
    ] {
        let pid = create_kind_restricted_policy(&pool, vec![1]).await;
        sqlx::query("UPDATE permissions SET identifier=$1, config=$2 WHERE id IN (SELECT permission_id FROM policy_permissions WHERE policy_id=$3)").bind(identifier).bind(config.to_string()).bind(pid).execute(&pool).await.unwrap();
        let origin = format!("https://invalid-{}.example", Uuid::new_v4());
        let (_, bunker) = create_test_oauth_authorization(
            &pool,
            tenant_id,
            &pubkey,
            &origin,
            Some(pid),
            None,
            None,
        )
        .await;
        let token = build_self_signed_ucan(&keys, tenant_id, &origin, Some(&bunker)).await;
        assert!(
            invoke_nostr_rpc(
                create_test_tenant_extractor(tenant_id),
                auth_state.clone(),
                &format!("Bearer {token}"),
                None,
                get_public_key_request()
            )
            .await
            .is_err(),
            "malformed permission must prevent handler construction"
        );
        let slug = format!("synthetic-{}", Uuid::new_v4());
        sqlx::query("UPDATE policies SET slug=$1 WHERE id=$2")
            .bind(&slug)
            .bind(pid)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            keycast_api::api::http::policies::get_policy(State(pool.clone()), Path(slug))
                .await
                .is_err()
        );
        assert!(
            keycast_api::api::http::policies::list_policies(State(pool.clone()))
                .await
                .is_err()
        );
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        assert!(matches!(
            keycast_api::api::http::auth::list_permissions(
                create_test_tenant_extractor(tenant_id),
                State(pool.clone()),
                headers
            )
            .await,
            Err(AuthError::Internal(_))
        ));
        let policy = keycast_core::repositories::PolicyRepository::new(pool.clone())
            .find(pid)
            .await
            .unwrap();
        assert!(
            policy.permission_displays(&pool).await.is_err(),
            "malformed permission must prevent consent rendering"
        );
    }
}

#[tokio::test]
#[serial]
async fn challenge_policy_http_signs_templates_and_denies_unrelated_operations() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (keys, pubkey) = create_test_user();
    let key_manager = FileKeyManager::new().unwrap();
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &keys, &key_manager).await;
    let pid = create_kind_restricted_policy(&pool, vec![1]).await;
    sqlx::query("UPDATE permissions SET identifier='challenge_actions', config='{}' WHERE id IN (SELECT permission_id FROM policy_permissions WHERE policy_id=$1)").bind(pid).execute(&pool).await.unwrap();
    let origin = format!("https://challenge-{}.example", Uuid::new_v4());
    let (_, bunker) =
        create_test_oauth_authorization(&pool, tenant_id, &pubkey, &origin, Some(pid), None, None)
            .await;
    let token = build_self_signed_ucan(&keys, tenant_id, &origin, Some(&bunker)).await;
    let auth_state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(key_manager) as Box<dyn KeyManager>),
    );
    let authorization = format!("Bearer {token}");
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &authorization,
        None,
        get_public_key_request(),
    )
    .await
    .unwrap();
    assert_eq!(response.result, Some(json!(pubkey)));
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../core/tests/fixtures/challenges/v1/events.json"
    ))
    .unwrap();
    let mut templates: Vec<_> = ["definition", "entry", "withdraw", "result"]
        .iter()
        .map(|name| {
            fixtures["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == *name)
                .unwrap()["event"]
                .clone()
        })
        .collect();
    for action in ["include", "exclude"] {
        templates.push(json!({"pubkey":"11".repeat(32),"created_at":100,"kind":1985,"content":"","tags":[["L","video.divine.contest.Synthetic:é"],["l",action,"video.divine.contest.Synthetic:é"],["e","22".repeat(32),"wss://relay.example"]]}));
    }
    for mut template in templates {
        template.as_object_mut().unwrap().remove("id");
        template.as_object_mut().unwrap().remove("sig");
        template["pubkey"] = json!("11".repeat(32));
        let response = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &authorization,
            None,
            NostrRpcRequest {
                method: "sign_event".into(),
                params: vec![template],
            },
        )
        .await
        .unwrap();
        let value = response.result.expect("signed event result");
        let signed: Event = if let Some(s) = value.as_str() {
            serde_json::from_str(s).unwrap()
        } else {
            serde_json::from_value(value).unwrap()
        };
        signed.verify().unwrap();
        assert_eq!(signed.pubkey, keys.public_key());
    }
    for kind in [0, 1, 21, 22, 22242, 27235] {
        let event = EventBuilder::new(Kind::from(kind), "unrelated").build(keys.public_key());
        let result = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &authorization,
            None,
            NostrRpcRequest {
                method: "sign_event".into(),
                params: vec![serde_json::to_value(event).unwrap()],
            },
        )
        .await;
        assert!(
            matches!(result, Err(RpcError::Auth(AuthError::Forbidden(ref message))) if message=="Operation denied by policy"),
            "kind {kind} must fail at the permission gate"
        );
    }
    let result = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        auth_state.clone(),
        &authorization,
        None,
        NostrRpcRequest {
            method: "sign_canonical".into(),
            params: vec![json!(STANDARD.encode(creator_binding_payload(&pubkey)))],
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(RpcError::Auth(AuthError::Forbidden(_)))
    ));
    for method in [
        "nip04_encrypt",
        "nip44_encrypt",
        "nip04_decrypt",
        "nip44_decrypt",
    ] {
        let result = invoke_nostr_rpc(
            create_test_tenant_extractor(tenant_id),
            auth_state.clone(),
            &authorization,
            None,
            NostrRpcRequest {
                method: method.into(),
                params: vec![json!(pubkey), json!("plaintext")],
            },
        )
        .await;
        assert!(
            matches!(result,Err(RpcError::Auth(AuthError::Forbidden(ref message))) if message=="Operation denied by policy"),
            "{method} must fail at the permission gate before crypto parsing"
        );
    }
}

#[tokio::test]
#[serial]
async fn permission_loading_hardening_preserves_deliberately_empty_policy() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (keys, pubkey) = create_test_user();
    let manager = FileKeyManager::new().unwrap();
    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &keys, &manager).await;
    let pid:i32=sqlx::query_scalar("INSERT INTO policies(name) VALUES('Deliberately unrestricted synthetic policy') RETURNING id").fetch_one(&pool).await.unwrap();
    let policy = keycast_core::repositories::PolicyRepository::new(pool.clone())
        .find(pid)
        .await
        .unwrap();
    assert!(policy.permission_displays(&pool).await.unwrap().is_empty());
    let origin = format!("https://unrestricted-{}.example", Uuid::new_v4());
    let (_, bunker) =
        create_test_oauth_authorization(&pool, tenant_id, &pubkey, &origin, Some(pid), None, None)
            .await;
    let token = build_self_signed_ucan(&keys, tenant_id, &origin, Some(&bunker)).await;
    let state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(manager) as Box<dyn KeyManager>),
    );
    let unsigned = EventBuilder::text_note("Deliberately unrestricted").build(keys.public_key());
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        state,
        &format!("Bearer {token}"),
        None,
        NostrRpcRequest {
            method: "sign_event".into(),
            params: vec![serde_json::to_value(unsigned).unwrap()],
        },
    )
    .await
    .unwrap();
    assert!(response.result.is_some());
    assert!(response.error.is_none());
}

#[tokio::test]
#[serial]
async fn test_social_policy_allows_nip22_comment_via_nostr_rpc() {
    let pool = setup_db().await;
    let tenant_id = create_test_tenant(&pool).await;
    let (keys, pubkey) = create_test_user();
    let manager = FileKeyManager::new().expect("Failed to create key manager");

    insert_user(&pool, tenant_id, &pubkey).await;
    create_personal_key(&pool, tenant_id, &pubkey, &keys, &manager).await;

    let social_policy_id = policy_id_by_slug(&pool, "social").await;
    let origin = format!("https://social-comments-{}.example.com", Uuid::new_v4());
    let (_, bunker) = create_test_oauth_authorization(
        &pool,
        tenant_id,
        &pubkey,
        &origin,
        Some(social_policy_id),
        None,
        None,
    )
    .await;

    let token = build_self_signed_ucan(&keys, tenant_id, &origin, Some(&bunker)).await;
    let state = create_test_auth_state(
        pool.clone(),
        Arc::new(Box::new(manager) as Box<dyn KeyManager>),
    );

    // Kind 1111 (NIP-22 comment) is allowed under policy:social.
    let unsigned_comment =
        EventBuilder::new(Kind::from(1111), "A NIP-22 comment").build(keys.public_key());
    let response = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        state.clone(),
        &format!("Bearer {token}"),
        None,
        NostrRpcRequest {
            method: "sign_event".into(),
            params: vec![serde_json::to_value(unsigned_comment).unwrap()],
        },
    )
    .await
    .expect("policy:social should allow signing kind 1111 via HTTP RPC");
    assert!(response.error.is_none());
    let signed_val = response.result.expect("signed event result");
    let signed_event: nostr_sdk::Event =
        serde_json::from_value(signed_val).expect("valid signed Nostr event");
    assert_eq!(signed_event.kind, Kind::from(1111));
    signed_event.verify().expect("valid signature");

    // Kind 5 (deletion) remains denied under policy:social.
    let unsigned_deletion = EventBuilder::new(Kind::from(5), "delete").build(keys.public_key());
    let denied = invoke_nostr_rpc(
        create_test_tenant_extractor(tenant_id),
        state,
        &format!("Bearer {token}"),
        None,
        NostrRpcRequest {
            method: "sign_event".into(),
            params: vec![serde_json::to_value(unsigned_deletion).unwrap()],
        },
    )
    .await;
    assert!(
        matches!(denied, Err(RpcError::Auth(AuthError::Forbidden(ref message))) if message == "Operation denied by policy"),
        "policy:social must still refuse disallowed kinds like kind 5: {denied:?}"
    );
}
