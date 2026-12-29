#![cfg(feature = "integration-tests")]

// Permission validation tests for signer daemon
// Tests that the signer properly enforces policy permissions before signing/encrypting/decrypting

use chrono::{Duration, Utc};
use keycast_core::encryption::{file_key_manager::FileKeyManager, KeyManager};
use keycast_core::signing_handler::SigningHandler;
use keycast_core::types::authorization::Authorization;
use keycast_core::types::oauth_authorization::OAuthAuthorization;
use keycast_signer::Nip46Handler;
use nostr_sdk::prelude::*;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// Helper to create test database with schema
async fn setup_test_db() -> PgPool {
    // Use development database for tests
    // TODO: Use test-specific database with isolation
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set to run database tests");

    let pool = PgPool::connect(&database_url).await.expect(
        "Failed to connect to database. Make sure PostgreSQL is running and DATABASE_URL is set.",
    );

    pool
}

/// Helper to create policy with specified permissions
/// Returns (policy_id, team_id).
async fn create_policy_with_permissions(
    pool: &PgPool,
    tenant_id: i64,
    permission_configs: Vec<(&str, serde_json::Value)>,
) -> (i32, i32) {
    // Create team with auto-generated ID to avoid conflicts with parallel tests
    let team_id: (i32,) = sqlx::query_as(
        "INSERT INTO teams (name, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind("Test Team")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create team");
    let team_id = team_id.0;

    // Create policy (policies table doesn't have tenant_id)
    let policy_id: i32 = sqlx::query_scalar(
        "INSERT INTO policies (name, team_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind(format!("Test Policy {}", Uuid::new_v4()))
    .bind(team_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create policy");

    // Create and link permissions (permissions table doesn't have tenant_id)
    for (identifier, config) in permission_configs {
        let permission_id: i32 = sqlx::query_scalar(
            "INSERT INTO permissions (identifier, config, created_at, updated_at)
             VALUES ($1, $2, NOW(), NOW())
             RETURNING id",
        )
        .bind(identifier)
        .bind(config)
        .fetch_one(pool)
        .await
        .expect("Failed to create permission");

        // Link to policy
        sqlx::query(
            "INSERT INTO policy_permissions (policy_id, permission_id, created_at, updated_at)
             VALUES ($1, $2, NOW(), NOW())",
        )
        .bind(policy_id)
        .bind(permission_id)
        .execute(pool)
        .await
        .expect("Failed to link permission to policy");
    }

    (policy_id, team_id)
}

/// Helper to create test authorization with policy
async fn create_test_authorization(
    pool: &PgPool,
    tenant_id: i64,
    team_id: i32,
    policy_id: i32,
    key_manager: &dyn KeyManager,
) -> (Authorization, Keys, Keys) {
    // Generate bunker and user keys
    let bunker_keys = Keys::generate();
    let user_keys = Keys::generate();

    // Encrypt user secret
    let user_secret = user_keys.secret_key().secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&user_secret)
        .await
        .expect("Failed to encrypt user secret");

    // Create stored key
    let stored_key_id: i32 = sqlx::query_scalar(
        "INSERT INTO stored_keys (name, pubkey, secret_key, team_id, tenant_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
         RETURNING id"
    )
    .bind("Test Key")
    .bind(user_keys.public_key().to_hex())
    .bind(&encrypted_secret)
    .bind(team_id)
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create stored key");

    // Generate unique secret for this test and hash it
    let unique_secret = format!("test_secret_{}", Uuid::new_v4());
    let secret_hash = bcrypt::hash(&unique_secret, 4).expect("Failed to hash secret"); // Cost 4 for fast tests

    // Create authorization (bunker keys derived via HKDF at runtime, not stored)
    let auth_id: i32 = sqlx::query_scalar(
        "INSERT INTO authorizations
         (stored_key_id, secret_hash, bunker_public_key, relays, policy_id, tenant_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
         RETURNING id"
    )
    .bind(stored_key_id)
    .bind(&secret_hash)
    .bind(bunker_keys.public_key().to_hex())
    .bind(json!(["wss://relay.damus.io"]))
    .bind(policy_id)
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create authorization");

    // Load authorization
    let auth = Authorization::find(pool, tenant_id, auth_id)
        .await
        .expect("Failed to load authorization");

    (auth, bunker_keys, user_keys)
}

/// Helper to create OAuth authorization with optional policy
async fn create_oauth_authorization(
    pool: &PgPool,
    tenant_id: i64,
    policy_id: Option<i32>,
    key_manager: &dyn KeyManager,
) -> (OAuthAuthorization, Keys) {
    // Generate user keys (used for both bunker and signing in OAuth)
    let user_keys = Keys::generate();

    // Generate unique secret for this test and hash it
    let unique_secret = format!("oauth_secret_{}", Uuid::new_v4());
    let secret_hash = bcrypt::hash(&unique_secret, 4).expect("Failed to hash secret"); // Cost 4 for fast tests

    // Create user first
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         ON CONFLICT (pubkey) DO NOTHING",
    )
    .bind(user_keys.public_key().to_hex())
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to create user");

    // Encrypt user secret for personal_keys
    let user_secret = user_keys.secret_key().secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&user_secret)
        .await
        .expect("Failed to encrypt user secret");

    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id)
         VALUES ($1, $2, $3)",
    )
    .bind(user_keys.public_key().to_hex())
    .bind(&encrypted_secret)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to create personal key");

    // Create OAuth authorization (bunker keys derived via HKDF at runtime, not stored)
    let redirect_origin = format!("https://test-{}.example.com", Uuid::new_v4());
    let oauth_id: i32 = sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays, policy_id, tenant_id, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, 'Test App', $3, $4, $5, $6, $7, NOW() + INTERVAL '30 days', NOW(), NOW())
         RETURNING id"
    )
    .bind(user_keys.public_key().to_hex())
    .bind(&redirect_origin)
    .bind(user_keys.public_key().to_hex())
    .bind(&secret_hash)
    .bind(json!(["wss://relay.damus.io"]))
    .bind(policy_id)
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create OAuth authorization");

    // Load OAuth authorization
    let oauth_auth = OAuthAuthorization::find(pool, tenant_id, oauth_id)
        .await
        .expect("Failed to load OAuth authorization");

    (oauth_auth, user_keys)
}

// ============================================================================
// TESTS START HERE
// ============================================================================

#[tokio::test]
async fn test_1_no_policy_allows_all() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create empty policy (no permissions)
    let (policy_id, team_id) = create_policy_with_permissions(&pool, 1, vec![]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Try signing kind 1 event
    let unsigned = EventBuilder::text_note("Hello world").build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should succeed - empty policy means no restrictions
    if let Err(e) = &result {
        eprintln!("Test 1 failed with error: {:?}", e);
    }
    assert!(result.is_ok(), "Empty policy should allow all events");
}

#[tokio::test]
async fn test_2_allowed_kinds_permits_matching_kind() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create policy allowing only kind 1
    let config = json!({ "allowed_kinds": [1] });
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("allowed_kinds", config)]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Try signing kind 1 event
    let unsigned = EventBuilder::text_note("Hello world").build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should succeed - kind 1 is in allowed list
    if let Err(e) = &result {
        eprintln!("Test 2 failed with error: {:?}", e);
    }
    assert!(result.is_ok(), "Kind 1 should be allowed by policy");
}

#[tokio::test]
async fn test_3_allowed_kinds_denies_non_matching_kind() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create policy allowing only kind 1
    let config = json!({ "allowed_kinds": [1] });
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("allowed_kinds", config)]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Try signing kind 4 (encrypted DM) - NOT in allowed list
    let unsigned = EventBuilder::new(Kind::EncryptedDirectMessage, "Secret message")
        .build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should fail - kind 4 not allowed
    assert!(result.is_err(), "Kind 4 should be denied by policy");
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("permission")
            || err_msg.contains("Unauthorized")
            || err_msg.contains("denied"),
        "Error should mention permission denial, got: {}",
        err_msg
    );
}

#[tokio::test]
async fn test_4_content_filter_allows_clean_content() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Block words containing "spam"
    let config = json!({ "blocked_words": ["spam", "scam"] });
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("content_filter", config)]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Clean content
    let unsigned = EventBuilder::text_note("This is a legitimate message about good things")
        .build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should succeed - no blocked words
    assert!(result.is_ok(), "Clean content should be allowed");
}

#[tokio::test]
async fn test_5_content_filter_denies_blocked_words() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Block words containing "spam"
    let config = json!({ "blocked_words": ["spam", "scam"] });
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("content_filter", config)]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Content with blocked word
    let unsigned =
        EventBuilder::text_note("Buy my spam product now!").build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should fail - contains "spam"
    assert!(
        result.is_err(),
        "Content with blocked words should be denied"
    );
}

#[tokio::test]
async fn test_6_multiple_permissions_all_must_pass() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Policy with TWO permissions (AND logic):
    // 1. Only allow kind 1
    // 2. Block word "spam"
    let (policy_id, team_id) = create_policy_with_permissions(
        &pool,
        1,
        vec![
            ("allowed_kinds", json!({ "allowed_kinds": [1] })),
            ("content_filter", json!({ "blocked_words": ["spam"] })),
        ],
    )
    .await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    // Test A: Kind 1 with clean content - BOTH permissions pass
    let unsigned = EventBuilder::text_note("Hello world").build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;
    assert!(
        result.is_ok(),
        "Kind 1 + clean content should pass both permissions"
    );

    // Test B: Kind 1 with spam - allowed_kinds passes, content_filter fails
    let unsigned = EventBuilder::text_note("Buy spam products").build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;
    assert!(
        result.is_err(),
        "Content filter should deny even if kind is allowed"
    );

    // Test C: Kind 4 with clean content - allowed_kinds fails, content_filter passes
    let unsigned = EventBuilder::new(Kind::EncryptedDirectMessage, "Clean message")
        .build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;
    assert!(
        result.is_err(),
        "Wrong kind should deny even if content is clean"
    );
}

#[tokio::test]
async fn test_7_oauth_no_policy_allows_all() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // OAuth auth with NULL policy_id
    let (oauth_auth, user_keys) = create_oauth_authorization(&pool, 1, None, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        user_keys.clone(),
        user_keys.clone(),
        oauth_auth.secret_hash.clone(),
        oauth_auth.id,
        1,
        true,
        pool.clone(),
    );

    // Try signing any kind - should succeed
    let unsigned = EventBuilder::new(Kind::EncryptedDirectMessage, "Test message")
        .build(user_keys.public_key());

    let result = handler.sign_event_direct(unsigned).await;

    // Should succeed - no policy means allow all
    assert!(
        result.is_ok(),
        "OAuth with no policy should allow all operations"
    );
}

#[tokio::test]
async fn test_8_oauth_with_policy_enforces_restrictions() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create policy only allowing kind 1
    let config = json!({ "allowed_kinds": [1] });
    let (policy_id, _team_id) =
        create_policy_with_permissions(&pool, 1, vec![("allowed_kinds", config)]).await;

    // OAuth auth WITH policy_id
    let (oauth_auth, user_keys) =
        create_oauth_authorization(&pool, 1, Some(policy_id), &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        user_keys.clone(),
        user_keys.clone(),
        oauth_auth.secret_hash.clone(),
        oauth_auth.id,
        1,
        true,
        pool.clone(),
    );

    // Test A: Kind 1 - SHOULD PASS
    let unsigned = EventBuilder::text_note("Hello").build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;
    assert!(result.is_ok(), "OAuth with policy should allow kind 1");

    // Test B: Kind 4 - SHOULD FAIL
    let unsigned =
        EventBuilder::new(Kind::EncryptedDirectMessage, "Secret").build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;
    assert!(result.is_err(), "OAuth with policy should deny kind 4");
}

#[tokio::test]
async fn test_8b_permission_loading_failure_returns_error() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Start with a valid policy, then attach a malformed permission config row.
    let (policy_id, _team_id) = create_policy_with_permissions(&pool, 1, vec![]).await;

    let malformed_permission_id: i32 = sqlx::query_scalar(
        "INSERT INTO permissions (identifier, config, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind("allowed_kinds")
    .bind("{\"allowed_kinds\": [1]") // malformed JSON (missing closing brace)
    .fetch_one(&pool)
    .await
    .expect("Failed to create malformed permission");

    sqlx::query(
        "INSERT INTO policy_permissions (policy_id, permission_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())",
    )
    .bind(policy_id)
    .bind(malformed_permission_id)
    .execute(&pool)
    .await
    .expect("Failed to attach malformed permission to policy");

    let (oauth_auth, user_keys) =
        create_oauth_authorization(&pool, 1, Some(policy_id), &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        user_keys.clone(),
        user_keys.clone(),
        oauth_auth.secret_hash.clone(),
        oauth_auth.id,
        1,
        true,
        pool.clone(),
    );

    let unsigned = EventBuilder::text_note("Hello").build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;

    assert!(
        result.is_err(),
        "Malformed permission config should fail during permission loading"
    );

    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("Authorization error")
            || err_msg.contains("Database error")
            || err_msg.contains("config"),
        "Error should indicate permission loading/parsing failure, got: {}",
        err_msg
    );
    assert!(
        !err_msg.contains("Blocked by"),
        "Failure should happen during permission loading, not policy deny path: {}",
        err_msg
    );
}

// ============================================================================
// EXPIRY TESTS
// ============================================================================

/// Helper to create OAuth authorization with expiry date for testing
async fn create_oauth_authorization_with_expiry(
    pool: &PgPool,
    tenant_id: i64,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    key_manager: &dyn KeyManager,
) -> (String, Keys) {
    // Generate user keys
    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();

    // Generate unique secret for this test and hash it
    let unique_secret = format!("oauth_secret_{}", Uuid::new_v4());
    let secret_hash = bcrypt::hash(&unique_secret, 4).expect("Failed to hash secret");

    // Generate bunker keys (we're not using HKDF anymore - bunker secret is stored encrypted)
    let bunker_keys = Keys::generate();
    let bunker_pubkey = bunker_keys.public_key().to_hex();

    // Create user first
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         ON CONFLICT (pubkey) DO NOTHING",
    )
    .bind(&user_pubkey)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to create user");

    // Encrypt user secret for personal_keys
    let user_secret = user_keys.secret_key().secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&user_secret)
        .await
        .expect("Failed to encrypt user secret");

    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&user_pubkey)
    .bind(&encrypted_secret)
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("Failed to create personal key");

    // Create OAuth authorization with specified expiry (bunker keys derived via HKDF at runtime)
    let redirect_origin = format!("https://expiry-test-{}.example.com", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays, policy_id, tenant_id, expires_at, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, 'Test App', $3, $4, $5, NULL, $6, $7, NOW() + INTERVAL '30 days', NOW(), NOW())"
    )
    .bind(&user_pubkey)
    .bind(&redirect_origin)
    .bind(&bunker_pubkey)
    .bind(&secret_hash)
    .bind(json!(["wss://relay.damus.io"]).to_string())
    .bind(tenant_id)
    .bind(expires_at)
    .execute(pool)
    .await
    .expect("Failed to create OAuth authorization");

    (bunker_pubkey, user_keys)
}

#[tokio::test]
async fn test_9_expired_oauth_authorization_not_loaded() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create OAuth authorization that expired 1 hour ago
    let expired_at = Utc::now() - Duration::hours(1);
    let (bunker_pubkey, _user_keys) =
        create_oauth_authorization_with_expiry(&pool, 1, Some(expired_at), &key_manager).await;

    let auth_opt =
        OAuthAuthorization::find_active_by_bunker_pubkey_for_tenant(&pool, &bunker_pubkey, 1)
            .await
            .expect("Query failed");

    // Should NOT find the expired authorization
    assert!(
        auth_opt.is_none(),
        "Expired OAuth authorization should not be loaded by signer"
    );
}

#[tokio::test]
async fn test_10_non_expired_oauth_authorization_loads() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create OAuth authorization that expires in 1 hour (still valid)
    let expires_at = Utc::now() + Duration::hours(1);
    let (bunker_pubkey, _user_keys) =
        create_oauth_authorization_with_expiry(&pool, 1, Some(expires_at), &key_manager).await;

    let auth_opt =
        OAuthAuthorization::find_active_by_bunker_pubkey_for_tenant(&pool, &bunker_pubkey, 1)
            .await
            .expect("Query failed");

    // Should find the non-expired authorization
    assert!(
        auth_opt.is_some(),
        "Non-expired OAuth authorization should be loaded by signer"
    );
}

#[tokio::test]
async fn test_11_null_expiry_oauth_authorization_loads() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create OAuth authorization with NULL expires_at (never expires)
    let (bunker_pubkey, _user_keys) =
        create_oauth_authorization_with_expiry(&pool, 1, None, &key_manager).await;

    let auth_opt =
        OAuthAuthorization::find_active_by_bunker_pubkey_for_tenant(&pool, &bunker_pubkey, 1)
            .await
            .expect("Query failed");

    // Should find the authorization (NULL expiry means never expires)
    assert!(
        auth_opt.is_some(),
        "OAuth authorization with NULL expiry should be loaded by signer"
    );
}

#[tokio::test]
async fn test_12_revoked_oauth_authorization_not_loaded() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create OAuth authorization (not expired)
    let expires_at = Utc::now() + Duration::hours(1);
    let (bunker_pubkey, _user_keys) =
        create_oauth_authorization_with_expiry(&pool, 1, Some(expires_at), &key_manager).await;

    // Revoke the authorization
    sqlx::query("UPDATE oauth_authorizations SET revoked_at = NOW() WHERE bunker_public_key = $1")
        .bind(&bunker_pubkey)
        .execute(&pool)
        .await
        .expect("Failed to revoke authorization");

    let auth_opt =
        OAuthAuthorization::find_active_by_bunker_pubkey_for_tenant(&pool, &bunker_pubkey, 1)
            .await
            .expect("Query failed");

    // Should NOT find the revoked authorization
    assert!(
        auth_opt.is_none(),
        "Revoked OAuth authorization should not be loaded by signer"
    );
}

// ============================================================================
// TEAM AUTHORIZATION EXPIRY TESTS
// ============================================================================

/// Helper to create team authorization with expiry date for testing
async fn create_team_authorization_with_expiry(
    pool: &PgPool,
    tenant_id: i64,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    key_manager: &dyn KeyManager,
) -> (String, Keys, Keys) {
    // Create team with auto-generated ID to avoid conflicts with parallel tests
    let team_id: (i32,) = sqlx::query_as(
        "INSERT INTO teams (name, tenant_id, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind("Test Team for Expiry")
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create team");
    let team_id = team_id.0;

    // Generate bunker and user keys
    let bunker_keys = Keys::generate();
    let user_keys = Keys::generate();

    // Encrypt user secret
    let user_secret = user_keys.secret_key().secret_bytes();
    let encrypted_secret = key_manager
        .encrypt(&user_secret)
        .await
        .expect("Failed to encrypt user secret");

    // Create stored key
    let stored_key_id: i32 = sqlx::query_scalar(
        "INSERT INTO stored_keys (name, pubkey, secret_key, team_id, tenant_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
         RETURNING id"
    )
    .bind(format!("Test Key {}", Uuid::new_v4()))
    .bind(user_keys.public_key().to_hex())
    .bind(&encrypted_secret)
    .bind(team_id)
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("Failed to create stored key");

    let unique_secret = format!("test_secret_{}", Uuid::new_v4());
    let secret_hash = bcrypt::hash(&unique_secret, 4).expect("Failed to hash secret");
    let bunker_pubkey = bunker_keys.public_key().to_hex();

    // Create authorization with specified expiry (bunker keys derived via HKDF at runtime)
    sqlx::query(
        "INSERT INTO authorizations
         (stored_key_id, secret_hash, bunker_public_key, relays, policy_id, tenant_id, expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, NULL, $5, $6, NOW(), NOW())"
    )
    .bind(stored_key_id)
    .bind(&secret_hash)
    .bind(&bunker_pubkey)
    .bind(json!(["wss://relay.damus.io"]).to_string())
    .bind(tenant_id)
    .bind(expires_at)
    .execute(pool)
    .await
    .expect("Failed to create authorization");

    (bunker_pubkey, bunker_keys, user_keys)
}

#[tokio::test]
async fn test_13_expired_team_authorization_not_loaded() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create team authorization that expired 1 hour ago
    let expired_at = Utc::now() - Duration::hours(1);
    let (bunker_pubkey, _bunker_keys, _user_keys) =
        create_team_authorization_with_expiry(&pool, 1, Some(expired_at), &key_manager).await;

    // Query using the same SQL the signer uses
    let auth_opt: Option<(i32, String, i32, i64)> = sqlx::query_as(
        r#"SELECT id, secret_hash, stored_key_id, tenant_id
           FROM authorizations
           WHERE bunker_public_key = $1
             AND (expires_at IS NULL OR expires_at > NOW())"#,
    )
    .bind(&bunker_pubkey)
    .fetch_optional(&pool)
    .await
    .expect("Query failed");

    // Should NOT find the expired authorization
    assert!(
        auth_opt.is_none(),
        "Expired team authorization should not be loaded by signer"
    );
}

#[tokio::test]
async fn test_14_non_expired_team_authorization_loads() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create team authorization that expires in 1 hour (still valid)
    let expires_at = Utc::now() + Duration::hours(1);
    let (bunker_pubkey, _bunker_keys, _user_keys) =
        create_team_authorization_with_expiry(&pool, 1, Some(expires_at), &key_manager).await;

    // Query using the same SQL the signer uses
    let auth_opt: Option<(i32, String, i32, i64)> = sqlx::query_as(
        r#"SELECT id, secret_hash, stored_key_id, tenant_id
           FROM authorizations
           WHERE bunker_public_key = $1
             AND (expires_at IS NULL OR expires_at > NOW())"#,
    )
    .bind(&bunker_pubkey)
    .fetch_optional(&pool)
    .await
    .expect("Query failed");

    // Should find the non-expired authorization
    assert!(
        auth_opt.is_some(),
        "Non-expired team authorization should be loaded by signer"
    );
}

#[tokio::test]
async fn test_15_null_expiry_team_authorization_loads() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Create team authorization with NULL expires_at (never expires)
    let (bunker_pubkey, _bunker_keys, _user_keys) =
        create_team_authorization_with_expiry(&pool, 1, None, &key_manager).await;

    // Query using the same SQL the signer uses
    let auth_opt: Option<(i32, String, i32, i64)> = sqlx::query_as(
        r#"SELECT id, secret_hash, stored_key_id, tenant_id
           FROM authorizations
           WHERE bunker_public_key = $1
             AND (expires_at IS NULL OR expires_at > NOW())"#,
    )
    .bind(&bunker_pubkey)
    .fetch_optional(&pool)
    .await
    .expect("Query failed");

    // Should find the authorization (NULL expiry means never expires)
    assert!(
        auth_opt.is_some(),
        "Team authorization with NULL expiry should be loaded by signer"
    );
}

#[tokio::test]
async fn test_16_decrypt_only_policy_denies_encrypt_allows_decrypt() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // decrypt_only: can_decrypt=true, can_encrypt=false
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("decrypt_only", json!({}))]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    let recipient_keys = Keys::generate();
    let encrypt_result = handler
        .validate_permissions_for_encrypt("encrypted payload", &recipient_keys.public_key())
        .await;
    assert!(
        matches!(
            encrypt_result,
            Err(keycast_signer::SignerError::PermissionDenied(_))
        ),
        "decrypt_only policy should deny encrypt operations"
    );

    let sender_keys = Keys::generate();
    let decrypt_result = handler
        .validate_permissions_for_decrypt("any-ciphertext", &sender_keys.public_key())
        .await;
    assert!(
        decrypt_result.is_ok(),
        "decrypt_only policy should allow decrypt operations"
    );
}

/// OAuth-authorization branch of validate_permissions_for_*.
/// Mirrors test_16 but exercises the `is_oauth=true` path that loads via OAuthAuthorization::find.
#[tokio::test]
async fn test_16b_oauth_decrypt_only_policy_denies_encrypt_allows_decrypt() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    let (policy_id, _team_id) =
        create_policy_with_permissions(&pool, 1, vec![("decrypt_only", json!({}))]).await;

    let (oauth_auth, user_keys) =
        create_oauth_authorization(&pool, 1, Some(policy_id), &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        user_keys.clone(),
        user_keys.clone(),
        oauth_auth.secret_hash.clone(),
        oauth_auth.id,
        1,
        true,
        pool.clone(),
    );

    let recipient_keys = Keys::generate();
    let encrypt_result = handler
        .validate_permissions_for_encrypt("encrypted payload", &recipient_keys.public_key())
        .await;
    assert!(
        matches!(
            encrypt_result,
            Err(keycast_signer::SignerError::PermissionDenied(_))
        ),
        "OAuth decrypt_only policy should deny encrypt operations"
    );

    let sender_keys = Keys::generate();
    let decrypt_result = handler
        .validate_permissions_for_decrypt("any-ciphertext", &sender_keys.public_key())
        .await;
    assert!(
        decrypt_result.is_ok(),
        "OAuth decrypt_only policy should allow decrypt operations"
    );
}

#[tokio::test]
async fn test_17_encrypt_to_self_policy_denies_decrypt_from_others() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // encrypt_to_self requires sender_pubkey == recipient_pubkey
    let (policy_id, team_id) =
        create_policy_with_permissions(&pool, 1, vec![("encrypt_to_self", json!({}))]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    let sender_keys = Keys::generate();
    let decrypt_result = handler
        .validate_permissions_for_decrypt("any-ciphertext", &sender_keys.public_key())
        .await;
    assert!(
        matches!(
            decrypt_result,
            Err(keycast_signer::SignerError::PermissionDenied(_))
        ),
        "encrypt_to_self should deny decrypt requests from other pubkeys"
    );
}

/// Backward-compat: when a policy has no permissions linked, encrypt/decrypt validation must
/// allow the operation. Locks in the `permissions.is_empty() → Ok(())` fallback branch.
#[tokio::test]
async fn test_18_no_permissions_allows_encrypt_and_decrypt() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // Policy with zero linked permissions.
    let (policy_id, team_id) = create_policy_with_permissions(&pool, 1, vec![]).await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    let counterparty = Keys::generate();
    assert!(
        handler
            .validate_permissions_for_encrypt("anything", &counterparty.public_key())
            .await
            .is_ok(),
        "Empty permission set must not block encrypt (backward compatibility)"
    );
    assert!(
        handler
            .validate_permissions_for_decrypt("anything", &counterparty.public_key())
            .await
            .is_ok(),
        "Empty permission set must not block decrypt (backward compatibility)"
    );
}

/// Behavior change: enforcing encrypt/decrypt now applies content_filter to plaintext.
/// Customers using content_filter for sign-time policy will see encrypts of plaintext
/// containing blocked words denied. This test pins the behavior.
#[tokio::test]
async fn test_19_content_filter_blocks_encrypt_of_blocked_plaintext() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    let (policy_id, team_id) = create_policy_with_permissions(
        &pool,
        1,
        vec![("content_filter", json!({ "blocked_words": ["forbidden"] }))],
    )
    .await;

    let (auth, bunker_keys, user_keys) =
        create_test_authorization(&pool, 1, team_id, policy_id, &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        bunker_keys,
        user_keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        false,
        pool.clone(),
    );

    let recipient = Keys::generate();

    let blocked = handler
        .validate_permissions_for_encrypt(
            "this message contains forbidden text",
            &recipient.public_key(),
        )
        .await;
    assert!(
        matches!(
            blocked,
            Err(keycast_signer::SignerError::PermissionDenied(_))
        ),
        "content_filter must deny encrypt when plaintext contains a blocked word"
    );

    let allowed = handler
        .validate_permissions_for_encrypt("clean message body", &recipient.public_key())
        .await;
    assert!(
        allowed.is_ok(),
        "content_filter must allow encrypt when plaintext contains no blocked words"
    );
}

/// Regression: an OAuth authorization with a dangling `policy_id` (no matching row in
/// `policies`) currently degrades to "no permissions = allow". This test pins that behavior.
/// See divinevideo/keycast#141 for the open question of whether this should fail closed.
#[tokio::test]
async fn test_20_oauth_invalid_policy_id_allows_signing() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");

    // OAuth authorizations can reference a non-existent policy_id.
    // Current behavior treats missing policy permissions as unrestricted access.
    let invalid_policy_id = i32::MAX;
    let (oauth_auth, user_keys) =
        create_oauth_authorization(&pool, 1, Some(invalid_policy_id), &key_manager).await;

    let handler = Nip46Handler::new_for_test(
        user_keys.clone(),
        user_keys.clone(),
        oauth_auth.secret_hash.clone(),
        oauth_auth.id,
        1,
        true,
        pool.clone(),
    );

    let unsigned = EventBuilder::new(Kind::EncryptedDirectMessage, "Test message")
        .build(user_keys.public_key());
    let result = handler.sign_event_direct(unsigned).await;

    assert!(
        result.is_ok(),
        "OAuth authorization with invalid policy_id should follow current permissive behavior"
    );
}

#[tokio::test]
async fn challenge_policy_nip46_enforces_signing_and_crypto_boundaries() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().unwrap();
    let (pid, _) =
        create_policy_with_permissions(&pool, 1, vec![("challenge_actions", json!({}))]).await;
    let (auth, keys) = create_oauth_authorization(&pool, 1, Some(pid), &key_manager).await;
    let handler = Nip46Handler::new_for_test(
        keys.clone(),
        keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        true,
        pool.clone(),
    );
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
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
        let signed = handler
            .sign_event_direct(serde_json::from_value(template).unwrap())
            .await
            .unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.pubkey, keys.public_key());
    }
    for kind in [0, 1, 21, 22, 22242, 27235] {
        let unrelated = EventBuilder::new(Kind::from(kind), "unrelated").build(keys.public_key());
        let error = handler
            .sign_event_direct(unrelated)
            .await
            .expect_err("unrelated kind must be denied");
        assert!(
            matches!(error.downcast_ref::<keycast_signer::SignerError>(),Some(keycast_signer::SignerError::PermissionDenied(message)) if message=="Blocked by 'challenge_actions' policy"),
            "kind {kind} must fail at the permission gate"
        );
    }
    assert!(
        matches!(handler.validate_permissions_for_encrypt("payload",&keys.public_key()).await,Err(keycast_signer::SignerError::PermissionDenied(ref message)) if message=="Blocked by 'challenge_actions' policy")
    );
    assert!(
        matches!(handler.validate_permissions_for_decrypt("payload",&keys.public_key()).await,Err(keycast_signer::SignerError::PermissionDenied(ref message)) if message=="Blocked by 'challenge_actions' policy")
    );
}

/// An app that only sends messages must not be able to read the account's inbox.
#[tokio::test]
async fn deny_decrypt_policy_sends_messages_but_cannot_read_them() {
    let pool = setup_test_db().await;
    let key_manager = FileKeyManager::new().expect("Failed to create key manager");
    let (policy_id, _) = create_policy_with_permissions(
        &pool,
        1,
        vec![(
            "allowed_kinds",
            json!({"allowed_kinds": [13, 1111], "deny_decrypt": true}),
        )],
    )
    .await;
    let (auth, keys) = create_oauth_authorization(&pool, 1, Some(policy_id), &key_manager).await;
    let handler = Nip46Handler::new_for_test(
        keys.clone(),
        keys.clone(),
        auth.secret_hash.clone(),
        auth.id,
        1,
        true,
        pool.clone(),
    );

    for kind in [13, 1111] {
        let event = EventBuilder::new(Kind::from(kind), "hello").build(keys.public_key());
        let signed = handler
            .sign_event_direct(event)
            .await
            .expect("allowed kind signs");
        assert_eq!(signed.pubkey, keys.public_key());
    }
    for kind in [0, 1, 3, 5, 1059, 22242, 27235] {
        let event = EventBuilder::new(Kind::from(kind), "hello").build(keys.public_key());
        let error = handler
            .sign_event_direct(event)
            .await
            .expect_err("other kinds are refused");
        assert!(
            matches!(
                error.downcast_ref::<keycast_signer::SignerError>(),
                Some(keycast_signer::SignerError::PermissionDenied(_))
            ),
            "kind {kind} must fail at the permission gate"
        );
    }

    let other = Keys::generate().public_key();
    handler
        .validate_permissions_for_encrypt("hello", &other)
        .await
        .expect("sending is allowed");
    for sender in [other, keys.public_key()] {
        assert!(matches!(
            handler
                .validate_permissions_for_decrypt("ciphertext", &sender)
                .await,
            Err(keycast_signer::SignerError::PermissionDenied(_))
        ));
    }
}
