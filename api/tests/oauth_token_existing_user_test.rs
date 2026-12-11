#![cfg(feature = "integration-tests")]

// ABOUTME: Integration coverage for exchanging standard OAuth codes for existing users.

use axum::{extract::State, http::StatusCode, response::IntoResponse};
use chrono::{Duration, Utc};
use keycast_api::{
    api::{
        http::{
            oauth::{token, TokenRequest, TokenRequestBody},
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
    repositories::{OAuthCodeRepository, PersonalKeysRepository, StoreOAuthCodeParams},
    secret_pool::{SecretPool, SecretPoolReceiver},
};
use moka::future::Cache;
use nostr_sdk::{Keys, ToBech32};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

mod common;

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

async fn setup_pool() -> PgPool {
    common::assert_test_database_url();
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast_test".to_string());
    PgPool::connect(&database_url)
        .await
        .expect("Failed to connect to database")
}

fn create_auth_state(pool: PgPool) -> AuthState {
    let bcrypt = BcryptAdmission::new(1, std::time::Duration::from_secs(1));
    let secret_pool = Box::leak(Box::new(SecretPool::new(1)));
    let _secret_pool_producer = secret_pool.spawn_producer(bcrypt.clone());
    build_auth_state(pool, secret_pool.receiver(), bcrypt)
}

fn create_exhausted_auth_state(pool: PgPool) -> AuthState {
    let receiver = SecretPool::new(1).receiver();
    build_auth_state(
        pool,
        receiver,
        BcryptAdmission::new(1, std::time::Duration::from_secs(1)),
    )
}

fn build_auth_state(
    pool: PgPool,
    secret_pool: SecretPoolReceiver,
    bcrypt: BcryptAdmission,
) -> AuthState {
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
            secret_pool,
            activity_logger: keycast_api::activity_log::ActivityLogger::disabled(),
        }),
        auth_tx: None,
    }
}

fn create_test_tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: 1,
        domain: "localhost".to_string(),
        name: "Test Tenant".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body should be readable");
    serde_json::from_slice(&body).expect("response body should be JSON")
}

async fn cleanup_user(pool: &PgPool, user_pubkey: &str, code: &str) {
    let _ = sqlx::query(
        "DELETE FROM oauth_refresh_tokens
         WHERE authorization_id IN (
             SELECT id FROM oauth_authorizations WHERE user_pubkey = $1 AND tenant_id = 1
         )",
    )
    .bind(user_pubkey)
    .execute(pool)
    .await;
    let _ =
        sqlx::query("DELETE FROM oauth_authorizations WHERE user_pubkey = $1 AND tenant_id = 1")
            .bind(user_pubkey)
            .execute(pool)
            .await;
    let _ = sqlx::query("DELETE FROM personal_keys WHERE user_pubkey = $1 AND tenant_id = 1")
        .bind(user_pubkey)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM oauth_codes WHERE code = $1 OR user_pubkey = $2")
        .bind(keycast_core::token_hash::hash_token(code))
        .bind(user_pubkey)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE pubkey = $1 AND tenant_id = 1")
        .bind(user_pubkey)
        .execute(pool)
        .await;
}

#[tokio::test]
async fn oauth_token_exchanges_plain_existing_user_code() {
    std::env::set_var("BUNKER_RELAYS", "wss://relay.example.test");
    let pool = setup_pool().await;
    let auth_state = create_auth_state(pool.clone());
    let keys = Keys::generate();
    let user_pubkey = keys.public_key().to_hex();
    let nsec = keys.secret_key().to_bech32().unwrap();
    let email = format!("oauth-token-existing-{}@example.com", Uuid::new_v4());
    let code = format!("oauth_token_existing_{}", Uuid::new_v4());
    let client_id = format!("client_{}", Uuid::new_v4());
    let redirect_uri = "http://localhost:3000/callback";

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, created_at, updated_at)
         VALUES ($1, 1, $2, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    OAuthCodeRepository::new(pool.clone())
        .store(StoreOAuthCodeParams {
            tenant_id: 1,
            code: &code,
            user_pubkey: &user_pubkey,
            client_id: &client_id,
            redirect_uri,
            scope: "policy:social",
            code_challenge: None,
            code_challenge_method: None,
            expires_at: Utc::now() + Duration::minutes(10),
            previous_auth_id: None,
            state: None,
            is_headless: false,
        })
        .await
        .unwrap();

    let response = match token(
        create_test_tenant(),
        State(auth_state.clone()),
        axum::Extension(common::test_email_sender()),
        TokenRequestBody(TokenRequest {
            grant_type: Some("authorization_code".to_string()),
            code: Some(code.clone()),
            client_id: client_id.clone(),
            redirect_uri: Some(redirect_uri.to_string()),
            code_verifier: Some(format!("verifier.{}", nsec)),
            refresh_token: None,
            device_code: None,
        }),
    )
    .await
    {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };
    let status = response.status();
    let body = response_json(response).await;

    let replay = match token(
        create_test_tenant(),
        State(auth_state),
        axum::Extension(common::test_email_sender()),
        TokenRequestBody(TokenRequest {
            grant_type: Some("authorization_code".to_string()),
            code: Some(code.clone()),
            client_id,
            redirect_uri: Some(redirect_uri.to_string()),
            code_verifier: Some(format!("verifier.{}", nsec)),
            refresh_token: None,
            device_code: None,
        }),
    )
    .await
    {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };
    let replay_status = replay.status();
    let replay_body = response_json(replay).await;

    cleanup_user(&pool, &user_pubkey, &code).await;

    assert_eq!(status, StatusCode::OK, "unexpected token response: {body}");
    assert!(body["access_token"].is_string(), "token response: {body}");
    assert!(body["bunker_url"].is_string(), "token response: {body}");
    assert_eq!(replay_status, StatusCode::BAD_REQUEST);
    assert_eq!(replay_body["error"], "invalid_grant");
}

#[tokio::test]
async fn oauth_token_issuance_failure_leaves_pending_registration_rearmable() {
    let pool = setup_pool().await;
    let auth_state = create_exhausted_auth_state(pool.clone());
    let keys = Keys::generate();
    let user_pubkey = keys.public_key().to_hex();
    let email = format!("oauth-token-recovery-{}@example.com", Uuid::new_v4());
    let pending_code = format!("oauth_pending_{}", Uuid::new_v4());
    let exchange_code = format!("oauth_exchange_{}", Uuid::new_v4());
    let device_code = format!("device_{}", Uuid::new_v4());
    let verification_token = format!("verification_{}", Uuid::new_v4());
    let client_id = format!("client_{}", Uuid::new_v4());
    let redirect_uri = "http://localhost:3000/callback";
    let repo = OAuthCodeRepository::new(pool.clone());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at)
         VALUES ($1, 1, $2, TRUE, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();
    PersonalKeysRepository::new(pool.clone())
        .create(&user_pubkey, &keys.secret_key().to_secret_bytes(), 1)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO oauth_codes
             (tenant_id, code, user_pubkey, client_id, redirect_uri, scope, expires_at, created_at,
              pending_email, pending_password_hash, pending_email_verification_token,
              pending_encrypted_secret, device_code, is_headless, pin_hash, pin_sent_at)
         VALUES (1, $1, $2, $3, $4, 'policy:social', $5, NOW(), $6,
                 'already-finalized', $7, $8, $9, true, 'pin-hash', NOW())",
    )
    .bind(keycast_core::token_hash::hash_token(&pending_code))
    .bind(&user_pubkey)
    .bind(&client_id)
    .bind(redirect_uri)
    .bind(Utc::now() + Duration::hours(24))
    .bind(&email)
    .bind(keycast_core::token_hash::hash_token(&verification_token))
    .bind(keys.secret_key().to_secret_bytes())
    .bind(keycast_core::token_hash::hash_token(&device_code))
    .execute(&pool)
    .await
    .unwrap();
    let pending = repo
        .find_by_device_code(&device_code, 1)
        .await
        .unwrap()
        .unwrap();
    assert!(repo
        .store_for_pending_registration(
            StoreOAuthCodeParams {
                tenant_id: 1,
                code: &exchange_code,
                user_pubkey: &user_pubkey,
                client_id: &client_id,
                redirect_uri,
                scope: "policy:social",
                code_challenge: None,
                code_challenge_method: None,
                expires_at: Utc::now() + Duration::minutes(10),
                previous_auth_id: None,
                state: None,
                is_headless: true,
            },
            &pending,
        )
        .await
        .unwrap());

    let response = match token(
        create_test_tenant(),
        State(auth_state),
        axum::Extension(common::test_email_sender()),
        TokenRequestBody(TokenRequest {
            grant_type: Some("authorization_code".to_string()),
            code: Some(exchange_code.clone()),
            client_id: client_id.clone(),
            redirect_uri: Some(redirect_uri.to_string()),
            code_verifier: None,
            refresh_token: None,
            device_code: None,
        }),
    )
    .await
    {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let released_code = repo
        .find_valid(1, &exchange_code)
        .await
        .unwrap()
        .expect("failed issuance must preserve the same exchange code");
    assert!(released_code.consumed_at.is_none());
    let pending_after_failure = repo
        .find_by_device_code(&device_code, 1)
        .await
        .unwrap()
        .unwrap();
    assert!(
        pending_after_failure.consumed_at.is_none(),
        "failed issuance must not make the pending registration terminal"
    );
    assert!(repo
        .redeem_code(1, &exchange_code, &released_code)
        .await
        .unwrap());
    assert!(repo
        .release_redeemed_code(1, &exchange_code, &released_code)
        .await
        .unwrap());

    cleanup_user(&pool, &user_pubkey, &exchange_code).await;
}
