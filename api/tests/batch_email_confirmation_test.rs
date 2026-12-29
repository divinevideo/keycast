// ABOUTME: Integration tests for POST /admin/users/email-confirmation/batch
// ABOUTME: Verifies pubkey batch email-confirmation flags, PII omission, auth, limits, and full-router body limit

#![cfg(feature = "integration-tests")]

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use keycast_api::{
    api::{
        http::{
            admin::{BatchEmailConfirmationEntry, BatchEmailConfirmationResponse},
            routes::api_routes,
        },
        tenant::Tenant,
    },
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
    state::KEYCAST_STATE,
};
use nostr_sdk::Keys;
use serial_test::serial;
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;

const TENANT_ID: i64 = 1;
const SERVICE_TOKEN: &str = "test-batch-email-confirmation-service-token";

async fn build_app() -> (PgPool, Router) {
    common::assert_test_database_url();
    let pool = common::setup_test_db().await;
    let (auth_state, _producer) = common::create_test_auth_state(pool.clone());
    let global_state = KEYCAST_STATE.get_or_init(|| auth_state.state.clone());
    global_state
        .tenant_cache
        .insert(
            "localhost".to_string(),
            Arc::new(Tenant {
                id: TENANT_ID,
                domain: "localhost".to_string(),
                name: "Test Tenant".to_string(),
                settings: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            }),
        )
        .await;
    let app = api_routes(
        pool.clone(),
        auth_state.state.clone(),
        EmailDeliveryService::unrestricted_for_tests(Arc::new(DevEmailSender::new())),
        CorsLayer::permissive(),
        CorsLayer::permissive(),
        None,
    );
    (pool, app)
}

async fn insert_user(
    pool: &PgPool,
    tenant_id: i64,
    email: Option<&str>,
    email_verified: Option<bool>,
) -> String {
    let pubkey = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, email, email_verified, tenant_id, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(email)
    .bind(email_verified)
    .bind(tenant_id)
    .execute(pool)
    .await
    .unwrap();
    pubkey
}

fn post_request(pubkeys: &[&str], token: &str) -> Request<Body> {
    let body = serde_json::to_string(&serde_json::json!({ "pubkeys": pubkeys })).unwrap();
    Request::post("/admin/users/email-confirmation/batch")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap()
}

async fn read_body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
#[serial]
async fn test_batch_email_confirmation_reports_all_states_without_returning_email() {
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let (pool, app) = build_app().await;

    let verified_email = format!("verified-{}@secret-pii.test", uuid::Uuid::new_v4());
    let unverified_email = format!("unverified-{}@secret-pii.test", uuid::Uuid::new_v4());
    let legacy_null_email = format!("legacy-{}@secret-pii.test", uuid::Uuid::new_v4());

    let verified_pk = insert_user(&pool, TENANT_ID, Some(&verified_email), Some(true)).await;
    let unverified_pk = insert_user(&pool, TENANT_ID, Some(&unverified_email), Some(false)).await;
    let legacy_null_pk = insert_user(&pool, TENANT_ID, Some(&legacy_null_email), None).await;
    let no_email_pk = insert_user(&pool, TENANT_ID, None, Some(false)).await;
    let no_email_stale_true_pk = insert_user(&pool, TENANT_ID, None, Some(true)).await;
    let blank_email_pk = insert_user(&pool, TENANT_ID, Some("   "), Some(true)).await;
    let missing_pk = Keys::generate().public_key().to_hex();

    let upper_verified = verified_pk.to_ascii_uppercase();
    let resp = app
        .oneshot(post_request(
            &[
                &upper_verified,
                &verified_pk,
                &unverified_pk,
                &legacy_null_pk,
                &no_email_pk,
                &no_email_stale_true_pk,
                &blank_email_pk,
                &missing_pk,
                "   ",
            ],
            SERVICE_TOKEN,
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let raw_body = read_body_string(resp).await;

    // Privacy invariant: email addresses must never appear anywhere in the payload.
    assert!(!raw_body.contains(&verified_email));
    assert!(!raw_body.contains(&unverified_email));
    assert!(!raw_body.contains(&legacy_null_email));
    assert!(!raw_body.contains("secret-pii.test"));
    assert!(!raw_body.contains("\"email\""));

    let parsed: BatchEmailConfirmationResponse = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(parsed.results.len(), 6);
    assert_eq!(
        parsed.results.get(&verified_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: true,
            email_verified: true,
        })
    );
    assert_eq!(
        parsed.results.get(&unverified_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: true,
            email_verified: false,
        })
    );
    assert_eq!(
        parsed.results.get(&legacy_null_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: true,
            email_verified: false,
        })
    );
    assert_eq!(
        parsed.results.get(&no_email_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: false,
            email_verified: false,
        })
    );
    assert_eq!(
        parsed.results.get(&no_email_stale_true_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: false,
            email_verified: false,
        })
    );
    assert_eq!(
        parsed.results.get(&blank_email_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: false,
            email_verified: false,
        })
    );
    assert_eq!(parsed.not_found, vec![missing_pk]);
}

#[tokio::test]
#[serial]
async fn test_batch_email_confirmation_rejects_missing_or_wrong_token() {
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let (_pool, app) = build_app().await;

    let missing_resp = app
        .clone()
        .oneshot(
            Request::post("/admin/users/email-confirmation/batch")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"pubkeys":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);

    let wrong_resp = app.oneshot(post_request(&[], "wrong-token")).await.unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[serial]
async fn test_batch_email_confirmation_handles_empty_and_over_limit_batches() {
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let (_pool, app) = build_app().await;

    let empty_resp = app
        .clone()
        .oneshot(post_request(&[], SERVICE_TOKEN))
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::OK);
    let parsed: BatchEmailConfirmationResponse =
        serde_json::from_str(&read_body_string(empty_resp).await).unwrap();
    assert!(parsed.results.is_empty());
    assert!(parsed.not_found.is_empty());

    let too_many: Vec<String> = (0..1001).map(|i| format!("{i:064x}")).collect();
    let body = serde_json::to_string(&serde_json::json!({ "pubkeys": too_many })).unwrap();
    let over_resp = app
        .oneshot(
            Request::post("/admin/users/email-confirmation/batch")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[serial]
async fn test_batch_email_confirmation_accepts_1000_pubkeys_through_full_router() {
    unsafe { std::env::set_var("KEYCAST_SERVICE_TOKEN", SERVICE_TOKEN) };
    let (pool, app) = build_app().await;

    let known_email = format!("router-1000-{}@secret-pii.test", uuid::Uuid::new_v4());
    let known_pk = insert_user(&pool, TENANT_ID, Some(&known_email), Some(true)).await;

    let mut pubkeys: Vec<String> = (0..999).map(|i| format!("{i:064x}")).collect();
    pubkeys.push(known_pk.clone());
    let body = serde_json::to_string(&serde_json::json!({ "pubkeys": pubkeys })).unwrap();
    assert!(
        body.len() > 64 * 1024,
        "1000-pubkey payload should exceed the default 64 KiB body limit"
    );

    let resp = app
        .oneshot(
            Request::post("/admin/users/email-confirmation/batch")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let raw_body = read_body_string(resp).await;
    assert!(!raw_body.contains(&known_email));

    let parsed: BatchEmailConfirmationResponse = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(
        parsed.results.get(&known_pk),
        Some(&BatchEmailConfirmationEntry {
            has_email: true,
            email_verified: true,
        })
    );
    assert_eq!(parsed.not_found.len(), 999);
}
