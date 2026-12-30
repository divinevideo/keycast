// ABOUTME: Integration tests for GET /admin/users/:pubkey/minor-status
// ABOUTME: Verifies minor-status payload, 404/400/tenancy behavior, and bidirectional token isolation across api_routes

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
    api::{http::routes::api_routes, tenant::Tenant},
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
    state::{KeycastState, KEYCAST_STATE},
};
use nostr_sdk::Keys;
use serde_json::Value;
use serial_test::serial;
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;

const TENANT_ID: i64 = 1;
const MINOR_READ_TOKEN: &str = "test-minor-status-read-token";
const BROAD_SERVICE_TOKEN: &str = "test-broad-service-token";
const DELETION_SERVICE_TOKEN: &str = "test-deletion-service-token";
const MARKETING_SERVICE_TOKEN: &str = "test-marketing-service-token";

async fn build_app() -> (PgPool, Arc<KeycastState>, Router) {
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
    (pool, global_state.clone(), app)
}

fn configure_all_tokens() {
    unsafe {
        std::env::set_var("KEYCAST_MINOR_STATUS_READ_TOKEN", MINOR_READ_TOKEN);
        std::env::set_var("KEYCAST_SERVICE_TOKEN", BROAD_SERVICE_TOKEN);
        std::env::set_var("KEYCAST_DELETION_SERVICE_TOKEN", DELETION_SERVICE_TOKEN);
        std::env::set_var(
            "KEYCAST_EMAIL_MARKETING_SERVICE_TOKEN",
            MARKETING_SERVICE_TOKEN,
        );
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("response must be JSON")
}

async fn insert_user(
    pool: &PgPool,
    tenant_id: i64,
    verified_minor: bool,
    suspended: bool,
) -> String {
    let pubkey = Keys::generate().public_key().to_hex();
    let email = format!("minor-status-test-{}@example.com", &pubkey[..12]);
    let status = if suspended { "suspended" } else { "active" };
    let suspended_reason: Option<&str> = if suspended { Some("age_review") } else { None };

    sqlx::query(
        "INSERT INTO users (
             pubkey, tenant_id, email, email_verified, status,
             suspended_reason, suspended_at, verified_minor, verified_minor_at,
             created_at, updated_at
         )
         VALUES (
             $1, $2, $3, false, $4,
             $5, CASE WHEN $6 THEN NOW() ELSE NULL END,
             $7, CASE WHEN $7 THEN NOW() ELSE NULL END,
             NOW(), NOW()
         )",
    )
    .bind(&pubkey)
    .bind(tenant_id)
    .bind(&email)
    .bind(status)
    .bind(suspended_reason)
    .bind(suspended)
    .bind(verified_minor)
    .execute(pool)
    .await
    .expect("insert test user");

    pubkey
}

#[tokio::test]
#[serial]
async fn returns_only_verified_minor_flag_for_minor_and_non_minor_accounts() {
    let (pool, _state, app) = build_app().await;
    // KEYCAST_SERVICE_TOKEN is explicitly unset to prove the minor-status route does not require it.
    unsafe {
        std::env::set_var("KEYCAST_MINOR_STATUS_READ_TOKEN", MINOR_READ_TOKEN);
        std::env::remove_var("KEYCAST_SERVICE_TOKEN");
    }

    let minor_pubkey = insert_user(&pool, TENANT_ID, true, true).await;
    let adult_pubkey = insert_user(&pool, TENANT_ID, false, false).await;

    for (pubkey, expected_minor) in [(&minor_pubkey, true), (&adult_pubkey, false)] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/admin/users/{pubkey}/minor-status"))
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        let obj = body
            .as_object()
            .expect("minor-status response must be a JSON object");
        assert_eq!(
            obj.len(),
            1,
            "response must carry only verified_minor (no status, suspension, email, or claim fields): {body}"
        );
        assert_eq!(
            obj.get("verified_minor"),
            Some(&Value::Bool(expected_minor))
        );
    }
}

#[tokio::test]
#[serial]
async fn returns_404_for_unknown_pubkey_and_other_tenant() {
    let (pool, state, app) = build_app().await;
    configure_all_tokens();

    let unknown_pubkey = Keys::generate().public_key().to_hex();
    let resp = app
        .clone()
        .oneshot(
            Request::get(format!("/admin/users/{unknown_pubkey}/minor-status"))
                .header("host", "localhost")
                .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Insert a verified minor in a second tenant and verify tenant 1 cannot see it.
    let suffix = &Keys::generate().public_key().to_hex()[..12];
    let other_domain = format!("other-{suffix}.minor-status.test");
    let other_tenant_id: i64 = sqlx::query_scalar(
        "INSERT INTO tenants (domain, name, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind(&other_domain)
    .bind("Other Minor Status Tenant")
    .fetch_one(&pool)
    .await
    .expect("insert second tenant");

    state
        .tenant_cache
        .insert(
            other_domain.clone(),
            Arc::new(Tenant {
                id: other_tenant_id,
                domain: other_domain.clone(),
                name: "Other Minor Status Tenant".to_string(),
                settings: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            }),
        )
        .await;

    let other_tenant_pubkey = insert_user(&pool, other_tenant_id, true, false).await;

    let wrong_tenant_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/admin/users/{other_tenant_pubkey}/minor-status"))
                .header("host", "localhost")
                .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        wrong_tenant_resp.status(),
        StatusCode::NOT_FOUND,
        "minor-status lookup must be scoped to the caller's tenant"
    );

    let right_tenant_resp = app
        .oneshot(
            Request::get(format!("/admin/users/{other_tenant_pubkey}/minor-status"))
                .header("host", &other_domain)
                .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(right_tenant_resp.status(), StatusCode::OK);
    let body = body_json(right_tenant_resp).await;
    assert_eq!(body, serde_json::json!({ "verified_minor": true }));
}

#[tokio::test]
#[serial]
async fn rejects_malformed_pubkeys_with_400() {
    let (_pool, _state, app) = build_app().await;
    configure_all_tokens();

    let uppercase = "A".repeat(64);
    for bad_pubkey in ["not-a-pubkey", uppercase.as_str(), "npub1abcdef"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/admin/users/{bad_pubkey}/minor-status"))
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "malformed pubkey `{bad_pubkey}` must return 400 rather than 404"
        );
    }
}

#[tokio::test]
#[serial]
async fn minor_status_route_rejects_other_service_tokens_and_missing_config() {
    let (pool, _state, app) = build_app().await;
    configure_all_tokens();
    let pubkey = insert_user(&pool, TENANT_ID, true, false).await;

    // Missing Authorization header
    let missing = app
        .clone()
        .oneshot(
            Request::get(format!("/admin/users/{pubkey}/minor-status"))
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    // Every other service token must be rejected on minor-status
    for (label, token) in [
        ("KEYCAST_SERVICE_TOKEN", BROAD_SERVICE_TOKEN),
        ("KEYCAST_DELETION_SERVICE_TOKEN", DELETION_SERVICE_TOKEN),
        (
            "KEYCAST_EMAIL_MARKETING_SERVICE_TOKEN",
            MARKETING_SERVICE_TOKEN,
        ),
        ("arbitrary wrong token", "wrong-token"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/admin/users/{pubkey}/minor-status"))
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{label} must be rejected by GET /admin/users/:pubkey/minor-status"
        );
    }

    // Read-only route rejects mutating HTTP methods
    for method in ["PUT", "POST", "DELETE"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(format!("/admin/users/{pubkey}/minor-status"))
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} /admin/users/:pubkey/minor-status must be 405 Method Not Allowed"
        );
    }

    // Fails closed when KEYCAST_MINOR_STATUS_READ_TOKEN is unset, even if KEYCAST_SERVICE_TOKEN is set
    unsafe {
        std::env::remove_var("KEYCAST_MINOR_STATUS_READ_TOKEN");
        std::env::set_var("KEYCAST_SERVICE_TOKEN", BROAD_SERVICE_TOKEN);
    }
    let unconfigured = app
        .oneshot(
            Request::get(format!("/admin/users/{pubkey}/minor-status"))
                .header("host", "localhost")
                .header("authorization", format!("Bearer {BROAD_SERVICE_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unconfigured.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
#[serial]
async fn minor_status_read_token_is_rejected_by_every_other_service_admin_route() {
    let (pool, _state, app) = build_app().await;
    configure_all_tokens();
    let pubkey = insert_user(&pool, TENANT_ID, true, false).await;

    let other_routes: Vec<(&str, String, Option<&str>)> = vec![
        ("GET", format!("/admin/users/{pubkey}/status"), None),
        (
            "PUT",
            format!("/admin/users/{pubkey}/status"),
            Some(r#"{"status":"suspended"}"#),
        ),
        ("PUT", format!("/admin/users/{pubkey}/verified-minor"), None),
        (
            "DELETE",
            format!("/admin/users/{pubkey}/verified-minor"),
            None,
        ),
        (
            "POST",
            format!("/admin/users/{pubkey}/deletion"),
            Some(r#"{"deletion_request_id":"req-boundary-test"}"#),
        ),
        (
            "POST",
            "/admin/create-minor-account".to_string(),
            Some(r#"{"username":"minor_user"}"#),
        ),
        (
            "POST",
            "/admin/retention/compaction".to_string(),
            Some(r#"{}"#),
        ),
        (
            "POST",
            "/admin/users/batch-lookup".to_string(),
            Some(r#"{"emails":["a@example.com"]}"#),
        ),
        (
            "POST",
            "/admin/users/email-confirmation/batch".to_string(),
            Some(
                r#"{"pubkeys":["0000000000000000000000000000000000000000000000000000000000000000"]}"#,
            ),
        ),
        ("GET", "/admin/email-marketing-consents".to_string(), None),
        (
            "POST",
            "/admin/email-marketing-consents/observed".to_string(),
            Some(r#"{"observations":[]}"#),
        ),
        ("GET", "/admin/email-marketing-deletions".to_string(), None),
        (
            "POST",
            "/admin/email-marketing-deletions/ack".to_string(),
            Some(r#"{"ids":[]}"#),
        ),
        (
            "GET",
            "/admin/email-marketing-email-changes".to_string(),
            None,
        ),
        (
            "POST",
            "/admin/email-marketing-email-changes/ack".to_string(),
            Some(r#"{"ids":[]}"#),
        ),
    ];

    for (method, uri, json_body) in other_routes {
        let mut builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header("host", "localhost")
            .header("authorization", format!("Bearer {MINOR_READ_TOKEN}"));
        let body = if let Some(payload) = json_body {
            builder = builder.header("content-type", "application/json");
            Body::from(payload.to_string())
        } else {
            Body::empty()
        };

        let resp = app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();

        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "KEYCAST_MINOR_STATUS_READ_TOKEN must be rejected by {method} {uri}"
        );
    }
}
