// ABOUTME: Integration coverage for bounded email delivery on POST /api/auth/register
// ABOUTME: Verifies admission refusal, provider failure, Redis bounds, and successful delivery

#![cfg(feature = "integration-tests")]

mod common;

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::{Extension, State},
    http::{HeaderMap, Request, StatusCode},
    middleware,
    routing::post,
    Json, Router,
};
use chrono::Utc;
use keycast_api::{
    api::{
        http::{
            auth::{register, resend_verification, RegisterRequest, ResendVerificationRequest},
            auth_observability::request_id_middleware,
            routes::AuthState,
        },
        tenant::{Tenant, TenantExtractor},
    },
    email_delivery::{EmailAdmissionRefusal, EmailDeliveryConfig, EmailDeliveryService},
    email_service::{DevEmailSender, EmailSendError, EmailSender},
    PrefixedRedis,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tower::ServiceExt;
use uuid::Uuid;

type DeliveryAuditRow = (String, Option<String>, Option<i32>, Option<String>, String);

fn test_tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: 1,
        domain: "localhost".to_string(),
        name: "Test".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

fn build_register_app(auth_state: AuthState, email_delivery: EmailDeliveryService) -> Router {
    let resend_pool = auth_state.state.db.clone();
    let resend_delivery = email_delivery.clone();
    Router::new()
        .route(
            "/api/auth/register",
            post(
                move |headers: HeaderMap, Json(req): Json<RegisterRequest>| {
                    let auth_state = auth_state.clone();
                    let email_delivery = email_delivery.clone();
                    async move {
                        register(
                            test_tenant(),
                            State(auth_state),
                            Extension(email_delivery),
                            headers,
                            Json(req),
                        )
                        .await
                    }
                },
            ),
        )
        .route(
            "/api/auth/resend-verification",
            post(
                move |headers: HeaderMap, Json(req): Json<ResendVerificationRequest>| {
                    let pool = resend_pool.clone();
                    let email_delivery = resend_delivery.clone();
                    async move {
                        resend_verification(
                            test_tenant(),
                            State(pool),
                            Extension(email_delivery),
                            headers,
                            Json(req),
                        )
                        .await
                    }
                },
            ),
        )
        .layer(middleware::from_fn(request_id_middleware))
}

async fn post_resend_verification(
    app: &Router,
    email: &str,
    request_id: &str,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/resend-verification")
                .header("content-type", "application/json")
                .header("x-trace-id", request_id)
                .body(Body::from(json!({ "email": email }).to_string()))
                .expect("build resend-verification request"),
        )
        .await
        .expect("resend-verification request should respond");
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024)
        .await
        .expect("read resend-verification response body");
    let json = serde_json::from_slice(&body).expect("parse resend-verification JSON response");
    (status, json)
}

async fn post_register(
    app: &Router,
    email: &str,
    password: &str,
    request_id: &str,
) -> (StatusCode, HeaderMap, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/register")
                .header("content-type", "application/json")
                .header("x-trace-id", request_id)
                .body(Body::from(
                    json!({
                        "email": email,
                        "password": password,
                    })
                    .to_string(),
                ))
                .expect("build register request"),
        )
        .await
        .expect("register request should respond");
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 16 * 1024)
        .await
        .expect("read response body");
    let json = serde_json::from_slice(&body).expect("parse JSON response");
    (status, headers, json)
}

async fn cleanup_user_and_events(pool: &PgPool, email: &str, request_ids: &[&str]) {
    for request_id in request_ids {
        sqlx::query("DELETE FROM auth_events WHERE request_id = $1")
            .bind(request_id)
            .execute(pool)
            .await
            .expect("delete auth_events");
    }
    sqlx::query(
        "DELETE FROM personal_keys WHERE user_pubkey IN (SELECT pubkey FROM users WHERE email = $1 AND tenant_id = 1)",
    )
    .bind(email)
    .execute(pool)
    .await
    .expect("delete personal_keys");
    sqlx::query("DELETE FROM users WHERE email = $1 AND tenant_id = 1")
        .bind(email)
        .execute(pool)
        .await
        .expect("delete users");
}

struct FailingVerificationSender {
    attempts: AtomicUsize,
}

impl FailingVerificationSender {
    fn new() -> Self {
        Self {
            attempts: AtomicUsize::new(0),
        }
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl EmailSender for FailingVerificationSender {
    async fn send_verification_email(
        &self,
        _to_email: &str,
        _verification_token: &str,
        _pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(EmailSendError::Unavailable)
    }

    async fn send_password_reset_email(
        &self,
        _to_email: &str,
        _reset_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_email(
        &self,
        _to_email: &str,
        _claim_url: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_confirmation(
        &self,
        _to_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_confirmation(
        &self,
        _to_new_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_notification(
        &self,
        _to_old_email: &str,
        _new_email: &str,
        _confirm_token: &str,
        _cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_account_linked(
        &self,
        _to_email: &str,
        _provider_name: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_mailbox_code(
        &self,
        _email: &str,
        _code: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }
}

#[tokio::test]
async fn browser_registration_delivers_verification_email_and_records_audit_events() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let sender = Arc::new(DevEmailSender::new());
    sender.clear_captured_emails();
    let delivery = EmailDeliveryService::unrestricted_for_tests(sender.clone());
    let app = build_register_app(auth_state, delivery);

    let email = format!("register-ok-{}@example.com", Uuid::new_v4());
    let request_id = format!("trace-{}", Uuid::new_v4());
    let (status, _headers, body) =
        post_register(&app, &email, "violet otters share teacups", &request_id).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["verification_required"], true);
    assert_eq!(body["email"], email);
    let pubkey = body["pubkey"].as_str().expect("pubkey in response");

    let stored_token: Option<String> = sqlx::query_scalar(
        "SELECT email_verification_token FROM users WHERE pubkey = $1 AND tenant_id = 1",
    )
    .bind(pubkey)
    .fetch_one(&pool)
    .await
    .expect("read stored verification token");
    let stored_token = stored_token.expect("verification token should be stored");

    let captured = sender.get_captured_emails();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].to, email);
    assert!(
        captured[0]
            .verification_url
            .as_deref()
            .is_some_and(|url| url.contains(&stored_token)),
        "verification email should contain the persisted verification token"
    );

    let events: Vec<DeliveryAuditRow> = sqlx::query_as(
        "SELECT outcome, reason_code, http_status, pubkey, metadata_json->>'purpose'
         FROM auth_events
         WHERE request_id = $1 AND endpoint = '/api/auth/register' AND event_type = 'email_delivery'
         ORDER BY id ASC",
    )
    .bind(&request_id)
    .fetch_all(&pool)
    .await
    .expect("read email_delivery auth events");

    assert_eq!(
        events,
        vec![
            (
                "admitted".to_string(),
                None,
                Some(200),
                Some(pubkey.to_string()),
                "registration_verification".to_string(),
            ),
            (
                "success".to_string(),
                Some("accepted".to_string()),
                Some(200),
                Some(pubkey.to_string()),
                "registration_verification".to_string(),
            ),
        ]
    );

    cleanup_user_and_events(&pool, &email, &[&request_id]).await;
}

#[tokio::test]
async fn browser_registration_admission_refusal_skips_account_creation_and_provider() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let sender = Arc::new(DevEmailSender::new());
    sender.clear_captured_emails();
    let delivery = EmailDeliveryService::denying_for_tests(
        sender.clone(),
        EmailAdmissionRefusal::DestinationCooldown,
    );
    let app = build_register_app(auth_state, delivery);

    let email = format!("register-denied-{}@example.com", Uuid::new_v4());
    let request_id = format!("trace-{}", Uuid::new_v4());
    let (status, headers, body) =
        post_register(&app, &email, "violet otters share teacups", &request_id).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        headers
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("300")
    );
    assert!(body["error"].is_string());
    assert!(sender.get_captured_emails().is_empty());

    let user_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND tenant_id = 1)")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("check user existence");
    assert!(
        !user_exists,
        "admission refusal must not persist a user or verification token"
    );

    let event: DeliveryAuditRow = sqlx::query_as(
        "SELECT outcome, reason_code, http_status, pubkey, metadata_json->>'purpose'
         FROM auth_events
         WHERE request_id = $1 AND endpoint = '/api/auth/register' AND event_type = 'email_delivery'",
    )
    .bind(&request_id)
    .fetch_one(&pool)
    .await
    .expect("suppressed delivery event");
    assert_eq!(
        event,
        (
            "suppressed".to_string(),
            Some("destination_cooldown".to_string()),
            Some(503),
            None,
            "registration_verification".to_string(),
        )
    );

    cleanup_user_and_events(&pool, &email, &[&request_id]).await;
}

#[tokio::test]
async fn browser_registration_provider_failure_records_typed_outcome_and_preserves_token() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let sender = Arc::new(FailingVerificationSender::new());
    let delivery = EmailDeliveryService::unrestricted_for_tests(sender.clone());
    let app = build_register_app(auth_state, delivery);

    let email = format!("register-provider-fail-{}@example.com", Uuid::new_v4());
    let first_request_id = format!("trace-{}", Uuid::new_v4());
    let (status, _headers, body) = post_register(
        &app,
        &email,
        "violet otters share teacups",
        &first_request_id,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["verification_required"], true);
    assert_eq!(sender.attempts(), 1);
    let pubkey = body["pubkey"].as_str().expect("pubkey in response");

    let (stored_token, sent_at): (Option<String>, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT email_verification_token, email_verification_sent_at
         FROM users WHERE pubkey = $1 AND tenant_id = 1",
    )
    .bind(pubkey)
    .fetch_one(&pool)
    .await
    .expect("read user verification columns");
    let stored_token = stored_token.expect("verification token should persist for resend");
    assert!(
        sent_at.is_none(),
        "failed initial send should not block immediate resend-verification retry"
    );

    let events: Vec<(String, Option<String>, Option<i32>)> = sqlx::query_as(
        "SELECT outcome, reason_code, http_status
         FROM auth_events
         WHERE request_id = $1 AND endpoint = '/api/auth/register' AND event_type = 'email_delivery'
         ORDER BY id ASC",
    )
    .bind(&first_request_id)
    .fetch_all(&pool)
    .await
    .expect("read email_delivery events");
    assert_eq!(
        events,
        vec![
            ("admitted".to_string(), None, Some(200)),
            (
                "failure".to_string(),
                Some("unavailable".to_string()),
                Some(200),
            ),
        ]
    );

    // Repeating registration for the already-created email returns 409 without rotating the token or calling the provider.
    let retry_request_id = format!("trace-{}", Uuid::new_v4());
    let (retry_status, _retry_headers, retry_body) = post_register(
        &app,
        &email,
        "violet otters share teacups",
        &retry_request_id,
    )
    .await;
    assert_eq!(retry_status, StatusCode::CONFLICT);
    assert_eq!(retry_body["code"], "EMAIL_ALREADY_EXISTS");
    assert_eq!(sender.attempts(), 1);

    let token_after_retry: Option<String> = sqlx::query_scalar(
        "SELECT email_verification_token FROM users WHERE pubkey = $1 AND tenant_id = 1",
    )
    .bind(pubkey)
    .fetch_one(&pool)
    .await
    .expect("read token after duplicate attempt");
    assert_eq!(token_after_retry.as_deref(), Some(stored_token.as_str()));

    cleanup_user_and_events(&pool, &email, &[&first_request_id, &retry_request_id]).await;
}

#[tokio::test]
async fn browser_registration_enforces_shared_global_bounds() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let redis_url = std::env::var("TEST_REDIS_URL").expect("dedicated test Redis required");
    let redis = redis::aio::ConnectionManager::new(
        redis::Client::open(redis_url).expect("parse TEST_REDIS_URL"),
    )
    .await
    .expect("connect test Redis");
    let prefixed_redis = PrefixedRedis::new(
        redis,
        Some(format!("register-email-bounds:{}", Uuid::new_v4())),
    );

    let sender = Arc::new(DevEmailSender::new());
    sender.clear_captured_emails();
    let delivery = EmailDeliveryService::new(
        prefixed_redis,
        sender.clone(),
        EmailDeliveryConfig {
            global_limit: 1,
            global_window: Duration::from_secs(60),
            ..EmailDeliveryConfig::default()
        },
    );
    let app = build_register_app(auth_state, delivery);

    let first_email = format!("register-bound-1-{}@example.com", Uuid::new_v4());
    let second_email = format!("register-bound-2-{}@example.com", Uuid::new_v4());
    let first_request_id = format!("trace-{}", Uuid::new_v4());
    let second_request_id = format!("trace-{}", Uuid::new_v4());

    let (first_status, _, _) = post_register(
        &app,
        &first_email,
        "violet otters share teacups",
        &first_request_id,
    )
    .await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(sender.get_captured_emails().len(), 1);

    let (second_status, second_headers, _) = post_register(
        &app,
        &second_email,
        "violet otters share teacups",
        &second_request_id,
    )
    .await;
    assert_eq!(second_status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(second_headers.contains_key("retry-after"));
    assert_eq!(sender.get_captured_emails().len(), 1);

    let second_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND tenant_id = 1)")
            .bind(&second_email)
            .fetch_one(&pool)
            .await
            .expect("check second user existence");
    assert!(
        !second_exists,
        "global-limit suppression must prevent creating a second unverified account"
    );

    let suppressed: (String, Option<String>) = sqlx::query_as(
        "SELECT outcome, reason_code
         FROM auth_events
         WHERE request_id = $1 AND endpoint = '/api/auth/register' AND event_type = 'email_delivery'",
    )
    .bind(&second_request_id)
    .fetch_one(&pool)
    .await
    .expect("read global_volume suppression event");
    assert_eq!(
        suppressed,
        ("suppressed".to_string(), Some("global_volume".to_string()))
    );

    cleanup_user_and_events(&pool, &first_email, &[&first_request_id]).await;
    cleanup_user_and_events(&pool, &second_email, &[&second_request_id]).await;
}

struct FailFirstThenSucceedSender {
    attempts: AtomicUsize,
}

impl FailFirstThenSucceedSender {
    fn new() -> Self {
        Self {
            attempts: AtomicUsize::new(0),
        }
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl EmailSender for FailFirstThenSucceedSender {
    async fn send_verification_email(
        &self,
        _to_email: &str,
        _verification_token: &str,
        _pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(EmailSendError::Unavailable)
        } else {
            Ok(())
        }
    }

    async fn send_password_reset_email(
        &self,
        _to_email: &str,
        _reset_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_email(
        &self,
        _to_email: &str,
        _claim_url: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_confirmation(
        &self,
        _to_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_confirmation(
        &self,
        _to_new_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_notification(
        &self,
        _to_old_email: &str,
        _new_email: &str,
        _confirm_token: &str,
        _cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_account_linked(
        &self,
        _to_email: &str,
        _provider_name: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_mailbox_code(
        &self,
        _email: &str,
        _code: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }
}

struct SlowVerificationSender {
    delay: Duration,
    attempts: AtomicUsize,
    started: Arc<tokio::sync::Notify>,
}

impl SlowVerificationSender {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            attempts: AtomicUsize::new(0),
            started: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl EmailSender for SlowVerificationSender {
    async fn send_verification_email(
        &self,
        _to_email: &str,
        _verification_token: &str,
        _pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.started.notify_waiters();
        tokio::time::sleep(self.delay).await;
        Ok(())
    }

    async fn send_password_reset_email(
        &self,
        _to_email: &str,
        _reset_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_email(
        &self,
        _to_email: &str,
        _claim_url: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_claim_confirmation(
        &self,
        _to_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_confirmation(
        &self,
        _to_new_email: &str,
        _confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_email_change_notification(
        &self,
        _to_old_email: &str,
        _new_email: &str,
        _confirm_token: &str,
        _cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_account_linked(
        &self,
        _to_email: &str,
        _provider_name: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }

    async fn send_social_mailbox_code(
        &self,
        _email: &str,
        _code: &str,
    ) -> Result<(), EmailSendError> {
        Ok(())
    }
}

async fn connect_prefixed_test_redis(namespace: &str) -> PrefixedRedis {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("dedicated test Redis required");
    let redis = redis::aio::ConnectionManager::new(
        redis::Client::open(redis_url).expect("parse TEST_REDIS_URL"),
    )
    .await
    .expect("connect test Redis");
    PrefixedRedis::new(redis, Some(format!("{namespace}:{}", Uuid::new_v4())))
}

#[tokio::test]
async fn browser_registration_provider_failure_allows_immediate_resend_verification_with_redis() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let prefixed_redis = connect_prefixed_test_redis("register-fail-resend").await;
    let sender = Arc::new(FailFirstThenSucceedSender::new());
    let delivery = EmailDeliveryService::new(
        prefixed_redis,
        sender.clone(),
        EmailDeliveryConfig::default(),
    );
    let app = build_register_app(auth_state, delivery);

    let email = format!("register-retry-{}@example.com", Uuid::new_v4());
    let register_req_id = format!("trace-{}", Uuid::new_v4());
    let resend_req_id = format!("trace-{}", Uuid::new_v4());

    let (status, _, _) = post_register(
        &app,
        &email,
        "violet otters share teacups",
        &register_req_id,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sender.attempts(), 1);

    let (resend_status, resend_body) = post_resend_verification(&app, &email, &resend_req_id).await;
    assert_eq!(resend_status, StatusCode::OK);
    assert_eq!(resend_body["success"], true);

    // resend_verification sends in a spawned task; poll briefly for the provider call to land.
    for _ in 0..40 {
        if sender.attempts() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        sender.attempts(),
        2,
        "immediate resend after failed initial registration send must not be blocked by registration cooldown"
    );

    cleanup_user_and_events(&pool, &email, &[&register_req_id, &resend_req_id]).await;
}

#[tokio::test]
async fn anonymous_resend_verification_cannot_block_new_browser_registration() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let prefixed_redis = connect_prefixed_test_redis("resend-does-not-block-register").await;
    let sender = Arc::new(DevEmailSender::new());
    sender.clear_captured_emails();
    let delivery = EmailDeliveryService::new(
        prefixed_redis,
        sender.clone(),
        EmailDeliveryConfig::default(),
    );
    let app = build_register_app(auth_state, delivery);

    let email = format!("register-victim-{}@example.com", Uuid::new_v4());
    let resend_req_id = format!("trace-{}", Uuid::new_v4());
    let register_req_id = format!("trace-{}", Uuid::new_v4());

    let (resend_status, resend_body) = post_resend_verification(&app, &email, &resend_req_id).await;
    assert_eq!(resend_status, StatusCode::OK);
    assert_eq!(resend_body["success"], true);
    assert!(sender.get_captured_emails().is_empty());

    let (register_status, _, register_body) = post_register(
        &app,
        &email,
        "violet otters share teacups",
        &register_req_id,
    )
    .await;
    assert_eq!(
        register_status,
        StatusCode::OK,
        "unauthenticated resend for an unregistered address must not block registration"
    );
    assert_eq!(register_body["success"], true);
    assert_eq!(sender.get_captured_emails().len(), 1);

    cleanup_user_and_events(&pool, &email, &[&resend_req_id, &register_req_id]).await;
}

#[tokio::test]
async fn browser_registration_client_disconnect_releases_provider_reservation() {
    let pool = common::setup_test_db().await;
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    producer.abort();

    let prefixed_redis = connect_prefixed_test_redis("register-disconnect-release").await;
    let sender = Arc::new(SlowVerificationSender::new(Duration::from_millis(250)));
    let delivery = EmailDeliveryService::new(
        prefixed_redis,
        sender.clone(),
        EmailDeliveryConfig {
            provider_in_flight_limit: 1,
            ..EmailDeliveryConfig::default()
        },
    );
    let app = build_register_app(auth_state, delivery);

    let first_email = format!("register-drop-1-{}@example.com", Uuid::new_v4());
    let second_email = format!("register-drop-2-{}@example.com", Uuid::new_v4());
    let first_req_id = format!("trace-{}", Uuid::new_v4());
    let second_req_id = format!("trace-{}", Uuid::new_v4());

    let started = sender.started.notified();
    let app_clone = app.clone();
    let first_email_clone = first_email.clone();
    let first_req_id_clone = first_req_id.clone();
    let first_handle = tokio::spawn(async move {
        post_register(
            &app_clone,
            &first_email_clone,
            "violet otters share teacups",
            &first_req_id_clone,
        )
        .await
    });

    // Wait until the provider send is in flight, then drop the client request future.
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .expect("first provider send should start");
    first_handle.abort();
    let _ = first_handle.await;

    // Wait for the detached delivery task to finish sending and release its reservation.
    tokio::time::sleep(Duration::from_millis(450)).await;

    let (second_status, _, _) = post_register(
        &app,
        &second_email,
        "violet otters share teacups",
        &second_req_id,
    )
    .await;
    assert_eq!(
        second_status,
        StatusCode::OK,
        "provider reservation must be released after a client disconnect mid-send"
    );
    assert_eq!(sender.attempts(), 2);

    cleanup_user_and_events(&pool, &first_email, &[&first_req_id]).await;
    cleanup_user_and_events(&pool, &second_email, &[&second_req_id]).await;
}
