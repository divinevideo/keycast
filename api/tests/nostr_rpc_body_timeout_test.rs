// ABOUTME: Integration tests for POST /api/nostr request-body deadline, timeout metrics, and 4xx parity.
// ABOUTME: Uses streaming Axum bodies through the production api_routes stack under paused Tokio time.

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{
        header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST},
        Request, StatusCode,
    },
    Router,
};
use chrono::Utc;
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use keycast_api::activity_log::ActivityLogger;
use keycast_api::api::{
    http::{auth::generate_server_signed_ucan, routes::api_routes},
    tenant::Tenant,
};
use keycast_api::email_delivery::EmailDeliveryService;
use keycast_api::handlers::http_rpc_handler::new_http_handler_cache;
use keycast_api::state::{KeycastState, KEYCAST_STATE};
use keycast_api::BcryptAdmission;
use keycast_core::encryption::{KeyManager, KeyManagerError};
use keycast_core::metrics::METRICS;
use keycast_core::request_bounds::{HTTP_RPC_HANDLER_TIMEOUT, SQLX_ACQUIRE_TIMEOUT};
use keycast_core::secret_pool::SecretPool;
use moka::future::Cache;
use nostr_sdk::Keys;
use serial_test::serial;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use tracing::{Event, Subscriber};
use tracing_subscriber::{
    layer::{Context, SubscriberExt},
    Layer,
};
use zeroize::Zeroizing;

struct NoopKeyManager;

#[async_trait]
impl KeyManager for NoopKeyManager {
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

const TEST_HOST: &str = "login.divine.video";
const OUTER_BACKSTOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
struct CapturedWarnings {
    events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

impl CapturedWarnings {
    fn snapshot(&self) -> Vec<BTreeMap<String, String>> {
        self.events.lock().expect("captured warnings lock").clone()
    }
}

struct WarningCaptureLayer {
    captured: CapturedWarnings,
}

struct FieldVisitor {
    fields: BTreeMap<String, String>,
}

impl tracing::field::Visit for FieldVisitor {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

impl<S: Subscriber> Layer<S> for WarningCaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        let mut visitor = FieldVisitor {
            fields: BTreeMap::new(),
        };
        event.record(&mut visitor);
        self.captured
            .events
            .lock()
            .expect("captured warnings lock")
            .push(visitor.fields);
    }
}

fn build_test_state(pool: PgPool) -> Arc<KeycastState> {
    let key_manager: Arc<Box<dyn KeyManager>> = Arc::new(Box::new(NoopKeyManager));
    let bcrypt = BcryptAdmission::new(1, Duration::from_secs(1));
    let secret_pool = SecretPool::new(1);
    let tenant_cache = Cache::builder().max_capacity(10).build();

    Arc::new(KeycastState {
        db: pool,
        key_manager,
        signer_handlers: None,
        http_handler_cache: new_http_handler_cache(),
        account_status_cache: keycast_api::state::new_account_status_cache(),
        moderation_pubkeys: Vec::new().into(),
        server_keys: Keys::generate(),
        tenant_cache,
        bcrypt,
        redis: None,
        secret_pool: secret_pool.receiver(),
        activity_logger: ActivityLogger::disabled(),
    })
}

async fn ensure_global_tenant_cache(state: &Arc<KeycastState>) {
    let global_state = KEYCAST_STATE.get_or_init(|| Arc::clone(state));
    let tenant = Arc::new(Tenant {
        id: 1,
        domain: TEST_HOST.to_string(),
        name: "Test Tenant".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    });
    global_state
        .tenant_cache
        .insert(TEST_HOST.to_string(), tenant)
        .await;
}

async fn build_nostr_rpc_app(pool: PgPool) -> (Router, Arc<KeycastState>) {
    let state = build_test_state(pool.clone());
    ensure_global_tenant_cache(&state).await;
    let email_delivery = EmailDeliveryService::unrestricted_for_tests(Arc::new(
        keycast_api::email_service::DevEmailSender::new(),
    ));
    let app = api_routes(
        pool,
        Arc::clone(&state),
        email_delivery,
        CorsLayer::new(),
        CorsLayer::new(),
        None,
    );
    (app, state)
}

fn prometheus_metric_value(metrics_text: &str, metric_prefix: &str) -> u64 {
    metrics_text
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix(metric_prefix)?;
            rest.trim().parse::<u64>().ok()
        })
        .unwrap_or(0)
}

#[tokio::test]
#[serial]
async fn hung_streaming_body_times_out_at_handler_deadline_with_body_read_metrics_and_warn() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://postgres:password@127.0.0.1:1/keycast_test")
        .expect("lazy pool");
    let (app, _state) = build_nostr_rpc_app(pool).await;

    let before_body_read_timeouts = METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed);
    let before_handler_timeouts = METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed);
    let before_backstop_timeouts = METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed);
    let before_metrics = METRICS.to_prometheus();
    let before_body_read_timeout_hist = prometheus_metric_value(
        &before_metrics,
        "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"timeout\"} ",
    );
    let before_request_unknown_timeout = prometheus_metric_value(
        &before_metrics,
        "keycast_http_rpc_request_duration_seconds_count{method=\"unknown\",outcome=\"timeout\"} ",
    );

    let captured = CapturedWarnings::default();
    let subscriber = tracing_subscriber::registry().with(WarningCaptureLayer {
        captured: captured.clone(),
    });
    let _guard = tracing::subscriber::set_default(subscriber);

    let secret_token = "super-secret-bearer-token-should-never-be-logged";
    let stalled_stream = stream::once(async {
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{\"method\":"))
    })
    .chain(stream::pending());

    let started = tokio::time::Instant::now();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, "42")
                .header(AUTHORIZATION, format!("Bearer {secret_token}"))
                .body(Body::from_stream(stalled_stream))
                .expect("request"),
        )
        .await
        .expect("response");
    let elapsed = started.elapsed();

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(
        elapsed >= HTTP_RPC_HANDLER_TIMEOUT && elapsed < OUTER_BACKSTOP_TIMEOUT,
        "expected timeout at handler deadline ({HTTP_RPC_HANDLER_TIMEOUT:?}) before outer backstop ({OUTER_BACKSTOP_TIMEOUT:?}), got {elapsed:?}"
    );

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json error body");
    assert_eq!(
        json["error"],
        format!(
            "RPC request timed out after {}s",
            HTTP_RPC_HANDLER_TIMEOUT.as_secs()
        )
    );

    assert_eq!(
        METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed),
        before_body_read_timeouts + 1
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed),
        before_handler_timeouts
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed),
        before_backstop_timeouts
    );

    let after_metrics = METRICS.to_prometheus();
    assert_eq!(
        prometheus_metric_value(
            &after_metrics,
            "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"timeout\"} ",
        ),
        before_body_read_timeout_hist + 1
    );
    assert_eq!(
        prometheus_metric_value(
            &after_metrics,
            "keycast_http_rpc_request_duration_seconds_count{method=\"unknown\",outcome=\"timeout\"} ",
        ),
        before_request_unknown_timeout + 1
    );

    let warnings = captured.snapshot();
    let warn = warnings
        .iter()
        .find(|fields| fields.get("stage").map(String::as_str) == Some("body_read"))
        .expect("expected structured tracing::warn! with stage=body_read");
    assert_eq!(warn.get("content_length").map(String::as_str), Some("42"));
    let elapsed_ms: u64 = warn
        .get("elapsed_ms")
        .expect("elapsed_ms field")
        .parse()
        .expect("elapsed_ms u64");
    assert!(elapsed_ms >= HTTP_RPC_HANDLER_TIMEOUT.as_millis() as u64);
    assert!(!warn.contains_key("method"));
    for value in warn.values() {
        assert!(!value.contains(secret_token));
        assert!(!value.contains("{\"method\":"));
    }
}

#[tokio::test]
#[serial]
async fn slow_body_upload_shares_deadline_with_handler_and_records_duration() {
    // Accept TCP connections and hold them open without speaking Postgres so
    // the cold cache-miss query blocks longer than the remaining 0.5s budget
    // (SQLX_ACQUIRE_TIMEOUT is 1.5s).
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling listener");
    let addr = listener.local_addr().expect("listener addr");
    let accept_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            sockets.push(socket);
        }
    });

    let pool = PgPoolOptions::new()
        .acquire_timeout(SQLX_ACQUIRE_TIMEOUT)
        .connect_lazy(&format!("postgres://postgres:password@{addr}/keycast_test"))
        .expect("lazy pool");
    let (app, _state) = build_nostr_rpc_app(pool).await;

    let user_keys = Keys::generate();
    let user_pubkey_hex = user_keys.public_key().to_hex();
    let bunker_keys = Keys::generate();
    let bunker_pubkey_hex = bunker_keys.public_key().to_hex();
    let token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        "test@example.com",
        "https://client.example",
        Some(&bunker_pubkey_hex),
        &user_keys,
        false,
        None,
        None,
    )
    .await
    .expect("generate UCAN");

    let before_body_read_timeouts = METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed);
    let before_handler_timeouts = METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed);
    let before_backstop_timeouts = METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed);
    let before_metrics = METRICS.to_prometheus();
    let before_body_read_success = prometheus_metric_value(
        &before_metrics,
        "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"success\"} ",
    );
    let before_request_timeout = prometheus_metric_value(
        &before_metrics,
        "keycast_http_rpc_request_duration_seconds_count{method=\"get_public_key\",outcome=\"timeout\"} ",
    );

    let captured = CapturedWarnings::default();
    let subscriber = tracing_subscriber::registry().with(WarningCaptureLayer {
        captured: captured.clone(),
    });
    let _guard = tracing::subscriber::set_default(subscriber);

    let payload = br#"{"method":"get_public_key","params":[]}"#;
    let body_delay = HTTP_RPC_HANDLER_TIMEOUT - Duration::from_millis(500);
    let slow_stream = stream::once(async move {
        tokio::time::sleep(body_delay).await;
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(payload))
    });

    let started = tokio::time::Instant::now();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, payload.len().to_string())
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from_stream(slow_stream))
                .expect("request"),
        )
        .await
        .expect("response");
    let elapsed = started.elapsed();

    accept_task.abort();

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(
        elapsed >= HTTP_RPC_HANDLER_TIMEOUT && elapsed < OUTER_BACKSTOP_TIMEOUT,
        "expected shared handler deadline ({HTTP_RPC_HANDLER_TIMEOUT:?}) before outer backstop ({OUTER_BACKSTOP_TIMEOUT:?}), got {elapsed:?}"
    );

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json error body");
    assert_eq!(
        json["error"],
        format!(
            "RPC request timed out after {}s",
            HTTP_RPC_HANDLER_TIMEOUT.as_secs()
        )
    );

    assert_eq!(
        METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed),
        before_body_read_timeouts
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed),
        before_handler_timeouts + 1
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed),
        before_backstop_timeouts
    );

    let after_metrics = METRICS.to_prometheus();
    assert_eq!(
        prometheus_metric_value(
            &after_metrics,
            "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"success\"} ",
        ),
        before_body_read_success + 1
    );
    assert_eq!(
        prometheus_metric_value(
            &after_metrics,
            "keycast_http_rpc_request_duration_seconds_count{method=\"get_public_key\",outcome=\"timeout\"} ",
        ),
        before_request_timeout + 1
    );

    let warnings = captured.snapshot();
    let warn = warnings
        .iter()
        .find(|fields| fields.get("stage").map(String::as_str) == Some("handler"))
        .expect("expected structured tracing::warn! with stage=handler");
    assert_eq!(
        warn.get("method").map(String::as_str),
        Some("get_public_key")
    );
    assert_eq!(
        warn.get("content_length").map(String::as_str),
        Some(payload.len().to_string().as_str())
    );
    let elapsed_ms: u64 = warn
        .get("elapsed_ms")
        .expect("elapsed_ms field")
        .parse()
        .expect("elapsed_ms u64");
    assert!(elapsed_ms >= HTTP_RPC_HANDLER_TIMEOUT.as_millis() as u64);
    for value in warn.values() {
        assert!(!value.contains(&token));
        assert!(!value.contains(&user_pubkey_hex));
        assert!(!value.contains(&bunker_pubkey_hex));
    }
}

#[tokio::test]
#[serial]
async fn nostr_rpc_preserves_4xx_status_parity_for_body_validation() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://postgres:password@127.0.0.1:1/keycast_test")
        .expect("lazy pool");
    let (app, _state) = build_nostr_rpc_app(pool).await;

    let before_body_read_timeouts = METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed);
    let before_handler_timeouts = METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed);
    let before_backstop_timeouts = METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed);
    let before_client_errors = prometheus_metric_value(
        &METRICS.to_prometheus(),
        "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"client_error\"} ",
    );

    // 1. Oversized (> 2 MiB) JSON body -> 413 Payload Too Large
    let oversized_padding = "a".repeat(2 * 1024 * 1024 + 1);
    let oversized_body =
        format!(r#"{{"method":"get_public_key","params":["{oversized_padding}"]}}"#);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(oversized_body))
                .expect("oversized request"),
        )
        .await
        .expect("oversized response");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Wrong Content-Type -> 415 Unsupported Media Type
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"method":"get_public_key","params":[]}"#))
                .expect("wrong content-type request"),
        )
        .await
        .expect("wrong content-type response");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Missing Content-Type -> 415 Unsupported Media Type
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .body(Body::from(r#"{"method":"get_public_key","params":[]}"#))
                .expect("missing content-type request"),
        )
        .await
        .expect("missing content-type response");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 4. Malformed JSON syntax -> 400 Bad Request
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{not valid json"))
                .expect("malformed json request"),
        )
        .await
        .expect("malformed json response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 5. Valid JSON missing required `method` field -> 422 Unprocessable Entity
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/nostr")
                .header(HOST, TEST_HOST)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("missing method request"),
        )
        .await
        .expect("missing method response");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let after_client_errors = prometheus_metric_value(
        &METRICS.to_prometheus(),
        "keycast_http_rpc_body_read_duration_seconds_count{outcome=\"client_error\"} ",
    );
    assert_eq!(after_client_errors, before_client_errors + 5);
    assert_eq!(
        METRICS.http_rpc_timeouts_body_read.load(Ordering::Relaxed),
        before_body_read_timeouts
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_handler.load(Ordering::Relaxed),
        before_handler_timeouts
    );
    assert_eq!(
        METRICS.http_rpc_timeouts_backstop.load(Ordering::Relaxed),
        before_backstop_timeouts
    );
}
