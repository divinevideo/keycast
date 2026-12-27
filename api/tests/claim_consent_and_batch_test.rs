// ABOUTME: Integration tests for email-marketing consent capture and batch attribution on account claims
// ABOUTME: Verifies GET /api/claim renders unchecked opt-in, POST+confirm records tri-state consent, and stats filter by batch

#![cfg(feature = "integration-tests")]

mod common;

use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, Request, StatusCode},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use keycast_api::{
    api::{
        extractors::UcanAuth,
        http::{
            admin::{self, CreateClaimTokenRequest, GetClaimTokenStatsQuery},
            claim,
            routes::AuthState,
        },
        tenant::{Tenant, TenantExtractor},
    },
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
};
use keycast_core::repositories::{ClaimTokenRepository, UserRepository};
use nostr_sdk::{Keys, ToBech32};
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;

const TENANT_ID: i64 = 1;

fn test_tenant() -> TenantExtractor {
    TenantExtractor(Arc::new(Tenant {
        id: TENANT_ID,
        domain: "localhost".to_string(),
        name: "Test".to_string(),
        settings: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }))
}

fn admin_auth(actor: &str) -> UcanAuth {
    UcanAuth {
        pubkey: actor.to_string(),
        admin_role: Some("full".to_string()),
    }
}

fn ensure_server_nsec() {
    if std::env::var("SERVER_NSEC").is_err() {
        let keys = Keys::generate();
        std::env::set_var(
            "SERVER_NSEC",
            keys.secret_key().to_bech32().expect("bech32 nsec"),
        );
    }
}

fn build_claim_app(auth_state: AuthState) -> Router {
    let get_state = auth_state.clone();
    let post_state = auth_state.clone();
    let confirm_state = auth_state;
    let delivery = EmailDeliveryService::unrestricted_for_tests(Arc::new(DevEmailSender::new()));

    Router::new()
        .route(
            "/api/claim",
            get(move |Query(params): Query<claim::ClaimQuery>| {
                let state = get_state.clone();
                async move { claim::claim_get(test_tenant(), State(state), Query(params)).await }
            })
            .post(
                move |headers: axum::http::HeaderMap,
                      axum::extract::Extension(email_delivery): axum::extract::Extension<
                    EmailDeliveryService,
                >,
                      axum::extract::Form(form): axum::extract::Form<claim::ClaimForm>| {
                    let state = post_state.clone();
                    async move {
                        claim::claim_post(
                            test_tenant(),
                            State(state),
                            axum::extract::Extension(email_delivery),
                            headers,
                            axum::extract::Form(form),
                        )
                        .await
                    }
                },
            ),
        )
        .route(
            "/api/claim/confirm",
            post(
                move |headers: axum::http::HeaderMap,
                      axum::extract::Form(form): axum::extract::Form<
                    claim::ClaimConfirmationForm,
                >| {
                    let state = confirm_state.clone();
                    async move {
                        claim::claim_confirm_post(
                            test_tenant(),
                            State(state),
                            headers,
                            axum::extract::Form(form),
                        )
                        .await
                    }
                },
            ),
        )
        .layer(axum::extract::Extension(delivery))
}

async fn create_preloaded_user_and_token(pool: &PgPool, vine_id: &str) -> (String, String) {
    let pubkey = Keys::generate().public_key().to_hex();
    UserRepository::new(pool.clone())
        .create_preloaded_user(
            &pubkey,
            TENANT_ID,
            vine_id,
            &format!("user_{}", &pubkey[..8]),
            Some("Test Creator"),
            b"synthetic-key",
        )
        .await
        .expect("create preloaded user");
    let token = Keys::generate().public_key().to_hex();
    ClaimTokenRepository::new(pool.clone())
        .create(&token, &pubkey, None, TENANT_ID)
        .await
        .expect("create claim token");
    (pubkey, token)
}

async fn read_consent(
    pool: &PgPool,
    pubkey: &str,
) -> (String, Option<DateTime<Utc>>, Option<String>) {
    sqlx::query_as(
        "SELECT email_marketing_consent, email_marketing_consent_at, email_marketing_consent_source
         FROM users
         WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(pubkey)
    .bind(TENANT_ID)
    .fetch_one(pool)
    .await
    .expect("read consent columns")
}

async fn submit_and_confirm_claim(
    app: &Router,
    pool: &PgPool,
    token: &str,
    email: &str,
    extra_form_fields: &str,
) {
    let mut body = format!(
        "token={}&email={}&password=correct-horse-battery&password_confirmation=correct-horse-battery",
        token, email
    );
    if !extra_form_fields.is_empty() {
        body.push('&');
        body.push_str(extra_form_fields);
    }

    let post_resp = app
        .clone()
        .oneshot(
            Request::post("/api/claim")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);

    let confirmation_token: String = sqlx::query_scalar(
        "SELECT confirmation_token FROM account_claim_tokens WHERE token = $1 AND tenant_id = $2",
    )
    .bind(token)
    .bind(TENANT_ID)
    .fetch_one(pool)
    .await
    .expect("read confirmation token");

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::post("/api/claim/confirm")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={}", confirmation_token)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "../database/migrations")]
async fn claim_get_renders_unchecked_marketing_consent_checkbox(pool: PgPool) {
    common::assert_test_database_url();
    let (_pubkey, token) = create_preloaded_user_and_token(&pool, "vine-get-form").await;
    let (auth_state, _producer) = common::create_test_auth_state(pool);
    let app = build_claim_app(auth_state);

    let resp = app
        .oneshot(
            Request::get(format!("/api/claim?token={}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body_bytes.to_vec()).unwrap();

    assert!(html.contains(r#"name="marketing_consent_presented" value="1""#));
    assert!(html.contains(
        r#"type="checkbox" id="marketing_consent" name="marketing_consent" value="true""#
    ));
    assert!(!html.contains(r#"name="marketing_consent" value="true" checked"#));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn claim_confirm_records_tri_state_marketing_consent_and_preserves_immutability(
    pool: PgPool,
) {
    common::assert_test_database_url();
    ensure_server_nsec();

    let (pk_opt_in, tok_opt_in) = create_preloaded_user_and_token(&pool, "vine-opt-in").await;
    let (pk_decline, tok_decline) = create_preloaded_user_and_token(&pool, "vine-decline").await;
    let (pk_legacy, tok_legacy) = create_preloaded_user_and_token(&pool, "vine-legacy").await;
    let (pk_immutable, tok_immutable) =
        create_preloaded_user_and_token(&pool, "vine-immutable").await;

    // Pre-record an explicit decline on pk_immutable so we verify confirm cannot overwrite it.
    sqlx::query(
        "UPDATE users
         SET email_marketing_consent = 'declined',
             email_marketing_consent_at = NOW() - INTERVAL '1 day',
             email_marketing_consent_source = 'prior_surface'
         WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(&pk_immutable)
    .bind(TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    let (auth_state, _producer) = common::create_test_auth_state(pool.clone());
    let app = build_claim_app(auth_state);

    submit_and_confirm_claim(
        &app,
        &pool,
        &tok_opt_in,
        &format!("{}@example.com", &pk_opt_in[..10]),
        "marketing_consent_presented=1&marketing_consent=true",
    )
    .await;
    let (state, at, source) = read_consent(&pool, &pk_opt_in).await;
    assert_eq!(state, "opted_in");
    assert!(at.is_some());
    assert_eq!(source.as_deref(), Some("account_claim"));

    submit_and_confirm_claim(
        &app,
        &pool,
        &tok_decline,
        &format!("{}@example.com", &pk_decline[..10]),
        "marketing_consent_presented=1",
    )
    .await;
    let (state, at, source) = read_consent(&pool, &pk_decline).await;
    assert_eq!(state, "declined");
    assert!(at.is_some());
    assert_eq!(source.as_deref(), Some("account_claim"));

    submit_and_confirm_claim(
        &app,
        &pool,
        &tok_legacy,
        &format!("{}@example.com", &pk_legacy[..10]),
        "",
    )
    .await;
    let (state, at, source) = read_consent(&pool, &pk_legacy).await;
    assert_eq!(state, "never_asked");
    assert!(at.is_none());
    assert!(source.is_none());

    submit_and_confirm_claim(
        &app,
        &pool,
        &tok_immutable,
        &format!("{}@example.com", &pk_immutable[..10]),
        "marketing_consent_presented=1&marketing_consent=true",
    )
    .await;
    let (state, _at, source) = read_consent(&pool, &pk_immutable).await;
    assert_eq!(state, "declined");
    assert_eq!(source.as_deref(), Some("prior_surface"));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn admin_claim_token_attribution_and_stats_filtering(pool: PgPool) {
    common::assert_test_database_url();
    let actor = Keys::generate().public_key().to_hex();
    let repo = UserRepository::new(pool.clone());

    for vine_id in ["batch-a-1", "batch-b-1"] {
        let pk = Keys::generate().public_key().to_hex();
        repo.create_preloaded_user(&pk, TENANT_ID, vine_id, vine_id, None, b"synthetic-key")
            .await
            .unwrap();
    }

    let (auth_state, _producer) = common::create_test_auth_state(pool);

    let issued_a = admin::create_claim_token(
        test_tenant(),
        State(auth_state.clone()),
        admin_auth(&actor),
        axum::Json(CreateClaimTokenRequest {
            vine_id: "batch-a-1".into(),
            source: Some("og_vine_reclaim".into()),
            batch_id: Some("dec-batch-a".into()),
        }),
    )
    .await
    .unwrap()
    .0;
    assert!(issued_a.claim_url.contains("/api/claim?token="));

    let issued_b = admin::create_claim_token(
        test_tenant(),
        State(auth_state.clone()),
        admin_auth(&actor),
        axum::Json(CreateClaimTokenRequest {
            vine_id: "batch-b-1".into(),
            source: Some("support_inbound".into()),
            batch_id: Some("dec-batch-b".into()),
        }),
    )
    .await
    .unwrap()
    .0;
    assert!(issued_b.claim_url.contains("/api/claim?token="));

    // Reject control characters in attribution tags.
    let bad = admin::create_claim_token(
        test_tenant(),
        State(auth_state.clone()),
        admin_auth(&actor),
        axum::Json(CreateClaimTokenRequest {
            vine_id: "batch-a-1".into(),
            source: Some("bad\nsource".into()),
            batch_id: None,
        }),
    )
    .await;
    assert!(bad.is_err());

    let stats_a = admin::get_claim_token_stats(
        test_tenant(),
        State(auth_state.clone()),
        admin_auth(&actor),
        Query(GetClaimTokenStatsQuery {
            source: None,
            batch_id: Some("dec-batch-a".into()),
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(stats_a.total_generated, 1);
    assert_eq!(stats_a.total_pending, 1);
    assert_eq!(stats_a.batch_id.as_deref(), Some("dec-batch-a"));

    let stats_all = admin::get_claim_token_stats(
        test_tenant(),
        State(auth_state),
        admin_auth(&actor),
        Query(GetClaimTokenStatsQuery::default()),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(stats_all.total_generated, 2);
    assert!(stats_all.source.is_none());
    assert!(stats_all.batch_id.is_none());
}
