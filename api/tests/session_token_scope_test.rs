#![cfg(feature = "integration-tests")]

// ABOUTME: Tests which tokens the sign-in, approval, team and admin routes accept
// ABOUTME: Covers sessions, first-party tokens and app access tokens on each route

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use keycast_api::{
    api::{
        http::{auth::generate_server_signed_ucan, routes::api_routes},
        tenant::Tenant,
    },
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
    state::KEYCAST_STATE,
    ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial},
};
use keycast_core::repositories::{AtprotoOAuthSessionRepository, CreateAtprotoOAuthSessionParams};
use nostr_sdk::{Keys, ToBech32};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use ucan::builder::UcanBuilder;
use uuid::Uuid;

mod common;

const EMAIL: &str = "synthetic@example.test";
/// `/oauth/authorize` shows this only to someone who is signed in.
const SIGNED_IN_PAGE: &str = "<title>Choose Account</title>";

#[derive(Clone, Copy, Debug)]
enum SentAs {
    Cookie,
    Bearer,
}

struct Reply {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    credential: Option<(SentAs, &str)>,
    body: Value,
) -> Reply {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json");
    builder = match credential {
        Some((SentAs::Cookie, token)) => {
            builder.header(header::COOKIE, format!("keycast_session={token}"))
        }
        Some((SentAs::Bearer, token)) => {
            builder.header(header::AUTHORIZATION, format!("Bearer {token}"))
        }
        None => builder,
    };
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    Reply {
        status: response.status(),
        location: response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_string()),
        body: String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes())
            .into_owned(),
    }
}

/// An access token as `/oauth/token` mints it for a connected app.
async fn access_token(account: &Keys, server: &Keys, first_party: bool) -> String {
    generate_server_signed_ucan(
        &account.public_key(),
        1,
        EMAIL,
        "https://app.example.test",
        Some(&Keys::generate().public_key().to_hex()),
        server,
        first_party,
        None,
        None,
    )
    .await
    .unwrap()
}

/// The server-signed sessions that claiming an account and admin sign-in issue.
async fn server_session(account: &Keys, server: &Keys, admin_role: Option<&str>) -> String {
    generate_server_signed_ucan(
        &account.public_key(),
        1,
        EMAIL,
        "claim",
        None,
        server,
        false,
        admin_role,
        None,
    )
    .await
    .unwrap()
}

/// The session a password or social sign-in issues, signed with the account's own key.
async fn login_session(account: &Keys) -> String {
    UcanBuilder::default()
        .issued_by(&NostrKeyMaterial::from_keys(account.clone()))
        .for_audience(&nostr_pubkey_to_did(&account.public_key()))
        .with_lifetime(3600)
        .with_fact(json!({
            "tenant_id": 1,
            "email": EMAIL,
            "redirect_origin": "https://login.example.test",
        }))
        .build()
        .unwrap()
        .sign()
        .await
        .unwrap()
        .encode()
        .unwrap()
}

async fn issued_codes(pool: &PgPool, account: &Keys) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM oauth_codes WHERE user_pubkey = $1")
        .bind(account.public_key().to_hex())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn atproto_request(pool: &PgPool) -> String {
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", Uuid::new_v4());
    AtprotoOAuthSessionRepository::new(pool.clone())
        .create_par(CreateAtprotoOAuthSessionParams {
            tenant_id: 1,
            client_id: "https://client.example".to_string(),
            redirect_uri: "https://client.example/callback".to_string(),
            scope: "atproto".to_string(),
            state: None,
            code_challenge: Some("challenge".to_string()),
            code_challenge_method: Some("S256".to_string()),
            request_uri: request_uri.clone(),
            par_expires_at: Utc::now() + Duration::minutes(5),
            dpop_jkt: None,
            dpop_nonce: None,
            client_auth_method: "none".to_string(),
            client_auth_alg: None,
            client_auth_kid: None,
            client_auth_jkt: None,
        })
        .await
        .unwrap();
    request_uri
}

async fn atproto_approved(pool: &PgPool, request_uri: &str) -> bool {
    sqlx::query_scalar(
        "SELECT user_pubkey IS NOT NULL FROM atproto_oauth_sessions WHERE request_uri = $1",
    )
    .bind(request_uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

// One test, because the shared state, SERVER_NSEC and ALLOWED_PUBKEYS are process-wide.
#[tokio::test]
async fn sign_in_routes_accept_sessions_and_first_party_tokens_only() {
    let pool = common::setup_test_db().await;
    let server = Keys::generate();
    let account = Keys::generate();
    std::env::set_var("SERVER_NSEC", server.secret_key().to_bech32().unwrap());
    // An administrator, so only the kind of token decides the admin results.
    std::env::set_var("ALLOWED_PUBKEYS", account.public_key().to_hex());
    let (auth_state, _producer) = common::create_test_auth_state(pool.clone());
    auth_state
        .state
        .tenant_cache
        .insert(
            "localhost".into(),
            Arc::new(Tenant {
                id: 1,
                domain: "localhost".into(),
                name: "Test".into(),
                settings: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            }),
        )
        .await;
    KEYCAST_STATE
        .set(auth_state.state.clone())
        .unwrap_or_else(|_| panic!("one initialization per process"));
    let app = api_routes(
        pool.clone(),
        auth_state.state,
        EmailDeliveryService::unrestricted_for_tests(Arc::new(DevEmailSender::new())),
        CorsLayer::permissive(),
        CorsLayer::permissive(),
        None,
    );
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(account.public_key().to_hex())
    .bind(format!("session-scope-{}@example.test", Uuid::new_v4()))
    .bind(format!("did:plc:{}", Uuid::new_v4().simple()))
    .execute(&pool)
    .await
    .unwrap();

    let app_token = access_token(&account, &server, false).await;
    let approval = json!({
        "client_id": "Another App",
        "redirect_uri": "https://other.example.test/callback",
        "scope": "policy:full",
        "approved": true,
    });
    let authorize_page = "/oauth/authorize?client_id=Another%20App&redirect_uri=https%3A%2F%2Fother.example.test%2Fcallback&scope=policy%3Afull";

    let mut request_uris = Vec::new();

    // `/oauth/authorize` and `/oauth/auth-status` read only the cookie.
    let cookie = Some((SentAs::Cookie, app_token.as_str()));
    let reply = send(&app, "POST", "/oauth/authorize", cookie, approval.clone()).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "OAuth approval");
    assert_eq!(issued_codes(&pool, &account).await, 0);
    let status = send(&app, "GET", "/oauth/auth-status", cookie, Value::Null).await;
    assert_eq!(status.status, StatusCode::OK);
    assert!(status.body.contains(r#""authenticated":false"#));
    let page = send(&app, "GET", authorize_page, cookie, Value::Null).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains(SIGNED_IN_PAGE));

    for sent_as in [SentAs::Cookie, SentAs::Bearer] {
        let credential = Some((sent_as, app_token.as_str()));

        let request_uri = atproto_request(&pool).await;
        request_uris.push(request_uri.clone());
        let path = format!(
            "/atproto/oauth/authorize?request_uri={}",
            urlencoding::encode(&request_uri)
        );
        let reply = send(&app, "GET", &path, credential, Value::Null).await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "ATProto approval, sent as {sent_as:?}"
        );
        assert!(!atproto_approved(&pool, &request_uri).await);

        for path in ["/teams", "/admin/status", "/admin/token"] {
            let reply = send(&app, "GET", path, credential, Value::Null).await;
            assert_eq!(
                reply.status,
                StatusCode::FORBIDDEN,
                "{path}, sent as {sent_as:?}: {}",
                reply.body
            );
        }
    }

    // People's own sessions, and first-party tokens, keep working.
    for (kind, token) in [
        ("login session", login_session(&account).await),
        (
            "claim session",
            server_session(&account, &server, None).await,
        ),
        (
            "admin session",
            server_session(&account, &server, Some("full")).await,
        ),
        (
            "first-party token",
            access_token(&account, &server, true).await,
        ),
    ] {
        let cookie = Some((SentAs::Cookie, token.as_str()));
        let before = issued_codes(&pool, &account).await;
        let reply = send(&app, "POST", "/oauth/authorize", cookie, approval.clone()).await;
        assert_eq!(reply.status, StatusCode::OK, "{kind}: {}", reply.body);
        assert_eq!(issued_codes(&pool, &account).await, before + 1, "{kind}");

        let status = send(&app, "GET", "/oauth/auth-status", cookie, Value::Null).await;
        assert!(status.body.contains(r#""authenticated":true"#), "{kind}");
        let page = send(&app, "GET", authorize_page, cookie, Value::Null).await;
        assert_eq!(page.status, StatusCode::OK, "{kind}");
        assert!(
            page.body.contains(SIGNED_IN_PAGE),
            "{kind} is signed in on the approval page"
        );

        for sent_as in [SentAs::Cookie, SentAs::Bearer] {
            let credential = Some((sent_as, token.as_str()));
            let request_uri = atproto_request(&pool).await;
            request_uris.push(request_uri.clone());
            let path = format!(
                "/atproto/oauth/authorize?request_uri={}",
                urlencoding::encode(&request_uri)
            );
            let reply = send(&app, "GET", &path, credential, Value::Null).await;
            assert_eq!(reply.status, StatusCode::SEE_OTHER, "{kind} {sent_as:?}");
            assert!(reply
                .location
                .unwrap()
                .starts_with("https://client.example/callback?code="));

            for path in ["/teams", "/admin/status", "/admin/token"] {
                let reply = send(&app, "GET", path, credential, Value::Null).await;
                assert_eq!(
                    reply.status,
                    StatusCode::OK,
                    "{kind} {sent_as:?} {path}: {}",
                    reply.body
                );
            }
        }
    }

    sqlx::query("DELETE FROM atproto_oauth_sessions WHERE request_uri = ANY($1)")
        .bind(&request_uris)
        .execute(&pool)
        .await
        .unwrap();
    for statement in [
        "DELETE FROM oauth_codes WHERE user_pubkey = $1",
        "DELETE FROM users WHERE pubkey = $1",
    ] {
        sqlx::query(statement)
            .bind(account.public_key().to_hex())
            .execute(&pool)
            .await
            .unwrap();
    }
}
