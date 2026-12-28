#![cfg(feature = "integration-tests")]
// ABOUTME: Integration tests for trusted registered_clients auto-approve and display name rendering
// ABOUTME: Covers first-visit auto-approve, prompt=consent override, untrusted/unregistered clients, and brand copy

mod common;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::Extension;
use http_body_util::BodyExt;
use keycast_api::api::http::auth::generate_server_signed_ucan;
use keycast_api::api::http::oauth::{authorize_get, AuthorizeRequest};
use keycast_api::brand::BRAND_NAME;
use keycast_api::social_identity::SocialLoginProviders;
use keycast_core::repositories::RegisteredClientRepository;
use nostr_sdk::Keys;
use serial_test::serial;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

fn no_social_login() -> Extension<Arc<SocialLoginProviders>> {
    Extension(Arc::new(SocialLoginProviders::unconfigured()))
}

struct SignedInUser {
    pubkey: String,
    cookie: String,
}

async fn setup() -> (PgPool, Keys) {
    let server_keys = common::configure_atproto_env();
    let pool = common::setup_test_db().await;
    (pool, server_keys)
}

async fn signed_in_user(pool: &PgPool, server_keys: &Keys) -> SignedInUser {
    let user = Keys::generate();
    let pubkey = user.public_key().to_hex();
    let email = format!("trusted-{}@example.com", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at)
         VALUES ($1, 1, $2, true, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(&email)
    .execute(pool)
    .await
    .expect("user inserted");

    let session = generate_server_signed_ucan(
        &user.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        server_keys,
        true,
        None,
        None,
    )
    .await
    .expect("session signed");

    SignedInUser {
        pubkey,
        cookie: format!("keycast_session={session}"),
    }
}

async fn register_client(
    pool: &PgPool,
    client_id: &str,
    name: &str,
    redirect_uri: &str,
    is_trusted: bool,
) {
    sqlx::query("DELETE FROM registered_clients WHERE tenant_id = 1 AND client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await
        .unwrap();
    let repo = RegisteredClientRepository::new(pool.clone());
    repo.create(1, client_id, name, &[redirect_uri.to_string()], is_trusted)
        .await
        .expect("registered client created");
}

async fn cleanup_client(pool: &PgPool, client_id: &str) {
    let _ = sqlx::query("DELETE FROM registered_clients WHERE tenant_id = 1 AND client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await;
}

async fn call_authorize(
    pool: &PgPool,
    user: Option<&SignedInUser>,
    params: serde_json::Value,
) -> axum::response::Response {
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    let mut headers = HeaderMap::new();
    if let Some(u) = user {
        headers.insert(header::COOKIE, HeaderValue::from_str(&u.cookie).unwrap());
    }
    let request: AuthorizeRequest = serde_json::from_value(params).unwrap();
    let response = authorize_get(
        common::test_tenant(),
        State(auth_state),
        no_social_login(),
        headers,
        Query(request),
    )
    .await
    .unwrap_or_else(|e| panic!("authorize failed: {e:?}"));
    producer.abort();
    response
}

async fn read_html(response: axum::response::Response) -> String {
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
#[serial]
async fn trusted_registered_client_auto_approves_on_first_visit() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;
    let client_id = format!("trusted-app-{}", Uuid::new_v4());
    let redirect_uri = "https://trusted.example/callback";
    register_client(&pool, &client_id, "Trusted App", redirect_uri, true).await;

    let response = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social",
            "state": "opaque state+1"
        }),
    )
    .await;

    assert!(
        response.status().is_redirection(),
        "expected redirect, got {}",
        response.status()
    );
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header present");
    assert!(
        location.starts_with(&format!("{redirect_uri}?code=")),
        "unexpected redirect location: {location}"
    );
    assert!(
        location.contains("&state=opaque%20state%2B1"),
        "expected URL-encoded state in redirect location: {location}"
    );

    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "DELETE FROM oauth_codes WHERE user_pubkey = $1 RETURNING client_id, scope, is_headless",
    )
    .bind(&user.pubkey)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, client_id);
    assert_eq!(rows[0].1, "policy:social");
    assert!(
        !rows[0].2,
        "trusted browser OAuth auto-approve must not mark code as headless/first-party"
    );

    cleanup_client(&pool, &client_id).await;
}

#[tokio::test]
#[serial]
async fn trusted_client_with_prompt_consent_shows_screen_and_issues_no_code() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;
    let client_id = format!("trusted-consent-{}", Uuid::new_v4());
    let redirect_uri = "https://trusted.example/callback";
    register_client(&pool, &client_id, "Trusted Consent App", redirect_uri, true).await;

    let response = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social",
            "prompt": "consent",
            "screen": "consent"
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let html = read_html(response).await;
    assert!(
        html.contains(r#"<button class="btn_approve""#),
        "prompt=consent must show consent screen even for trusted client"
    );

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_codes WHERE user_pubkey = $1")
        .bind(&user.pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "no code should be issued when prompt=consent");

    cleanup_client(&pool, &client_id).await;
}

#[tokio::test]
#[serial]
async fn trusted_client_without_valid_policy_scope_does_not_auto_approve() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;
    let client_id = format!("trusted-noscope-{}", Uuid::new_v4());
    let redirect_uri = "https://trusted.example/callback";
    register_client(&pool, &client_id, "Trusted No Scope", redirect_uri, true).await;

    for scope in [None, Some("policy:does-not-exist"), Some("legacy-scope")] {
        let response = call_authorize(
            &pool,
            Some(&user),
            serde_json::json!({
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope
            }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "trusted client with invalid/missing scope {scope:?} must not auto-approve"
        );
    }

    cleanup_client(&pool, &client_id).await;
}

#[tokio::test]
#[serial]
async fn untrusted_and_unregistered_clients_still_require_consent() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;

    // 1. Registered but untrusted
    let untrusted_id = format!("untrusted-app-{}", Uuid::new_v4());
    let redirect_uri = "https://untrusted.example/callback";
    register_client(&pool, &untrusted_id, "Untrusted App", redirect_uri, false).await;

    let response = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": untrusted_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = read_html(response).await;
    assert!(html.contains("<title>Choose Account</title>"));

    // 2. Unregistered
    let unregistered_id = format!("unregistered-app-{}", Uuid::new_v4());
    let response = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": unregistered_id,
            "redirect_uri": "https://other.example/callback",
            "scope": "policy:social"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = read_html(response).await;
    assert!(html.contains("<title>Choose Account</title>"));

    cleanup_client(&pool, &untrusted_id).await;
}

#[tokio::test]
#[serial]
async fn registered_name_and_brand_copy_render_on_chooser_consent_and_login_screens() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;
    let client_id = format!("raw-client-slug-{}", Uuid::new_v4());
    let display_name = "Divine Studio Display Name";
    let redirect_uri = "https://studio.example/callback";
    register_client(&pool, &client_id, display_name, redirect_uri, false).await;

    // 1. Account chooser screen
    let chooser_resp = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social"
        }),
    )
    .await;
    assert_eq!(chooser_resp.status(), StatusCode::OK);
    let chooser_html = read_html(chooser_resp).await;
    assert!(chooser_html.contains("<title>Choose Account</title>"));
    assert!(
        chooser_html.contains(&format!(
            "{display_name} wants to connect to your {BRAND_NAME} account."
        )),
        "chooser should render registered display name and tenant brand"
    );
    assert!(
        !chooser_html.contains("wants to connect to your Keycast account"),
        "chooser must not contain hardcoded Keycast brand copy"
    );
    assert!(
        !chooser_html.contains(&client_id),
        "chooser should display registered name instead of raw client_id"
    );

    // 2. Consent screen
    let consent_resp = call_authorize(
        &pool,
        Some(&user),
        serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social",
            "screen": "consent"
        }),
    )
    .await;
    assert_eq!(consent_resp.status(), StatusCode::OK);
    let consent_html = read_html(consent_resp).await;
    assert!(consent_html.contains(&format!("<title>Authorize {display_name}</title>")));
    assert!(consent_html.contains(&format!(r#"<h2 id="app_name">{display_name}</h2>"#)));
    // Raw client_id must still be passed in JS so POST /api/oauth/authorize sends the real client_id.
    assert!(consent_html.contains(&format!(r#"const clientId = "{client_id}";"#)));

    // 3. Unauthenticated login screen
    let login_resp = call_authorize(
        &pool,
        None,
        serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "policy:social"
        }),
    )
    .await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_html = read_html(login_resp).await;
    assert!(login_html.contains(&format!(
        r#"<strong id="app_name_display">{display_name}</strong>"#
    )));
    assert!(login_html.contains(&format!(r#"<h2 id="app_name">{display_name}</h2>"#)));
    assert!(login_html.contains(&format!(r#"const clientId = "{client_id}";"#)));

    cleanup_client(&pool, &client_id).await;
}

#[tokio::test]
#[serial]
async fn trusted_wildcard_client_rejects_authority_escape_redirect_uris() {
    let (pool, keys) = setup().await;
    let user = signed_in_user(&pool, &keys).await;
    let subdomain_client = format!("trusted-wildcard-{}", Uuid::new_v4());
    register_client(
        &pool,
        &subdomain_client,
        "Trusted Wildcard",
        "https://*.openvine-app.pages.dev/callback",
        true,
    )
    .await;

    let port_client = format!("trusted-port-{}", Uuid::new_v4());
    register_client(
        &pool,
        &port_client,
        "Trusted Port",
        "https://localhost:*/callback",
        true,
    )
    .await;

    let attack_cases = [
        (
            &subdomain_client,
            "https://evil.example?.openvine-app.pages.dev/callback",
        ),
        (
            &subdomain_client,
            "https://evil.example#.openvine-app.pages.dev/callback",
        ),
        (
            &subdomain_client,
            r"https://evil.example\.openvine-app.pages.dev/callback",
        ),
        (
            &subdomain_client,
            "https://user@evil.example.openvine-app.pages.dev/callback",
        ),
        (&port_client, "https://localhost:x@evil.example?/callback"),
    ];

    for (client_id, bad_uri) in attack_cases {
        let (auth_state, producer) = common::create_test_auth_state(pool.clone());
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&user.cookie).unwrap());
        let request: AuthorizeRequest = serde_json::from_value(serde_json::json!({
            "client_id": client_id,
            "redirect_uri": bad_uri,
            "scope": "policy:full",
            "state": "s"
        }))
        .unwrap();
        let result = authorize_get(
            common::test_tenant(),
            State(auth_state),
            no_social_login(),
            headers,
            Query(request),
        )
        .await;
        producer.abort();
        assert!(
            result.is_err(),
            "trusted wildcard client must reject authority-escape URI {bad_uri}"
        );
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_codes WHERE user_pubkey = $1")
        .bind(&user.pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "rejected redirect URIs must issue no oauth_codes");

    cleanup_client(&pool, &subdomain_client).await;
    cleanup_client(&pool, &port_client).await;
}
