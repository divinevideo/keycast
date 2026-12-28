mod common;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http_body_util::BodyExt;
use keycast_api::api::http::atproto_oauth::{authorize, authorize_decision, par, token};
use keycast_api::api::http::auth::generate_server_signed_ucan;
use nostr_sdk::Keys;
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    elliptic_curve::rand_core::OsRng,
};
use serde_json::Value;
use serial_test::serial;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

struct DpopKeyMaterial {
    signing_key: SigningKey,
    jwk: Value,
    jkt: String,
}

use common::ClientAuthKeyMaterial;

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn http_uri(path: &str) -> String {
    format!("https://login.divine.video{path}")
}

fn access_token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn decode_jwt_payload(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(payload).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn dpop_key_material() -> DpopKeyMaterial {
    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(encoded_point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(encoded_point.y().unwrap());
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": x,
        "y": y,
    });
    let thumbprint_input = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(thumbprint_input.as_bytes()));

    DpopKeyMaterial {
        signing_key,
        jwk,
        jkt,
    }
}

fn client_auth_key_material() -> ClientAuthKeyMaterial {
    common::client_auth_key_material()
}

fn dpop_proof(
    key_material: &DpopKeyMaterial,
    method: &str,
    htu: &str,
    nonce: Option<&str>,
    ath: Option<&str>,
) -> String {
    dpop_proof_with_jti(
        key_material,
        method,
        htu,
        nonce,
        ath,
        &format!("dpop-{}", Uuid::new_v4()),
    )
}

fn dpop_proof_with_jti(
    key_material: &DpopKeyMaterial,
    method: &str,
    htu: &str,
    nonce: Option<&str>,
    ath: Option<&str>,
    jti: &str,
) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": key_material.jwk,
    });
    let mut claims = serde_json::json!({
        "jti": jti,
        "htm": method,
        "htu": htu,
        "iat": chrono::Utc::now().timestamp(),
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = serde_json::json!(nonce);
    }
    if let Some(ath) = ath {
        claims["ath"] = serde_json::json!(ath);
    }

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let signature: Signature = key_material.signing_key.sign(signing_input.as_bytes());

    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn private_key_jwt_assertion(
    key_material: &ClientAuthKeyMaterial,
    client_id: &str,
    aud: &str,
) -> String {
    common::private_key_jwt_assertion(key_material, client_id, aud)
}

fn private_key_jwt_assertion_with_jti(
    key_material: &ClientAuthKeyMaterial,
    client_id: &str,
    aud: &str,
    jti: &str,
    exp: i64,
) -> String {
    common::private_key_jwt_assertion_with_jti(key_material, client_id, aud, jti, exp)
}

async fn start_confidential_client_metadata_server(
    redirect_uri: &str,
    key_material: &ClientAuthKeyMaterial,
    dpop_bound_access_tokens: bool,
) -> String {
    common::start_confidential_client_metadata_server(
        redirect_uri,
        key_material,
        dpop_bound_access_tokens,
    )
    .await
}

/// Independently constructed app instance sharing the process's replay store.
/// Each call builds a fresh router; the shared replay-reservation store is
/// installed process-globally once and backs every instance.
async fn app(pool: sqlx::PgPool) -> Router {
    common::install_global_test_state_with_redis(pool.clone());
    Router::new()
        .route("/atproto/oauth/par", post(par))
        .route(
            "/atproto/oauth/authorize",
            get(authorize).post(authorize_decision),
        )
        .route("/atproto/oauth/token", post(token))
        .with_state(pool)
}

async fn create_test_tenant(pool: &sqlx::PgPool, domain: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO tenants (domain, name, created_at, updated_at)
         VALUES ($1, $2, NOW(), NOW())
         RETURNING id",
    )
    .bind(domain)
    .bind(format!("Tenant for {domain}"))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Answer the approval page the way its form does.
fn decision(request_uri: &str, account: &str, session_token: &str, answer: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/atproto/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://login.divine.video")
        .header(header::COOKIE, format!("keycast_session={session_token}"))
        .body(Body::from(format!(
            "request_uri={}&account={account}&decision={answer}",
            urlencoding::encode(request_uri)
        )))
        .unwrap()
}

fn configure_atproto_env() -> Keys {
    common::configure_atproto_env()
}

#[tokio::test]
#[serial]
async fn par_authorize_and_token_exchange_with_existing_login_session() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testalice";
    let email = format!("alice-{}@example.com", Uuid::new_v4());
    let code_verifier = "pkce-verifier-1234567890";
    let code_challenge = pkce_challenge(code_verifier);
    let dpop_key = dpop_key_material();

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-123&code_challenge={}&code_challenge_method=S256",
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode(&code_challenge),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(par_response.status(), StatusCode::OK);
    let par_nonce = par_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("PAR response should issue a DPoP nonce");
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();
    let stored_jkt: Option<String> =
        sqlx::query_scalar("SELECT dpop_jkt FROM atproto_oauth_sessions WHERE request_uri = $1")
            .bind(&request_uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_jkt.as_deref(), Some(dpop_key.jkt.as_str()));

    let redirect_to_login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/atproto/oauth/authorize?request_uri={}",
                    urlencoding::encode(&request_uri)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(redirect_to_login.status(), StatusCode::SEE_OTHER);
    assert!(redirect_to_login
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("/login?redirect="));

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let authorized = app
        .clone()
        .oneshot(decision(
            &request_uri,
            &user_pubkey,
            &session_token,
            "approve",
        ))
        .await
        .unwrap();

    assert_eq!(authorized.status(), StatusCode::SEE_OTHER);
    let callback_location = authorized
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(callback_location.starts_with("https://client.example/callback?"));

    let callback_url = reqwest::Url::parse(&callback_location).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .unwrap();

    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&par_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}",
                    urlencoding::encode(&code),
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode(code_verifier),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(token_response.status(), StatusCode::OK);
    let token_nonce = token_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("token response should rotate the DPoP nonce");
    let token_body = token_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let token_payload: Value = serde_json::from_slice(&token_body).unwrap();
    let access_token = token_payload["access_token"].as_str().unwrap();
    let access_payload = decode_jwt_payload(access_token);

    assert_eq!(token_payload["token_type"], "DPoP");
    assert_eq!(token_payload["scope"], "atproto");
    assert_eq!(token_payload["sub"], user_did);
    assert!(access_token.len() > 32);
    assert!(token_payload["refresh_token"].as_str().unwrap().len() > 32);
    assert_eq!(access_payload["cnf"]["jkt"], dpop_key.jkt);
    assert_ne!(token_nonce, par_nonce);
}

#[tokio::test]
#[serial]
async fn atproto_token_exchange_rejects_mismatched_pkce_verifier_with_invalid_grant() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testpkcemismatch";
    let email = format!("pkce-mismatch-{}@example.com", Uuid::new_v4());
    let code_verifier = "pkce-verifier-1234567890";
    let code_challenge = pkce_challenge(code_verifier);
    let dpop_key = dpop_key_material();

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-pkce-mismatch&code_challenge={}&code_challenge_method=S256",
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode(&code_challenge),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(par_response.status(), StatusCode::OK);
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();

    let redirect_to_login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/atproto/oauth/authorize?request_uri={}",
                    urlencoding::encode(&request_uri)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(redirect_to_login.status(), StatusCode::SEE_OTHER);

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let authorized = app
        .clone()
        .oneshot(decision(
            &request_uri,
            &user_pubkey,
            &session_token,
            "approve",
        ))
        .await
        .unwrap();

    assert_eq!(authorized.status(), StatusCode::SEE_OTHER);
    let callback_location = authorized
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let callback_url = reqwest::Url::parse(&callback_location).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .unwrap();

    let token_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}",
                    urlencoding::encode(&code),
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode("different-pkce-verifier"),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(token_response.status(), StatusCode::BAD_REQUEST);
    let token_body = token_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let token_payload: Value = serde_json::from_slice(&token_body).unwrap();

    assert_eq!(token_payload["error"], "invalid_grant");
    assert!(token_payload["error_description"]
        .as_str()
        .is_some_and(|description| !description.is_empty()));
}

#[tokio::test]
#[serial]
async fn authorize_rejects_when_atproto_link_is_not_ready() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let email = format!("pending-{}@example.com", Uuid::new_v4());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'pending', NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key_material(),
                        "POST",
                        &http_uri("/atproto/oauth/par"),
                        None,
                        None,
                    ),
                )
                .body(Body::from(
                    "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=challenge&code_challenge_method=S256",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap();

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/atproto/oauth/authorize?request_uri={}",
                    urlencoding::encode(request_uri)
                ))
                .header(header::COOKIE, format!("keycast_session={session_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[serial]
async fn par_uses_request_host_tenant_for_authorize_flow() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let tenant_domain = format!("tenant-{}.example.com", Uuid::new_v4());
    unsafe {
        std::env::set_var(
            "ALLOWED_TENANT_DOMAINS",
            format!("login.divine.video,{tenant_domain}"),
        );
    }
    let tenant_id = create_test_tenant(&pool, &tenant_domain).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testtenant";
    let email = format!("tenant-{}@example.com", Uuid::new_v4());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, $2, $3, true, true, 'ready', $4, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(tenant_id)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::HOST, &tenant_domain)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key_material(),
                        "POST",
                        &http_uri("/atproto/oauth/par"),
                        None,
                        None,
                    ),
                )
                .body(Body::from(
                    "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=tenant-challenge&code_challenge_method=S256",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(par_response.status(), StatusCode::OK);
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();
    let stored_tenant_id: i64 =
        sqlx::query_scalar("SELECT tenant_id FROM atproto_oauth_sessions WHERE request_uri = $1")
            .bind(&request_uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_tenant_id, tenant_id);

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        tenant_id,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    // A browser sends the origin of the page, which is the tenant's own host.
    let answer = |origin: String| {
        let mut request = decision(&request_uri, &user_pubkey, &session_token, "approve");
        let headers = request.headers_mut();
        headers.insert(header::HOST, tenant_domain.parse().unwrap());
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        request
    };
    for origin in [
        format!("https://other.{tenant_domain}"),
        format!("http://{tenant_domain}"),
    ] {
        let response = app.clone().oneshot(answer(origin)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = app
        .oneshot(answer(format!("https://{tenant_domain}")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
#[serial]
async fn authorize_rejects_revoked_request_uri_before_redirecting() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testrevoked";
    let email = format!("revoked-{}@example.com", Uuid::new_v4());

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key_material(),
                        "POST",
                        &http_uri("/atproto/oauth/par"),
                        None,
                        None,
                    ),
                )
                .body(Body::from(
                    "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=revoked-challenge&code_challenge_method=S256",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(par_response.status(), StatusCode::OK);
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();

    sqlx::query("UPDATE atproto_oauth_sessions SET revoked_at = NOW() WHERE request_uri = $1")
        .bind(&request_uri)
        .execute(&pool)
        .await
        .unwrap();

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let response = app
        .oneshot(decision(
            &request_uri,
            &user_pubkey,
            &session_token,
            "approve",
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let stored_code: Option<String> = sqlx::query_scalar(
        "SELECT authorization_code FROM atproto_oauth_sessions WHERE request_uri = $1",
    )
    .bind(&request_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stored_code.is_none());
}

#[tokio::test]
#[serial]
async fn par_rejects_requests_without_dpop_proof() {
    configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool).await;

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=challenge&code_challenge_method=S256",
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[serial]
async fn refresh_token_rotation_requires_the_bound_dpop_key() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testrefresh";
    let email = format!("refresh-{}@example.com", Uuid::new_v4());
    let code_verifier = "refresh-verifier-1234567890";
    let code_challenge = pkce_challenge(code_verifier);
    let dpop_key = dpop_key_material();
    let wrong_key = dpop_key_material();

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-456&code_challenge={}&code_challenge_method=S256",
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode(&code_challenge),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    let par_nonce = par_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("PAR response should issue a DPoP nonce");
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let authorized = app
        .clone()
        .oneshot(decision(
            &request_uri,
            &user_pubkey,
            &session_token,
            "approve",
        ))
        .await
        .unwrap();

    let callback_location = authorized
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let callback_url = reqwest::Url::parse(&callback_location).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .unwrap();

    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&par_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}",
                    urlencoding::encode(&code),
                    urlencoding::encode("https://client.example"),
                    urlencoding::encode("https://client.example/callback"),
                    urlencoding::encode(code_verifier),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    let token_nonce = token_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("token response should rotate the DPoP nonce");
    let token_body = token_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let token_payload: Value = serde_json::from_slice(&token_body).unwrap();
    let refresh_token = token_payload["refresh_token"].as_str().unwrap().to_string();
    let access_token = token_payload["access_token"].as_str().unwrap().to_string();

    let refresh_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&token_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(&refresh_token),
                    urlencoding::encode("https://client.example"),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_nonce = refresh_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("refresh response should rotate the DPoP nonce");
    let refresh_body = refresh_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let refresh_payload: Value = serde_json::from_slice(&refresh_body).unwrap();
    let rotated_refresh_token = refresh_payload["refresh_token"].as_str().unwrap();
    let rotated_access_token = refresh_payload["access_token"].as_str().unwrap();

    assert_ne!(rotated_refresh_token, refresh_token);
    assert_ne!(rotated_access_token, access_token);
    assert_eq!(
        decode_jwt_payload(rotated_access_token)["cnf"]["jkt"],
        dpop_key.jkt
    );

    let reused_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&refresh_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(&refresh_token),
                    urlencoding::encode("https://client.example"),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(reused_refresh.status(), StatusCode::BAD_REQUEST);

    let wrong_key_refresh = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &wrong_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&refresh_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}",
                    urlencoding::encode(rotated_refresh_token),
                    urlencoding::encode("https://client.example"),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(wrong_key_refresh.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        decode_jwt_payload(rotated_access_token)["cnf"]["jkt"],
        dpop_key.jkt
    );
    assert_eq!(access_token_hash(rotated_access_token).len(), 43);
}

#[tokio::test]
#[serial]
async fn confidential_client_requires_private_key_jwt_at_par_and_keeps_key_binding() {
    let server_keys = configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;

    let user_keys = Keys::generate();
    let user_pubkey = user_keys.public_key().to_hex();
    let user_did = "did:plc:testconfidential";
    let email = format!("confidential-{}@example.com", Uuid::new_v4());
    let code_verifier = "confidential-verifier-1234567890";
    let code_challenge = pkce_challenge(code_verifier);
    let redirect_uri = "https://client.example/confidential/callback";
    let dpop_key = dpop_key_material();
    let client_auth_key = client_auth_key_material();
    let wrong_client_auth_key = client_auth_key_material();
    let client_id =
        start_confidential_client_metadata_server(redirect_uri, &client_auth_key, true).await;

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&user_pubkey)
    .bind(&email)
    .bind(user_did)
    .execute(&pool)
    .await
    .unwrap();

    let missing_assertion_par = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-confidential&code_challenge={}&code_challenge_method=S256",
                    urlencoding::encode(&client_id),
                    urlencoding::encode(redirect_uri),
                    urlencoding::encode(&code_challenge),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_assertion_par.status(), StatusCode::BAD_REQUEST);

    let par_assertion =
        private_key_jwt_assertion(&client_auth_key, &client_id, "https://login.divine.video");
    let par_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-confidential&code_challenge={}&code_challenge_method=S256&client_assertion_type={}&client_assertion={}",
                    urlencoding::encode(&client_id),
                    urlencoding::encode(redirect_uri),
                    urlencoding::encode(&code_challenge),
                    urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                    urlencoding::encode(&par_assertion),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let par_status = par_response.status();
    let par_nonce = par_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let par_body = par_response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        par_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&par_body)
    );
    let par_nonce = par_nonce.unwrap();
    let par_payload: Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_payload["request_uri"].as_str().unwrap().to_string();
    let client_binding: (String, Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT client_auth_method, client_auth_alg, client_auth_kid, client_auth_jkt FROM atproto_oauth_sessions WHERE request_uri = $1",
    )
    .bind(&request_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(client_binding.0, "private_key_jwt");
    assert_eq!(client_binding.1.as_deref(), Some("ES256"));
    assert_eq!(
        client_binding.2.as_deref(),
        Some(client_auth_key.kid.as_str())
    );
    assert_eq!(
        client_binding.3.as_deref(),
        Some(client_auth_key.jkt.as_str())
    );

    let session_token = generate_server_signed_ucan(
        &user_keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &server_keys,
        true,
        None,
        None,
    )
    .await
    .unwrap();

    let authorized = app
        .clone()
        .oneshot(decision(
            &request_uri,
            &user_pubkey,
            &session_token,
            "approve",
        ))
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::SEE_OTHER);
    let callback_url = reqwest::Url::parse(
        authorized
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .unwrap();

    let token_assertion =
        private_key_jwt_assertion(&client_auth_key, &client_id, "https://login.divine.video");
    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&par_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={}&client_assertion_type={}&client_assertion={}",
                    urlencoding::encode(&code),
                    urlencoding::encode(&client_id),
                    urlencoding::encode(redirect_uri),
                    urlencoding::encode(code_verifier),
                    urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                    urlencoding::encode(&token_assertion),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_nonce = token_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .unwrap();
    let token_payload: Value = serde_json::from_slice(
        &token_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let refresh_token = token_payload["refresh_token"].as_str().unwrap();

    let wrong_refresh_assertion = private_key_jwt_assertion(
        &wrong_client_auth_key,
        &client_id,
        "https://login.divine.video",
    );
    let wrong_key_refresh = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(
                        &dpop_key,
                        "POST",
                        &http_uri("/atproto/oauth/token"),
                        Some(&token_nonce),
                        None,
                    ),
                )
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={}&client_id={}&client_assertion_type={}&client_assertion={}",
                    urlencoding::encode(refresh_token),
                    urlencoding::encode(&client_id),
                    urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                    urlencoding::encode(&wrong_refresh_assertion),
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_key_refresh.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[serial]
async fn confidential_client_par_rejects_when_dpop_bound_access_tokens_is_false() {
    configure_atproto_env();

    let pool = common::setup_test_db().await;
    let app = app(pool).await;

    let code_verifier = "confidential-dpop-flag-verifier";
    let code_challenge = pkce_challenge(code_verifier);
    let redirect_uri = "https://client.example/confidential/callback";
    let dpop_key = dpop_key_material();
    let client_auth_key = client_auth_key_material();
    let client_id =
        start_confidential_client_metadata_server(redirect_uri, &client_auth_key, false).await;
    let par_assertion =
        private_key_jwt_assertion(&client_auth_key, &client_id, "https://login.divine.video");

    let par_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=csrf-confidential&code_challenge={}&code_challenge_method=S256&client_assertion_type={}&client_assertion={}",
                    urlencoding::encode(&client_id),
                    urlencoding::encode(redirect_uri),
                    urlencoding::encode(&code_challenge),
                    urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                    urlencoding::encode(&par_assertion),
                )))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(par_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[serial]
async fn replayed_dpop_proof_is_rejected_across_routers_sharing_global_store() {
    configure_atproto_env();

    let pool = common::setup_test_db().await;
    let instance_a = app(pool.clone()).await;
    let instance_b = app(pool).await;

    let dpop_key = dpop_key_material();
    let fixed_jti = format!("dpop-cross-instance-{}", Uuid::new_v4());
    let reused_proof = dpop_proof_with_jti(
        &dpop_key,
        "POST",
        &http_uri("/atproto/oauth/par"),
        None,
        None,
        &fixed_jti,
    );
    let body = "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=cross-instance-challenge&code_challenge_method=S256";

    let first = instance_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("DPoP", reused_proof.clone())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let replay = instance_b
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("DPoP", reused_proof)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let replay_body = replay.into_body().collect().await.unwrap().to_bytes();
    let replay_payload: Value = serde_json::from_slice(&replay_body).unwrap();
    assert!(
        replay_payload["error"]
            .as_str()
            .is_some_and(|message| message.contains("already been used")),
        "unexpected replay rejection body: {replay_payload}"
    );
}

#[tokio::test]
#[serial]
async fn same_dpop_jti_under_different_keys_is_allowed_across_shared_store_routers() {
    configure_atproto_env();

    let pool = common::setup_test_db().await;
    let instance_a = app(pool.clone()).await;
    let instance_b = app(pool).await;

    let key_a = dpop_key_material();
    let key_b = dpop_key_material();
    let shared_jti = format!("dpop-shared-jti-{}", Uuid::new_v4());
    let body = "client_id=https%3A%2F%2Fclient.example&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=atproto&code_challenge=shared-jti-challenge&code_challenge_method=S256";

    for (instance, key) in [(instance_a.clone(), &key_a), (instance_b, &key_b)] {
        let response = instance
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/atproto/oauth/par")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(
                        "DPoP",
                        dpop_proof_with_jti(
                            key,
                            "POST",
                            &http_uri("/atproto/oauth/par"),
                            None,
                            None,
                            &shared_jti,
                        ),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "same jti under a different DPoP key is legitimate and must be accepted"
        );
    }
}

#[tokio::test]
#[serial]
async fn replayed_client_assertion_is_rejected_across_routers_sharing_global_store() {
    configure_atproto_env();

    let pool = common::setup_test_db().await;
    let instance_a = app(pool.clone()).await;
    let instance_b = app(pool).await;

    let redirect_uri = "https://client.example/confidential/callback";
    let dpop_key_a = dpop_key_material();
    let dpop_key_b = dpop_key_material();
    let client_auth_key = client_auth_key_material();
    let client_id =
        start_confidential_client_metadata_server(redirect_uri, &client_auth_key, true).await;

    let fixed_jti = format!("assertion-cross-instance-{}", Uuid::new_v4());
    let reused_assertion = private_key_jwt_assertion_with_jti(
        &client_auth_key,
        &client_id,
        "https://login.divine.video",
        &fixed_jti,
        chrono::Utc::now().timestamp() + 240,
    );

    async fn send_par(
        instance: Router,
        dpop_key: &DpopKeyMaterial,
        client_id: &str,
        redirect_uri: &str,
        assertion: String,
    ) -> axum::response::Response {
        instance
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/atproto/oauth/par")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(
                        "DPoP",
                        dpop_proof(dpop_key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                    )
                    .body(Body::from(format!(
                        "client_id={}&redirect_uri={}&scope=atproto&code_challenge=assertion-replay-challenge&code_challenge_method=S256&client_assertion_type={}&client_assertion={}",
                        urlencoding::encode(client_id),
                        urlencoding::encode(redirect_uri),
                        urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                        urlencoding::encode(&assertion),
                    )))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    let first = send_par(
        instance_a,
        &dpop_key_a,
        &client_id,
        redirect_uri,
        reused_assertion.clone(),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);

    let replay = send_par(
        instance_b,
        &dpop_key_b,
        &client_id,
        redirect_uri,
        reused_assertion,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let replay_body = replay.into_body().collect().await.unwrap().to_bytes();
    let replay_payload: Value = serde_json::from_slice(&replay_body).unwrap();
    assert!(
        replay_payload["error"]
            .as_str()
            .is_some_and(|message| message.contains("already been used")),
        "unexpected replay rejection body: {replay_payload}"
    );
}

/// A signed-in member with a linked account, and a request waiting for them.
async fn waiting_request(app: &Router, pool: &sqlx::PgPool) -> (String, String, String) {
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    let email = format!("member-{}@example.com", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, email, email_verified, atproto_enabled, atproto_state, atproto_did, created_at, updated_at)
         VALUES ($1, 1, $2, true, true, 'ready', $3, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(&email)
    .bind(format!("did:plc:{}", Uuid::new_v4().simple()))
    .execute(pool)
    .await
    .unwrap();
    let response = push(
        app,
        "https://client.example",
        "https://client.example/callback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let request_uri = serde_json::from_slice::<Value>(&body).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let token = generate_server_signed_ucan(
        &keys.public_key(),
        1,
        &email,
        "https://login.divine.video",
        None,
        &configure_atproto_env(),
        true,
        None,
        None,
    )
    .await
    .unwrap();
    (request_uri, pubkey, token)
}

async fn push(app: &Router, client_id: &str, redirect_uri: &str) -> axum::response::Response {
    let key = dpop_key_material();
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/atproto/oauth/par")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    "DPoP",
                    dpop_proof(&key, "POST", &http_uri("/atproto/oauth/par"), None, None),
                )
                .body(Body::from(format!(
                    "client_id={}&redirect_uri={}&scope=atproto&state=s1&code_challenge=c&code_challenge_method=S256",
                    urlencoding::encode(client_id),
                    urlencoding::encode(redirect_uri),
                )))
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Whether the request was approved, and whether it was refused.
async fn outcome(pool: &sqlx::PgPool, request_uri: &str) -> (bool, bool) {
    sqlx::query_as(
        "SELECT approved_at IS NOT NULL OR authorization_code IS NOT NULL, revoked_at IS NOT NULL
         FROM atproto_oauth_sessions WHERE request_uri = $1",
    )
    .bind(request_uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn location(response: &axum::response::Response) -> String {
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
#[serial]
async fn opening_the_link_asks_and_approves_nothing() {
    configure_atproto_env();
    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;
    let (request_uri, pubkey, token) = waiting_request(&app, &pool).await;
    sqlx::query("UPDATE atproto_oauth_sessions SET client_id = $2 WHERE request_uri = $1")
        .bind(&request_uri)
        .bind("https://client.example/oauth/client-metadata.json")
        .execute(&pool)
        .await
        .unwrap();

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/atproto/oauth/authorize?request_uri={}",
                    urlencoding::encode(&request_uri)
                ))
                .header(header::COOKIE, format!("keycast_session={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_string();
    assert!(policy.contains("frame-ancestors 'none'"));
    // It would also block the app's own redirects after the answer.
    assert!(!policy.contains("form-action"));
    let html = page.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html.to_vec()).unwrap();
    assert!(html.contains("<strong>https://client.example</strong> wants to use"));
    assert!(html.contains(&format!(r#"name="account" value="{pubkey}""#)));
    assert!(html.contains(&format!(r#"name="request_uri" value="{request_uri}""#)));
    assert!(html.contains("@example.com</strong>"));
    assert_eq!(outcome(&pool, &request_uri).await, (false, false));
}

#[tokio::test]
#[serial]
async fn only_our_own_page_can_answer() {
    configure_atproto_env();
    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;
    let (request_uri, pubkey, token) = waiting_request(&app, &pool).await;

    for origin in [
        None,
        Some("null"),
        Some("https://client.example"),
        Some("https://other.divine.video"),
    ] {
        let mut request = decision(&request_uri, &pubkey, &token, "approve");
        request.headers_mut().remove(header::ORIGIN);
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin:?}");
    }

    let mut bearer = decision(&request_uri, &pubkey, &token, "approve");
    bearer.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let response = app.clone().oneshot(bearer).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let other = Keys::generate().public_key().to_hex();
    let switched = decision(&request_uri, &other, &token, "approve");
    let response = app.clone().oneshot(switched).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let signed_out = decision(&request_uri, &pubkey, "", "approve");
    let response = app.clone().oneshot(signed_out).await.unwrap();
    assert!(location(&response).starts_with("/login?redirect="));
    assert_eq!(outcome(&pool, &request_uri).await, (false, false));
}

#[tokio::test]
#[serial]
async fn denying_tells_the_app_and_ends_the_request() {
    configure_atproto_env();
    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;
    let (request_uri, pubkey, token) = waiting_request(&app, &pool).await;

    let denied = app
        .clone()
        .oneshot(decision(&request_uri, &pubkey, &token, "deny"))
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::SEE_OTHER);
    let target = location(&denied);
    assert!(target.starts_with("https://client.example/callback?error=access_denied&state=s1&iss="));
    assert!(!target.contains("code="));
    assert_eq!(outcome(&pool, &request_uri).await, (false, true));

    let late = app
        .clone()
        .oneshot(decision(&request_uri, &pubkey, &token, "approve"))
        .await
        .unwrap();
    assert_eq!(late.status(), StatusCode::BAD_REQUEST);
    assert_eq!(outcome(&pool, &request_uri).await, (false, true));
}

#[tokio::test]
#[serial]
async fn a_request_can_be_approved_once() {
    configure_atproto_env();
    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;
    let (request_uri, pubkey, token) = waiting_request(&app, &pool).await;

    let approve = || {
        app.clone()
            .oneshot(decision(&request_uri, &pubkey, &token, "approve"))
    };
    let (first, second) = tokio::join!(approve(), approve());
    let mut statuses = [first.unwrap().status(), second.unwrap().status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST]);
    let again = approve().await.unwrap();
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[serial]
async fn a_client_without_metadata_cannot_send_people_to_another_site() {
    configure_atproto_env();
    let pool = common::setup_test_db().await;
    let app = app(pool.clone()).await;
    for (client_id, redirect_uri, status) in [
        (
            "https://client.example",
            "https://client.example/cb",
            StatusCode::OK,
        ),
        (
            "http://localhost",
            "http://127.0.0.1:9000/cb",
            StatusCode::OK,
        ),
        (
            "https://client.example",
            "https://evil.example/cb",
            StatusCode::BAD_REQUEST,
        ),
        (
            "https://client.example",
            "http://client.example/cb",
            StatusCode::BAD_REQUEST,
        ),
        (
            "https://client.example",
            "com.evil.app:/cb",
            StatusCode::BAD_REQUEST,
        ),
        (
            "http://client.example",
            "http://client.example/cb",
            StatusCode::BAD_REQUEST,
        ),
        (
            "http://localhost",
            "https://evil.example/cb",
            StatusCode::BAD_REQUEST,
        ),
        ("Divine", "https://evil.example/cb", StatusCode::BAD_REQUEST),
        (
            "https://divine.video@client.example",
            "https://client.example/cb",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = push(&app, client_id, redirect_uri).await;
        assert_eq!(response.status(), status, "{client_id} to {redirect_uri}");
    }
}
