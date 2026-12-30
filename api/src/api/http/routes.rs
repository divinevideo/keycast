use axum::{
    error_handling::HandleErrorLayer,
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, patch, post, put},
    BoxError, Router,
};
use keycast_core::authorization_channel::AuthorizationSender;
use keycast_core::metrics::{HttpRpcTimeoutStage, METRICS};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tower::{timeout::error::Elapsed, ServiceBuilder};

use crate::api::http::{
    admin, ap, atproto, atproto_oauth, auth, claim, email_marketing, expensive_work, headless,
    metrics, nostr_rpc, oauth, oauth_device, og_diviner, policies, retention, service_deletion,
    service_provisioning, social_login, teams,
};
use crate::email_delivery::EmailDeliveryService;
use crate::state::KeycastState;
use axum::response::Json as AxumJson;
use serde_json::Value as JsonValue;

const NOSTR_RPC_BACKSTOP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct NostrRpcBackstopTimeoutHit;

async fn nostr_rpc_timeout_error(error: BoxError) -> axum::response::Response {
    if error.is::<Elapsed>() {
        let mut response = (
            StatusCode::GATEWAY_TIMEOUT,
            AxumJson(serde_json::json!({ "error": "RPC request timed out" })),
        )
            .into_response();
        response.extensions_mut().insert(NostrRpcBackstopTimeoutHit);
        response
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            AxumJson(serde_json::json!({ "error": "Unhandled RPC service error" })),
        )
            .into_response()
    }
}

async fn observe_nostr_rpc_backstop(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let started = tokio::time::Instant::now();
    let content_length = nostr_rpc::parse_content_length(request.headers());
    let mut response = next.run(request).await;
    if response
        .extensions_mut()
        .remove::<NostrRpcBackstopTimeoutHit>()
        .is_some()
    {
        METRICS.inc_http_rpc_timeout(HttpRpcTimeoutStage::Backstop);
        tracing::warn!(
            stage = HttpRpcTimeoutStage::Backstop.as_str(),
            content_length = content_length,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "HTTP RPC request timed out in outer backstop layer"
        );
    }
    response
}

async fn development_emails(
    axum::Extension(email_delivery): axum::Extension<EmailDeliveryService>,
) -> AxumJson<Vec<crate::email_service::CapturedEmail>> {
    AxumJson(email_delivery.captured_emails())
}

// State wrapper to pass state to auth handlers
#[derive(Clone)]
pub struct AuthState {
    pub state: Arc<KeycastState>,
    pub auth_tx: Option<AuthorizationSender>,
}

/// Build the public email-verification route claimed by the mobile apps.
pub fn public_verify_email_route(
    state: Arc<KeycastState>,
    auth_tx: Option<AuthorizationSender>,
) -> Router {
    Router::new()
        .route("/verify-email", get(auth::verify_email_get))
        .layer(axum::extract::DefaultBodyLimit::max(
            expensive_work::HTTP_BODY_LIMIT,
        ))
        .with_state(AuthState { state, auth_tx })
}

/// This browser flow uses the first-party session cookie and same-origin forms.
pub fn device_verification_route(state: Arc<KeycastState>) -> Router {
    Router::new()
        .route(
            oauth_device::VERIFICATION_PATH,
            get(oauth_device::verify_page).post(oauth_device::verify_decision),
        )
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .with_state(AuthState {
            state,
            auth_tx: None,
        })
}

/// Build API routes - pure JSON endpoints, no HTML
/// Returns unrooted Router that can be nested at any path (e.g., /api, /v1, etc.)
pub fn api_routes(
    pool: PgPool,
    state: Arc<KeycastState>,
    email_delivery: EmailDeliveryService,
    auth_cors: tower_http::cors::CorsLayer,
    public_cors: tower_http::cors::CorsLayer,
    auth_tx: Option<AuthorizationSender>,
) -> Router {
    tracing::debug!("Building routes");

    let development_email_routes = if std::env::var("ENABLE_DEV_EMAIL_INBOX").as_deref()
        == Ok("true")
        && std::env::var("NODE_ENV").as_deref() != Ok("production")
        && std::env::var("RUST_ENV").as_deref() != Ok("production")
    {
        Router::new()
            .route("/dev/emails", get(development_emails))
            .layer(axum::Extension(email_delivery.clone()))
    } else {
        Router::new()
    };

    let email_sender = email_delivery.sender();
    let auth_state = AuthState { state, auth_tx };
    // One instance, so the native and login-page sign-ins share the provider key cache.
    let social_providers = Arc::new(crate::social_identity::SocialLoginProviders::from_env());

    // Routes that need restricted CORS (first-party only + credentials)
    // These endpoints accept user credentials and must prevent phishing
    let first_party_routes = Router::new()
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/oauth/login", post(oauth::oauth_login))
        .route("/oauth/register", post(oauth::oauth_register))
        .route("/oauth/tiktok", get(super::tiktok::manage))
        .route("/oauth/tiktok/status", get(super::tiktok::status))
        .route("/oauth/tiktok/start", post(super::tiktok::start))
        .route("/oauth/tiktok/callback", get(super::tiktok::callback))
        .route("/oauth/tiktok/confirm", post(super::tiktok::confirm))
        .route("/oauth/social-login", post(social_login::web_social_login))
        .layer(axum::Extension(email_delivery.clone()))
        .layer(axum::Extension(social_providers.clone()))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Logout route - public CORS so third-party OAuth apps can revoke sessions
    // Protected by Bearer token (UCAN), not cookies
    let logout_route = Router::new()
        .route("/auth/logout", post(auth::logout))
        .with_state(auth_state.clone());

    // verify_email needs auth_state for key_manager (to decrypt keys and issue UCAN)
    let verify_email_route = Router::new()
        // Keep GET for links sent before keycast#360. New emails use the public /verify-email route,
        // while POST stays for the SPA page and native clients.
        .route(
            "/auth/verify-email",
            post(auth::verify_email).get(auth::verify_email_get),
        )
        .with_state(auth_state.clone());

    let email_routes = Router::new()
        .route("/auth/forgot-password", post(auth::forgot_password))
        .route("/auth/resend-verification", post(auth::resend_verification))
        .route(
            "/auth/confirm-email-change",
            post(auth::confirm_email_change),
        )
        .route("/auth/cancel-email-change", post(auth::cancel_email_change))
        .layer(axum::Extension(auth_state.state.bcrypt.clone()))
        .layer(axum::Extension(email_delivery.clone()))
        .with_state(pool.clone());

    let password_reset_route = Router::new()
        .route("/auth/reset-password", post(auth::reset_password))
        .with_state(auth_state.clone());

    // OAuth routes (no authentication required for initial authorize request)
    // Public CORS - third parties use authorization_code grant (never see passwords)
    let oauth_routes = Router::new()
        .route("/oauth/auth-status", get(oauth::auth_status))
        .route("/oauth/authorize", get(oauth::authorize_get))
        .route("/oauth/authorize", post(oauth::authorize_post))
        .route("/oauth/token", post(oauth::token))
        .route(
            oauth_device::AUTHORIZATION_PATH,
            post(oauth_device::authorize).layer(axum::Extension(email_delivery.clone())),
        )
        .route(oauth_device::SESSION_PATH, get(oauth_device::session))
        .route(oauth_device::REVOCATION_PATH, post(oauth_device::revoke))
        .route("/oauth/poll", get(oauth::poll)) // iOS PWA polling endpoint
        .route("/oauth/connect", post(oauth::connect_post))
        .layer(axum::Extension(social_providers.clone()))
        .layer(public_cors.clone())
        .with_state(auth_state.clone());

    let atproto_oauth_routes = Router::new()
        .route("/atproto/oauth/par", post(atproto_oauth::par))
        .route(
            "/atproto/oauth/authorize",
            get(atproto_oauth::authorize).post(atproto_oauth::authorize_decision),
        )
        .route("/atproto/oauth/token", post(atproto_oauth::token))
        .layer(public_cors.clone())
        .with_state(pool.clone());

    // nostr-login connect routes (wildcard path to capture nostrconnect:// URI)
    let connect_routes = Router::new()
        .route("/connect/*nostrconnect", get(oauth::connect_get))
        .with_state(auth_state.clone());

    // Fast signing endpoint (needs AuthState for key_manager access)
    let signing_routes = Router::new()
        .route("/user/sign", post(auth::sign_event))
        .with_state(auth_state.clone());

    // NIP-46 RPC endpoint (OAuth access token auth, public CORS for third-party apps)
    // Last-resort backstop only. The handler bounds both request-body reading
    // and RPC execution under a single shared 8s `HTTP_RPC_HANDLER_TIMEOUT`
    // deadline so timed-out requests record stage metrics and structured
    // warnings; this 10s layer only covers work outside the handler (such as
    // `TenantExtractor`).
    let nostr_rpc_timeout = ServiceBuilder::new()
        .layer(axum::middleware::from_fn(observe_nostr_rpc_backstop))
        .layer(HandleErrorLayer::new(nostr_rpc_timeout_error))
        .layer(tower::timeout::TimeoutLayer::new(
            NOSTR_RPC_BACKSTOP_TIMEOUT,
        ));

    let nostr_rpc_routes = Router::new()
        .route("/nostr", post(nostr_rpc::nostr_rpc))
        .layer(nostr_rpc_timeout)
        .with_state(auth_state.clone());

    // ActivityPub RSA signing endpoints (service-token OR UCAN auth; tenant from Host)
    // Public CORS: server-to-server (the AP gateway), not browser-credentialed.
    let ap_routes = Router::new()
        .route("/ap/keys", post(ap::create_key))
        .route("/ap/keys/:pubkey", get(ap::get_key))
        .route("/ap/sign", post(ap::sign))
        .with_state(auth_state.clone());

    // Protected user routes (authentication required via UCAN cookie)
    // Need auth_cors (restricted origins + credentials) since they use cookies
    let user_routes = Router::new()
        .route("/user/bunker", get(auth::get_bunker_url))
        .route("/user/pubkey", get(auth::get_pubkey))
        .route("/user/account", get(auth::get_account_status))
        .route(
            "/user/email-marketing-consent",
            post(auth::record_email_marketing_consent),
        )
        .route("/user/profile", get(auth::get_profile))
        .route("/user/atproto/status", get(atproto::atproto_status))
        .route("/user/sessions", get(auth::list_sessions))
        .route("/user/permissions", get(auth::list_permissions))
        .route("/user/sessions/disconnect", post(auth::disconnect_client))
        .route("/user/atproto/enable", post(atproto::enable_atproto))
        .route("/user/atproto/disable", post(atproto::disable_atproto))
        .route(
            "/account/:pubkey/crosspost",
            put(atproto::account_crosspost),
        )
        .route(
            "/user/verify-password",
            post(auth::verify_password_for_export),
        )
        .route("/user/change-password", post(auth::change_password))
        .route(
            "/user/start-password-setup",
            post(auth::start_password_setup),
        )
        .route("/user/change-email", post(auth::change_email))
        .layer(axum::Extension(auth_state.state.bcrypt.clone()))
        .layer(axum::Extension(email_delivery.clone()))
        .layer(auth_cors.clone())
        .with_state(pool.clone());

    let internal_service_routes = Router::new()
        .route(
            "/internal/atproto/state",
            post(atproto::internal_sync_atproto),
        )
        .with_state(pool.clone());

    // Profile update route needs auth_state for key access (divine-name-server NIP-98 auth)
    let profile_update_routes = Router::new()
        .route("/user/profile", post(auth::update_profile))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Bunker routes (need AuthState for key_manager and auth_tx)
    let bunker_routes = Router::new()
        .route("/user/bunker/create", post(auth::create_bunker))
        .route("/user/sessions/revoke", post(auth::revoke_session))
        .route(
            "/user/device-sessions/revoke",
            post(auth::revoke_device_session),
        )
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Account deletion - public CORS so third-party OAuth apps can delete accounts
    // Protected by Bearer token (UCAN), not cookies
    let account_delete_route = Router::new()
        .route("/user/account", delete(auth::delete_account))
        .with_state(auth_state.clone());

    // Key export route (needs AuthState for key_manager)
    let key_export_routes = Router::new()
        .route("/user/export-key", post(auth::export_key))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Change key route (needs AuthState for key_manager and auth_tx)
    let change_key_route = Router::new()
        .route("/user/change-key", post(auth::change_key))
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // NIP-05 discovery route (public, no auth required)
    let discovery_route = Router::new()
        .route("/.well-known/nostr.json", get(nostr_discovery_public))
        .with_state(pool.clone());

    // Policy discovery routes (public, no auth required)
    let policy_routes = Router::new()
        .route("/policies", get(policies::list_policies))
        .route("/policies/:slug", get(policies::get_policy))
        .with_state(pool.clone());

    // Public, single-account lookup for the OG Diviner chit. Returns one
    // boolean, so it never exposes signup time or the complete eligible cohort.
    let og_diviner_route = Router::new()
        .route(
            "/public/users/:pubkey/og-diviner",
            get(og_diviner::get_og_diviner_eligibility),
        )
        .with_state(pool.clone());

    // Headless auth routes (embedded flow for web + native mobile apps)
    // Public CORS - token exchange still requires PKCE for security
    let headless_routes = Router::new()
        .route("/headless/register", post(headless::headless_register))
        .route("/headless/login", post(headless::headless_login))
        .route("/headless/authorize", post(headless::headless_authorize))
        .route("/headless/verify-pin", post(headless::headless_verify_pin))
        .route("/headless/resend-pin", post(headless::headless_resend_pin))
        .route(
            "/headless/social-login",
            post(social_login::headless_social_login),
        )
        // Apple's return URL for the Android app: a form post from appleid.apple.com that is
        // redirected to the app.
        .route(
            "/headless/social-login/apple/callback",
            post(social_login::apple_android_callback).layer(axum::extract::DefaultBodyLimit::max(
                social_login::APPLE_ANDROID_CALLBACK_BODY_LIMIT,
            )),
        )
        .layer(axum::Extension(social_providers))
        .layer(axum::Extension(email_delivery.clone()))
        .with_state(auth_state.clone());

    // Admin routes (for preloaded accounts and claim tokens)
    // Restricted CORS - requires UCAN auth with ALLOWED_PUBKEYS whitelist
    let admin_routes = Router::new()
        .route("/admin/status", get(admin::get_admin_status))
        .route("/admin/token", get(admin::get_admin_token))
        .route("/admin/preload-user", post(admin::preload_user))
        .route("/admin/user-token", post(admin::get_user_token))
        .route(
            "/admin/claim-tokens",
            get(admin::get_claim_token).post(admin::create_claim_token),
        )
        .route(
            "/admin/claim-tokens/batch",
            post(admin::batch_create_claim_tokens),
        )
        .route(
            "/admin/claim-tokens/invalidate",
            post(admin::invalidate_claim_token),
        )
        .route("/admin/claim-tokens/reset", post(admin::reset_vine_claim))
        .route(
            "/admin/claim-tokens/stats",
            get(admin::get_claim_token_stats),
        )
        .route("/admin/auth-debug", get(admin::get_auth_debug))
        .route("/admin/user-lookup", get(admin::get_user_lookup))
        .route(
            "/admin/support-admins",
            get(admin::list_support_admins).post(admin::add_support_admin),
        )
        .route(
            "/admin/support-admins/:pubkey",
            delete(admin::remove_support_admin),
        )
        .route(
            "/admin/registered-clients",
            get(admin::list_registered_clients).post(admin::create_registered_client),
        )
        .route(
            "/admin/registered-clients/test",
            post(admin::test_registered_client_pattern),
        )
        .route(
            "/admin/registered-clients/:id",
            patch(admin::update_registered_client).delete(admin::delete_registered_client),
        )
        .layer(auth_cors.clone())
        .with_state(auth_state.clone());

    // Service-authenticated admin routes (for relay-manager, COOP, quest service)
    // Uses service-scoped Bearer auth, not UCAN. Account deletion and minor-status
    // read each use their own dedicated token.
    let service_admin_routes = Router::new()
        .route(
            "/admin/users/:pubkey/status",
            get(admin::get_user_status_admin).put(admin::set_user_status_admin),
        )
        .route(
            "/admin/users/:pubkey/minor-status",
            get(admin::get_user_minor_status_admin),
        )
        .route(
            "/admin/users/:pubkey/verified-minor",
            put(admin::set_verified_minor_admin).delete(admin::clear_verified_minor_admin),
        )
        .route(
            "/admin/users/:pubkey/deletion",
            post(service_deletion::delete_account_service),
        )
        .route(
            "/admin/create-minor-account",
            post(service_provisioning::create_minor_account),
        )
        .route(
            "/admin/retention/compaction",
            post(retention::compact_account_records),
        )
        .with_state(auth_state.clone());

    // The endpoint's documented contract accepts up to 1,000 RFC-sized email
    // addresses, which cannot fit inside the general 64 KiB JSON ceiling.
    let batch_lookup_route = Router::new()
        .route("/admin/users/batch-lookup", post(admin::batch_lookup_users))
        .layer(axum::extract::DefaultBodyLimit::max(
            expensive_work::BATCH_LOOKUP_BODY_LIMIT,
        ))
        .with_state(auth_state.clone());

    // Marketing consent sync: service-token routes for the consent sync worker. Read consent by
    // cursor, write back the suppression floor, and drain deletion / email-change rows.
    let email_marketing_routes = Router::new()
        .route(
            "/admin/email-marketing-consents",
            get(email_marketing::list_consents),
        )
        .route(
            "/admin/email-marketing-consents/observed",
            post(email_marketing::record_observations),
        )
        .route(
            "/admin/email-marketing-deletions",
            get(email_marketing::list_deletions),
        )
        .route(
            "/admin/email-marketing-deletions/ack",
            post(email_marketing::ack_deletions),
        )
        .route(
            "/admin/email-marketing-email-changes",
            get(email_marketing::list_email_changes),
        )
        .route(
            "/admin/email-marketing-email-changes/ack",
            post(email_marketing::ack_email_changes),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            expensive_work::BATCH_LOOKUP_BODY_LIMIT,
        ))
        .with_state(auth_state.clone());

    // Claim routes (public, accessed via email link)
    // Users claim preloaded accounts by setting email/password
    let claim_routes = Router::new()
        .route("/claim", get(claim::claim_get).post(claim::claim_post))
        .route(
            "/claim/confirm",
            get(claim::claim_confirm_get).post(claim::claim_confirm_post),
        )
        .route("/claim/resend", post(claim::claim_resend_post))
        .layer(axum::Extension(email_delivery.clone()))
        .with_state(auth_state.clone());

    // Prometheus metrics endpoint (public, no auth required)
    // Uses in-memory atomic counters - no database access needed
    let metrics_route = Router::new().route("/metrics", get(metrics::metrics));

    // API documentation route (public)
    let docs_route = Router::new().route("/docs/openapi.json", get(openapi_spec));

    // Protected team routes (authentication required)
    let team_routes = Router::new()
        .route("/teams", get(teams::list_teams))
        .route("/teams", post(teams::create_team))
        .route("/teams/:id", get(teams::get_team))
        .route("/teams/:id", put(teams::update_team))
        .route("/teams/:id", delete(teams::delete_team))
        .route("/teams/:id/users", post(teams::add_user))
        .route(
            "/teams/:id/users/:user_public_key",
            delete(teams::remove_user),
        )
        .route("/teams/:id/keys", post(teams::add_key))
        .route("/teams/:id/keys/:pubkey", get(teams::get_key))
        .route("/teams/:id/keys/:pubkey", delete(teams::remove_key))
        .route(
            "/teams/:id/keys/:pubkey/authorizations",
            post(teams::add_authorization),
        )
        .route(
            "/teams/:id/keys/:pubkey/authorizations/:auth_id",
            delete(teams::delete_authorization),
        )
        .route("/teams/:id/policies", post(teams::add_policy))
        .with_state(pool.clone());

    // Combine routes
    // First-party routes have restricted CORS (prevent phishing)
    // Authenticated routes have restricted CORS (need cookies)
    // Public routes have wildcard CORS (third-party safe, no credentials)
    let bounded_routes = Router::new()
        .merge(first_party_routes) // Has auth_cors (credentials, accepts passwords)
        .merge(user_routes) // Has auth_cors (authenticated, needs cookies)
        .merge(internal_service_routes) // Service-authenticated route, not browser-facing
        .merge(profile_update_routes) // Has auth_cors (needs key_manager for divine-names)
        .merge(bunker_routes) // Has auth_cors (bunker creation)
        .merge(key_export_routes) // Has auth_cors (authenticated, needs cookies)
        .merge(change_key_route) // Has auth_cors (authenticated, needs cookies)
        .merge(logout_route.layer(public_cors.clone())) // Public CORS - Bearer token auth, third-party apps
        .merge(account_delete_route.layer(public_cors.clone())) // Public CORS - Bearer token auth, third-party apps
        .merge(verify_email_route.layer(public_cors.clone())) // Public CORS - same-origin sets cookie, cross-origin uses Bearer
        .merge(email_routes.layer(public_cors.clone()))
        .merge(password_reset_route.layer(public_cors.clone()))
        .merge(oauth_routes) // Has public_cors (third-party safe)
        .merge(atproto_oauth_routes)
        .merge(connect_routes.layer(public_cors.clone()))
        .merge(signing_routes.layer(public_cors.clone()))
        .merge(ap_routes.layer(public_cors.clone())) // AP RSA signing (gateway service-to-service)
        .merge(
            super::group_backups::router()
                .with_state(pool.clone())
                .layer(auth_cors.clone()),
        )
        .nest(
            "/groups",
            super::group_frost::router()
                .with_state(pool.clone())
                .layer(auth_cors.clone()),
        )
        .merge(
            super::groups::router()
                .with_state(pool.clone())
                .layer(auth_cors.clone()),
        )
        .merge(team_routes.layer(auth_cors.clone())) // Team routes need credentials
        .merge(discovery_route.layer(public_cors.clone()))
        .merge(policy_routes.layer(public_cors.clone())) // Public - available to third-party OAuth apps
        .merge(og_diviner_route.layer(public_cors.clone()))
        .merge(headless_routes.layer(public_cors.clone())) // Public CORS - embedded flow for web + mobile (PKCE protects token exchange)
        .merge(admin_routes) // Admin routes for preloaded accounts (has auth_cors)
        .merge(service_admin_routes) // Service-token admin routes (no CORS, server-to-server)
        .merge(batch_lookup_route) // Service-token route with a documented 1,000-email contract
        .merge(email_marketing_routes) // Service-token routes for the consent sync worker
        .merge(claim_routes.layer(public_cors.clone())) // Public - claim preloaded accounts
        .merge(metrics_route.layer(public_cors.clone())) // Public - Prometheus metrics
        .merge(docs_route.layer(public_cors.clone()))
        .layer(axum::extract::DefaultBodyLimit::max(
            expensive_work::HTTP_BODY_LIMIT,
        ));

    // `/api/nostr` keeps its existing Axum 2 MiB body limit and dedicated
    // timeout/admission contract.
    bounded_routes
        .merge(nostr_rpc_routes.layer(public_cors.clone()))
        .merge(development_email_routes)
        .layer(axum::Extension(email_sender))
        .fallback(api_not_found) // Return 404 for unmatched API routes
}

/// Serve OpenAPI specification as JSON
async fn openapi_spec() -> AxumJson<JsonValue> {
    let yaml_content = include_str!("../../../openapi.yaml");
    let spec: JsonValue = serde_yaml::from_str(yaml_content).expect("Failed to parse OpenAPI spec");
    AxumJson(spec)
}

/// Fallback handler for unmatched API routes - returns 404
async fn api_not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "Not found")
}

/// NIP-05 discovery endpoint for nostr-login integration
/// This should be mounted at root level in main.rs, not under /api
pub async fn nostr_discovery_public(
    tenant: crate::api::tenant::TenantExtractor,
    axum::extract::State(pool): axum::extract::State<PgPool>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> impl axum::response::IntoResponse {
    use axum::body::Body;
    use axum::http::{header, StatusCode};
    use axum::response::Response;
    use keycast_core::repositories::UserRepository;

    let tenant_id = tenant.0.id;

    // Check if "name" query parameter is provided
    if let Some(name) = params.get("name") {
        let name_trimmed = name.trim();
        let canonical_name = name_trimmed.to_lowercase();
        // Look up user by username in this tenant (case-insensitive; JSON key is canonical lowercase)
        let user_repo = UserRepository::new(pool.clone());
        let result = if canonical_name.is_empty() {
            None
        } else {
            user_repo
                .find_pubkey_by_username(&canonical_name, tenant_id)
                .await
                .ok()
                .flatten()
        };
        let response = if let Some(pubkey) = result {
            serde_json::json!({
                "names": {
                    canonical_name: pubkey
                }
            })
        } else {
            serde_json::json!({
                "names": {}
            })
        };

        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Body::from(serde_json::to_string(&response).unwrap()))
            .unwrap();
    }

    // Get relay URL from tenant settings or BUNKER_RELAYS env var
    let relay_url = tenant.0.relay_url();

    // Get API base URL from headers or APP_URL env var
    let api_base_url = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .map(|host| {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_else(|| {
                    if host.contains(":443") || !host.contains(":") {
                        "https"
                    } else {
                        "http"
                    }
                });
            format!("{}://{}", proto, host)
        })
        .or_else(|| std::env::var("APP_URL").ok())
        .or_else(|| std::env::var("VITE_DOMAIN").ok())
        .unwrap_or_else(|| "http://localhost:3000".to_string());

    // Return default nostr-login discovery info if no name is requested.
    let discovery = serde_json::json!({
        "names": {},
        "nip46": {
            "relay": relay_url,
            "nostrconnect_url": format!("{}/api/connect/<nostrconnect>", api_base_url.trim_end_matches('/'))
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Body::from(serde_json::to_string(&discovery).unwrap()))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn nostr_rpc_timeout_layer_maps_elapsed_to_504() {
        let before = METRICS
            .http_rpc_timeouts_backstop
            .load(std::sync::atomic::Ordering::Relaxed);
        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    "ok"
                }),
            )
            .layer(
                ServiceBuilder::new()
                    .layer(axum::middleware::from_fn(observe_nostr_rpc_backstop))
                    .layer(HandleErrorLayer::new(nostr_rpc_timeout_error))
                    .layer(tower::timeout::TimeoutLayer::new(Duration::from_millis(1))),
            );

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/slow")
                    .header("content-length", "128")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("timeout response");

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(body["error"], "RPC request timed out");
        let after = METRICS
            .http_rpc_timeouts_backstop
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn batch_lookup_limit_fits_documented_email_count() {
        let request = admin::BatchLookupRequest {
            emails: vec!["a".repeat(254); 1_000],
        };
        let encoded = serde_json::to_vec(&request).expect("serialize batch lookup");
        assert!(encoded.len() <= expensive_work::BATCH_LOOKUP_BODY_LIMIT);
    }

    #[test]
    fn email_marketing_limit_fits_documented_observation_count() {
        let observation = serde_json::json!({
            "pubkey": "a".repeat(64),
            "global_optout": true,
            "observed_at": "2026-09-10T21:05:45.123456789Z",
        });
        let request = serde_json::json!({"observations": vec![observation; 1_000]});
        let encoded = serde_json::to_vec(&request).expect("serialize observations");
        assert!(encoded.len() > expensive_work::HTTP_BODY_LIMIT);
        assert!(encoded.len() <= expensive_work::BATCH_LOOKUP_BODY_LIMIT);
    }
}
