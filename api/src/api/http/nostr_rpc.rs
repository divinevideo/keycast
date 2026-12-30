// ABOUTME: REST RPC API that mirrors NIP-46 methods for low-latency signing
// ABOUTME: Allows HTTP-based signing instead of relay-based NIP-46 communication

use crate::activity_log::ActivityLogResult;
use crate::handlers::http_rpc_handler::{HandlerError, HttpRpcHandler};
use crate::state::{AccountGateState, AccountStatusCache};
use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::prelude::*;
use chrono::{DateTime, Utc};
use keycast_core::creator_binding::MAX_CREATOR_BINDING_PAYLOAD_BYTES;
use keycast_core::dm_notify::{NotifyHostAllowlist, NotifyTarget};
use keycast_core::metrics::{normalize_http_rpc_method, HttpRpcTimeoutStage, METRICS};
use keycast_core::repositories::{
    OAuthAuthorizationRepository, PersonalKeysRepository, PolicyRepository, UserRepository,
};
use keycast_core::signing_session::{parse_cache_key, CacheKey, SigningSession};
use keycast_core::traits::CustomPermission;
use nostr_sdk::{Event, JsonUtil, Keys, PublicKey, UnsignedEvent};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::{
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use super::auth::AuthError;
use super::routes::AuthState;

/// Wall-clock bound for a single HTTP RPC request, held just under the route's
/// tower timeout so this handler is the one that normally reports the timeout.
///
/// Defined in `core` because the budgets nested inside it — the SQLx acquire
/// timeout and the KMS retry loop — are asserted against it there.
const HANDLER_TIMEOUT: Duration = keycast_core::request_bounds::HTTP_RPC_HANDLER_TIMEOUT;

/// Maximum gift wraps accepted in a single `nip17_unwrap_batch` request.
/// Bounds per-request work and keeps the body well under axum's 2 MB default
/// limit (gift wraps are ~1-2 KB each). Mirrors the `batch_lookup_users` cap.
const MAX_UNWRAP_BATCH: usize = 100;

/// Maximum recipients accepted in one `nip17_wrap_batch` request.
/// The shared rumor is processed sequentially so this is also a hard bound on
/// per-request seal and gift-wrap crypto.
const MAX_WRAP_BATCH: usize = 100;

/// Divine relay hosts a `nip17_wrap_batch` notify proof may name, read once
/// from `DM_NOTIFY_ALLOWED_HOSTS`. Empty means no proof is ever signed.
static DM_NOTIFY_ALLOWLIST: LazyLock<NotifyHostAllowlist> = LazyLock::new(|| {
    let allowlist = NotifyHostAllowlist::from_env();
    // Hosts are configuration, not secrets, so they can be logged.
    for entry in allowlist.rejected() {
        tracing::warn!(
            entry = %entry,
            "DM_NOTIFY_ALLOWED_HOSTS entry ignored: use a bare ASCII or punycode host"
        );
    }
    tracing::info!(hosts = allowlist.len(), "DM notify proof allowlist loaded");
    allowlist
});

#[derive(Debug)]
enum AccountGateLoadError {
    Unavailable,
    Query,
}

/// RPC request format (mirrors NIP-46)
#[derive(Debug, Deserialize, Serialize)]
pub struct NostrRpcRequest {
    pub method: String,
    #[serde(default)]
    pub params: Vec<JsonValue>,
}

/// RPC response format
#[derive(Debug, Serialize)]
pub struct NostrRpcResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl NostrRpcResponse {
    fn success(result: JsonValue) -> Self {
        Self {
            result: Some(result),
            error: None,
        }
    }

    fn error(message: impl Into<String>) -> Self {
        Self {
            result: None,
            error: Some(message.into()),
        }
    }
}

#[derive(Debug)]
pub enum RpcError {
    Auth(AuthError),
    JsonRejection(JsonRejection),
    AccountSuspended(String),
    InvalidParams(String),
    UnsupportedMethod(String),
    SigningFailed(String),
    EncryptionFailed(String),
    DecryptionFailed(String),
    Unavailable(String),
    Timeout(String),
    Internal(String),
}

impl IntoResponse for RpcError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            RpcError::Auth(e) => return e.into_response(),
            RpcError::JsonRejection(rejection) => return rejection.into_response(),
            RpcError::AccountSuspended(msg) => (StatusCode::FORBIDDEN, msg),
            RpcError::InvalidParams(msg) => (StatusCode::BAD_REQUEST, msg),
            RpcError::UnsupportedMethod(method) => (
                StatusCode::BAD_REQUEST,
                format!("Unsupported method: {}", method),
            ),
            RpcError::SigningFailed(msg) => (StatusCode::BAD_REQUEST, msg),
            RpcError::EncryptionFailed(msg) => (StatusCode::BAD_REQUEST, msg),
            RpcError::DecryptionFailed(msg) => (StatusCode::BAD_REQUEST, msg),
            RpcError::Unavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg),
            RpcError::Timeout(msg) => (StatusCode::GATEWAY_TIMEOUT, msg),
            RpcError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
        };

        (status, Json(NostrRpcResponse::error(message))).into_response()
    }
}

impl From<AuthError> for RpcError {
    fn from(e: AuthError) -> Self {
        RpcError::Auth(e)
    }
}

impl From<HandlerError> for RpcError {
    fn from(e: HandlerError) -> Self {
        match e {
            HandlerError::AuthorizationInvalid => RpcError::Auth(AuthError::InvalidToken),
            HandlerError::PermissionDenied => {
                RpcError::Auth(AuthError::Forbidden("Operation denied by policy".into()))
            }
            HandlerError::InvalidRequest(msg) => RpcError::InvalidParams(msg),
            HandlerError::Signing(msg) => RpcError::SigningFailed(msg),
            HandlerError::Encryption(msg) => RpcError::EncryptionFailed(msg),
            HandlerError::Internal(msg) => RpcError::Internal(msg),
        }
    }
}

/// POST /api/nostr - JSON-RPC style endpoint for NIP-46 operations
///
/// Supports all NIP-46 methods:
/// - get_public_key: Returns user's hex pubkey
/// - sign_event: Signs an unsigned event
/// - sign_canonical: Signs a base64-encoded creator-binding payload
/// - nip04_encrypt: Encrypts plaintext using NIP-04
/// - nip04_decrypt: Decrypts ciphertext using NIP-04
/// - nip44_encrypt: Encrypts plaintext using NIP-44
/// - nip44_decrypt: Decrypts ciphertext using NIP-44
/// - nip17_unwrap_batch: Unwraps a batch of NIP-59 gift wraps (1059→seal→rumor),
///   returning ordered per-item `{rumor, sender}` / `{error}` slots. Amortizes the
///   per-request auth/status overhead and collapses the client's 2 RPCs-per-DM.
/// - nip17_wrap_batch: Wraps one shared NIP-17 rumor for an ordered recipient
///   list, returning per-recipient `{gift_wrap}` / `{error}` slots. Preserves
///   the existing NIP-44 encryption and kind-13 signing policy checks.
///
/// Uses BLAKE3 token cache - on cache hit, skips UCAN verification entirely.
/// All operations use cached handler with in-memory permission validation (no DB hits).
pub(crate) fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}

pub async fn nostr_rpc(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    request: Request,
) -> Result<Json<NostrRpcResponse>, RpcError> {
    let headers = request.headers().clone();
    let content_length = parse_content_length(&headers);
    let started = tokio::time::Instant::now();
    let deadline = started + HANDLER_TIMEOUT;

    // One shared deadline covers both reading/parsing the streaming request
    // body and executing `nostr_rpc_inner`. Reading the body inside the handler
    // keeps slow or stalled HTTP/2 uploads inside `HTTP_RPC_HANDLER_TIMEOUT`
    // (returning HTTP 504 with `body_read` timeout attribution) and ensures slow
    // uploads leave only their remaining budget for handler execution instead
    // of being silently dropped by the outer 10s Tower backstop.
    let body_read_started = started;
    let req = match tokio::time::timeout_at(
        deadline,
        Json::<NostrRpcRequest>::from_request(request, &auth_state),
    )
    .await
    {
        Ok(Ok(Json(req))) => {
            METRICS.observe_http_rpc_body_read("success", body_read_started.elapsed());
            req
        }
        Ok(Err(rejection)) => {
            METRICS.observe_http_rpc_body_read("client_error", body_read_started.elapsed());
            return Err(RpcError::JsonRejection(rejection));
        }
        Err(_) => {
            let elapsed = started.elapsed();
            METRICS.observe_http_rpc_body_read("timeout", body_read_started.elapsed());
            METRICS.inc_http_rpc_timeout(HttpRpcTimeoutStage::BodyRead);
            METRICS.observe_http_rpc_request("unknown", "timeout", elapsed);
            tracing::warn!(
                stage = HttpRpcTimeoutStage::BodyRead.as_str(),
                content_length = content_length,
                elapsed_ms = elapsed.as_millis() as u64,
                "HTTP RPC request timed out while reading request body"
            );
            return Err(RpcError::Timeout(format!(
                "RPC request timed out after {}s",
                HANDLER_TIMEOUT.as_secs()
            )));
        }
    };

    let body_read_duration = body_read_started.elapsed();
    let method = req.method.clone();
    let response =
        match tokio::time::timeout_at(deadline, nostr_rpc_inner(tenant, auth_state, headers, req))
            .await
        {
            Ok(response) => response,
            Err(_) => {
                let elapsed = started.elapsed();
                METRICS.inc_http_rpc_timeout(HttpRpcTimeoutStage::Handler);
                tracing::warn!(
                    stage = HttpRpcTimeoutStage::Handler.as_str(),
                    method = normalize_http_rpc_method(&method),
                    content_length = content_length,
                    elapsed_ms = elapsed.as_millis() as u64,
                    body_read_ms = body_read_duration.as_millis() as u64,
                    "HTTP RPC request timed out during handler execution"
                );
                Err(RpcError::Timeout(format!(
                    "RPC request timed out after {}s",
                    HANDLER_TIMEOUT.as_secs()
                )))
            }
        };
    let outcome = http_rpc_outcome(&response);
    METRICS.observe_http_rpc_request(&method, outcome, started.elapsed());
    response
}

async fn nostr_rpc_inner(
    tenant: crate::api::tenant::TenantExtractor,
    auth_state: AuthState,
    headers: HeaderMap,
    req: NostrRpcRequest,
) -> Result<Json<NostrRpcResponse>, RpcError> {
    // Track total HTTP RPC requests
    METRICS.inc_http_rpc_request();

    // Extract raw Authorization header for BLAKE3 caching
    let auth_header = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(RpcError::Auth(AuthError::MissingToken))?;

    let pool = &auth_state.state.db;
    let tenant_id = tenant.0.id;

    tracing::debug!("RPC request: method={}", req.method);

    // Get cached handler using BLAKE3(token) as cache key
    // On cache hit: skips UCAN verification entirely (~25% CPU savings)
    // On cache miss: verifies UCAN, loads from DB, caches result
    let handler = match get_handler(&auth_state, pool, auth_header, tenant_id, &headers).await {
        Ok(h) => h,
        Err(e) => {
            METRICS.inc_http_rpc_auth_error();
            return Err(e);
        }
    };

    // For mutating operations (sign/encrypt/decrypt), check user account status.
    // get_public_key is NOT gated -- suspended users need to retrieve their pubkey.
    // The same per-request row also carries verified_minor, which drives the DM
    // containment gate below (support-trust-safety#183). This short-lived cache
    // removes the mandatory pool checkout from warm calls while bounding
    // cross-instance status and minor-safety changes to five seconds.
    // `sign_event` still reads the row, because the verified_minor gate below
    // depends on it, but is not refused on account status (keycast#373).
    let needs_status_check = !matches!(req.method.as_str(), "get_public_key");
    let gate = if needs_status_check {
        check_user_status_active(
            &auth_state.state.account_status_cache,
            pool,
            &handler.user_pubkey_hex(),
            tenant_id,
            restricted_policy_for_method(req.method.as_str()),
        )
        .await?
    } else {
        AccountGate::default()
    };
    let verified_minor = gate.verified_minor;

    // Dispatch based on method - all permission checks use cached data (no DB hits)
    let result = match req.method.as_str() {
        "get_public_key" => JsonValue::String(handler.user_pubkey_hex()),

        "sign_event" => {
            let unsigned_event = parse_unsigned_event(&req.params)?;

            if verified_minor {
                enforce_minor_dm_sign(&handler, &unsigned_event)?;
            }

            // Handler validates expiration, revocation, and permissions (all cached)
            let signed =
                observe_handler_operation(&req.method, handler.sign_event(unsigned_event)).await?;

            tracing::info!(
                "RPC: Signed event {} kind={}",
                signed.id,
                signed.kind.as_u16()
            );

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            serde_json::to_value(&signed)
                .map_err(|e| RpcError::Internal(format!("JSON serialization failed: {}", e)))?
        }

        "sign_canonical" => {
            let payload = parse_canonical_payload_params(&req.params)?;

            // Creator-binding payloads are not DMs, so the verified_minor DM
            // containment gate does not apply. Handler validity and custom
            // signing permissions still apply before signing.
            let signature =
                observe_handler_operation(&req.method, handler.sign_canonical(payload)).await?;

            tracing::info!(
                "RPC: Signed creator-binding payload authorization_id={}",
                handler.authorization_id()
            );

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            JsonValue::String(signature)
        }

        "nip44_encrypt" => {
            let (recipient_pubkey, plaintext) = parse_encrypt_params(&req.params)?;

            if verified_minor {
                enforce_minor_dm_encrypt(&handler, &recipient_pubkey)?;
            }

            // Handler validates expiration, revocation, and permissions (all cached)
            // Crypto runs on spawn_blocking to avoid blocking async workers
            let ciphertext = observe_handler_operation(
                &req.method,
                handler.nip44_encrypt(&recipient_pubkey, &plaintext),
            )
            .await?;

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            JsonValue::String(ciphertext)
        }

        "nip44_decrypt" => {
            let (sender_pubkey, ciphertext) = parse_decrypt_params(&req.params)?;

            // Handler validates expiration, revocation, and permissions (all cached)
            // Crypto runs on spawn_blocking to avoid blocking async workers
            let plaintext = observe_handler_operation(
                &req.method,
                handler.nip44_decrypt(&sender_pubkey, &ciphertext),
            )
            .await?;

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            // Expose secret only at serialization boundary
            JsonValue::String(plaintext.expose_secret().to_string())
        }

        "nip17_unwrap_batch" => {
            // Size cap keeps the request under axum's 2 MB default body limit and
            // bounds per-request work (mirrors the batch_lookup_users cap precedent).
            if req.params.is_empty() {
                return Err(RpcError::InvalidParams("Empty gift wrap batch".into()));
            }
            if req.params.len() > MAX_UNWRAP_BATCH {
                return Err(RpcError::InvalidParams(format!(
                    "Maximum {} gift wraps per batch",
                    MAX_UNWRAP_BATCH
                )));
            }

            // Whole-batch validity gate: an expired/revoked authorization can
            // decrypt nothing, so fail the batch rather than emitting N error
            // slots (matches the single-method behavior).
            if !handler.is_valid() {
                return Err(RpcError::Auth(AuthError::InvalidToken));
            }

            // Server does BOTH gift-wrap decrypt layers internally, so the client
            // makes one call per page instead of 2 sequential RPCs per message.
            let operation_timer = HttpRpcOperationTimer::start(&req.method);
            // A restricted account gets only its conversation with moderation;
            // every other slot becomes an opaque `not_allowed`.
            let restricted = gate
                .restricted
                .then_some(&*auth_state.state.moderation_pubkeys);
            let results = unwrap_gift_wrap_batch(&handler, &req.params, restricted).await;
            operation_timer.finish(batch_operation_outcome(&results));

            // One coalesced activity log for the whole batch (per-request semantics).
            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            JsonValue::Array(results)
        }

        "nip17_wrap_batch" => {
            let mut batch = parse_nip17_wrap_batch_params(&req.params, &DM_NOTIFY_ALLOWLIST)?;

            // Common rumor failures invalidate every possible recipient slot,
            // so reject them once at request level before any crypto.
            if batch.rumor.pubkey != handler.public_key() {
                return Err(RpcError::InvalidParams(
                    "Rumor author must match signer".into(),
                ));
            }
            batch
                .rumor
                .verify_id()
                .map_err(|_| RpcError::InvalidParams("Invalid rumor id".into()))?;

            // Whole-batch validity gate, matching nip17_unwrap_batch. The
            // handler primitives still recheck validity at each operation.
            if !handler.is_valid() {
                return Err(RpcError::Auth(AuthError::InvalidToken));
            }

            // A restricted account may only send a plain reply to moderation.
            // Checked for the whole request before any encryption.
            if gate.restricted {
                enforce_restricted_dm_send(
                    &handler,
                    &auth_state.state.moderation_pubkeys,
                    &batch.rumor,
                    &batch.recipients,
                )?;
                // Restricted accounts send plain moderation replies only, no DM alerts.
                drop_notify_targets(&mut batch.recipients);
            }

            if verified_minor {
                enforce_minor_dm_rumor(&handler, &batch.rumor)?;
                // Validate every parseable encryption target before building
                // any slot. Malformed targets cannot receive a wrap and remain
                // isolated as `invalid_recipient` slots.
                for recipient in batch
                    .recipients
                    .iter()
                    .filter_map(|recipient| recipient.as_ref().ok())
                {
                    enforce_minor_dm_encrypt(&handler, &recipient.pubkey)?;
                }
                // Protected minors send no DM alerts.
                drop_notify_targets(&mut batch.recipients);
            }

            // Sequential construction bounds blocking crypto and naturally
            // preserves duplicate and positional recipient semantics.
            let operation_timer = HttpRpcOperationTimer::start(&req.method);
            let results = wrap_gift_wrap_batch(&handler, &batch.rumor, batch.recipients).await;
            operation_timer.finish(batch_operation_outcome(&results));

            // One coalesced activity update for the whole RPC request.
            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            JsonValue::Array(results)
        }

        "nip04_encrypt" => {
            let (recipient_pubkey, plaintext) = parse_encrypt_params(&req.params)?;

            if verified_minor {
                enforce_minor_dm_encrypt(&handler, &recipient_pubkey)?;
            }

            // Handler validates expiration, revocation, and permissions (all cached)
            // Crypto runs on spawn_blocking to avoid blocking async workers
            let ciphertext = observe_handler_operation(
                &req.method,
                handler.nip04_encrypt(&recipient_pubkey, &plaintext),
            )
            .await?;

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            JsonValue::String(ciphertext)
        }

        "nip04_decrypt" => {
            let (sender_pubkey, ciphertext) = parse_decrypt_params(&req.params)?;

            // Handler validates expiration, revocation, and permissions (all cached)
            // Crypto runs on spawn_blocking to avoid blocking async workers
            let plaintext = observe_handler_operation(
                &req.method,
                handler.nip04_decrypt(&sender_pubkey, &ciphertext),
            )
            .await?;

            log_activity(&auth_state, handler.is_oauth(), handler.authorization_id());

            // Expose secret only at serialization boundary
            JsonValue::String(plaintext.expose_secret().to_string())
        }

        method => {
            return Err(RpcError::UnsupportedMethod(method.to_string()));
        }
    };

    // Track successful requests
    METRICS.inc_http_rpc_success();

    Ok(Json(NostrRpcResponse::success(result)))
}

/// Classify a repository error from the cold RPC path.
///
/// A pool acquire timeout under saturation is transient, so it gets the same
/// retryable 503 the warm status check already returns. Anything else stays a
/// 500. Detail goes to the log, never to the response: this endpoint is reached
/// before the caller is known to be legitimate, and connect-level failures carry
/// host, DNS and TLS text.
fn map_repo_error(context: &str, error: keycast_core::repositories::RepositoryError) -> RpcError {
    use keycast_core::repositories::RepositoryError;

    match error {
        RepositoryError::Unavailable(detail) => {
            tracing::warn!(context, %detail, "HTTP RPC database unavailable");
            RpcError::Unavailable("Database temporarily unavailable".to_string())
        }
        other => {
            tracing::error!(context, error = %other, "HTTP RPC database error");
            RpcError::Internal(format!("Database error: {}", context))
        }
    }
}

fn http_rpc_outcome(response: &Result<Json<NostrRpcResponse>, RpcError>) -> &'static str {
    match response {
        Ok(_) => "success",
        Err(RpcError::Auth(_)) => "auth_error",
        Err(RpcError::JsonRejection(_))
        | Err(RpcError::InvalidParams(_))
        | Err(RpcError::UnsupportedMethod(_))
        | Err(RpcError::SigningFailed(_))
        | Err(RpcError::EncryptionFailed(_))
        | Err(RpcError::DecryptionFailed(_)) => "client_error",
        Err(RpcError::AccountSuspended(_)) => "account_restricted",
        Err(RpcError::Unavailable(_)) => "unavailable",
        Err(RpcError::Timeout(_)) => "timeout",
        Err(RpcError::Internal(_)) => "server_error",
    }
}

async fn observe_handler_operation<T>(
    method: &str,
    operation: impl std::future::Future<Output = Result<T, HandlerError>>,
) -> Result<T, HandlerError> {
    let timer = HttpRpcOperationTimer::start(method);
    let result = operation.await;
    timer.finish(handler_operation_outcome(&result));
    result
}

fn handler_operation_outcome<T>(result: &Result<T, HandlerError>) -> &'static str {
    match result {
        Ok(_) => "success",
        Err(HandlerError::AuthorizationInvalid | HandlerError::PermissionDenied) => "auth_error",
        Err(
            HandlerError::InvalidRequest(_)
            | HandlerError::Signing(_)
            | HandlerError::Encryption(_),
        ) => "client_error",
        Err(HandlerError::Internal(_)) => "server_error",
    }
}

struct HttpRpcOperationTimer<'a> {
    method: &'a str,
    started: Instant,
    finished: bool,
}

impl<'a> HttpRpcOperationTimer<'a> {
    fn start(method: &'a str) -> Self {
        Self {
            method,
            started: Instant::now(),
            finished: false,
        }
    }

    fn finish(mut self, outcome: &str) {
        self.finished = true;
        METRICS.observe_http_rpc_operation(self.method, outcome, self.started.elapsed());
    }
}

impl Drop for HttpRpcOperationTimer<'_> {
    fn drop(&mut self) {
        if !self.finished {
            METRICS.try_observe_http_rpc_operation(
                self.method,
                "cancelled",
                self.started.elapsed(),
            );
        }
    }
}

fn batch_operation_outcome(results: &[JsonValue]) -> &'static str {
    let error_count = results
        .iter()
        .filter(|slot| slot.get("error").is_some())
        .count();

    match error_count {
        0 => "success",
        count if count == results.len() => "error",
        _ => "partial_error",
    }
}

/// How a non-active (suspended/banned) account is treated for a given method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestrictedPolicy {
    /// Refuse with 403 "Account restricted".
    Deny,
    /// Let `sign_event` through (keycast#373).
    AllowSign,
    /// Let the NIP-17 batch methods through; the call site filters on
    /// `AccountGate::restricted`.
    AllowModerationDm,
}

/// Result of the per-request account check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AccountGate {
    verified_minor: bool,
    /// The account is suspended or banned (only reachable when the policy allowed it).
    restricted: bool,
}

fn restricted_policy_for_method(method: &str) -> RestrictedPolicy {
    match method {
        "sign_event" => RestrictedPolicy::AllowSign,
        "nip17_unwrap_batch" | "nip17_wrap_batch" => RestrictedPolicy::AllowModerationDm,
        _ => RestrictedPolicy::Deny,
    }
}

/// Read the account gate state before a mutating operation.
///
/// Cache misses query Postgres and fail closed. Concurrent misses for one account
/// are coalesced, backend errors are not cached, and local writes remove the
/// current entry after commit. A load that started before invalidation can still
/// repopulate its result, so concurrent local writes and changes made on another
/// instance both remain bounded by [`crate::state::ACCOUNT_STATUS_CACHE_TTL`].
/// Returns the account's `verified_minor` flag and restricted state (same row, no
/// extra query) for the DM containment gate; a missing user row is a refusal,
/// never a default.
///
/// `policy` decides whether a non-active status refuses the call. `Deny` refuses.
/// `AllowSign` is used for `sign_event` (keycast#373): the row is still read,
/// because the verified_minor gate depends on it, but a suspended or banned
/// account may still sign. Signing is how an account proves it is itself and how
/// its holder exports and republishes elsewhere. Enforcement governs what Divine
/// hosts (the relay rejects banned authors on write), not whether the identity
/// can act off Divine. `AllowModerationDm` lets the NIP-17 batch methods through
/// with `AccountGate::restricted` set so the call site can filter what it returns.
async fn check_user_status_active(
    cache: &AccountStatusCache,
    pool: &sqlx::PgPool,
    user_pubkey_hex: &str,
    tenant_id: i64,
    policy: RestrictedPolicy,
) -> Result<AccountGate, RpcError> {
    let status_started = Instant::now();
    METRICS.set_http_rpc_db_pool_state(pool.size(), pool.num_idle() as u32);
    let cache_key = (tenant_id, user_pubkey_hex.to_string());
    let pool = pool.clone();
    let pubkey = user_pubkey_hex.to_string();

    let cache_hit = cache.get(&cache_key).await.is_some();
    if cache_hit {
        METRICS.inc_http_rpc_account_status_cache_hit();
    } else {
        METRICS.inc_http_rpc_account_status_cache_miss();
    }

    let status = match cache
        .try_get_with(cache_key, async move {
            load_account_gate_state(&pool, &pubkey, tenant_id).await
        })
        .await
    {
        Ok(status) => status,
        Err(error) => {
            let result = Err(match error.as_ref() {
                AccountGateLoadError::Unavailable => {
                    RpcError::Unavailable("Database temporarily unavailable".to_string())
                }
                AccountGateLoadError::Query => {
                    RpcError::Internal("Database error checking user status".to_string())
                }
            });
            METRICS.observe_http_rpc_status_check(
                http_rpc_outcome_for_status_check(&result),
                status_started.elapsed(),
            );
            return result;
        }
    };

    METRICS.set_http_rpc_account_status_cache_size(cache.entry_count());

    let result = match status {
        AccountGateState::Present {
            status,
            verified_minor,
        } if status == "active" => Ok(AccountGate {
            verified_minor,
            restricted: false,
        }),
        AccountGateState::Present {
            status,
            verified_minor,
        } => match policy {
            RestrictedPolicy::AllowSign => {
                tracing::info!(
                    event = "rpc.sign_allowed_for_restricted_account",
                    status = %status,
                    "Signing allowed for a restricted account (keycast#373)"
                );
                Ok(AccountGate {
                    verified_minor,
                    restricted: true,
                })
            }
            RestrictedPolicy::AllowModerationDm => {
                // Debug, not info: this fires on every inbox poll.
                tracing::debug!(
                    event = "rpc.moderation_dm_allowed_for_restricted_account",
                    status = %status,
                    "NIP-17 batch call allowed for a restricted account"
                );
                Ok(AccountGate {
                    verified_minor,
                    restricted: true,
                })
            }
            RestrictedPolicy::Deny => {
                Err(RpcError::AccountSuspended("Account restricted".to_string()))
            }
        },
        AccountGateState::Missing => Err(RpcError::Auth(AuthError::InvalidToken)),
    };

    if !cache_hit {
        METRICS.observe_http_rpc_status_check(
            http_rpc_outcome_for_status_check(&result),
            status_started.elapsed(),
        );
    }
    result
}

async fn load_account_gate_state(
    pool: &sqlx::PgPool,
    user_pubkey_hex: &str,
    tenant_id: i64,
) -> Result<AccountGateState, AccountGateLoadError> {
    let acquire_started = Instant::now();
    let mut conn = match pool.acquire().await {
        Ok(conn) => {
            METRICS.observe_http_rpc_db_acquire(
                "check_user_status_active",
                "success",
                acquire_started.elapsed(),
            );
            conn
        }
        Err(e) => {
            METRICS.observe_http_rpc_db_acquire(
                "check_user_status_active",
                "unavailable",
                acquire_started.elapsed(),
            );
            // Detail to the log only: connect-level failures carry host, DNS and
            // TLS text and this response is reachable before the caller is known
            // to be legitimate.
            tracing::warn!(error = %e, "HTTP RPC could not acquire a connection for the status check");
            return Err(AccountGateLoadError::Unavailable);
        }
    };

    let status: Option<(String, bool)> = sqlx::query_as(
        "SELECT status, verified_minor FROM users WHERE pubkey = $1 AND tenant_id = $2",
    )
    .bind(user_pubkey_hex)
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "HTTP RPC user status query failed");
        AccountGateLoadError::Query
    })?;

    Ok(match status {
        Some((status, verified_minor)) => AccountGateState::Present {
            status,
            verified_minor,
        },
        None => AccountGateState::Missing,
    })
}

pub(crate) async fn invalidate_account_status_cache(
    cache: &AccountStatusCache,
    user_pubkey_hex: &str,
    tenant_id: i64,
) {
    cache
        .invalidate(&(tenant_id, user_pubkey_hex.to_string()))
        .await;
    METRICS.set_http_rpc_account_status_cache_size(cache.entry_count());
}

fn http_rpc_outcome_for_status_check(result: &Result<AccountGate, RpcError>) -> &'static str {
    match result {
        Ok(_) => "success",
        Err(RpcError::Auth(_)) => "auth_error",
        Err(RpcError::AccountSuspended(_)) => "account_restricted",
        Err(RpcError::Unavailable(_)) => "unavailable",
        Err(_) => "error",
    }
}

/// Uniform client-facing message for DM policy refusals, both the verified_minor
/// containment gate and the restricted-account send rule. It matches the general
/// policy-denial message so account state is not leaked through error text.
const DM_POLICY_DENIED_MSG: &str = "Operation denied by policy";

/// Apply the verified_minor DM containment gate to a sign request
/// (support-trust-safety#183). The denial detail is logged server-side only.
fn enforce_minor_dm_sign(
    handler: &Arc<HttpRpcHandler>,
    unsigned: &UnsignedEvent,
) -> Result<(), RpcError> {
    keycast_core::verified_minor_dm::validate_minor_sign(handler.keys(), unsigned).map_err(
        |denied| {
            tracing::warn!(
                event = "minor_dm_gate.sign_denied",
                user_pubkey = %handler.user_pubkey_hex(),
                kind = unsigned.kind.as_u16(),
                reason = %denied,
                "verified_minor DM sign refused"
            );
            RpcError::Auth(AuthError::Forbidden(DM_POLICY_DENIED_MSG.into()))
        },
    )
}

/// Apply the verified_minor DM containment gate to an encrypt request
/// (support-trust-safety#183). The denial detail is logged server-side only.
fn enforce_minor_dm_encrypt(
    handler: &Arc<HttpRpcHandler>,
    recipient: &PublicKey,
) -> Result<(), RpcError> {
    keycast_core::verified_minor_dm::validate_minor_encrypt(&handler.public_key(), recipient)
        .map_err(|denied| {
            tracing::warn!(
                event = "minor_dm_gate.encrypt_denied",
                user_pubkey = %handler.user_pubkey_hex(),
                recipient = %recipient.to_hex(),
                reason = %denied,
                "verified_minor DM encrypt refused"
            );
            RpcError::Auth(AuthError::Forbidden(DM_POLICY_DENIED_MSG.into()))
        })
}

/// Apply the verified_minor containment gate to an already-parsed raw rumor
/// before Keycast composes any per-recipient seals.
fn enforce_minor_dm_rumor(
    handler: &Arc<HttpRpcHandler>,
    rumor: &UnsignedEvent,
) -> Result<(), RpcError> {
    keycast_core::verified_minor_dm::validate_minor_rumor_recipients(&handler.public_key(), rumor)
        .map_err(|denied| {
            tracing::warn!(
                event = "minor_dm_gate.rumor_denied",
                user_pubkey = %handler.user_pubkey_hex(),
                kind = rumor.kind.as_u16(),
                reason = %denied,
                "verified_minor NIP-17 rumor refused"
            );
            RpcError::Auth(AuthError::Forbidden(DM_POLICY_DENIED_MSG.into()))
        })
}

/// Apply the restricted-account rule to a `nip17_wrap_batch` request: the
/// whole request is refused unless it is a plain reply to moderation
/// ([`keycast_core::moderation_dm::restricted_may_send`]). A malformed
/// recipient refuses the whole request too, so no partial wraps are built. The
/// reason is logged server-side only; the client gets the uniform policy denial.
fn enforce_restricted_dm_send(
    handler: &Arc<HttpRpcHandler>,
    moderation: &[PublicKey],
    rumor: &UnsignedEvent,
    recipients: &[Result<WrapRecipient, ()>],
) -> Result<(), RpcError> {
    let parsed: Option<Vec<PublicKey>> = recipients
        .iter()
        .map(|recipient| recipient.as_ref().ok().map(|r| r.pubkey))
        .collect();
    let decision = match parsed {
        None => Err("malformed recipient".to_string()),
        Some(recipients) => keycast_core::moderation_dm::restricted_may_send(
            moderation,
            &handler.public_key(),
            rumor,
            &recipients,
        )
        .map_err(|denied| denied.to_string()),
    };
    decision.map_err(|reason| {
        tracing::warn!(
            event = "restricted_dm.send_denied",
            user_pubkey = %handler.user_pubkey_hex(),
            kind = rumor.kind.as_u16(),
            reason = %reason,
            "restricted account NIP-17 send refused"
        );
        RpcError::Auth(AuthError::Forbidden(DM_POLICY_DENIED_MSG.into()))
    })
}

mod bunker_authorization {
    //! Bunker-token authorizations and the check that ties them to the token subject.
    //!
    //! These types live in their own module so the rest of `nostr_rpc` cannot
    //! build an [`OwnedAuthorization`] directly.
    //! [`BunkerAuthorization::authorize_subject`] is the only way to get one, and
    //! `build_handler_for_owned_authorization` requires one.

    use super::{authorization_is_active, map_repo_error, AuthError, RpcError};
    use chrono::{DateTime, Utc};
    use keycast_core::repositories::OAuthAuthorizationRepository;

    /// An oauth_authorization row found by bunker pubkey, without key material.
    pub(super) struct BunkerAuthorization {
        auth_id: i32,
        owner_pubkey: String,
        auth_handle: Option<String>,
        expires_at: Option<DateTime<Utc>>,
        revoked_at: Option<DateTime<Utc>>,
        policy_id: Option<i32>,
        bunker_pubkey_hex: String,
    }

    /// A [`BunkerAuthorization`] whose owner matched the subject passed to
    /// [`BunkerAuthorization::authorize_subject`].
    pub(super) struct OwnedAuthorization(BunkerAuthorization);

    /// Load the tenant's oauth_authorization for a bunker pubkey.
    pub(super) async fn load(
        pool: &sqlx::PgPool,
        bunker_pubkey_hex: &str,
        tenant_id: i64,
    ) -> Result<BunkerAuthorization, RpcError> {
        let auth_data = OAuthAuthorizationRepository::new(pool.clone())
            .find_by_bunker_pubkey_for_tenant(bunker_pubkey_hex, tenant_id)
            .await
            .map_err(|e| map_repo_error("loading authorization", e))?;

        let (auth_id, owner_pubkey, auth_handle, expires_at, revoked_at, policy_id) =
            auth_data.ok_or(RpcError::Auth(AuthError::InvalidToken))?;

        Ok(BunkerAuthorization {
            auth_id,
            owner_pubkey,
            auth_handle,
            expires_at,
            revoked_at,
            policy_id,
            bunker_pubkey_hex: bunker_pubkey_hex.to_string(),
        })
    }

    impl BunkerAuthorization {
        /// Check that the authorization belongs to the token subject.
        ///
        /// `token_subject_hex` must be the audience returned by
        /// `validate_ucan_token`. A mismatch returns the same `InvalidToken` as
        /// an unknown bunker pubkey, so callers cannot tell the two apart.
        pub(super) fn authorize_subject(
            self,
            token_subject_hex: &str,
        ) -> Result<OwnedAuthorization, RpcError> {
            if self.owner_pubkey != token_subject_hex {
                tracing::warn!(
                    event = "rpc.bunker_subject_mismatch",
                    owner_pubkey = %self.owner_pubkey,
                    subject_pubkey = %token_subject_hex,
                    bunker_pubkey = %self.bunker_pubkey_hex,
                    "Bunker authorization does not belong to the token subject"
                );
                return Err(RpcError::Auth(AuthError::InvalidToken));
            }
            Ok(OwnedAuthorization(self))
        }
    }

    impl OwnedAuthorization {
        pub(super) fn auth_id(&self) -> i32 {
            self.0.auth_id
        }

        pub(super) fn owner_pubkey(&self) -> &str {
            &self.0.owner_pubkey
        }

        pub(super) fn auth_handle(&self) -> Option<&str> {
            self.0.auth_handle.as_deref()
        }

        pub(super) fn expires_at(&self) -> Option<DateTime<Utc>> {
            self.0.expires_at
        }

        pub(super) fn revoked_at(&self) -> Option<DateTime<Utc>> {
            self.0.revoked_at
        }

        pub(super) fn policy_id(&self) -> Option<i32> {
            self.0.policy_id
        }

        /// False once the authorization is revoked or past its expiry.
        pub(super) fn is_active(&self) -> bool {
            authorization_is_active(self.0.revoked_at, self.0.expires_at)
        }

        pub(super) fn bunker_pubkey_hex(&self) -> &str {
            &self.0.bunker_pubkey_hex
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn authorization_owned_by(owner_pubkey: &str) -> BunkerAuthorization {
            BunkerAuthorization {
                auth_id: 1,
                owner_pubkey: owner_pubkey.to_string(),
                auth_handle: None,
                expires_at: None,
                revoked_at: None,
                policy_id: None,
                bunker_pubkey_hex: "c".repeat(64),
            }
        }

        #[test]
        fn authorize_subject_accepts_the_owner() {
            let owner = "a".repeat(64);
            let owned = authorization_owned_by(&owner)
                .authorize_subject(&owner)
                .expect("the owner is its own subject");
            assert_eq!(owned.owner_pubkey(), owner);
        }

        #[test]
        fn owned_authorization_is_inactive_once_revoked_or_expired() {
            let owner = "a".repeat(64);
            let active = authorization_owned_by(&owner)
                .authorize_subject(&owner)
                .expect("owner");
            assert!(active.is_active());

            let mut revoked = authorization_owned_by(&owner);
            revoked.revoked_at = Some(Utc::now());
            assert!(!revoked
                .authorize_subject(&owner)
                .expect("owner")
                .is_active());

            let mut expired = authorization_owned_by(&owner);
            expired.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
            assert!(!expired
                .authorize_subject(&owner)
                .expect("owner")
                .is_active());
        }

        #[test]
        fn authorize_subject_rejects_a_non_owner() {
            let owner = "a".repeat(64);
            let other = "b".repeat(64);
            let result = authorization_owned_by(&owner).authorize_subject(&other);
            assert!(
                matches!(result, Err(RpcError::Auth(AuthError::InvalidToken))),
                "a subject that does not own the authorization must be rejected"
            );
        }
    }
}

use bunker_authorization::OwnedAuthorization;

/// Whether an authorization with this revocation and expiry may still be used.
fn authorization_is_active(
    revoked_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
) -> bool {
    revoked_at.is_none() && expires_at.is_none_or(|expires| expires >= Utc::now())
}

/// How long a cached OAuth handler uses its loaded revocation and expiry before
/// [`cached_authorization_still_active`] reads them again. This bounds how long a
/// revocation made on another instance takes to apply here.
const AUTHORIZATION_RECHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Recheck a cached OAuth handler's authorization against the database, at most
/// once per [`AUTHORIZATION_RECHECK_INTERVAL`] per handler.
///
/// Returns false when the authorization is revoked, expired, or no longer exists
/// in this tenant. Other handlers have no authorization row and always pass.
async fn cached_authorization_still_active(
    handler: &HttpRpcHandler,
    pool: &sqlx::PgPool,
    tenant_id: i64,
) -> Result<bool, RpcError> {
    if !handler.is_oauth() || !handler.claim_authorization_recheck(AUTHORIZATION_RECHECK_INTERVAL) {
        return Ok(true);
    }
    let Ok(authorization_id) = i32::try_from(handler.authorization_id()) else {
        return Ok(false);
    };
    let validity = OAuthAuthorizationRepository::new(pool.clone())
        .find_validity_for_tenant(authorization_id, tenant_id)
        .await
        .map_err(|e| {
            handler.mark_authorization_recheck_due();
            map_repo_error("rechecking authorization", e)
        })?;
    Ok(validity
        .is_some_and(|(revoked_at, expires_at)| authorization_is_active(revoked_at, expires_at)))
}

/// The earlier of two optional expiries; `None` means no expiry.
fn earliest_expiry(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Build the HttpRpcHandler for an authorization that belongs to the token subject.
///
/// Requiring an [`OwnedAuthorization`] means this loads key material only after
/// `authorize_subject` has passed.
///
/// `ucan_expires_at` is the token's `exp`. Cache hits skip UCAN validation, so the
/// handler expires at the earlier of the authorization expiry and the token expiry.
async fn build_handler_for_owned_authorization(
    auth_state: &AuthState,
    pool: &sqlx::PgPool,
    owned: OwnedAuthorization,
    tenant_id: i64,
    ucan_expires_at: Option<DateTime<Utc>>,
    dpop_cnf_jkt: Option<String>,
) -> Result<Arc<HttpRpcHandler>, RpcError> {
    // A revoked or expired authorization cannot sign, so reject it before the
    // policy and key queries and the key decrypt.
    if !owned.is_active() {
        return Err(RpcError::Auth(AuthError::InvalidToken));
    }

    let key_manager = auth_state.state.key_manager.as_ref();

    // Load permissions for this authorization's policy (if any)
    let permissions: Vec<Box<dyn CustomPermission>> = if let Some(pid) = owned.policy_id() {
        let policy_repo = PolicyRepository::new(pool.clone());
        let db_permissions = policy_repo
            .get_permissions(pid)
            .await
            .map_err(|e| map_repo_error("loading permissions", e))?;

        // Convert to CustomPermission trait objects
        db_permissions
            .iter()
            .map(|p| p.to_custom_permission())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RpcError::Internal("Configured permission could not be loaded".into()))?
    } else {
        // No policy = full access (empty permissions vec)
        vec![]
    };

    // Get the owner's encrypted secret key, scoped to tenant. The owner is the
    // token subject, so this decrypts the caller's own key.
    let personal_keys_repo = PersonalKeysRepository::new(pool.clone());
    let encrypted_secret: Vec<u8> = personal_keys_repo
        .find_encrypted_key_for_tenant(owned.owner_pubkey(), tenant_id)
        .await
        .map_err(|e| map_repo_error("loading personal key", e))?
        .ok_or_else(|| RpcError::Internal("Personal keys not found".to_string()))?;

    // Decrypt the secret key
    let decrypted_secret = key_manager
        .decrypt(&encrypted_secret)
        .await
        .map_err(|e| RpcError::Internal(format!("Decryption failed: {}", e)))?;

    let secret_key = nostr_sdk::secp256k1::SecretKey::from_slice(&decrypted_secret)
        .map_err(|e| RpcError::Internal(format!("Invalid secret key bytes: {}", e)))?;
    let user_keys = Keys::new(secret_key.into());

    // Parse cache keys
    let bunker_key = parse_cache_key(owned.bunker_pubkey_hex())
        .map_err(|e| RpcError::Internal(format!("Invalid bunker_pubkey: {}", e)))?;

    // For authorization_handle, use it if present, otherwise use bunker_pubkey as fallback
    let auth_handle = if let Some(handle) = owned.auth_handle() {
        parse_cache_key(handle)
            .map_err(|e| RpcError::Internal(format!("Invalid authorization_handle: {}", e)))?
    } else {
        bunker_key // Fallback: use bunker_pubkey as handle for legacy auths
    };

    // Create signing session (pure crypto wrapper - just keys)
    let session = Arc::new(SigningSession::new(user_keys));

    // Create handler with cached authorization metadata, permissions, and cache keys
    let handler = Arc::new(HttpRpcHandler::new(
        session,
        owned.auth_id() as i64,
        earliest_expiry(owned.expires_at(), ucan_expires_at),
        owned.revoked_at(),
        permissions,
        true, // OAuth authorization
        bunker_key,
        auth_handle,
        dpop_cnf_jkt,
    ));

    // Note: Caching is done by caller with BLAKE3(token) key, not here
    // This allows skipping UCAN verification entirely on cache hits

    Ok(handler)
}

/// Build the HttpRpcHandler for a bunker token after an `http_handler_cache` miss.
///
/// The caller caches the handler under BLAKE3(token). `token_subject_hex` must be
/// the audience returned by `validate_ucan_token`; the authorization named by
/// `bunker_pubkey_hex` is used only if it belongs to that subject.
async fn load_handler_on_demand(
    auth_state: &AuthState,
    pool: &sqlx::PgPool,
    bunker_pubkey_hex: &str,
    token_subject_hex: &str,
    tenant_id: i64,
    ucan_expires_at: Option<DateTime<Utc>>,
    dpop_cnf_jkt: Option<String>,
) -> Result<Arc<HttpRpcHandler>, RpcError> {
    let owned = bunker_authorization::load(pool, bunker_pubkey_hex, tenant_id)
        .await?
        .authorize_subject(token_subject_hex)?;
    build_handler_for_owned_authorization(
        auth_state,
        pool,
        owned,
        tenant_id,
        ucan_expires_at,
        dpop_cnf_jkt,
    )
    .await
}

/// Construct the absolute htu (HTTP Target URI) from request headers per RFC 9449.
/// Uses x-forwarded-proto for scheme and Host header for host.
fn construct_htu(headers: &HeaderMap) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("{}://{}/api/nostr", scheme, host)
}

/// Compute BLAKE3 hash of token for cache lookup
/// BLAKE3 is ~500ns for 500-byte token vs ~1-2ms for Schnorr verification (2000-4000x faster)
fn compute_token_cache_key(auth_header: &str) -> Option<CacheKey> {
    let token = auth_header.strip_prefix("Bearer ")?;
    Some(*blake3::hash(token.as_bytes()).as_bytes())
}

fn map_dpop_error_to_rpc_error(error: anyhow::Error, context: &str) -> RpcError {
    if crate::ucan_auth::is_replay_cache_unavailable_error(&error) {
        tracing::error!("RPC: DPoP verification failed ({context}): {}", error);
        RpcError::Internal("DPoP replay protection temporarily unavailable. Please retry.".into())
    } else {
        tracing::warn!("RPC: DPoP verification failed ({context}): {}", error);
        RpcError::Auth(AuthError::InvalidToken)
    }
}

async fn enforce_cached_dpop_binding(
    handler: &HttpRpcHandler,
    headers: &HeaderMap,
    htu: &str,
) -> Result<(), RpcError> {
    let Some(expected_jkt) = handler.expected_dpop_jkt() else {
        return Ok(());
    };

    match crate::ucan_auth::verify_dpop_proof(headers, "POST", htu, Some(expected_jkt)).await {
        Ok(Some(_)) => {
            tracing::debug!("RPC: DPoP binding verified on cache hit");
            Ok(())
        }
        Ok(None) => {
            tracing::warn!(
                "RPC: DPoP-bound token used without DPoP proof on cache hit (jkt={})",
                crate::ucan_auth::jkt_log_prefix(expected_jkt)
            );
            Err(RpcError::Auth(AuthError::InvalidToken))
        }
        Err(e) => Err(map_dpop_error_to_rpc_error(e, "cache hit")),
    }
}

/// Check if issuer matches server pubkey (server-signed UCAN)
fn is_server_signed(ucan: &ucan::Ucan) -> bool {
    crate::ucan_auth::is_server_signed(ucan)
}

/// Load handler for preloaded user (server-signed UCAN, no bunker_pubkey)
/// Originally for unclaimed Vine imports; gate dropped to allow admin-issued
/// preload UCANs to keep signing for accounts after claim — needed to publish
/// additional legacy Vine archives discovered after handover.
///
/// Caller must pass the UCAN's `redirect_origin` and `exp` so we can (1) reject
/// non-preload server-signed UCANs (admin sessions, claim UCANs, etc.) and (2)
/// propagate the UCAN expiry into the cached handler so warm cache hits stop
/// signing once the UCAN lifetime ends.
async fn load_preloaded_user_handler(
    auth_state: &AuthState,
    pool: &sqlx::PgPool,
    user_pubkey_hex: &str,
    tenant_id: i64,
    redirect_origin: &str,
    ucan_expires_at: Option<DateTime<Utc>>,
    dpop_cnf_jkt: Option<String>,
) -> Result<Arc<HttpRpcHandler>, RpcError> {
    // Only accept UCANs minted by generate_preload_ucan (admin.rs).
    // Other server-signed UCANs (admin sessions, claim flow) must not be usable
    // to sign as preload users via this path.
    if redirect_origin != "preload" {
        tracing::warn!(
            "Preloaded user RPC denied: redirect_origin={} for user {}",
            redirect_origin,
            &user_pubkey_hex[..8]
        );
        return Err(RpcError::Auth(AuthError::InvalidToken));
    }

    let key_manager = auth_state.state.key_manager.as_ref();

    // Verify user exists (encrypted key lookup below will also catch missing rows).
    let user_repo = UserRepository::new(pool.clone());
    if user_repo
        .is_unclaimed(user_pubkey_hex, tenant_id)
        .await
        .map_err(|e| map_repo_error("checking preloaded user", e))?
        .is_none()
    {
        tracing::warn!(
            "Preloaded user RPC denied: user {} not found",
            &user_pubkey_hex[..8]
        );
        return Err(RpcError::Auth(AuthError::InvalidToken));
    }

    // Get user's encrypted secret key, scoped to tenant
    let personal_keys_repo = PersonalKeysRepository::new(pool.clone());
    let encrypted_secret: Vec<u8> = personal_keys_repo
        .find_encrypted_key_for_tenant(user_pubkey_hex, tenant_id)
        .await
        .map_err(|e| map_repo_error("loading preloaded personal key", e))?
        .ok_or_else(|| {
            RpcError::Internal("Personal keys not found for preloaded user".to_string())
        })?;

    // Decrypt the secret key
    let decrypted_secret = key_manager
        .decrypt(&encrypted_secret)
        .await
        .map_err(|e| RpcError::Internal(format!("Decryption failed: {}", e)))?;

    let secret_key = nostr_sdk::secp256k1::SecretKey::from_slice(&decrypted_secret)
        .map_err(|e| RpcError::Internal(format!("Invalid secret key bytes: {}", e)))?;
    let user_keys = Keys::new(secret_key.into());

    // Create a synthetic cache key from user pubkey (for cache storage)
    let cache_key = parse_cache_key(user_pubkey_hex)
        .map_err(|e| RpcError::Internal(format!("Invalid user_pubkey: {}", e)))?;

    // Create signing session
    let session = Arc::new(SigningSession::new(user_keys));

    // Create handler with NO policy restrictions (empty permissions = full access).
    // The cached handler's expiry is the UCAN's exp: cache hits short-circuit UCAN
    // validation entirely, so without this, a warm cache entry would keep signing
    // past the UCAN's lifetime until the entry was idle-evicted.
    let handler = Arc::new(HttpRpcHandler::new(
        session,
        0,               // No authorization_id - this is direct access
        ucan_expires_at, // Stop signing when the UCAN expires (Daniel feedback)
        None,            // Not revoked
        vec![],          // No permissions = full access
        false,           // Not OAuth (preloaded user mode)
        cache_key,
        cache_key, // Use same key for auth_handle
        dpop_cnf_jkt,
    ));

    tracing::info!(
        "Preloaded user handler created for pubkey: {}",
        &user_pubkey_hex[..8]
    );

    Ok(handler)
}

/// Get the HttpRpcHandler for this request using BLAKE3 token cache
///
/// FAST PATH (cache hit): BLAKE3(token) lookup → return handler (~500ns)
/// - Skips UCAN parsing and Schnorr signature verification entirely
///
/// SLOW PATH (cache miss): Full UCAN verification → DB load → cache insert
/// Three authentication modes are supported:
/// 1. OAuth tokens: bunker_pubkey in UCAN → load from oauth_authorizations, which
///    must belong to the token subject
/// 2. Preloaded users: server-signed UCAN without bunker_pubkey → load personal key directly
/// 3. Session UCANs: user-signed without bunker_pubkey → rejected (use OAuth flow)
///
/// All subsequent operations (sign, encrypt, decrypt) use cached data - no DB hits.
async fn get_handler(
    auth_state: &AuthState,
    pool: &sqlx::PgPool,
    auth_header: &str,
    tenant_id: i64,
    headers: &HeaderMap,
) -> Result<Arc<HttpRpcHandler>, RpcError> {
    // Compute BLAKE3 hash for cache lookup (~500ns)
    let blake3_key =
        compute_token_cache_key(auth_header).ok_or(RpcError::Auth(AuthError::InvalidToken))?;

    // FAST PATH: Check cache by BLAKE3(token) - skips UCAN entirely!
    if let Some(handler) = auth_state.state.http_handler_cache.get(&blake3_key).await {
        // Check cached validity (no DB hit for expired/revoked)
        if !handler.is_valid() {
            // Evict invalid handler from cache
            auth_state
                .state
                .http_handler_cache
                .invalidate(&blake3_key)
                .await;
            return Err(RpcError::Auth(AuthError::InvalidToken));
        }

        // On cache hit, enforce DPoP binding from cached UCAN cnf.jkt.
        let htu = construct_htu(headers);
        enforce_cached_dpop_binding(&handler, headers, &htu).await?;

        // The cached revocation state is from load time; reread it periodically.
        if !cached_authorization_still_active(&handler, pool, tenant_id).await? {
            auth_state
                .state
                .http_handler_cache
                .invalidate(&blake3_key)
                .await;
            return Err(RpcError::Auth(AuthError::InvalidToken));
        }

        // Cache hit! Skip full UCAN verification
        METRICS.inc_http_rpc_cache_hit();
        tracing::trace!("RPC: Cache hit (BLAKE3)");
        return Ok(handler);
    }

    // SLOW PATH: Cache miss - full UCAN verification
    METRICS.inc_http_rpc_cache_miss();

    // Verify UCAN and extract bunker_pubkey (Schnorr signature verification ~1-2ms)
    let (user_pubkey, redirect_origin, bunker_pubkey, ucan) =
        crate::ucan_auth::validate_ucan_token(auth_header, tenant_id)
            .await
            .map_err(|_| RpcError::Auth(AuthError::InvalidToken))?;

    // Extract UCAN expiry (unix seconds → DateTime<Utc>) so cached handlers
    // can be invalidated once the UCAN lifetime ends.
    let ucan_expires_at: Option<DateTime<Utc>> =
        DateTime::<Utc>::from_timestamp(*ucan.expires_at() as i64, 0);

    let dpop_cnf_jkt = crate::ucan_auth::extract_cnf_jkt_from_ucan(&ucan);

    // Enforce DPoP binding if the UCAN contains cnf.jkt.
    if let Some(expected_jkt) = dpop_cnf_jkt.as_deref() {
        // RFC 9449 requires htu to be the absolute URI (scheme + host + path)
        let htu = construct_htu(headers);
        match crate::ucan_auth::verify_dpop_proof(headers, "POST", &htu, Some(expected_jkt)).await {
            Ok(Some(_)) => {
                tracing::debug!("RPC: DPoP binding verified for cnf.jkt");
            }
            Ok(None) => {
                tracing::warn!(
                    "RPC: DPoP-bound token used without DPoP proof (jkt={})",
                    crate::ucan_auth::jkt_log_prefix(expected_jkt)
                );
                return Err(RpcError::Auth(AuthError::InvalidToken));
            }
            Err(e) => {
                return Err(map_dpop_error_to_rpc_error(e, "cache miss"));
            }
        }
    }

    // Determine which authentication mode to use
    let handler = if let Some(bunker_key_hex) = bunker_pubkey {
        // MODE 1: OAuth token with bunker_pubkey - load from oauth_authorizations (tenant-scoped).
        // `user_pubkey` is the authenticated subject from the verified UCAN; the
        // callee rejects the request unless it owns this bunker authorization.
        let h = load_handler_on_demand(
            auth_state,
            pool,
            &bunker_key_hex,
            &user_pubkey,
            tenant_id,
            ucan_expires_at,
            dpop_cnf_jkt.clone(),
        )
        .await?;
        tracing::debug!("RPC: Loaded OAuth handler for bunker {}", bunker_key_hex);
        h
    } else if is_server_signed(&ucan) {
        // MODE 2: Preloaded user - server-signed UCAN without bunker_pubkey
        // Used for Vine import; works for both unclaimed and claimed accounts so
        // admins can publish additional legacy archives after handover.
        // The callee rejects server-signed UCANs whose redirect_origin != "preload"
        // so admin-session / claim UCANs cannot fall through this path.
        let h = load_preloaded_user_handler(
            auth_state,
            pool,
            &user_pubkey,
            tenant_id,
            &redirect_origin,
            ucan_expires_at,
            dpop_cnf_jkt.clone(),
        )
        .await?;
        tracing::debug!(
            "RPC: Loaded preloaded user handler for pubkey {}",
            &user_pubkey[..8]
        );
        h
    } else {
        // MODE 3: Session UCAN (user-signed, no bunker_pubkey) - not valid for RPC
        // Users must go through OAuth flow to get a bunker_pubkey token
        tracing::warn!(
            "RPC: Rejected session UCAN for user {} (no bunker_pubkey, not server-signed)",
            &user_pubkey[..8]
        );
        return Err(RpcError::Auth(AuthError::InvalidToken));
    };

    if !handler.is_valid() {
        return Err(RpcError::Auth(AuthError::InvalidToken));
    }

    // Insert into cache with BLAKE3(token) as key
    auth_state
        .state
        .http_handler_cache
        .insert(blake3_key, handler.clone())
        .await;

    // Update cache size metric
    METRICS.set_http_rpc_cache_size(auth_state.state.http_handler_cache.entry_count());

    Ok(handler)
}

/// Parse unsigned event from params (first param is the event object)
fn parse_unsigned_event(params: &[JsonValue]) -> Result<UnsignedEvent, RpcError> {
    let event_value = params
        .first()
        .ok_or_else(|| RpcError::InvalidParams("Missing event parameter".into()))?;

    // Handle both string (NIP-46 style) and object (direct JSON) formats
    let unsigned_event: UnsignedEvent = if let Some(event_str) = event_value.as_str() {
        serde_json::from_str(event_str)
            .map_err(|e| RpcError::InvalidParams(format!("Invalid event JSON: {}", e)))?
    } else {
        serde_json::from_value(event_value.clone())
            .map_err(|e| RpcError::InvalidParams(format!("Invalid event format: {}", e)))?
    };

    Ok(unsigned_event)
}

/// Parse encrypt params: [pubkey, plaintext]
fn parse_encrypt_params(params: &[JsonValue]) -> Result<(PublicKey, String), RpcError> {
    let pubkey_hex = params
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::InvalidParams("Missing recipient pubkey parameter".into()))?;

    let plaintext = params
        .get(1)
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::InvalidParams("Missing plaintext parameter".into()))?;

    let pubkey = PublicKey::from_hex(pubkey_hex)
        .map_err(|e| RpcError::InvalidParams(format!("Invalid pubkey: {}", e)))?;

    Ok((pubkey, plaintext.to_string()))
}

/// Parse decrypt params: [pubkey, ciphertext]
fn parse_decrypt_params(params: &[JsonValue]) -> Result<(PublicKey, String), RpcError> {
    let pubkey_hex = params
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::InvalidParams("Missing sender pubkey parameter".into()))?;

    let ciphertext = params
        .get(1)
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::InvalidParams("Missing ciphertext parameter".into()))?;

    let pubkey = PublicKey::from_hex(pubkey_hex)
        .map_err(|e| RpcError::InvalidParams(format!("Invalid pubkey: {}", e)))?;

    Ok((pubkey, ciphertext.to_string()))
}

/// Parse sign_canonical params: [base64_payload]
fn parse_canonical_payload_params(params: &[JsonValue]) -> Result<Vec<u8>, RpcError> {
    if params.len() != 1 {
        return Err(RpcError::InvalidParams(
            "Expected base64 payload parameter".into(),
        ));
    }

    let encoded = params
        .first()
        .and_then(JsonValue::as_str)
        .ok_or_else(|| RpcError::InvalidParams("Missing base64 payload parameter".into()))?;

    let max_encoded_len = MAX_CREATOR_BINDING_PAYLOAD_BYTES.div_ceil(3) * 4;
    if encoded.len() > max_encoded_len {
        return Err(RpcError::InvalidParams(
            "Creator-binding payload exceeds maximum size".into(),
        ));
    }

    let payload = BASE64_STANDARD
        .decode(encoded)
        .map_err(|e| RpcError::InvalidParams(format!("Invalid base64 payload: {}", e)))?;

    if payload.len() > MAX_CREATOR_BINDING_PAYLOAD_BYTES {
        return Err(RpcError::InvalidParams(
            "Creator-binding payload exceeds maximum size".into(),
        ));
    }

    Ok(payload)
}

struct Nip17WrapBatchParams {
    rumor: UnsignedEvent,
    recipients: Vec<Result<WrapRecipient, ()>>,
}

/// One `nip17_wrap_batch` recipient, with the notify proof it asked for if
/// that request was acceptable.
#[derive(Debug)]
struct WrapRecipient {
    pubkey: PublicKey,
    notify: Option<NotifyTarget>,
}

/// Parse `[rumor_object, [recipient...]]`.
///
/// A recipient is a pubkey hex string, or an object
/// `{"pubkey": "<hex>", "notify": {"url": "<https url>", "ticket": "<64 hex>"}}`
/// whose `notify` is optional.
///
/// The shared rumor and recipient-list shape are request-level concerns.
/// Individual malformed recipient entries remain positional per-item errors so
/// valid siblings can still be wrapped without reindexing the response. An
/// unacceptable `notify` only costs that entry its proof: the wrap is still
/// built, and nothing about the rejection is reported or logged, since the
/// entry carries the recipient's push ticket.
fn parse_nip17_wrap_batch_params(
    params: &[JsonValue],
    notify_allowlist: &NotifyHostAllowlist,
) -> Result<Nip17WrapBatchParams, RpcError> {
    if params.len() != 2 {
        return Err(RpcError::InvalidParams(
            "Expected rumor and recipient list parameters".into(),
        ));
    }

    let rumor_value = params
        .first()
        .filter(|value| value.is_object())
        .ok_or_else(|| RpcError::InvalidParams("Missing rumor object".into()))?;
    let rumor: UnsignedEvent = serde_json::from_value(rumor_value.clone())
        .map_err(|e| RpcError::InvalidParams(format!("Invalid rumor format: {}", e)))?;
    if !matches!(rumor.kind.as_u16(), 14 | 15) {
        return Err(RpcError::InvalidParams(
            "Rumor kind must be 14 or 15".into(),
        ));
    }

    let recipient_values = params
        .get(1)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| RpcError::InvalidParams("Missing recipient list".into()))?;
    if recipient_values.is_empty() {
        return Err(RpcError::InvalidParams("Empty recipient list".into()));
    }
    if recipient_values.len() > MAX_WRAP_BATCH {
        return Err(RpcError::InvalidParams(format!(
            "Maximum {} recipients per batch",
            MAX_WRAP_BATCH
        )));
    }

    let recipients = recipient_values
        .iter()
        .map(|value| parse_wrap_recipient(value, notify_allowlist))
        .collect();

    Ok(Nip17WrapBatchParams { rumor, recipients })
}

fn parse_wrap_recipient(
    value: &JsonValue,
    notify_allowlist: &NotifyHostAllowlist,
) -> Result<WrapRecipient, ()> {
    let (pubkey, notify) = match value {
        JsonValue::String(hex) => (hex.as_str(), None),
        JsonValue::Object(entry) => (
            entry.get("pubkey").and_then(JsonValue::as_str).ok_or(())?,
            entry.get("notify"),
        ),
        _ => return Err(()),
    };
    let pubkey = PublicKey::from_hex(pubkey).map_err(|_| ())?;
    let notify = notify.and_then(|notify| {
        let url = notify.get("url")?.as_str()?;
        let ticket = notify.get("ticket")?.as_str()?;
        NotifyTarget::validate(url, ticket, notify_allowlist)
    });
    Ok(WrapRecipient { pubkey, notify })
}

/// Removes every notify request from a batch, leaving its wraps unchanged.
fn drop_notify_targets(recipients: &mut [Result<WrapRecipient, ()>]) {
    for recipient in recipients.iter_mut().flatten() {
        recipient.notify = None;
    }
}

fn error_slot(code: &str) -> JsonValue {
    serde_json::json!({ "error": code })
}

fn wrap_slot(gift_wrap: &Event, notify_proof: Option<&Event>) -> JsonValue {
    let Ok(gift_wrap) = serde_json::to_value(gift_wrap) else {
        return error_slot("internal");
    };
    let mut slot = serde_json::json!({ "gift_wrap": gift_wrap });
    // A proof that fails to serialize is dropped: the wrap still goes out,
    // with no alert.
    if let Some(proof) = notify_proof.and_then(|proof| serde_json::to_value(proof).ok()) {
        slot["notifyProof"] = proof;
    }
    slot
}

/// Build ordered, index-aligned gift wraps for one shared rumor.
///
/// Construction is deliberately sequential: a request can contain at most
/// [`MAX_WRAP_BATCH`] recipients, and one in-flight recipient at a time keeps
/// per-request work bounded while preserving duplicate slots.
///
/// A slot is `{"gift_wrap": <event>}`, plus `"notifyProof": <event>` when the
/// recipient asked for one and it was signed; an older client never sees the
/// extra key.
async fn wrap_gift_wrap_batch(
    handler: &Arc<HttpRpcHandler>,
    rumor: &UnsignedEvent,
    recipients: Vec<Result<WrapRecipient, ()>>,
) -> Vec<JsonValue> {
    let mut rumor = rumor.clone();
    rumor.ensure_id();
    let plaintext = rumor.as_json();

    let mut results = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let slot = match recipient {
            Err(()) => error_slot("invalid_recipient"),
            // The notify target is moved, not cloned, so the ticket is never
            // copied on its way to the signer.
            Ok(recipient) => match handler
                .nip17_wrap_prevalidated_plaintext_with_notify(
                    &plaintext,
                    &recipient.pubkey,
                    recipient.notify,
                )
                .await
            {
                Ok((gift_wrap, notify_proof)) => wrap_slot(&gift_wrap, notify_proof.as_ref()),
                Err(error) => error_slot(error.code()),
            },
        };
        results.push(slot);
    }
    results
}

/// Unwrap a batch of NIP-59 gift wraps into ordered, index-aligned result slots.
///
/// Each slot is `{"rumor": <kind14 unsigned event>, "sender": "<hex>"}` on
/// success or `{"error": "<code>"}` on a per-item failure — one bad gift wrap
/// never fails the batch.
///
/// Every item is fanned out into a [`tokio::task::JoinSet`] so the per-item tasks
/// are tied to THIS request's future: if the client disconnects, dropping the set
/// aborts the still-pending tasks instead of leaving them to decrypt in the
/// background. Abort cannot preempt a per-item `spawn_blocking` closure that has
/// already started — that work is instead bounded, and its blocking-pool slot
/// accounted for, by the global `UNWRAP_CRYPTO_PERMITS` semaphore held inside
/// `HttpRpcHandler::nip17_unwrap`. That same semaphore is the single shared cap on
/// concurrent unwrap crypto, so spawning every item at once only parks cheap async
/// tasks on it and never floods the blocking pool. Results are reassembled by
/// index, so the response stays positionally aligned with the request (NIP-17
/// history is ordered) regardless of completion order.
///
/// `restricted` is `Some(moderation keys)` for a suspended or banned account. A
/// slot is then returned only if
/// [`keycast_core::moderation_dm::restricted_may_read`] admits it, and every
/// error slot, whatever its cause, becomes `not_allowed`, so a refusal reveals
/// nothing about the item.
async fn unwrap_gift_wrap_batch(
    handler: &Arc<HttpRpcHandler>,
    items: &[JsonValue],
    restricted: Option<&[PublicKey]>,
) -> Vec<JsonValue> {
    let moderation: Option<Arc<[PublicKey]>> = restricted.map(Arc::from);
    let mut set: tokio::task::JoinSet<(usize, JsonValue)> = tokio::task::JoinSet::new();
    for (idx, item) in items.iter().enumerate() {
        let handler = handler.clone();
        let item = item.clone();
        let moderation = moderation.clone();
        set.spawn(keycast_core::panic_scope::propagate(async move {
            let event: Event = match serde_json::from_value(item) {
                Ok(e) => e,
                Err(_) => return (idx, error_slot("invalid_event")),
            };
            let unwrapped = match handler.nip17_unwrap_with_seal_kind(event).await {
                // Decrypting self-encrypted content for a restricted session is
                // safe. The session can already sign a kind 13 seal as itself
                // (sign_event stays allowed, keycast#373), so the server may open
                // content the user encrypted to itself. But nothing is returned
                // unless it is a valid kind 14 rumor in the moderation
                // conversation, and every other outcome collapses to `not_allowed`.
                Ok((gift, seal_kind)) => match &moderation {
                    Some(moderation)
                        if !keycast_core::moderation_dm::restricted_may_read(
                            moderation,
                            &handler.public_key(),
                            seal_kind,
                            &gift.sender,
                            &gift.rumor,
                        ) =>
                    {
                        Err("not_allowed")
                    }
                    _ => Ok(gift),
                },
                Err(e) => Err(e.code()),
            };
            let slot = match unwrapped {
                Ok(unwrapped) => match serde_json::to_value(&unwrapped.rumor) {
                    Ok(rumor) => serde_json::json!({
                        "rumor": rumor,
                        "sender": unwrapped.sender.to_hex(),
                    }),
                    Err(_) => error_slot("internal"),
                },
                Err(code) => error_slot(code),
            };
            (idx, slot)
        }));
    }

    // Pre-fill with internal-error slots so a task that fails to report a result
    // (e.g. a JoinError from a panicked task) still yields a valid, index-aligned
    // slot rather than a hole in the ordered response.
    let mut results = vec![error_slot("internal"); items.len()];
    while let Some(joined) = set.join_next().await {
        if let Ok((idx, slot)) = joined {
            results[idx] = slot;
        }
    }
    if moderation.is_some() {
        for slot in results
            .iter_mut()
            .filter(|slot| slot.get("error").is_some())
        {
            *slot = error_slot("not_allowed");
        }
    }
    results
}

fn log_activity(auth_state: &AuthState, is_oauth: bool, authorization_id: i64) {
    match auth_state
        .state
        .activity_logger
        .record(is_oauth, authorization_id)
    {
        ActivityLogResult::Queued
        | ActivityLogResult::SkippedNonOauth
        | ActivityLogResult::Disabled => {}
        ActivityLogResult::Dropped => {
            METRICS.inc_http_rpc_activity_dropped();
            tracing::warn!("Dropped OAuth authorization activity update because queue is full");
        }
        // The writer should stop after the HTTP drain. If it is already gone,
        // this is a real lost update and not the no-op that a never-configured
        // logger is.
        ActivityLogResult::WriterStopped => {
            METRICS.inc_http_rpc_activity_dropped();
            tracing::warn!(
                "Dropped OAuth authorization activity update because the writer stopped"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature as P256Signature, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn cold_path_pool_exhaustion_is_a_retryable_503_without_leaking_detail() {
        use keycast_core::repositories::RepositoryError;

        let unavailable = map_repo_error(
            "loading authorization",
            RepositoryError::Unavailable("pool timed out".into()),
        );
        assert_eq!(http_rpc_outcome(&Err(unavailable)), "unavailable");

        let leaky = map_repo_error(
            "loading authorization",
            RepositoryError::Unavailable("connect to db.internal:5432 refused".into()),
        );
        let body = format!("{:?}", leaky);
        assert!(
            !body.contains("db.internal"),
            "connect-level detail must stay in the log, not the response: {body}"
        );

        let internal = map_repo_error(
            "loading authorization",
            RepositoryError::Database("relation does not exist".into()),
        );
        assert_eq!(http_rpc_outcome(&Err(internal)), "server_error");
    }

    #[test]
    fn handler_timeout_is_a_504_observed_as_its_own_outcome() {
        let timed_out: Result<Json<NostrRpcResponse>, RpcError> =
            Err(RpcError::Timeout("RPC request timed out after 8s".into()));

        assert_eq!(http_rpc_outcome(&timed_out), "timeout");
        assert_eq!(
            RpcError::Timeout("RPC request timed out after 8s".into())
                .into_response()
                .status(),
            StatusCode::GATEWAY_TIMEOUT
        );
    }

    #[tokio::test]
    async fn cancelled_operation_records_its_elapsed_time() {
        let sample = "keycast_http_rpc_operation_duration_seconds_sum{method=\"sign_canonical\",outcome=\"cancelled\"}";
        let before = prometheus_sample(&METRICS.to_prometheus(), sample).unwrap_or_default();
        let operation = observe_handler_operation(
            "sign_canonical",
            std::future::pending::<Result<(), HandlerError>>(),
        );

        tokio::time::timeout(Duration::from_millis(10), operation)
            .await
            .expect_err("pending operation should be cancelled by the deadline");

        let after = prometheus_sample(&METRICS.to_prometheus(), sample)
            .expect("cancelled operation should emit a sum sample");
        assert!(
            after > before,
            "cancellation must record non-zero elapsed time"
        );
    }

    #[test]
    fn operation_outcomes_distinguish_server_failures() {
        assert_eq!(
            handler_operation_outcome(&Err::<(), _>(HandlerError::Internal("panic".into()))),
            "server_error"
        );
        assert_eq!(
            http_rpc_outcome(&Err(RpcError::Internal("panic".into()))),
            "server_error"
        );
    }

    #[test]
    fn batch_outcomes_distinguish_complete_and_partial_failures() {
        assert_eq!(
            batch_operation_outcome(&[serde_json::json!({"value": 1})]),
            "success"
        );
        assert_eq!(
            batch_operation_outcome(&[
                serde_json::json!({"value": 1}),
                serde_json::json!({"error": "invalid_event"}),
            ]),
            "partial_error"
        );
        assert_eq!(
            batch_operation_outcome(&[
                serde_json::json!({"error": "invalid_event"}),
                serde_json::json!({"error": "internal"}),
            ]),
            "error"
        );
    }

    fn prometheus_sample(output: &str, sample: &str) -> Option<f64> {
        output
            .lines()
            .find(|line| line.starts_with(sample))
            .and_then(|line| line.split_whitespace().last())
            .and_then(|value| value.parse().ok())
    }

    fn create_test_handler_with_dpop(expected_jkt: Option<String>) -> HttpRpcHandler {
        let keys = Keys::generate();
        let session = Arc::new(SigningSession::new(keys));
        HttpRpcHandler::new(
            session,
            1,
            None,
            None,
            vec![],
            true,
            [0u8; 32],
            [1u8; 32],
            expected_jkt,
        )
    }

    fn create_dpop_proof(signing_key: &SigningKey, method: &str, htu: &str, jti: &str) -> String {
        let verifying_key = signing_key.verifying_key();
        let point = verifying_key.to_encoded_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate"));
        let y = URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate"));
        let iat = chrono::Utc::now().timestamp();

        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y
            }
        });
        let payload = serde_json::json!({
            "htm": method,
            "htu": htu,
            "iat": iat,
            "jti": jti
        });

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
        let payload_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload json"));
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature: P256Signature = signing_key.sign(signing_input.as_bytes());
        let (r_bytes, s_bytes) = signature.split_bytes();
        let mut sig_raw = Vec::with_capacity(64);
        sig_raw.extend_from_slice(&r_bytes);
        sig_raw.extend_from_slice(&s_bytes);
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig_raw);

        format!("{}.{}.{}", header_b64, payload_b64, sig_b64)
    }

    fn thumbprint_for_signing_key(signing_key: &SigningKey) -> String {
        let verifying_key = signing_key.verifying_key();
        let point = verifying_key.to_encoded_point(false);
        let jwk_map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate")),
                "y": URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate"))
            }))
            .expect("jwk map");

        crate::ucan_auth::dpop::jwk_thumbprint(&jwk_map).expect("jwk thumbprint")
    }

    #[test]
    fn test_parse_unsigned_event_object() {
        let params = vec![serde_json::json!({
            "kind": 1,
            "content": "Hello",
            "tags": [],
            "created_at": 1234567890,
            "pubkey": "0000000000000000000000000000000000000000000000000000000000000000"
        })];

        let result = parse_unsigned_event(&params);
        assert!(result.is_ok());
        let event = result.unwrap();
        assert_eq!(event.kind.as_u16(), 1);
        assert_eq!(event.content, "Hello");
    }

    #[test]
    fn test_parse_unsigned_event_string() {
        let event_str = r#"{"kind":1,"content":"Hello","tags":[],"created_at":1234567890,"pubkey":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let params = vec![JsonValue::String(event_str.to_string())];

        let result = parse_unsigned_event(&params);
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_encrypt_params() {
        let params = vec![
            JsonValue::String(
                "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            ),
            JsonValue::String("Hello, world!".to_string()),
        ];

        let result = parse_encrypt_params(&params);
        assert!(result.is_ok());
        let (pubkey, plaintext) = result.unwrap();
        assert_eq!(plaintext, "Hello, world!");
        assert_eq!(
            pubkey.to_hex(),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
    }

    #[test]
    fn test_parse_encrypt_params_missing_pubkey() {
        let params = vec![];
        let result = parse_encrypt_params(&params);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_encrypt_params_missing_plaintext() {
        let params = vec![JsonValue::String(
            "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
        )];
        let result = parse_encrypt_params(&params);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_canonical_payload_params() {
        let payload = br#"{"version":1}"#;
        let params = vec![JsonValue::String(BASE64_STANDARD.encode(payload))];

        let parsed =
            parse_canonical_payload_params(&params).expect("valid base64 payload should parse");

        assert_eq!(parsed, payload);
    }

    #[test]
    fn test_parse_canonical_payload_params_rejects_invalid_base64() {
        let params = vec![JsonValue::String("***".to_string())];

        let err = parse_canonical_payload_params(&params).expect_err("invalid base64 rejects");

        match err {
            RpcError::InvalidParams(message) => {
                assert!(message.contains("Invalid base64 payload"));
            }
            other => panic!("expected InvalidParams, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_canonical_payload_params_rejects_oversize_payload() {
        let payload = vec![b'a'; MAX_CREATOR_BINDING_PAYLOAD_BYTES + 1];
        let params = vec![JsonValue::String(BASE64_STANDARD.encode(payload))];

        let err = parse_canonical_payload_params(&params).expect_err("oversize payload rejects");

        match err {
            RpcError::InvalidParams(message) => {
                assert!(message.contains("exceeds maximum size"));
            }
            other => panic!("expected InvalidParams, got {other:?}"),
        }
    }

    fn wrap_rumor_value(author: PublicKey, recipient: PublicKey) -> JsonValue {
        let rumor =
            nostr_sdk::EventBuilder::private_msg_rumor(recipient, "batch send").build(author);
        serde_json::to_value(rumor).expect("serialize rumor")
    }

    fn assert_gift_wrap_has_recipient_p_tag(slot: &JsonValue, recipient: &PublicKey) {
        let recipient_hex = recipient.to_hex();
        let tags = slot["gift_wrap"]["tags"]
            .as_array()
            .expect("gift wrap has tags");
        assert!(
            tags.iter().any(|tag| {
                let Some(parts) = tag.as_array() else {
                    return false;
                };
                parts.first().and_then(JsonValue::as_str) == Some("p")
                    && parts.get(1).and_then(JsonValue::as_str) == Some(recipient_hex.as_str())
            }),
            "gift wrap must include recipient p tag"
        );
    }

    #[test]
    fn parse_wrap_batch_accepts_shared_rumor_and_preserves_recipient_slots() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let receiver_hex = receiver.public_key().to_hex();
        let params = vec![
            wrap_rumor_value(sender.public_key(), receiver.public_key()),
            serde_json::json!([receiver_hex, "not-a-pubkey", receiver.public_key().to_hex()]),
        ];

        let parsed =
            parse_nip17_wrap_batch_params(&params, &notify_allowlist()).expect("valid batch shape");

        assert_eq!(parsed.rumor.pubkey, sender.public_key());
        assert_eq!(parsed.recipients.len(), 3);
        assert_eq!(
            parsed.recipients[0]
                .as_ref()
                .expect("valid recipient")
                .pubkey,
            receiver.public_key()
        );
        assert!(parsed.recipients[1].is_err());
        assert_eq!(
            parsed.recipients[2]
                .as_ref()
                .expect("duplicate recipient")
                .pubkey,
            receiver.public_key()
        );
    }

    #[test]
    fn parse_wrap_batch_rejects_empty_and_over_cap_recipient_lists() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let rumor = wrap_rumor_value(sender.public_key(), receiver.public_key());

        let empty = parse_nip17_wrap_batch_params(
            &[rumor.clone(), serde_json::json!([])],
            &notify_allowlist(),
        );
        assert!(matches!(empty, Err(RpcError::InvalidParams(_))));

        let recipients = vec![receiver.public_key().to_hex(); MAX_WRAP_BATCH + 1];
        let over_cap = parse_nip17_wrap_batch_params(
            &[rumor, serde_json::to_value(recipients).unwrap()],
            &notify_allowlist(),
        );
        assert!(matches!(over_cap, Err(RpcError::InvalidParams(_))));
    }

    #[test]
    fn parse_wrap_batch_rejects_malformed_or_non_nip17_rumor() {
        let malformed = parse_nip17_wrap_batch_params(
            &[
                serde_json::json!({ "kind": 14 }),
                serde_json::json!(["not-a-pubkey"]),
            ],
            &notify_allowlist(),
        );
        assert!(matches!(malformed, Err(RpcError::InvalidParams(_))));

        let sender = Keys::generate();
        let receiver = Keys::generate();
        let note = nostr_sdk::EventBuilder::text_note("not a rumor").build(sender.public_key());
        let wrong_kind = parse_nip17_wrap_batch_params(
            &[
                serde_json::to_value(note).unwrap(),
                serde_json::json!([receiver.public_key().to_hex()]),
            ],
            &notify_allowlist(),
        );
        assert!(matches!(wrong_kind, Err(RpcError::InvalidParams(_))));
    }

    const NOTIFY_URL: &str = "https://relay.divine.video/api/dm/notify";
    const NOTIFY_TICKET: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn notify_allowlist() -> NotifyHostAllowlist {
        NotifyHostAllowlist::parse("relay.divine.video")
    }

    fn plain_recipient(pubkey: PublicKey) -> WrapRecipient {
        WrapRecipient {
            pubkey,
            notify: None,
        }
    }

    fn notify_recipient(pubkey: PublicKey) -> WrapRecipient {
        WrapRecipient {
            pubkey,
            notify: NotifyTarget::validate(NOTIFY_URL, NOTIFY_TICKET, &notify_allowlist()),
        }
    }

    fn notify_entry(pubkey: &PublicKey, url: &str, ticket: &str) -> JsonValue {
        serde_json::json!({
            "pubkey": pubkey.to_hex(),
            "notify": { "url": url, "ticket": ticket },
        })
    }

    fn parsed_notify(params: &[JsonValue]) -> Vec<Option<bool>> {
        parse_nip17_wrap_batch_params(params, &notify_allowlist())
            .expect("valid batch shape")
            .recipients
            .iter()
            .map(|recipient| recipient.as_ref().ok().map(|r| r.notify.is_some()))
            .collect()
    }

    #[test]
    fn parse_wrap_batch_accepts_object_entries_beside_bare_pubkeys() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let params = vec![
            wrap_rumor_value(sender.public_key(), receiver.public_key()),
            serde_json::json!([
                receiver.public_key().to_hex(),
                { "pubkey": receiver.public_key().to_hex() },
                notify_entry(&receiver.public_key(), NOTIFY_URL, NOTIFY_TICKET),
                { "notify": { "url": NOTIFY_URL, "ticket": NOTIFY_TICKET } },
                { "pubkey": "not-a-pubkey" },
                { "pubkey": 7 },
            ]),
        ];

        let parsed = parse_nip17_wrap_batch_params(&params, &notify_allowlist()).unwrap();

        assert_eq!(parsed.recipients.len(), 6);
        for idx in 0..3 {
            assert_eq!(
                parsed.recipients[idx]
                    .as_ref()
                    .expect("valid recipient")
                    .pubkey,
                receiver.public_key()
            );
        }
        assert_eq!(
            parsed_notify(&params),
            vec![Some(false), Some(false), Some(true), None, None, None]
        );
    }

    #[test]
    fn parse_wrap_batch_drops_an_unacceptable_notify_but_keeps_the_recipient() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let pubkey = receiver.public_key();
        let params = vec![
            wrap_rumor_value(sender.public_key(), pubkey),
            serde_json::json!([
                notify_entry(&pubkey, "http://relay.divine.video/api/dm/notify", NOTIFY_TICKET),
                notify_entry(&pubkey, "https://evil.example/api/dm/notify", NOTIFY_TICKET),
                notify_entry(&pubkey, NOTIFY_URL, &NOTIFY_TICKET.to_uppercase()),
                notify_entry(&pubkey, NOTIFY_URL, "abc"),
                { "pubkey": pubkey.to_hex(), "notify": "nope" },
                { "pubkey": pubkey.to_hex(), "notify": { "url": NOTIFY_URL } },
                { "pubkey": pubkey.to_hex(), "notify": { "url": 1, "ticket": NOTIFY_TICKET } },
                { "pubkey": pubkey.to_hex(), "notify": null },
            ]),
        ];

        assert_eq!(parsed_notify(&params), vec![Some(false); 8]);
    }

    #[test]
    fn parse_wrap_batch_signs_nothing_when_no_host_is_configured() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let params = vec![
            wrap_rumor_value(sender.public_key(), receiver.public_key()),
            serde_json::json!([notify_entry(
                &receiver.public_key(),
                NOTIFY_URL,
                NOTIFY_TICKET
            )]),
        ];

        let parsed =
            parse_nip17_wrap_batch_params(&params, &NotifyHostAllowlist::default()).unwrap();

        assert!(parsed.recipients[0].as_ref().unwrap().notify.is_none());
    }

    #[test]
    fn verified_minor_batches_carry_no_notify_targets() {
        let receiver = Keys::generate();
        let mut recipients = vec![
            Ok(notify_recipient(receiver.public_key())),
            Err(()),
            Ok(plain_recipient(receiver.public_key())),
        ];

        drop_notify_targets(&mut recipients);

        assert!(recipients
            .iter()
            .filter_map(|recipient| recipient.as_ref().ok())
            .all(|recipient| recipient.notify.is_none()));
        assert_eq!(recipients.len(), 3);
        assert!(recipients[1].is_err());
    }

    #[tokio::test]
    async fn wrap_batch_returns_a_notify_proof_signed_by_the_wraps_key() {
        let handler = Arc::new(create_test_handler_with_dpop(None));
        let receiver = Keys::generate();
        let rumor = nostr_sdk::EventBuilder::private_msg_rumor(receiver.public_key(), "alert me")
            .build(handler.public_key());
        let before = nostr_sdk::Timestamp::now();
        let recipients = vec![
            Ok(notify_recipient(receiver.public_key())),
            Ok(plain_recipient(handler.public_key())),
        ];

        let results = wrap_gift_wrap_batch(&handler, &rumor, recipients).await;

        let wrap: Event = serde_json::from_value(results[0]["gift_wrap"].clone()).unwrap();
        let proof: Event = serde_json::from_value(results[0]["notifyProof"].clone())
            .expect("a notify entry gets a signed proof event");
        proof.verify().expect("proof verifies");
        assert_eq!(proof.pubkey, wrap.pubkey, "signed by the wrap's own key");
        assert_eq!(proof.kind.as_u16(), 27235);
        assert_eq!(proof.content, "");
        assert!(proof.created_at >= before, "signed now, not backdated");
        let body = format!(
            r#"{{"wrapId":"{}","ticket":"{}"}}"#,
            wrap.id.to_hex(),
            NOTIFY_TICKET
        );
        let payload = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body.as_bytes()));
        assert_eq!(
            results[0]["notifyProof"]["tags"],
            serde_json::json!([["u", NOTIFY_URL], ["method", "POST"], ["payload", payload],])
        );
        let unwrapped = nostr_sdk::nips::nip59::UnwrappedGift::from_gift_wrap(&receiver, &wrap)
            .await
            .expect("recipient unwraps");
        assert_eq!(unwrapped.rumor.content, "alert me");

        let keys: Vec<&String> = results[1].as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec!["gift_wrap"],
            "an entry without notify is unchanged"
        );
        assert_eq!(batch_operation_outcome(&results), "success");
    }

    #[tokio::test]
    async fn wrap_batch_builds_the_wrap_without_a_proof_for_a_rejected_notify() {
        let handler = Arc::new(create_test_handler_with_dpop(None));
        let receiver = Keys::generate();
        let rumor = wrap_rumor_value(handler.public_key(), receiver.public_key());
        let pubkey = receiver.public_key();
        let params = vec![
            rumor.clone(),
            serde_json::json!([
                notify_entry(
                    &pubkey,
                    "http://relay.divine.video/api/dm/notify",
                    NOTIFY_TICKET
                ),
                notify_entry(&pubkey, "https://evil.example/api/dm/notify", NOTIFY_TICKET),
                notify_entry(&pubkey, NOTIFY_URL, "not-a-ticket"),
            ]),
        ];
        let batch = parse_nip17_wrap_batch_params(&params, &notify_allowlist()).unwrap();

        let results = wrap_gift_wrap_batch(&handler, &batch.rumor, batch.recipients).await;

        assert_eq!(results.len(), 3);
        for slot in &results {
            let keys: Vec<&String> = slot.as_object().unwrap().keys().collect();
            assert_eq!(keys, vec!["gift_wrap"]);
            assert_gift_wrap_has_recipient_p_tag(slot, &pubkey);
        }
    }

    /// Runs `body` on a runtime whose every thread, blocking-pool threads
    /// included, logs at TRACE into the returned buffer. A thread-local
    /// subscriber would miss the wrap crypto, which runs on `spawn_blocking`.
    fn capture_logs<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) -> String {
        let buffer = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let writer = {
            let buffer = buffer.clone();
            move || CapturedLogs(buffer.clone())
        };
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(writer)
                .finish(),
        );
        let thread_dispatch = dispatch.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .on_thread_start(move || {
                std::mem::forget(tracing::dispatcher::set_default(&thread_dispatch));
            })
            .build()
            .unwrap();
        tracing::dispatcher::with_default(&dispatch, || runtime.block_on(body()));
        drop(runtime);
        let bytes = buffer.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn wrap_batch_never_logs_the_ticket_or_the_proof() {
        let results = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = results.clone();
        let logs = capture_logs(move || async move {
            // Positive controls: capture reaches both the async worker and
            // the blocking pool the wrap crypto runs on.
            tracing::info!("capture-control-async");
            tokio::task::spawn_blocking(|| tracing::info!("capture-control-blocking"))
                .await
                .unwrap();

            let handler = Arc::new(create_test_handler_with_dpop(None));
            let receiver = Keys::generate();
            let rumor =
                nostr_sdk::EventBuilder::private_msg_rumor(receiver.public_key(), "secret text")
                    .build(handler.public_key());
            let params = vec![
                serde_json::to_value(&rumor).unwrap(),
                serde_json::json!([
                    notify_entry(&receiver.public_key(), NOTIFY_URL, NOTIFY_TICKET),
                    notify_entry(
                        &receiver.public_key(),
                        "http://evil.example/x",
                        NOTIFY_TICKET
                    ),
                ]),
            ];
            let batch = parse_nip17_wrap_batch_params(&params, &notify_allowlist()).unwrap();
            tracing::debug!(recipients = ?batch.recipients.iter().map(|r| r.as_ref().ok().map(|r| &r.notify)).collect::<Vec<_>>(), "capture-debug-notify");
            let slots = wrap_gift_wrap_batch(&handler, &batch.rumor, batch.recipients).await;
            *captured.lock().unwrap() = slots;
        });

        assert!(logs.contains("capture-control-async"), "{logs}");
        assert!(logs.contains("capture-control-blocking"), "{logs}");
        assert!(logs.contains("capture-debug-notify"), "{logs}");
        let results = results.lock().unwrap();
        let proof = &results[0]["notifyProof"];
        let wrap_id = results[0]["gift_wrap"]["id"].as_str().unwrap();
        let payload = proof["tags"][2][1].as_str().expect("proof was signed");
        let secrets = [
            NOTIFY_TICKET,
            payload,
            proof["id"].as_str().unwrap(),
            proof["sig"].as_str().unwrap(),
        ];
        for secret in secrets {
            assert!(!logs.contains(secret), "logs leaked {secret}");
        }
        assert!(!logs.contains(&format!(r#""wrapId":"{wrap_id}""#)));
    }

    #[test]
    fn test_rpc_response_success() {
        let response = NostrRpcResponse::success(JsonValue::String("test".to_string()));
        assert!(response.result.is_some());
        assert!(response.error.is_none());
    }

    #[test]
    fn test_rpc_response_error() {
        let response = NostrRpcResponse::error("test error");
        assert!(response.result.is_none());
        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap(), "test error");
    }

    #[test]
    fn test_map_dpop_error_to_rpc_error_replay_cache_unavailable_is_internal() {
        let error = anyhow::Error::new(crate::ucan_auth::dpop::ReplayCacheUnavailableError::new(
            "DPoP replay protection unavailable",
        ));
        let mapped = map_dpop_error_to_rpc_error(error, "test");
        assert!(matches!(mapped, RpcError::Internal(_)));
    }

    #[test]
    fn test_map_dpop_error_to_rpc_error_invalid_proof_is_auth_error() {
        let mapped = map_dpop_error_to_rpc_error(anyhow::anyhow!("invalid dpop proof"), "test");
        assert!(matches!(mapped, RpcError::Auth(AuthError::InvalidToken)));
    }

    #[tokio::test]
    async fn test_cache_hit_dpop_bound_missing_proof_rejected() {
        let handler = create_test_handler_with_dpop(Some("expected-thumbprint".to_string()));
        let headers = HeaderMap::new();

        let result =
            enforce_cached_dpop_binding(&handler, &headers, "https://example.com/api/nostr").await;
        assert!(matches!(
            result,
            Err(RpcError::Auth(AuthError::InvalidToken))
        ));
    }

    #[tokio::test]
    async fn test_cache_hit_dpop_bound_non_ascii_jkt_missing_proof_rejected() {
        // Install a subscriber so log lines are formatted.
        let subscriber = tracing_subscriber::fmt().with_test_writer().finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let handler = create_test_handler_with_dpop(Some("aaaaaaa€bbbb".to_string()));
        let headers = HeaderMap::new();

        let result =
            enforce_cached_dpop_binding(&handler, &headers, "https://example.com/api/nostr").await;
        assert!(matches!(
            result,
            Err(RpcError::Auth(AuthError::InvalidToken))
        ));
    }

    #[tokio::test]
    async fn test_cache_hit_dpop_unbound_missing_proof_allowed() {
        let handler = create_test_handler_with_dpop(None);
        let headers = HeaderMap::new();

        let result =
            enforce_cached_dpop_binding(&handler, &headers, "https://example.com/api/nostr").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_cache_hit_dpop_bound_valid_proof_allowed() {
        let signing_key = SigningKey::random(&mut OsRng);
        let expected_jkt = thumbprint_for_signing_key(&signing_key);
        let handler = create_test_handler_with_dpop(Some(expected_jkt));
        let htu = "https://example.com/api/nostr";
        let proof = create_dpop_proof(
            &signing_key,
            "POST",
            htu,
            &format!("cache-hit-jti-{}", uuid::Uuid::new_v4()),
        );

        let mut headers = HeaderMap::new();
        headers.insert("DPoP", proof.parse().expect("valid header value"));

        let result = enforce_cached_dpop_binding(&handler, &headers, htu).await;
        assert!(result.is_ok());
    }

    /// Build a kind:1059 gift wrap (from `sender` to `receiver`) carrying a kind:14
    /// DM rumor with the given text, serialized to its JSON event value.
    async fn gift_wrap_value(sender: &Keys, receiver: &PublicKey, text: &str) -> JsonValue {
        let rumor =
            nostr_sdk::EventBuilder::private_msg_rumor(*receiver, text).build(sender.public_key());
        let wrap = nostr_sdk::EventBuilder::gift_wrap(
            sender,
            receiver,
            rumor,
            Vec::<nostr_sdk::Tag>::new(),
        )
        .await
        .expect("gift wrap should build");
        serde_json::to_value(&wrap).expect("serialize gift wrap")
    }

    /// `unwrap_gift_wrap_batch` fans every item out concurrently and reassembles
    /// results by index. The integration ordering test uses only 4 items, so this
    /// drives a full `MAX_UNWRAP_BATCH` page through the function directly and
    /// asserts every slot's content + authenticated sender stays index-aligned
    /// with the request regardless of completion order.
    #[tokio::test]
    async fn unwrap_gift_wrap_batch_preserves_order() {
        let handler = Arc::new(create_test_handler_with_dpop(None));
        let receiver = handler.public_key();

        // A full page (100), larger than the global unwrap crypto-permit pool, so
        // items queue on the semaphore and complete out of order — exercising both
        // the permit-queueing path and the index-reassembly that re-orders them.
        const N: usize = MAX_UNWRAP_BATCH;
        let mut senders = Vec::with_capacity(N);
        let mut items = Vec::with_capacity(N);
        for i in 0..N {
            let sender = Keys::generate();
            items.push(gift_wrap_value(&sender, &receiver, &format!("ordered message {i}")).await);
            senders.push(sender);
        }

        let results = unwrap_gift_wrap_batch(&handler, &items, None).await;
        assert_eq!(results.len(), N, "one ordered slot per input");

        for (i, slot) in results.iter().enumerate() {
            assert!(
                slot.get("error").is_none(),
                "slot {i} should succeed, got {slot:?}"
            );
            assert_eq!(
                slot["rumor"]["content"].as_str().unwrap(),
                format!("ordered message {i}"),
                "content out of order at slot {i}"
            );
            assert_eq!(
                slot["sender"].as_str().unwrap(),
                senders[i].public_key().to_hex(),
                "authenticated sender out of order at slot {i}"
            );
        }
    }

    #[tokio::test]
    async fn wrap_gift_wrap_batch_preserves_order_duplicates_and_partial_errors() {
        let handler = Arc::new(create_test_handler_with_dpop(None));
        let receiver_a = Keys::generate();
        let receiver_b = Keys::generate();
        let rumor = nostr_sdk::EventBuilder::private_msg_rumor(
            receiver_a.public_key(),
            "ordered batch send",
        )
        .build(handler.public_key());
        let recipients = vec![
            Ok(plain_recipient(receiver_a.public_key())),
            Err(()),
            Ok(plain_recipient(receiver_b.public_key())),
            Ok(plain_recipient(receiver_a.public_key())),
        ];

        let recipient_count = recipients.len();

        let results = wrap_gift_wrap_batch(&handler, &rumor, recipients).await;

        assert_eq!(results.len(), recipient_count);
        assert_eq!(results[1]["error"].as_str(), Some("invalid_recipient"));
        for (idx, receiver) in [
            (0usize, &receiver_a),
            (2usize, &receiver_b),
            (3usize, &receiver_a),
        ] {
            assert_gift_wrap_has_recipient_p_tag(&results[idx], &receiver.public_key());
            let wrap: Event = serde_json::from_value(results[idx]["gift_wrap"].clone())
                .expect("successful slot contains an event");
            let unwrapped = nostr_sdk::nips::nip59::UnwrappedGift::from_gift_wrap(receiver, &wrap)
                .await
                .expect("intended recipient unwraps");
            assert_eq!(unwrapped.sender, handler.public_key());
            assert_eq!(unwrapped.rumor.content, "ordered batch send");
        }
        assert_ne!(
            results[0]["gift_wrap"]["id"], results[3]["gift_wrap"]["id"],
            "duplicate recipients get distinct ephemeral outer wraps"
        );
    }

    #[test]
    fn earliest_expiry_picks_the_earlier_of_two() {
        let sooner = Utc::now();
        let later = sooner + chrono::Duration::hours(1);
        assert_eq!(earliest_expiry(Some(sooner), Some(later)), Some(sooner));
        assert_eq!(earliest_expiry(Some(later), Some(sooner)), Some(sooner));
    }

    #[test]
    fn earliest_expiry_ignores_a_missing_expiry() {
        let at = Utc::now();
        assert_eq!(earliest_expiry(None, Some(at)), Some(at));
        assert_eq!(earliest_expiry(Some(at), None), Some(at));
        assert_eq!(earliest_expiry(None, None), None);
    }
}
