// ABOUTME: HTTP RPC handler for on-demand session loading
// ABOUTME: Caches authorization metadata AND permissions for spam protection without DB hits

use chrono::{DateTime, Utc};
use keycast_core::creator_binding::validate_creator_binding_payload;
use keycast_core::dm_notify::NotifyTarget;
use keycast_core::nip59::GiftUnwrapError;
use keycast_core::secret_types::DecryptedPlaintext;
use keycast_core::signing_session::{CacheKey, SessionError, SigningSession};
use keycast_core::traits::CustomPermission;
use moka::future::Cache;
use nostr_sdk::nips::nip04;
use nostr_sdk::nips::nip59::{self, UnwrappedGift};
use nostr_sdk::{Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, Timestamp, UnsignedEvent};
use once_cell::sync::Lazy;
use secrecy::SecretString;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;

#[derive(Debug, Error)]
pub enum HandlerError {
    #[error("authorization expired or revoked")]
    AuthorizationInvalid,
    #[error("permission denied")]
    PermissionDenied,
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("signing error: {0}")]
    Signing(String),
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("internal handler error: {0}")]
    Internal(String),
}

/// Per-item failure reason for the NIP-17 gift-wrap unwrap batch.
///
/// Each variant maps to a stable, machine-readable `code()` returned in the
/// per-item `{"error": "<code>"}` response slot so one malformed gift wrap
/// never fails the whole batch.
#[derive(Debug, Error)]
pub enum UnwrapError {
    #[error("authorization expired or revoked")]
    AuthorizationInvalid,
    #[error("not a gift wrap event")]
    NotGiftWrap,
    #[error("invalid gift wrap signature")]
    InvalidWrapSignature,
    #[error("gift wrap decryption failed")]
    DecryptFailed,
    #[error("rumor author does not match seal signer")]
    SenderMismatch,
    #[error("permission denied")]
    PermissionDenied,
    #[error("internal error")]
    Internal,
}

impl UnwrapError {
    /// Stable wire code for the per-item error slot. Keep these strings stable —
    /// clients branch on them (e.g. to route a slot into a retry queue).
    pub fn code(&self) -> &'static str {
        match self {
            UnwrapError::AuthorizationInvalid => "authorization_invalid",
            UnwrapError::NotGiftWrap => "not_gift_wrap",
            UnwrapError::InvalidWrapSignature => "invalid_wrap_signature",
            UnwrapError::DecryptFailed => "decrypt_failed",
            UnwrapError::SenderMismatch => "sender_mismatch",
            UnwrapError::PermissionDenied => "permission_denied",
            UnwrapError::Internal => "internal",
        }
    }
}

/// Per-recipient failure reason for NIP-17 gift-wrap creation.
///
/// The HTTP batch response exposes recipient-scoped failures as stable
/// `{"error": "<code>"}` slots, allowing one recipient failure to remain
/// isolated without weakening authorization or permission checks for the rest of
/// the batch. Common rumor failures such as [`Self::InvalidRumorAuthor`] and
/// [`Self::InvalidRumorId`] are rejected by the RPC layer as request-level
/// invalid params before any per-recipient slots are built.
#[derive(Debug, Error)]
pub enum WrapError {
    #[error("authorization expired or revoked")]
    AuthorizationInvalid,
    #[error("rumor author does not match signer")]
    InvalidRumorAuthor,
    #[error("rumor id does not match its contents")]
    InvalidRumorId,
    #[error("permission denied")]
    PermissionDenied,
    #[error("rumor encryption failed")]
    EncryptFailed,
    #[error("seal signing failed")]
    SignFailed,
    #[error("gift wrap construction failed")]
    WrapFailed,
    #[error("internal error")]
    Internal,
}

impl WrapError {
    /// Stable wire code for a per-recipient wrap result slot.
    pub fn code(&self) -> &'static str {
        match self {
            WrapError::AuthorizationInvalid => "authorization_invalid",
            WrapError::InvalidRumorAuthor => "invalid_rumor_author",
            WrapError::InvalidRumorId => "invalid_rumor_id",
            WrapError::PermissionDenied => "permission_denied",
            WrapError::EncryptFailed => "encrypt_failed",
            WrapError::SignFailed => "sign_failed",
            WrapError::WrapFailed => "wrap_failed",
            WrapError::Internal => "internal",
        }
    }
}

/// The `JoinError` can carry a panic message, which the panic hook already
/// logs; the response gets a fixed message instead.
fn blocking_task_failed() -> HandlerError {
    HandlerError::Internal("blocking task failed".to_string())
}

fn map_signing_error(error: SessionError) -> HandlerError {
    match error {
        SessionError::BlockingTask(_) => blocking_task_failed(),
        other => HandlerError::Signing(other.to_string()),
    }
}

fn map_encryption_error(error: SessionError) -> HandlerError {
    match error {
        SessionError::BlockingTask(_) => blocking_task_failed(),
        other => HandlerError::Encryption(other.to_string()),
    }
}

/// Global cap on gift-wrap unwraps running crypto at once, shared across ALL
/// requests. Each unwrap holds one permit for the full lifetime of its
/// `spawn_blocking` crypto closure (see [`HttpRpcHandler::nip17_unwrap`]), so this
/// is a hard ceiling on concurrent unwrap blocking-pool work even when requests
/// cancel mid-batch — aborting a request cannot preempt a closure that has already
/// started, and that closure keeps its permit until it returns. Sized well under
/// tokio's default 512-thread blocking pool (shared with all signing) so a burst
/// of large unwrap batches cannot crowd signing off the pool, while still letting
/// a full 100-item page drain in a couple of waves.
const UNWRAP_CRYPTO_CONCURRENCY: usize = 64;

/// Process-wide permit pool enforcing [`UNWRAP_CRYPTO_CONCURRENCY`]. Held as an
/// owned permit moved into each unwrap's `spawn_blocking` closure so the limit
/// tracks crypto that is actually running, not async tasks that may be cancelled.
static UNWRAP_CRYPTO_PERMITS: Lazy<Arc<Semaphore>> =
    Lazy::new(|| Arc::new(Semaphore::new(UNWRAP_CRYPTO_CONCURRENCY)));

/// HTTP RPC handler - caches authorization state AND permissions for spam protection
///
/// This handler wraps a SigningSession (pure crypto) and caches:
/// - Authorization metadata (expires_at, revoked_at) for validity checking
/// - Permission rules for policy-based access control
/// - Cache keys for dual-path lookups
///
/// Validation uses the cached state. The caller periodically rechecks an OAuth
/// authorization's revocation and expiry against the database; see
/// [`HttpRpcHandler::claim_authorization_recheck`].
pub struct HttpRpcHandler {
    /// The underlying signing session (pure crypto - just Keys)
    signing: Arc<SigningSession>,

    /// Authorization ID (for logging and audit trails)
    authorization_id: i64,

    /// User's public key (for encrypt/decrypt permission checks)
    user_pubkey: PublicKey,

    /// Cached expiration time (checked without DB hit)
    expires_at: Option<DateTime<Utc>>,

    /// Cached revocation time (checked without DB hit)
    revoked_at: Option<DateTime<Utc>>,

    /// Cached permission rules (checked without DB hit)
    /// Empty vec means full access (permissive default)
    permissions: Vec<Box<dyn CustomPermission>>,

    /// Whether this is an OAuth-based authorization
    is_oauth: bool,

    /// Cache key: bunker public key (used for NIP-46 relay + HTTP RPC lookups)
    bunker_pubkey: CacheKey,

    /// Cache key: authorization handle (used for OAuth re-auth only)
    authorization_handle: CacheKey,

    /// Optional DPoP JWK thumbprint bound via UCAN cnf.jkt
    dpop_cnf_jkt: Option<String>,

    /// When the authorization's revocation and expiry were last read from the
    /// database. `None` means a recheck is due.
    authorization_checked_at: Mutex<Option<Instant>>,
}

impl HttpRpcHandler {
    /// Create a new HTTP RPC handler with cached permissions and cache keys
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signing: Arc<SigningSession>,
        authorization_id: i64,
        expires_at: Option<DateTime<Utc>>,
        revoked_at: Option<DateTime<Utc>>,
        permissions: Vec<Box<dyn CustomPermission>>,
        is_oauth: bool,
        bunker_pubkey: CacheKey,
        authorization_handle: CacheKey,
        dpop_cnf_jkt: Option<String>,
    ) -> Self {
        let user_pubkey = signing.public_key();
        Self {
            signing,
            authorization_id,
            user_pubkey,
            expires_at,
            revoked_at,
            permissions,
            is_oauth,
            bunker_pubkey,
            authorization_handle,
            dpop_cnf_jkt,
            authorization_checked_at: Mutex::new(Some(Instant::now())),
        }
    }

    /// Claim the authorization recheck if `interval` has passed since the last one.
    ///
    /// Returns true for one caller per interval. A caller that cannot complete
    /// the recheck must call [`Self::mark_authorization_recheck_due`] so the
    /// next request retries it.
    pub fn claim_authorization_recheck(&self, interval: Duration) -> bool {
        let mut checked_at = self
            .authorization_checked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if checked_at.is_some_and(|at| at.elapsed() < interval) {
            return false;
        }
        *checked_at = Some(Instant::now());
        true
    }

    /// Make the next [`Self::claim_authorization_recheck`] succeed.
    pub fn mark_authorization_recheck_due(&self) {
        *self
            .authorization_checked_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    /// Check if authorization is still valid (cached check - no DB hit)
    ///
    /// Returns false if the authorization has been revoked or has expired.
    /// This allows rejecting spam from invalid authorizations without
    /// hitting the database every request.
    pub fn is_valid(&self) -> bool {
        // Check revocation
        if self.revoked_at.is_some() {
            return false;
        }

        // Check expiration
        if let Some(expires) = self.expires_at {
            if expires < Utc::now() {
                return false;
            }
        }

        true
    }

    /// Validate signing permission against cached policy rules (no DB hit)
    ///
    /// Returns Ok(()) if signing is allowed, Err if denied.
    /// Uses AND logic: ALL permissions must allow for the operation to proceed.
    pub fn validate_sign_permission(&self, event: &UnsignedEvent) -> Result<(), HandlerError> {
        // Empty permissions = full access (permissive default)
        if self.permissions.is_empty() {
            return Ok(());
        }

        // All permissions must allow (defense-in-depth)
        let allowed = self.permissions.iter().all(|p| p.can_sign(event));

        if allowed {
            Ok(())
        } else {
            Err(HandlerError::PermissionDenied)
        }
    }

    /// Validate creator-binding signing permission against cached policy rules.
    ///
    /// Creator-binding payloads are not Nostr events, so the permission trait
    /// maps them to the closest signing capability instead of fabricating an
    /// event kind at the RPC layer.
    pub fn validate_sign_creator_binding_permission(
        &self,
        payload: &[u8],
    ) -> Result<(), HandlerError> {
        if self.permissions.is_empty() {
            return Ok(());
        }

        let allowed = self
            .permissions
            .iter()
            .all(|p| p.can_sign_creator_binding(payload));

        if allowed {
            Ok(())
        } else {
            Err(HandlerError::PermissionDenied)
        }
    }

    /// Validate encryption permission against cached policy rules (no DB hit)
    pub fn validate_encrypt_permission(
        &self,
        plaintext: &str,
        recipient: &PublicKey,
    ) -> Result<(), HandlerError> {
        if self.permissions.is_empty() {
            return Ok(());
        }

        let allowed = self
            .permissions
            .iter()
            .all(|p| p.can_encrypt(plaintext, &self.user_pubkey, recipient));

        if allowed {
            Ok(())
        } else {
            Err(HandlerError::PermissionDenied)
        }
    }

    /// Validate decryption permission against cached policy rules (no DB hit)
    pub fn validate_decrypt_permission(
        &self,
        ciphertext: &str,
        sender: &PublicKey,
    ) -> Result<(), HandlerError> {
        if self.permissions.is_empty() {
            return Ok(());
        }

        let allowed = self
            .permissions
            .iter()
            .all(|p| p.can_decrypt(ciphertext, sender, &self.user_pubkey));

        if allowed {
            Ok(())
        } else {
            Err(HandlerError::PermissionDenied)
        }
    }

    /// Get the user's signing keys
    pub fn keys(&self) -> &Keys {
        self.signing.keys()
    }

    /// Get the public key
    pub fn public_key(&self) -> PublicKey {
        self.user_pubkey
    }

    /// Get the user's public key as hex string
    pub fn user_pubkey_hex(&self) -> String {
        self.user_pubkey.to_hex()
    }

    /// Get the authorization ID
    pub fn authorization_id(&self) -> i64 {
        self.authorization_id
    }

    /// Get the bunker public key cache key
    pub fn bunker_pubkey(&self) -> &CacheKey {
        &self.bunker_pubkey
    }

    /// Get the authorization handle cache key
    pub fn authorization_handle(&self) -> &CacheKey {
        &self.authorization_handle
    }

    /// Check if this is an OAuth authorization
    pub fn is_oauth(&self) -> bool {
        self.is_oauth
    }

    /// Get expected DPoP JWK thumbprint if token is DPoP-bound.
    pub fn expected_dpop_jkt(&self) -> Option<&str> {
        self.dpop_cnf_jkt.as_deref()
    }

    /// Sign an event after checking validity and permissions
    ///
    /// Returns an error if:
    /// - Authorization has expired or been revoked
    /// - Permission policy denies this event kind
    ///
    /// Note: if `unsigned.pubkey` disagrees with the signer's pubkey, this
    /// emits a structured warning before delegating to `SigningSession`, which
    /// canonicalizes the field. The warning gives us telemetry to confirm the
    /// previous "Invalid signature" outage is no longer firing — see
    /// `signing_session.rs::sign_event` for the canonicalization itself.
    pub async fn sign_event(&self, unsigned: UnsignedEvent) -> Result<Event, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        self.validate_sign_permission(&unsigned)?;

        let signer_pubkey = self.signing.public_key();
        if unsigned.pubkey != signer_pubkey {
            tracing::debug!(
                event = "http_rpc.sign_event.pubkey_mismatch",
                authorization_id = self.authorization_id,
                is_oauth = self.is_oauth,
                supplied_pubkey = %unsigned.pubkey,
                signer_pubkey = %signer_pubkey,
                kind = unsigned.kind.as_u16(),
                "sign_event: client unsigned.pubkey differs from signer pubkey; SigningSession will canonicalize"
            );
        }

        self.signing
            .sign_event(unsigned)
            .await
            .map_err(map_signing_error)
    }

    /// Sign a validated creator-binding payload after checking validity and permissions.
    pub async fn sign_canonical(&self, payload: Vec<u8>) -> Result<String, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        validate_creator_binding_payload(&payload, self.public_key())
            .map_err(|e| HandlerError::InvalidRequest(e.to_string()))?;
        self.validate_sign_creator_binding_permission(&payload)?;

        self.signing
            .sign_canonical(payload)
            .await
            .map_err(map_signing_error)
    }

    /// Encrypt plaintext using NIP-44 after checking validity and permissions
    /// (CPU-bound crypto runs on spawn_blocking via SigningSession)
    pub async fn nip44_encrypt(
        &self,
        recipient: &PublicKey,
        plaintext: &str,
    ) -> Result<String, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        self.validate_encrypt_permission(plaintext, recipient)?;

        self.signing
            .nip44_encrypt(recipient, plaintext)
            .await
            .map_err(map_encryption_error)
    }

    /// Decrypt ciphertext using NIP-44 after checking validity and permissions
    /// (CPU-bound crypto runs on spawn_blocking via SigningSession)
    /// Returns DecryptedPlaintext (SecretString) for automatic memory zeroization on drop.
    pub async fn nip44_decrypt(
        &self,
        sender: &PublicKey,
        ciphertext: &str,
    ) -> Result<DecryptedPlaintext, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        self.validate_decrypt_permission(ciphertext, sender)?;

        self.signing
            .nip44_decrypt(sender, ciphertext)
            .await
            .map_err(map_encryption_error)
    }

    /// Build one NIP-59 gift wrap while preserving the cached HTTP
    /// authorization and custom-permission checks.
    ///
    /// The rumor is encrypted through [`Self::nip44_encrypt`] and the kind-13
    /// seal is signed through [`Self::sign_event`]. Only the ephemeral outer
    /// kind-1059 wrap is built directly, by
    /// [`keycast_core::nip59::gift_wrap_from_seal`], so the user's secret key
    /// never bypasses the existing encrypt/sign policy surfaces.
    pub async fn nip17_wrap(
        &self,
        mut rumor: UnsignedEvent,
        recipient: &PublicKey,
    ) -> Result<Event, WrapError> {
        if !self.is_valid() {
            return Err(WrapError::AuthorizationInvalid);
        }
        if rumor.pubkey != self.user_pubkey {
            return Err(WrapError::InvalidRumorAuthor);
        }
        rumor.verify_id().map_err(|_| WrapError::InvalidRumorId)?;
        rumor.ensure_id();

        let plaintext = rumor.as_json();
        self.nip17_wrap_prevalidated_plaintext(&plaintext, recipient)
            .await
    }

    /// Build one NIP-59 gift wrap from a prevalidated, serialized rumor.
    ///
    /// The caller must verify the rumor author and id before passing plaintext.
    /// This keeps batch wrapping from rehashing and reserializing the same rumor
    /// for every recipient while preserving the encrypt and sign policy gates.
    pub(crate) async fn nip17_wrap_prevalidated_plaintext(
        &self,
        plaintext: &str,
        recipient: &PublicKey,
    ) -> Result<Event, WrapError> {
        self.nip17_wrap_prevalidated_plaintext_with_notify(plaintext, recipient, None)
            .await
            .map(|(gift_wrap, _)| gift_wrap)
    }

    /// Build one NIP-59 gift wrap as [`Self::nip17_wrap_prevalidated_plaintext`]
    /// does and, for a `notify` target, the wrap's DM notify proof, signed with
    /// the wrap's ephemeral key before that key is dropped.
    ///
    /// The proof is best effort: a wrap whose proof cannot be signed is still
    /// returned. Neither the ticket nor the proof is logged.
    pub(crate) async fn nip17_wrap_prevalidated_plaintext_with_notify(
        &self,
        plaintext: &str,
        recipient: &PublicKey,
        notify: Option<NotifyTarget>,
    ) -> Result<(Event, Option<Event>), WrapError> {
        if !self.is_valid() {
            return Err(WrapError::AuthorizationInvalid);
        }

        let ciphertext =
            self.nip44_encrypt(recipient, plaintext)
                .await
                .map_err(|error| match error {
                    HandlerError::AuthorizationInvalid => WrapError::AuthorizationInvalid,
                    HandlerError::PermissionDenied => WrapError::PermissionDenied,
                    HandlerError::InvalidRequest(_)
                    | HandlerError::Encryption(_)
                    | HandlerError::Signing(_) => WrapError::EncryptFailed,
                    HandlerError::Internal(_) => WrapError::Internal,
                })?;

        let seal = EventBuilder::new(Kind::Seal, ciphertext)
            .custom_created_at(Timestamp::tweaked(nip59::RANGE_RANDOM_TIMESTAMP_TWEAK))
            .build(self.user_pubkey);
        let signed_seal = self.sign_event(seal).await.map_err(|error| match error {
            HandlerError::AuthorizationInvalid => WrapError::AuthorizationInvalid,
            HandlerError::PermissionDenied => WrapError::PermissionDenied,
            HandlerError::InvalidRequest(_)
            | HandlerError::Signing(_)
            | HandlerError::Encryption(_) => WrapError::SignFailed,
            HandlerError::Internal(_) => WrapError::Internal,
        })?;

        let recipient = *recipient;
        keycast_core::panic_scope::spawn_blocking(move || {
            keycast_core::nip59::gift_wrap_from_seal_with_notify(
                &recipient,
                &signed_seal,
                notify.as_ref(),
            )
        })
        .await
        .map_err(|_| WrapError::WrapFailed)?
        .map_err(|_| WrapError::WrapFailed)
    }

    /// Unwrap a single NIP-59 gift wrap (kind 1059) → seal (kind 13) → rumor.
    ///
    /// This is the per-item primitive behind the `nip17_unwrap_batch` RPC. It
    /// reproduces the security guarantees the divine-mobile client enforces in
    /// `GiftWrapUtil.getRumorEvent`, delegating the protocol unwrap to
    /// [`keycast_core::nip59::unwrap_gift`], which mirrors `nostr_sdk`'s NIP-59
    /// unwrap but decrypts through the bounded NIP-44 entry point so a wrap whose
    /// outer layer needs the extended length prefix opens:
    ///
    /// 1. validity (expiration/revocation) is checked first (cached, no DB hit);
    /// 2. the OUTER gift wrap's id+Schnorr signature is verified — defense in
    ///    depth, since `unwrap_gift` verifies the *seal* but NOT the outer wrap;
    /// 3. `unwrap_gift` decrypts the outer layer, **verifies
    ///    the seal's signature** (the sole cryptographic anchor of the sender's
    ///    identity), decrypts the inner layer, and rejects a rumor whose
    ///    `pubkey` disagrees with the authenticated seal signer (`SenderMismatch`);
    /// 4. the cached decrypt policy is enforced against the **authenticated**
    ///    inner sender — `unwrap_gift` decrypts internally, so without this an
    ///    `encrypt_to_self`-restricted authorization could read others' DMs.
    ///
    /// CPU-bound work (two Schnorr verifies + two NIP-44 decrypts) runs on
    /// `spawn_blocking`, mirroring `SigningSession::sign_event`, under a permit
    /// from the global [`UNWRAP_CRYPTO_PERMITS`] semaphore that bounds total
    /// concurrent unwrap crypto so a burst of large batches cannot crowd signing
    /// off the shared blocking pool.
    pub async fn nip17_unwrap(&self, gift_wrap: Event) -> Result<UnwrappedGift, UnwrapError> {
        self.nip17_unwrap_with_seal_kind(gift_wrap)
            .await
            .map(|(gift, _)| gift)
    }

    /// [`Self::nip17_unwrap`], also returning the seal's kind so the
    /// restricted-account filter can require kind 13 without decrypting again.
    pub async fn nip17_unwrap_with_seal_kind(
        &self,
        gift_wrap: Event,
    ) -> Result<(UnwrappedGift, Kind), UnwrapError> {
        if !self.is_valid() {
            return Err(UnwrapError::AuthorizationInvalid);
        }

        // Cheap kind gate before doing any crypto (from_gift_wrap also checks this).
        if gift_wrap.kind != Kind::GiftWrap {
            return Err(UnwrapError::NotGiftWrap);
        }

        let keys = self.signing.keys().clone();

        // Bound total in-flight unwrap crypto across ALL requests with one shared
        // semaphore. Acquire an OWNED permit and move it INTO the spawn_blocking
        // closure so it is released only when the blocking crypto returns — not when
        // the awaiting async task is dropped. This keeps the cap a TRUE bound under
        // disconnect/cancel churn: aborting the per-request JoinSet drops the async
        // task awaiting this handle, but cannot preempt an already-running
        // spawn_blocking closure, which holds its permit (and its blocking-pool slot)
        // until it finishes.
        let permit = Arc::clone(&UNWRAP_CRYPTO_PERMITS)
            .acquire_owned()
            .await
            // Defensive: acquire_owned only errors on a closed semaphore, and this
            // process-wide static is never closed, so this branch is unreachable.
            .map_err(|_| UnwrapError::Internal)?;

        let (unwrapped, seal_kind) = keycast_core::panic_scope::spawn_blocking(
            move || -> Result<(UnwrappedGift, Kind), UnwrapError> {
                // Hold the global crypto permit for the lifetime of this blocking
                // closure; it releases on return, i.e. when the crypto truly completes.
                let _permit = permit;

                // Defense-in-depth: verify the outer wrap's own id+signature (parity
                // with the client's getRumorEvent). unwrap_gift does not do this.
                gift_wrap
                    .verify()
                    .map_err(|_| UnwrapError::InvalidWrapSignature)?;

                keycast_core::nip59::unwrap_gift_with_seal_kind(&keys, &gift_wrap).map_err(|e| {
                    match e {
                        // Defensive/unreachable: the kind gate above already rejects
                        // non-gift-wraps before we get here, so unwrap_gift's own
                        // kind check never fires. Mapped anyway for exhaustiveness.
                        GiftUnwrapError::NotGiftWrap => UnwrapError::NotGiftWrap,
                        GiftUnwrapError::SenderMismatch => UnwrapError::SenderMismatch,
                        // Decrypt (wrong recipient, a payload over the NIP-44 bound) and
                        // InvalidEvent (malformed seal/rumor json) both surface as a decrypt
                        // failure to the client.
                        GiftUnwrapError::Decrypt(_) | GiftUnwrapError::InvalidEvent(_) => {
                            UnwrapError::DecryptFailed
                        }
                    }
                })
            },
        )
        .await
        .map_err(|_| UnwrapError::Internal)??;

        // Enforce decrypt policy on the authenticated inner sender. An
        // authorization with no policy (full access) passes through.
        self.validate_decrypt_permission(&unwrapped.rumor.content, &unwrapped.sender)
            .map_err(|_| UnwrapError::PermissionDenied)?;

        Ok((unwrapped, seal_kind))
    }

    /// Encrypt plaintext using NIP-04 after checking validity and permissions
    /// (CPU-bound crypto runs on spawn_blocking)
    pub async fn nip04_encrypt(
        &self,
        recipient: &PublicKey,
        plaintext: &str,
    ) -> Result<String, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        self.validate_encrypt_permission(plaintext, recipient)?;

        let secret = self.signing.keys().secret_key().clone();
        let recipient = *recipient;
        let plaintext = plaintext.to_string();

        keycast_core::panic_scope::spawn_blocking(move || {
            nip04::encrypt(&secret, &recipient, &plaintext)
        })
        .await
        .map_err(|_| blocking_task_failed())?
        .map_err(|e| HandlerError::Encryption(e.to_string()))
    }

    /// Decrypt ciphertext using NIP-04 after checking validity and permissions
    /// (CPU-bound crypto runs on spawn_blocking)
    /// Returns DecryptedPlaintext (SecretString) for automatic memory zeroization on drop.
    pub async fn nip04_decrypt(
        &self,
        sender: &PublicKey,
        ciphertext: &str,
    ) -> Result<DecryptedPlaintext, HandlerError> {
        if !self.is_valid() {
            return Err(HandlerError::AuthorizationInvalid);
        }

        self.validate_decrypt_permission(ciphertext, sender)?;

        let secret = self.signing.keys().secret_key().clone();
        let sender = *sender;
        let ciphertext = ciphertext.to_string();

        keycast_core::panic_scope::spawn_blocking(move || {
            keycast_core::nip04::decrypt(&secret, &sender, &ciphertext).map(SecretString::from)
        })
        .await
        .map_err(|_| blocking_task_failed())?
        .map_err(|e| HandlerError::Encryption(e.to_string()))
    }
}

/// Cache type for HTTP RPC handlers
/// Uses the same CacheKey as SigningSession for bunker_pubkey lookups
pub type HttpHandlerCache = Cache<CacheKey, Arc<HttpRpcHandler>>;

/// Default handler cache size (1 million entries)
const DEFAULT_HANDLER_CACHE_SIZE: u64 = 1_000_000;

/// Create a new HTTP handler cache
///
/// Cache size is configurable via `HANDLER_CACHE_SIZE` env var (default: 1,000,000)
pub fn new_http_handler_cache() -> HttpHandlerCache {
    let cache_size = std::env::var("HANDLER_CACHE_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_HANDLER_CACHE_SIZE);

    tracing::info!("HTTP handler cache capacity: {}", cache_size);

    Cache::builder()
        .max_capacity(cache_size)
        .time_to_idle(std::time::Duration::from_secs(3600)) // 1 hour idle timeout
        .build()
}

/// Insert handler into cache under both keys for dual-path lookups
/// - bunker_pubkey: used by NIP-46 relay + HTTP RPC
/// - authorization_handle: used by OAuth re-auth only
pub async fn insert_handler_dual_key(cache: &HttpHandlerCache, handler: Arc<HttpRpcHandler>) {
    cache
        .insert(*handler.authorization_handle(), handler.clone())
        .await;
    cache.insert(*handler.bunker_pubkey(), handler).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nip04_decrypt_rejects_content_with_a_malformed_iv() {
        let handler = create_test_handler(None, None);
        let sender = Keys::generate();
        let content = nip04::encrypt(
            sender.secret_key(),
            &handler.signing.keys().public_key(),
            "hello",
        )
        .unwrap();
        let (ciphertext, _) = content.split_once("?iv=").unwrap();

        let result = handler
            .nip04_decrypt(&sender.public_key(), &format!("{ciphertext}?iv=AAAA"))
            .await;
        assert!(
            matches!(result, Err(HandlerError::Encryption(_))),
            "got {result:?}"
        );
    }

    #[tokio::test]
    async fn a_blocking_task_panic_maps_to_a_fixed_message() {
        let panicked = || async {
            tokio::spawn(async { panic!("panic detail") })
                .await
                .unwrap_err()
        };

        for error in [
            map_signing_error(SessionError::BlockingTask(panicked().await)),
            map_encryption_error(SessionError::BlockingTask(panicked().await)),
        ] {
            match error {
                HandlerError::Internal(message) => assert_eq!(message, "blocking task failed"),
                other => panic!("expected Internal, got {other:?}"),
            }
        }
    }

    fn create_test_handler(
        expires_at: Option<DateTime<Utc>>,
        revoked_at: Option<DateTime<Utc>>,
    ) -> HttpRpcHandler {
        create_test_handler_with_permissions(expires_at, revoked_at, vec![])
    }

    fn create_test_handler_with_permissions(
        expires_at: Option<DateTime<Utc>>,
        revoked_at: Option<DateTime<Utc>>,
        permissions: Vec<Box<dyn CustomPermission>>,
    ) -> HttpRpcHandler {
        let keys = Keys::generate();
        let bunker_key = [0u8; 32];
        let auth_handle = [1u8; 32];
        let signing = Arc::new(SigningSession::new(keys));

        HttpRpcHandler::new(
            signing,
            1,
            expires_at,
            revoked_at,
            permissions,
            true,
            bunker_key,
            auth_handle,
            None,
        )
    }

    fn allowed_kinds_permission(kinds: &[u16]) -> Box<dyn CustomPermission> {
        use keycast_core::types::permission::{JsonConfig, Permission};

        let now = Utc::now();
        Permission {
            id: 1,
            identifier: "allowed_kinds".to_string(),
            config: JsonConfig(serde_json::json!({ "allowed_kinds": kinds })),
            created_at: now,
            updated_at: now,
        }
        .to_custom_permission()
        .expect("allowed_kinds test permission")
    }

    fn decrypt_only_permission() -> Box<dyn CustomPermission> {
        use keycast_core::types::permission::{JsonConfig, Permission};

        let now = Utc::now();
        Permission {
            id: 1,
            identifier: "decrypt_only".to_string(),
            config: JsonConfig(serde_json::json!({})),
            created_at: now,
            updated_at: now,
        }
        .to_custom_permission()
        .expect("decrypt_only test permission")
    }

    fn send_only_permission() -> Box<dyn CustomPermission> {
        use keycast_core::types::permission::{JsonConfig, Permission};

        let now = Utc::now();
        Permission {
            id: 1,
            identifier: "allowed_kinds".to_string(),
            config: JsonConfig(serde_json::json!({
                "allowed_kinds": [13, 1111],
                "deny_decrypt": true,
            })),
            created_at: now,
            updated_at: now,
        }
        .to_custom_permission()
        .expect("send-only test permission")
    }

    /// An app limited to sending gets no plaintext from any HTTP decryption method,
    /// even for messages the account's key really can open.
    #[tokio::test]
    async fn deny_decrypt_blocks_every_decryption_method_but_not_sending() {
        let handler =
            create_test_handler_with_permissions(None, None, vec![send_only_permission()]);
        let us = handler.public_key();
        let other = Keys::generate();
        let sender = other.public_key();

        let nip44 = nostr_sdk::nips::nip44::encrypt(
            other.secret_key(),
            &us,
            "secret",
            nostr_sdk::nips::nip44::Version::V2,
        )
        .unwrap();
        assert!(matches!(
            handler.nip44_decrypt(&sender, &nip44).await,
            Err(HandlerError::PermissionDenied)
        ));

        let nip04 = nip04::encrypt(other.secret_key(), &us, "secret").unwrap();
        assert!(matches!(
            handler.nip04_decrypt(&sender, &nip04).await,
            Err(HandlerError::PermissionDenied)
        ));

        let sender_handler = create_test_handler(None, None);
        let rumor = |author| {
            nostr_sdk::EventBuilder::new(Kind::PrivateDirectMessage, "secret").build(author)
        };
        let wrap = sender_handler
            .nip17_wrap(rumor(sender_handler.public_key()), &us)
            .await
            .unwrap();
        assert!(matches!(
            handler.nip17_unwrap(wrap).await,
            Err(UnwrapError::PermissionDenied)
        ));

        handler.nip17_wrap(rumor(us), &sender).await.unwrap();
        handler.nip44_encrypt(&sender, "hello").await.unwrap();
    }

    fn creator_binding_payload(pubkey: PublicKey) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "pubkey": pubkey.to_hex(),
            "sig_alg": "nostr.secp256k1",
            "created_at": "2026-04-29T00:00:00Z",
            "claims": {
                "nip05": "creator@example.com"
            },
            "referenced_assertions": [],
            "hard_binding": {
                "alg": "sha256",
                "value": "39341a12a2f77007d6e72841f667523d39463a825d82c6c98981881283fb7ed0"
            }
        }))
        .expect("valid creator binding")
    }

    #[test]
    fn authorization_recheck_is_claimed_once_per_interval() {
        let handler = create_test_handler(None, None);
        let interval = Duration::from_secs(60);
        assert!(
            !handler.claim_authorization_recheck(interval),
            "a freshly loaded handler is not due"
        );
        assert!(handler.claim_authorization_recheck(Duration::ZERO));
        assert!(
            !handler.claim_authorization_recheck(interval),
            "the claim resets the interval"
        );
    }

    #[test]
    fn authorization_recheck_due_after_mark() {
        let handler = create_test_handler(None, None);
        let interval = Duration::from_secs(60);
        handler.mark_authorization_recheck_due();
        assert!(handler.claim_authorization_recheck(interval));
        assert!(!handler.claim_authorization_recheck(interval));
    }

    #[test]
    fn test_is_valid_no_expiration() {
        let handler = create_test_handler(None, None);
        assert!(handler.is_valid());
    }

    #[test]
    fn test_is_valid_not_expired() {
        let expires = Utc::now() + chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);
        assert!(handler.is_valid());
    }

    #[test]
    fn test_is_valid_expired() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);
        assert!(!handler.is_valid());
    }

    #[test]
    fn test_is_valid_revoked() {
        let revoked = Utc::now() - chrono::Duration::minutes(30);
        let handler = create_test_handler(None, Some(revoked));
        assert!(!handler.is_valid());
    }

    #[test]
    fn test_is_valid_expired_and_revoked() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let revoked = Utc::now() - chrono::Duration::minutes(30);
        let handler = create_test_handler(Some(expires), Some(revoked));
        assert!(!handler.is_valid());
    }

    #[test]
    fn test_validate_sign_permission_no_permissions() {
        let handler = create_test_handler(None, None);
        let unsigned = nostr_sdk::EventBuilder::text_note("test").build(handler.public_key());
        assert!(handler.validate_sign_permission(&unsigned).is_ok());
    }

    #[tokio::test]
    async fn test_sign_event_when_valid() {
        let handler = create_test_handler(None, None);

        let unsigned = nostr_sdk::EventBuilder::text_note("test").build(handler.public_key());

        let result = handler.sign_event(unsigned).await;
        assert!(result.is_ok());

        let signed = result.unwrap();
        signed.verify().expect("Signature should be valid");
    }

    #[tokio::test]
    async fn test_sign_event_when_expired() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);

        let unsigned = nostr_sdk::EventBuilder::text_note("test").build(handler.public_key());

        let result = handler.sign_event(unsigned).await;
        assert!(matches!(result, Err(HandlerError::AuthorizationInvalid)));
    }

    #[tokio::test]
    async fn test_sign_event_when_revoked() {
        let revoked = Utc::now() - chrono::Duration::minutes(30);
        let handler = create_test_handler(None, Some(revoked));

        let unsigned = nostr_sdk::EventBuilder::text_note("test").build(handler.public_key());

        let result = handler.sign_event(unsigned).await;
        assert!(matches!(result, Err(HandlerError::AuthorizationInvalid)));
    }

    #[tokio::test]
    async fn test_sign_canonical_when_valid() {
        let handler = create_test_handler(None, None);
        let payload = creator_binding_payload(handler.public_key());

        let sig = handler
            .sign_canonical(payload)
            .await
            .expect("creator-binding signing should succeed");

        assert_eq!(sig.len(), 128);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn test_sign_canonical_when_expired() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);
        let payload = creator_binding_payload(handler.public_key());

        let result = handler.sign_canonical(payload).await;
        assert!(matches!(result, Err(HandlerError::AuthorizationInvalid)));
    }

    #[tokio::test]
    async fn test_sign_canonical_requires_creator_binding_payload() {
        let handler = create_test_handler(None, None);

        let result = handler
            .sign_canonical(b"divine-creator-binding-test".to_vec())
            .await;

        assert!(matches!(result, Err(HandlerError::InvalidRequest(_))));
    }

    #[tokio::test]
    async fn test_sign_canonical_rejects_extra_top_level_field() {
        // Regression: an unknown top-level field is caller-controlled content that
        // would be signed with the user's key while `content_filter` only inspects
        // `claims`. Validation must reject it before signing.
        let handler = create_test_handler(None, None);
        let mut value: serde_json::Value =
            serde_json::from_slice(&creator_binding_payload(handler.public_key())).unwrap();
        value["note"] = serde_json::json!("arbitrary caller-controlled text");
        let payload = serde_json::to_vec(&value).unwrap();

        let result = handler.sign_canonical(payload).await;
        assert!(matches!(result, Err(HandlerError::InvalidRequest(_))));
    }

    #[tokio::test]
    async fn test_sign_canonical_denied_by_readonly_permission() {
        let handler =
            create_test_handler_with_permissions(None, None, vec![decrypt_only_permission()]);
        let payload = creator_binding_payload(handler.public_key());

        let result = handler.sign_canonical(payload).await;
        assert!(matches!(result, Err(HandlerError::PermissionDenied)));
    }

    #[tokio::test]
    async fn test_sign_canonical_allowed_by_profile_kind_permission() {
        let handler =
            create_test_handler_with_permissions(None, None, vec![allowed_kinds_permission(&[0])]);
        let payload = creator_binding_payload(handler.public_key());

        let sig = handler
            .sign_canonical(payload)
            .await
            .expect("kind 0 policy should allow creator-binding signing");

        assert_eq!(sig.len(), 128);
    }

    #[tokio::test]
    async fn test_sign_canonical_denied_by_non_profile_kind_permission() {
        let handler =
            create_test_handler_with_permissions(None, None, vec![allowed_kinds_permission(&[1])]);
        let payload = creator_binding_payload(handler.public_key());

        let result = handler.sign_canonical(payload).await;
        assert!(matches!(result, Err(HandlerError::PermissionDenied)));
    }

    #[tokio::test]
    async fn test_handler_cache() {
        let cache = new_http_handler_cache();
        let handler = Arc::new(create_test_handler(None, None));

        let key = [42u8; 32];
        cache.insert(key, handler.clone()).await;

        let cached = cache.get(&key).await;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().authorization_id(), 1);
    }

    #[test]
    fn test_expected_dpop_jkt_accessor() {
        let keys = Keys::generate();
        let signing = Arc::new(SigningSession::new(keys));
        let handler = HttpRpcHandler::new(
            signing,
            1,
            None,
            None,
            vec![],
            true,
            [0u8; 32],
            [1u8; 32],
            Some("thumbprint-123".to_string()),
        );

        assert_eq!(handler.expected_dpop_jkt(), Some("thumbprint-123"));
    }

    // -- nip17_wrap (NIP-59 gift-wrap creation) ------------------------------

    fn build_rumor(author: PublicKey, receiver: PublicKey, text: &str) -> UnsignedEvent {
        nostr_sdk::EventBuilder::private_msg_rumor(receiver, text).build(author)
    }

    #[tokio::test]
    async fn nip17_wrap_round_trips_for_recipient() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let rumor = build_rumor(
            handler.public_key(),
            receiver.public_key(),
            "hello from keycast",
        );

        let gift_wrap = handler
            .nip17_wrap(rumor.clone(), &receiver.public_key())
            .await
            .expect("wrap should succeed");

        gift_wrap.verify().expect("outer wrap must verify");
        assert_eq!(gift_wrap.kind, Kind::GiftWrap);

        let unwrapped = UnwrappedGift::from_gift_wrap(&receiver, &gift_wrap)
            .await
            .expect("recipient should unwrap");
        assert_eq!(unwrapped.sender, handler.public_key());
        assert_eq!(unwrapped.rumor.content, rumor.content);
        assert_eq!(unwrapped.rumor.pubkey, handler.public_key());
        assert!(unwrapped.rumor.id.is_some());
    }

    #[tokio::test]
    async fn nip17_wrap_denied_when_authorization_expired() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);
        let receiver = Keys::generate();
        let rumor = build_rumor(handler.public_key(), receiver.public_key(), "expired");

        let err = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect_err("expired authorization must be denied");

        assert_eq!(err.code(), "authorization_invalid");
    }

    #[tokio::test]
    async fn nip17_wrap_rejects_mismatched_rumor_author() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let impersonated = Keys::generate();
        let rumor = build_rumor(impersonated.public_key(), receiver.public_key(), "spoofed");

        let err = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect_err("rumor author must equal the signer");

        assert_eq!(err.code(), "invalid_rumor_author");
    }

    #[tokio::test]
    async fn nip17_wrap_rejects_inconsistent_supplied_rumor_id() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let mut rumor = build_rumor(handler.public_key(), receiver.public_key(), "bad id");
        rumor.id = Some(nostr_sdk::EventId::all_zeros());

        let err = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect_err("inconsistent supplied rumor id must be rejected");

        assert_eq!(err.code(), "invalid_rumor_id");
    }

    #[tokio::test]
    async fn nip17_wrap_preserves_encrypt_permission() {
        use keycast_core::custom_permissions::encrypt_to_self::EncryptToSelf;

        let handler =
            create_test_handler_with_permissions(None, None, vec![Box::new(EncryptToSelf {})]);
        let receiver = Keys::generate();
        let rumor = build_rumor(handler.public_key(), receiver.public_key(), "not to self");

        let err = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect_err("encrypt_to_self must deny wrapping to another recipient");

        assert_eq!(err.code(), "permission_denied");
    }

    #[tokio::test]
    async fn nip17_wrap_preserves_kind_13_sign_permission() {
        let handler =
            create_test_handler_with_permissions(None, None, vec![allowed_kinds_permission(&[1])]);
        let receiver = Keys::generate();
        let rumor = build_rumor(
            handler.public_key(),
            receiver.public_key(),
            "seal sign denied",
        );

        let err = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect_err("kind policy must deny signing the seal");

        assert_eq!(err.code(), "permission_denied");
    }

    #[test]
    fn wrap_error_codes_are_stable() {
        assert_eq!(
            WrapError::AuthorizationInvalid.code(),
            "authorization_invalid"
        );
        assert_eq!(WrapError::InvalidRumorAuthor.code(), "invalid_rumor_author");
        assert_eq!(WrapError::InvalidRumorId.code(), "invalid_rumor_id");
        assert_eq!(WrapError::PermissionDenied.code(), "permission_denied");
        assert_eq!(WrapError::EncryptFailed.code(), "encrypt_failed");
        assert_eq!(WrapError::SignFailed.code(), "sign_failed");
        assert_eq!(WrapError::WrapFailed.code(), "wrap_failed");
    }

    // -- nip17_unwrap (NIP-59 gift-wrap unwrap) ------------------------------

    /// Build a kind:1059 gift wrap from `sender` to `receiver` carrying a
    /// kind:14 private DM rumor with the given text.
    async fn build_gift_wrap(sender: &Keys, receiver: &PublicKey, text: &str) -> nostr_sdk::Event {
        let rumor =
            nostr_sdk::EventBuilder::private_msg_rumor(*receiver, text).build(sender.public_key());
        nostr_sdk::EventBuilder::gift_wrap(sender, receiver, rumor, Vec::<nostr_sdk::Tag>::new())
            .await
            .expect("gift wrap should build")
    }

    #[tokio::test]
    async fn nip17_unwrap_round_trips_gift_wrap() {
        let handler = create_test_handler(None, None);
        let receiver = handler.public_key();
        let sender = Keys::generate();

        let gift_wrap = build_gift_wrap(&sender, &receiver, "hello dm").await;

        let unwrapped = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect("unwrap should succeed");

        assert_eq!(
            unwrapped.sender,
            sender.public_key(),
            "sender must be the authenticated seal signer"
        );
        assert_eq!(unwrapped.rumor.content, "hello dm");
        assert_eq!(unwrapped.rumor.kind, Kind::PrivateDirectMessage);
    }

    /// Longer than the 40,682-character DM whose gift wrap still fits a
    /// two-byte NIP-44 length prefix on its outer layer.
    const DM_NEEDING_EXTENDED_PREFIX: usize = 41_000;

    /// nostr 0.45 builds and opens gift wraps whose outer layer needs the NIP-44
    /// extended length prefix. It is the oracle for these tests: an
    /// implementation independent of the one under test.
    mod next {
        use nostr_next::event::FinalizeEvent;
        use nostr_next::nips::nip59::GiftWrapBuilder;
        use nostr_next::prelude::*;

        fn keys(secret: &[u8]) -> Keys {
            Keys::new(SecretKey::from_slice(secret).unwrap())
        }

        pub fn gift_wrap_json(sender_secret: &[u8], receiver_hex: &str, text: &str) -> String {
            let sender = keys(sender_secret);
            let receiver = PublicKey::from_hex(receiver_hex).unwrap();
            let rumor = UnsignedEvent::from_json(
                serde_json::json!({
                    "pubkey": sender.public_key().to_hex(),
                    "created_at": 1_700_000_000u64,
                    "kind": 14,
                    "tags": [["p", receiver_hex]],
                    "content": text,
                })
                .to_string(),
            )
            .unwrap();
            GiftWrapBuilder::new(receiver, rumor)
                .finalize(&sender)
                .unwrap()
                .as_json()
        }

        /// The authenticated sender's hex key and the rumor's content.
        pub fn open(receiver_secret: &[u8], gift_wrap_json: &str) -> (String, String) {
            let wrap = Event::from_json(gift_wrap_json).unwrap();
            let gift = UnwrappedGift::from_gift_wrap(&keys(receiver_secret), &wrap).unwrap();
            (gift.sender.to_hex(), gift.rumor.content)
        }
    }

    #[tokio::test]
    async fn nip17_unwrap_opens_a_gift_wrap_that_needs_the_extended_prefix() {
        let handler = create_test_handler(None, None);
        let sender = Keys::generate();
        let text = "a".repeat(DM_NEEDING_EXTENDED_PREFIX);
        let json = next::gift_wrap_json(
            &sender.secret_key().to_secret_bytes(),
            &handler.public_key().to_hex(),
            &text,
        );
        let gift_wrap: Event = serde_json::from_str(&json).expect("event parses");

        let unwrapped = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect("unwrap should succeed");

        assert_eq!(unwrapped.sender, sender.public_key());
        assert_eq!(unwrapped.rumor.content, text);
    }

    #[tokio::test]
    async fn nip17_wrap_builds_a_gift_wrap_that_needs_the_extended_prefix() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let text = "a".repeat(DM_NEEDING_EXTENDED_PREFIX);
        let rumor = build_rumor(handler.public_key(), receiver.public_key(), &text);

        let gift_wrap = handler
            .nip17_wrap(rumor, &receiver.public_key())
            .await
            .expect("wrap should succeed");

        gift_wrap.verify().expect("outer wrap must verify");
        let (sender, content) = next::open(
            &receiver.secret_key().to_secret_bytes(),
            &serde_json::to_string(&gift_wrap).unwrap(),
        );
        assert_eq!(sender, handler.public_key().to_hex());
        assert_eq!(content, text);
    }

    /// The seal's JSON is about a third larger than the rumor's padded size
    /// (base64), and the wrap encrypts that JSON under the same 128 KiB bound,
    /// so a direct message can be about 81,600 characters long, not 128 KiB.
    #[tokio::test]
    async fn nip17_wrap_holds_a_message_up_to_the_size_its_outer_layer_allows() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let rumor = build_rumor(
            handler.public_key(),
            receiver.public_key(),
            &"a".repeat(80_000),
        );

        let gift_wrap = handler.nip17_wrap(rumor, &receiver.public_key()).await;

        assert!(gift_wrap.is_ok(), "got {gift_wrap:?}");
    }

    #[tokio::test]
    async fn nip17_wrap_reports_wrap_failed_when_the_outer_layer_cannot_hold_the_seal() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let rumor = build_rumor(
            handler.public_key(),
            receiver.public_key(),
            &"a".repeat(90_000),
        );

        let gift_wrap = handler.nip17_wrap(rumor, &receiver.public_key()).await;

        assert!(
            matches!(gift_wrap, Err(WrapError::WrapFailed)),
            "got {gift_wrap:?}"
        );
    }

    #[tokio::test]
    async fn nip17_wrap_reports_encrypt_failed_when_the_message_alone_is_over_the_ceiling() {
        let handler = create_test_handler(None, None);
        let receiver = Keys::generate();
        let rumor = build_rumor(
            handler.public_key(),
            receiver.public_key(),
            &"a".repeat(131_000),
        );

        let gift_wrap = handler.nip17_wrap(rumor, &receiver.public_key()).await;

        assert!(
            matches!(gift_wrap, Err(WrapError::EncryptFailed)),
            "got {gift_wrap:?}"
        );
    }

    #[tokio::test]
    async fn nip17_unwrap_rejects_non_gift_wrap() {
        let handler = create_test_handler(None, None);
        let sender = Keys::generate();
        let event = nostr_sdk::EventBuilder::text_note("not a wrap")
            .sign_with_keys(&sender)
            .expect("sign");

        let err = handler
            .nip17_unwrap(event)
            .await
            .expect_err("non-gift-wrap should be rejected");
        assert_eq!(err.code(), "not_gift_wrap");
    }

    #[tokio::test]
    async fn nip17_unwrap_rejects_wrong_recipient() {
        let handler = create_test_handler(None, None);
        let other_receiver = Keys::generate();
        let sender = Keys::generate();

        // Wrap addressed to someone else: this handler's key cannot decrypt it.
        let gift_wrap = build_gift_wrap(&sender, &other_receiver.public_key(), "secret").await;

        let err = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect_err("wrong recipient should fail to decrypt");
        assert_eq!(err.code(), "decrypt_failed");
    }

    #[tokio::test]
    async fn nip17_unwrap_denied_when_expired() {
        let expires = Utc::now() - chrono::Duration::hours(1);
        let handler = create_test_handler(Some(expires), None);
        let receiver = handler.public_key();
        let sender = Keys::generate();

        let gift_wrap = build_gift_wrap(&sender, &receiver, "hi").await;

        let err = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect_err("expired authorization should be denied");
        assert_eq!(err.code(), "authorization_invalid");
    }

    #[tokio::test]
    async fn nip17_unwrap_denied_by_encrypt_to_self_policy() {
        // I4: the unwrap path decrypts inside the SDK, so it must still enforce
        // the decrypt policy on the authenticated inner sender. encrypt_to_self
        // only permits decrypting messages from oneself, so a DM from another
        // sender must be denied rather than silently bypassing the policy.
        use keycast_core::custom_permissions::encrypt_to_self::EncryptToSelf;
        let handler =
            create_test_handler_with_permissions(None, None, vec![Box::new(EncryptToSelf {})]);
        let receiver = handler.public_key();
        let sender = Keys::generate(); // not the user -> encrypt_to_self denies

        let gift_wrap = build_gift_wrap(&sender, &receiver, "from someone else").await;

        let err = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect_err("encrypt_to_self should deny a DM from another sender");
        assert_eq!(err.code(), "permission_denied");
    }

    #[tokio::test]
    async fn nip17_unwrap_rejects_sender_mismatch() {
        // Pins the strict sender-mismatch behavior (NIP-59 requires rumor.pubkey ==
        // seal signer). Built like nostr-sdk's own `test_sender_mismatch`: the rumor
        // claims an impersonated author while the seal/wrap is signed by `sender`, so
        // `from_gift_wrap` authenticates `sender` but the inner author disagrees.
        let handler = create_test_handler(None, None);
        let receiver = handler.public_key();
        let sender = Keys::generate(); // signs the seal -> the authenticated sender
        let impersonated = Keys::generate(); // rumor lies about its author

        let rumor = nostr_sdk::EventBuilder::private_msg_rumor(receiver, "spoofed")
            .build(impersonated.public_key());
        let gift_wrap = nostr_sdk::EventBuilder::gift_wrap(
            &sender,
            &receiver,
            rumor,
            Vec::<nostr_sdk::Tag>::new(),
        )
        .await
        .expect("gift wrap should build");

        let err = handler
            .nip17_unwrap(gift_wrap)
            .await
            .expect_err("rumor author disagreeing with the seal signer must be rejected");
        assert_eq!(err.code(), "sender_mismatch");
    }

    #[tokio::test]
    async fn nip17_unwrap_rejects_invalid_wrap_signature() {
        // Exercises the OUTER-wrap defense-in-depth check, which `from_gift_wrap`
        // does NOT perform (it verifies only the seal). We can't sign a broken wrap
        // with EventBuilder, so we tamper a valid one: deserialization does not
        // verify id/signature, so mutating `content` while leaving id+sig untouched
        // yields a kind:1059 event whose recomputed id no longer matches -> verify()
        // fails before any decrypt runs.
        let handler = create_test_handler(None, None);
        let receiver = handler.public_key();
        let sender = Keys::generate();

        let gift_wrap = build_gift_wrap(&sender, &receiver, "tamper me").await;
        let mut json = serde_json::to_value(&gift_wrap).expect("serialize gift wrap");
        let original = json["content"]
            .as_str()
            .expect("content string")
            .to_string();
        json["content"] = serde_json::Value::String(format!("{original}x"));
        let tampered: Event =
            serde_json::from_value(json).expect("deserialize does not verify, so this succeeds");
        assert_eq!(
            tampered.kind,
            Kind::GiftWrap,
            "tamper must keep kind:1059 so it passes the kind gate"
        );

        let err = handler
            .nip17_unwrap(tampered)
            .await
            .expect_err("tampered outer wrap must fail the defense-in-depth verify");
        assert_eq!(err.code(), "invalid_wrap_signature");
    }
}
