use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use rand::Rng;
use sqlx::FromRow;

/// Claim token expiry in days (14 days).
///
/// Extended from 7 to 14 days in response to marketing/support feedback
/// from early onboarding conversations with OG Vine creators: the original
/// 7-day window frequently expired before the creator actually tried to
/// claim (travel, busy weeks, missed email). 14 days more realistically
/// matches the rhythm of those handoffs without extending credential
/// exposure unreasonably.
pub const CLAIM_TOKEN_EXPIRY_DAYS: i64 = 14;

/// Confirmation-link lifetime for a staged claim (24 hours), matching
/// EMAIL_VERIFICATION_EXPIRY_HOURS. Independent of the 14-day token life:
/// the claim token is the long-lived credential support hands out; the
/// confirmation token is a short-lived proof-of-control minted at submit.
pub const CLAIM_CONFIRMATION_EXPIRY_HOURS: i64 = 24;

/// Maximum confirmation emails a single claim token may ever send, across both
/// the submit path (`POST /api/claim`) and the resend path
/// (`POST /api/claim/resend`).
///
/// Submit is intentionally not cooldown-gated so a claimer who mistyped their
/// address can correct it immediately. That makes the send itself the thing
/// worth bounding: without a cap, a claim-token holder could re-submit in a
/// loop against an arbitrary unregistered address and use Divine's sender
/// reputation to bomb a third party's inbox.
///
/// 10 is far beyond a real claim — one send, plus a few if the address was
/// mistyped or the mail went astray — so hitting it means abuse or a genuinely
/// stuck claimer. The latter is recoverable: support regenerates the claim
/// token, which starts a fresh budget.
///
/// Deliberately a lifetime count, not a sliding window. A window is waitable
/// out, and a slow drip of unwanted mail is still the harm.
pub const CLAIM_CONFIRMATION_SEND_LIMIT: i32 = 10;

/// Maximum length for optional `source` and `batch_id` attribution tags on claim tokens.
pub const CLAIM_ATTRIBUTION_MAX_LEN: usize = 128;

/// Optional attribution metadata recorded when issuing a claim token.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClaimTokenMetadata<'a> {
    pub source: Option<&'a str>,
    pub batch_id: Option<&'a str>,
}

/// Normalize and validate an optional attribution tag (`source` or `batch_id`).
///
/// Whitespace-only strings collapse to `None`. Non-empty tags must be at most
/// `CLAIM_ATTRIBUTION_MAX_LEN` characters and contain no ASCII control characters.
pub fn normalize_claim_attribution_tag(
    value: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > CLAIM_ATTRIBUTION_MAX_LEN {
        return Err("attribution tag must be at most 128 characters");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("attribution tag must not contain control characters");
    }
    Ok(Some(trimmed.to_string()))
}

/// Account claim token for preloaded users to claim their accounts
#[derive(Debug, FromRow)]
pub struct ClaimToken {
    pub id: i32,
    pub token: String,
    pub user_pubkey: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub created_by_pubkey: Option<String>,
    pub tenant_id: i64,
    // Set by admin Invalidate or by Regenerate when it replaces prior tokens.
    // When set, the claim handler treats the token as AdminInvalidated rather
    // than Expired.
    pub invalidated_at: Option<DateTime<Utc>>,
    pub invalidated_by: Option<String>,
    pub invalidation_reason: Option<String>,
    pub source: Option<String>,
    pub batch_id: Option<String>,
}

/// Discriminated state of a claim token, derived from its row + peers.
/// Used by the claim HTTP handler to choose the correct error page when a
/// token string doesn't validate on first pass.
#[derive(Debug)]
pub enum ClaimTokenState {
    /// Token exists, is unused, is not admin-invalidated, and has not yet expired.
    Valid(ClaimToken),
    /// No row matches the token string.
    Unrecognized,
    /// Token row exists and `used_at IS NOT NULL`.
    AlreadyClaimed(ClaimToken),
    /// Token row exists and `invalidated_at IS NOT NULL` (set by admin
    /// Invalidate or by Regenerate replacing the token).
    AdminInvalidated(ClaimToken),
    /// Token is past `expires_at`, was not admin-invalidated, and a newer
    /// valid token exists for the same user.
    Replaced {
        current: Box<ClaimToken>,
        newer: Box<ClaimToken>,
    },
    /// Token is past `expires_at`, was not admin-invalidated, and no newer
    /// valid token exists.
    Expired(ClaimToken),
}

/// Aggregate statistics for claim tokens in a tenant
#[derive(Debug)]
pub struct ClaimTokenStats {
    pub total_generated: i64,
    pub total_claimed: i64,
    pub total_expired: i64,
    pub total_pending: i64,
}

/// Generate a cryptographically random claim token (256 bits, base64url encoded)
pub fn generate_claim_token() -> String {
    let bytes: [u8; 32] = rand::thread_rng().gen();
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_claim_token_length() {
        let token = generate_claim_token();
        // 32 bytes in base64url (no padding) = 43 chars
        assert_eq!(token.len(), 43);
    }

    #[test]
    fn test_generate_claim_token_uniqueness() {
        let token1 = generate_claim_token();
        let token2 = generate_claim_token();
        assert_ne!(token1, token2);
    }

    #[test]
    fn test_generate_claim_token_url_safe() {
        let token = generate_claim_token();
        // URL-safe base64 should not contain + or / or =
        assert!(!token.contains('+'));
        assert!(!token.contains('/'));
        assert!(!token.contains('='));
    }

    #[test]
    fn test_generate_claim_token_decodable() {
        let token = generate_claim_token();
        let decoded = URL_SAFE_NO_PAD.decode(&token).expect("should decode");
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    fn test_normalize_claim_attribution_tag() {
        assert_eq!(normalize_claim_attribution_tag(None), Ok(None));
        assert_eq!(normalize_claim_attribution_tag(Some("   ")), Ok(None));
        assert_eq!(
            normalize_claim_attribution_tag(Some("  og_vine_reclaim  ")),
            Ok(Some("og_vine_reclaim".to_string()))
        );
        let max_len = "a".repeat(CLAIM_ATTRIBUTION_MAX_LEN);
        assert_eq!(
            normalize_claim_attribution_tag(Some(&max_len)),
            Ok(Some(max_len))
        );
        let too_long = "a".repeat(CLAIM_ATTRIBUTION_MAX_LEN + 1);
        assert!(normalize_claim_attribution_tag(Some(&too_long)).is_err());
        assert!(normalize_claim_attribution_tag(Some("batch\n1")).is_err());
    }
}
