// ABOUTME: User repository for data access operations
// ABOUTME: Provides methods for finding, creating, and querying user data

use crate::repositories::RepositoryError;
use crate::types::user::{User, UserAtprotoState, UserStatus};
use chrono::{DateTime, TimeZone, Utc};
use nostr_sdk::PublicKey;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use std::sync::OnceLock;

/// (old_status, new_status, suspended_reason, suspended_at, status_version), where
/// `status_version` is the account's counter after the write.
pub type StatusTransition = (
    UserStatus,
    UserStatus,
    Option<String>,
    Option<DateTime<Utc>>,
    i64,
);

/// Data returned when looking up a user by verification token.
/// Includes fields needed to check async bcrypt completion state.
#[derive(Debug, FromRow)]
pub struct VerificationTokenData {
    pub pubkey: String,
    pub email_verification_expires_at: Option<DateTime<Utc>>,
    pub password_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub email_verified: bool,
}

/// Snapshot of an existing users row used to gate OAuth registration finalization.
///
/// Distinguishes a genuine registration retry (row already carries the pending
/// email) from a bare row created by another path (team membership, authorization
/// pre-creation) that still needs the pending credentials applied.
#[derive(Debug, FromRow)]
pub struct OAuthRegistrationState {
    /// Email currently on the row, if any.
    pub email: Option<String>,
    /// Whether the row has completed email verification.
    pub email_verified: bool,
    /// Whether the row has a password hash ready for password login.
    pub has_password_hash: bool,
    /// Whether a personal_keys row exists for this pubkey.
    pub has_personal_key: bool,
}

/// Which side of a pending email change a token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingEmailSide {
    /// Token sent to the user's current (old) address.
    Old,
    /// Token sent to the proposed new address.
    New,
}

/// Result of attempting to finalize a pending email change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeEmailOutcome {
    /// Both sides confirmed; the email was swapped and pending state cleared.
    Finalized,
    /// Not both sides have confirmed yet (or there is no pending change).
    NotReady,
    /// The target email was registered by someone else; pending state was cleared.
    EmailTaken,
}

/// Snapshot of a pending email change, looked up by either confirmation token.
#[derive(Debug, Clone)]
pub struct PendingEmailChange {
    pub pubkey: String,
    pub pending_email: Option<String>,
    pub pending_email_expires_at: Option<DateTime<Utc>>,
    pub pending_email_old_confirmed_at: Option<DateTime<Utc>>,
    pub pending_email_new_confirmed_at: Option<DateTime<Utc>>,
}

/// Provenance of an admin lookup row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminUserMatchKind {
    /// Exact email, username, Vine ID, npub, or hex-pubkey match.
    Authoritative,
    /// Literal email substring or username-prefix match.
    #[default]
    Partial,
    /// Typo-near email match retained by the bounded fuzzy filter.
    Fuzzy,
}

/// User details returned by admin lookup.
#[derive(Debug, FromRow)]
pub struct AdminUserDetails {
    pub pubkey: String,
    #[sqlx(default)]
    pub authoritative: bool,
    /// How this row matched the admin's query.
    #[sqlx(skip)]
    pub match_kind: AdminUserMatchKind,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub vine_id: Option<String>,
    pub has_personal_key: bool,
    pub status: UserStatus,
    pub suspended_reason: Option<String>,
    // Selected by every admin-lookup query (deliberately no `#[sqlx(default)]`, unlike
    // `authoritative` which is computed post-fetch): a query that forgets these columns
    // must fail loudly rather than silently report a minor as non-minor.
    pub verified_minor: bool,
    pub verified_minor_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Ordered users and authority metadata returned by an admin lookup.
#[derive(Debug)]
pub struct AdminUserLookup {
    pub users: Vec<AdminUserDetails>,
    pub authoritative_match: bool,
    pub authoritative_count: usize,
}

/// Maximum number of primary users returned by one admin lookup.
pub const ADMIN_USER_LOOKUP_LIMIT: usize = 20;

/// Minimum word similarity used to select plausible email suggestions.
const ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY: f32 = 0.2;

/// Maximum edit distance allowed between an admin query and a suggested email.
const ADMIN_EMAIL_SUGGESTION_MAX_EDIT_DISTANCE: usize = 2;

/// Maximum number of close email suggestions returned to an admin.
const ADMIN_EMAIL_SUGGESTION_LIMIT: usize = 5;

/// Maximum number of trigram-ranked rows checked for close email suggestions.
const ADMIN_EMAIL_SUGGESTION_CANDIDATE_LIMIT: i64 = 100;

const ADMIN_EMAIL_SUGGESTION_QUERY: &str = "SELECT
        u.pubkey,
        u.email,
        u.email_verified,
        u.username,
        u.display_name,
        u.vine_id,
        (pk.user_pubkey IS NOT NULL) as \"has_personal_key\",
        u.status,
        u.suspended_reason,
        u.verified_minor,
        u.verified_minor_at,
        u.created_at,
        u.updated_at
     FROM users u
     LEFT JOIN personal_keys pk ON pk.user_pubkey = u.pubkey AND pk.tenant_id = u.tenant_id
     WHERE u.email IS NOT NULL
       AND u.email %> $1
       AND word_similarity($1, u.email) >= $3
       AND u.tenant_id = $2
     ORDER BY word_similarity($1, u.email) DESC, LOWER(u.email), u.pubkey
     LIMIT $4";

fn escape_like_pattern(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn edit_distance(left: &[char], right: &[char]) -> usize {
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    let mut current = vec![0; right.len() + 1];

    for (left_index, left_character) in left.iter().enumerate() {
        current[0] = left_index + 1;
        for (right_index, right_character) in right.iter().enumerate() {
            let substitution_cost = usize::from(left_character != right_character);
            current[right_index + 1] = (current[right_index] + 1)
                .min(previous[right_index + 1] + 1)
                .min(previous[right_index] + substitution_cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }

    previous[right.len()]
}

fn closest_email_edit_distance(query: &str, email: &str, maximum: usize) -> Option<usize> {
    let query = query.chars().collect::<Vec<_>>();
    let email = email.chars().collect::<Vec<_>>();

    if query.contains(&'@') {
        if query.len().abs_diff(email.len()) > maximum {
            return None;
        }
        let distance = edit_distance(&query, &email);
        return (distance <= maximum).then_some(distance);
    }

    let mut previous = vec![0; email.len() + 1];
    let mut current = vec![0; email.len() + 1];

    for (query_index, query_character) in query.iter().enumerate() {
        current[0] = query_index + 1;
        for (email_index, email_character) in email.iter().enumerate() {
            let substitution_cost = usize::from(query_character != email_character);
            current[email_index + 1] = (current[email_index] + 1)
                .min(previous[email_index + 1] + 1)
                .min(previous[email_index] + substitution_cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }

    let distance = previous.iter().copied().min().unwrap_or(query.len());
    (distance <= maximum).then_some(distance)
}

#[cfg(test)]
mod admin_email_match_unit_tests {
    use super::{
        closest_email_edit_distance, merge_admin_lookup_candidates, ADMIN_USER_LOOKUP_LIMIT,
    };

    #[test]
    fn partial_query_uses_the_closest_email_substring() {
        assert_eq!(
            closest_email_edit_distance("publish", "socialpulishllc@gmail.com", 2),
            Some(1)
        );
        assert_eq!(
            closest_email_edit_distance("publish", "unrelated@gmail.com", 2),
            None
        );
        assert_eq!(
            closest_email_edit_distance("mañana", "hola-mañna@example.com", 2),
            Some(1)
        );
    }

    #[test]
    fn lookup_merge_ranks_tiers_and_deduplicates_pubkeys() {
        let merged = merge_admin_lookup_candidates(
            vec!["authoritative"],
            vec!["partial-primary", "duplicate"],
            vec!["partial-email", "duplicate"],
            vec!["fuzzy", "authoritative"],
            |pubkey| *pubkey,
        );

        assert_eq!(
            merged,
            vec![
                "authoritative",
                "partial-primary",
                "partial-email",
                "duplicate",
                "fuzzy"
            ]
        );
    }

    #[test]
    fn lookup_merge_does_not_let_fuzzy_rows_exceed_the_overall_cap() {
        let partial = (0..ADMIN_USER_LOOKUP_LIMIT).collect::<Vec<_>>();
        let merged =
            merge_admin_lookup_candidates(vec![], partial, vec![], vec![usize::MAX], |key| *key);

        assert_eq!(merged.len(), ADMIN_USER_LOOKUP_LIMIT);
        assert!(!merged.contains(&usize::MAX));
    }
}

fn merge_admin_lookup_candidates<T, K>(
    authoritative: Vec<T>,
    primary_loose: Vec<T>,
    email_loose: Vec<T>,
    fuzzy: Vec<T>,
    key: impl Fn(&T) -> K,
) -> Vec<T>
where
    K: Eq + std::hash::Hash,
{
    let mut candidates = Vec::with_capacity(ADMIN_USER_LOOKUP_LIMIT);
    let mut seen = std::collections::HashSet::new();

    for candidate in authoritative {
        if seen.insert(key(&candidate)) {
            candidates.push(candidate);
        }
        if candidates.len() == ADMIN_USER_LOOKUP_LIMIT {
            return candidates;
        }
    }

    let mut primary_loose = primary_loose.into_iter();
    let mut email_loose = email_loose.into_iter();
    while candidates.len() < ADMIN_USER_LOOKUP_LIMIT {
        let mut had_candidate = false;

        if let Some(candidate) = primary_loose.next() {
            had_candidate = true;
            if seen.insert(key(&candidate)) {
                candidates.push(candidate);
            }
        }
        if candidates.len() == ADMIN_USER_LOOKUP_LIMIT {
            break;
        }

        if let Some(candidate) = email_loose.next() {
            had_candidate = true;
            if seen.insert(key(&candidate)) {
                candidates.push(candidate);
            }
        }

        if !had_candidate {
            break;
        }
    }

    for candidate in fuzzy {
        if candidates.len() == ADMIN_USER_LOOKUP_LIMIT {
            break;
        }
        if seen.insert(key(&candidate)) {
            candidates.push(candidate);
        }
    }

    candidates
}

impl AdminUserLookup {
    /// Merge another lookup into this one, de-duplicated by pubkey and re-ranked by tier.
    ///
    /// Each row keeps the tier it arrived with, so this merges two lookups of *any* authority:
    /// rows confirmed by either side stay confirmed and rank first, and authority metadata is
    /// recomputed from the merged set. Within a tier, `self`'s rows rank ahead of `other`'s, and
    /// a pubkey present in both keeps its highest tier.
    pub fn merge_ranked_results(mut self, other: Self) -> Self {
        let mut authoritative = Vec::new();
        let mut partial = Vec::new();
        let mut fuzzy = Vec::new();
        for user in self.users.into_iter().chain(other.users) {
            match user.match_kind {
                AdminUserMatchKind::Authoritative => authoritative.push(user),
                AdminUserMatchKind::Partial => partial.push(user),
                AdminUserMatchKind::Fuzzy => fuzzy.push(user),
            }
        }
        self.users = merge_admin_lookup_candidates(authoritative, partial, vec![], fuzzy, |user| {
            user.pubkey.clone()
        });
        self.authoritative_count = self.users.iter().filter(|user| user.authoritative).count();
        self.authoritative_match = self.authoritative_count > 0;
        self
    }

    /// Demote every row to a non-authoritative candidate. Used when an authoritative
    /// name-server match supersedes local matches for a handle query, so a stale local row
    /// (e.g. an outdated `username`) can no longer present itself as the identity match.
    pub fn demote_to_candidates(mut self) -> Self {
        for user in &mut self.users {
            user.authoritative = false;
            // Drop the tier too: rows are ranked and labeled by `match_kind`, so one left as
            // `Authoritative` would still present as the top-tier identity match despite the
            // cleared flag. Demote it to a candidate tier.
            user.match_kind = AdminUserMatchKind::Partial;
        }
        self.authoritative_count = 0;
        self.authoritative_match = false;
        self
    }
}

fn is_undefined_postgres_function(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(database_error)
            if database_error.code().as_deref() == Some("42883")
    )
}

// Row structs backing the account-status / verified_minor safeguard queries below.
// `FromRow` maps by column name, so callers read named fields and the six-column
// shape can no longer be mis-ordered the way a positional tuple can. These are
// per-method rather than one over-selecting struct so every query's `SELECT` list
// stays byte-for-byte identical, including the oauth hot-path `get_account_status`.

/// Email + status for `get_account_status` (oauth login/session path).
#[derive(Debug, FromRow)]
pub struct AccountStatusRow {
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub status: UserStatus,
    pub suspended_reason: Option<String>,
}

/// `AccountStatusRow` plus the approved-minor flag/timestamp and recovered-Vine
/// marker for `get_account_status_with_minor` (backs `GET /user/account`).
#[derive(Debug, FromRow)]
pub struct AccountStatusWithMinorRow {
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub has_password: bool,
    pub status: UserStatus,
    pub suspended_reason: Option<String>,
    pub verified_minor: bool,
    pub verified_minor_at: Option<DateTime<Utc>>,
    pub is_recovered_vine: bool,
    pub email_marketing_consent: String,
}

/// Outcome of [`UserRepository::record_email_marketing_consent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordEmailMarketingConsentOutcome {
    /// Transitioned `never_asked` -> `opted_in` or `declined`.
    Recorded(super::email_marketing::EmailMarketingConsent),
    /// Consent had already been recorded earlier (`opted_in` or `declined`); row left untouched.
    AlreadyRecorded(super::email_marketing::EmailMarketingConsent),
    /// User does not exist, lacks a verified email, or supplied `NeverAsked`.
    NotEligible,
}

/// Verified-minor flag + timestamp for `get_verified_minor`.
#[derive(Debug, FromRow)]
pub struct VerifiedMinorRow {
    pub verified_minor: bool,
    pub verified_minor_at: Option<DateTime<Utc>>,
}

/// Raw-key egress policy flags checked before `POST /user/export-key` and
/// `POST /user/change-key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRow)]
pub struct KeyEgressPolicyRow {
    pub verified_minor: bool,
    pub is_recovered_vine: bool,
}

/// Outcome of [`UserRepository::set_verified_minor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetVerifiedMinorOutcome {
    /// The flag went FALSE -> TRUE and `verified_minor_at` was stamped.
    Set,
    /// The flag was already TRUE. Nothing was written.
    AlreadySet,
    /// The row has neither an email nor a password hash. Refused without a write:
    /// keycast reads `verified_minor AND email IS NULL AND password_hash IS NULL` as an
    /// unclaimed minor, and create-minor-account re-issues claim links for those by
    /// username, so flagging a credential-less row would make it claimable.
    Unclaimed,
}

/// Email-presence and confirmation status for a single account pubkey.
///
/// Deliberately omits the email address itself so moderation tools can pair
/// this with a pubkey without receiving PII.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct PubkeyEmailConfirmation {
    pub pubkey: String,
    pub has_email: bool,
    pub email_verified: bool,
}

/// Status + suspension + verified-minor + email-confirmation fields for `get_full_admin_status`
/// (admin status endpoints).
#[derive(Debug, FromRow)]
pub struct FullAdminStatusRow {
    pub status: UserStatus,
    pub suspended_reason: Option<String>,
    pub suspended_at: Option<DateTime<Utc>>,
    pub verified_minor: bool,
    pub verified_minor_at: Option<DateTime<Utc>>,
    /// True only when the account has a stored email AND `email_verified` is
    /// explicitly false. NULL `email_verified` (legacy rows) or no email is not
    /// unconfirmed.
    pub email_unconfirmed: bool,
    /// True when Keycast holds a hosted personal key for the account and no
    /// login credentials have been attached (`email IS NULL AND password_hash
    /// IS NULL AND EXISTS personal_keys`), matching archived Vine accounts and
    /// unclaimed minor accounts while excluding rotated old pubkeys and
    /// self-custody team members.
    pub unclaimed: bool,
    /// Moves on every status write; see `set_user_status_if`.
    pub status_version: i64,
}

/// Identity state read off the old pubkey in `change_key_transaction` and
/// re-applied to the replacement row, so a Nostr key rotation moves the account
/// wholesale — including the restrictions that gate Nostr and ActivityPub signing.
#[derive(Debug, FromRow)]
struct RotatedIdentityRow {
    username: Option<String>,
    status: UserStatus,
    suspended_reason: Option<String>,
    suspended_at: Option<DateTime<Utc>>,
    verified_minor: bool,
    verified_minor_at: Option<DateTime<Utc>>,
    email_marketing_consent: String,
    email_marketing_consent_at: Option<DateTime<Utc>>,
    email_marketing_consent_source: Option<String>,
    email_marketing_consent_app_version: Option<String>,
    email_marketing_global_optout: Option<bool>,
    email_marketing_optout_observed_at: Option<DateTime<Utc>>,
}

/// Outcome of atomically consuming a claim token and claiming the account.
/// Only `Claimed` mutates anything; the other outcomes guarantee both the
/// token and the user row are untouched (see
/// `UserRepository::confirm_claim_consuming_token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimConsumeOutcome {
    /// Token consumed and account claimed in one transaction.
    Claimed { user_pubkey: String },
    /// Token was used, admin-invalidated, expired, or unknown — nothing mutated.
    TokenNotConsumable,
    /// Token was valid but the user row was not claimable (already has an
    /// email) — the token consume was rolled back, nothing mutated.
    UserNotClaimable,
    /// The pending email was taken by another user before confirmation
    /// (unique violation on idx_users_email_tenant). Nothing mutated.
    EmailTaken,
}

/// Outcome of a conditional ATProto lifecycle write.
///
/// These writes are guarded so the condition that authorizes them is evaluated
/// in the same statement that applies them. That makes "nothing was written"
/// ambiguous on its own: the row may still exist but no longer qualify, or it
/// may be gone. Callers map those to different errors, so the two are reported
/// separately and are determined from a single statement rather than a second
/// lookup that would reintroduce the race the guard removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalWrite {
    /// The predicate matched and the row was updated.
    Applied,
    /// The row exists but no longer satisfies the predicate.
    Ineligible,
    /// No such user row.
    NotFound,
}

fn classify_conditional_write(existed: i64, updated: i64) -> ConditionalWrite {
    if updated > 0 {
        ConditionalWrite::Applied
    } else if existed > 0 {
        ConditionalWrite::Ineligible
    } else {
        ConditionalWrite::NotFound
    }
}

/// Repository for user-related database operations.
#[derive(Debug, Clone)]
pub struct UserRepository {
    pool: PgPool,
}

/// The instant the Divine signup cohort behind the OG Diviner chit closed.
///
/// Product policy closes the cohort at midnight US Eastern time following
/// August 17, 2026. Eastern daylight time was UTC-04:00 on that date.
///
/// This is business policy, so it lives beside the query that applies it rather
/// than in a request handler. Callers read this instead of restating the
/// literal, so the HTTP route and the tests cannot drift apart.
pub fn og_diviner_cutoff() -> DateTime<Utc> {
    static CUTOFF: OnceLock<DateTime<Utc>> = OnceLock::new();
    *CUTOFF.get_or_init(|| {
        Utc.with_ymd_and_hms(2026, 8, 18, 4, 0, 0)
            .single()
            .expect("OG Diviner cutoff is a valid UTC timestamp")
    })
}

impl UserRepository {
    /// Whether a user belongs to the Divine signup cohort frozen at the supplied cutoff.
    ///
    /// A web registration qualifies when its durable user row was created
    /// before the cutoff and the account has since been completed. Web creates
    /// that row when registration starts, and email verification did not
    /// historically retain its own immutable completion timestamp, so this
    /// deliberately does not require completion before the cutoff.
    ///
    /// `users.created_at` is not authoritative for preloaded accounts because
    /// those rows are created before their owner claims them. Claim-token
    /// consumption and first-party mobile authorization are therefore
    /// independent signup evidence with their own timestamps. Headless/mobile
    /// registration does not create its user row until verification, and its
    /// pending initiation row is deleted after materialization. Historical
    /// initiation time therefore cannot be recovered for completed mobile
    /// registrations; their materialization/authorization time is the durable
    /// boundary. A pre-cutoff pubkey-only row may also have been created for a
    /// team member rather than by a web registration. If it is later completed
    /// through mobile materialization, historical data cannot distinguish it
    /// from a pre-cutoff web signup. Eligibility deliberately preserves the
    /// durable-row rule and may include those accounts; excluding them would
    /// also exclude indistinguishable legitimate web registrations. This
    /// ambiguity is not limited to the 24-hour verification window.
    ///
    /// Eligibility is historical and remains true if an otherwise-qualified
    /// account is later suspended or banned. Enforcement of current account
    /// status belongs to authorization paths, not this cohort classifier.
    ///
    /// "Completed" here means `email_verified` with a password hash. The
    /// `vine_id` column, not the continued existence of a claim-token row, is
    /// the authoritative marker that an account was preloaded. This is a fourth
    /// spelling of account completeness in
    /// this codebase -- [`Self::is_unclaimed`] uses `email IS NULL`,
    /// [`Self::is_unclaimed_minor_in_tx`] adds `verified_minor` and a NULL
    /// password hash, [`Self::set_verified_minor`] refuses on
    /// `email IS NULL AND password_hash IS NULL` (its `Unclaimed` guard), and
    /// `OAuthCodeRepository::materialize_pending_registration` uses a third
    /// combination. They are not interchangeable, and this is the only one
    /// whose disagreement is silent: it returns a wrong boolean rather than an
    /// error. If what "claimed" means ever changes, this predicate has
    /// to be revisited with the other three.
    pub async fn is_og_diviner(
        &self,
        pubkey: &str,
        tenant_id: i64,
        cutoff: DateTime<Utc>,
    ) -> Result<bool, RepositoryError> {
        sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM users u
                LEFT JOIN LATERAL (
                  SELECT
                    count(*) > 0 AS has_claim_token,
                    bool_or(ct.used_at < $3) AS claimed_before_cutoff
                  FROM account_claim_tokens ct
                  WHERE ct.user_pubkey = u.pubkey
                    AND ct.tenant_id = u.tenant_id
                ) claim ON TRUE
                WHERE u.pubkey = $1
                  AND u.tenant_id = $2
                  AND (
                    (
                      u.created_at < $3
                      AND u.email_verified = TRUE
                      AND u.password_hash IS NOT NULL
                      AND u.vine_id IS NULL
                      AND NOT claim.has_claim_token
                    )
                    OR claim.claimed_before_cutoff
                    OR EXISTS (
                      SELECT 1 FROM oauth_authorizations oa
                      WHERE oa.user_pubkey = u.pubkey
                        AND oa.tenant_id = u.tenant_id
                        AND oa.client_id = 'divine-mobile'
                        AND oa.created_at < $3
                    )
                  )
            )",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Create a new UserRepository with the given connection pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Find a user by their public key.
    pub async fn find_by_pubkey(
        &self,
        tenant_id: i64,
        pubkey: &PublicKey,
    ) -> Result<User, RepositoryError> {
        sqlx::query_as::<_, User>(
            "SELECT pubkey, created_at, updated_at, status, suspended_reason, suspended_at FROM users WHERE tenant_id = $1 AND pubkey = $2",
        )
        .bind(tenant_id)
        .bind(pubkey.to_hex())
        .fetch_one(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Find a user by pubkey, or create them if they don't exist.
    /// Returns the user (existing or newly created).
    pub async fn find_or_create(
        &self,
        tenant_id: i64,
        pubkey: &PublicKey,
    ) -> Result<User, RepositoryError> {
        let pubkey_hex = pubkey.to_hex();

        // Use upsert pattern: INSERT ... ON CONFLICT ... RETURNING
        // This is atomic and handles the race condition properly
        sqlx::query_as::<_, User>(
            "INSERT INTO users (tenant_id, pubkey, created_at, updated_at)
             VALUES ($1, $2, NOW(), NOW())
             ON CONFLICT (pubkey) DO UPDATE SET updated_at = users.updated_at
             RETURNING pubkey, created_at, updated_at, status, suspended_reason, suspended_at",
        )
        .bind(tenant_id)
        .bind(&pubkey_hex)
        .fetch_one(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Check if a user is an admin of a specific team.
    ///
    /// The `tenant_id` parameter is reserved for future multi-tenant isolation
    /// at the team_users level. Currently, tenant isolation is enforced at the
    /// team level by handlers validating team ownership before calling this.
    #[allow(unused_variables)]
    pub async fn is_team_admin(
        &self,
        tenant_id: i64,
        pubkey: &PublicKey,
        team_id: i32,
    ) -> Result<bool, RepositoryError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM team_users WHERE user_pubkey = $1 AND team_id = $2 AND role = 'admin'",
        )
        .bind(pubkey.to_hex())
        .bind(team_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }

    /// Check if a user is a member (non-admin) of a specific team.
    ///
    /// The `tenant_id` parameter is reserved for future multi-tenant isolation.
    #[allow(unused_variables)]
    pub async fn is_team_member(
        &self,
        tenant_id: i64,
        pubkey: &PublicKey,
        team_id: i32,
    ) -> Result<bool, RepositoryError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM team_users WHERE user_pubkey = $1 AND team_id = $2 AND role = 'member'",
        )
        .bind(pubkey.to_hex())
        .bind(team_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }

    /// Check if a user is part of a team (admin or member).
    ///
    /// The `tenant_id` parameter is reserved for future multi-tenant isolation.
    #[allow(unused_variables)]
    pub async fn is_team_teammate(
        &self,
        tenant_id: i64,
        pubkey: &PublicKey,
        team_id: i32,
    ) -> Result<bool, RepositoryError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM team_users WHERE user_pubkey = $1 AND team_id = $2",
        )
        .bind(pubkey.to_hex())
        .bind(team_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }

    // =========================================================================
    // Authentication methods
    // =========================================================================

    /// Check if a user exists by pubkey.
    pub async fn exists(&self, pubkey: &str, tenant_id: i64) -> Result<bool, RepositoryError> {
        let result: Option<(String,)> =
            sqlx::query_as("SELECT pubkey FROM users WHERE pubkey = $1 AND tenant_id = $2")
                .bind(pubkey)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(result.is_some())
    }

    /// Find user pubkey by email for login.
    pub async fn find_pubkey_by_email(
        &self,
        email: &str,
        tenant_id: i64,
    ) -> Result<Option<String>, RepositoryError> {
        let result: Option<(String,)> =
            sqlx::query_as("SELECT pubkey FROM users WHERE email = $1 AND tenant_id = $2")
                .bind(email)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(result.map(|r| r.0))
    }

    /// Find user pubkey by username (for NIP-05).
    pub async fn find_pubkey_by_username(
        &self,
        username: &str,
        tenant_id: i64,
    ) -> Result<Option<String>, RepositoryError> {
        let result: Option<(String,)> = sqlx::query_as(
            "SELECT pubkey FROM users WHERE LOWER(username) = LOWER($1) AND tenant_id = $2",
        )
        .bind(username)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(result.map(|r| r.0))
    }

    /// Find user with password hash, email verification status, and account status for login verification.
    /// Returns (pubkey, password_hash, email_verified, status).
    pub async fn find_with_password(
        &self,
        email: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, String, bool, UserStatus)>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, password_hash, email_verified, status FROM users WHERE email = $1 AND tenant_id = $2 AND password_hash IS NOT NULL",
        )
        .bind(email)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Create a new user with email/password credentials.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_credentials(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        email_verified: bool,
        verification_token: &str,
        verification_expires_at: DateTime<Utc>,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, email_verification_token, email_verification_expires_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(password_hash)
        .bind(email_verified)
        .bind(verification_token)
        .bind(verification_expires_at)
        .bind(Utc::now())
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Create a new user with email/password and pre-verified status.
    ///
    /// Idempotent on `pubkey`: concurrent finalize of the same pending registration may call this
    /// twice for the same pubkey, so a pubkey conflict is a no-op (`ON CONFLICT (pubkey) DO
    /// NOTHING`) rather than an error — the caller then proceeds as "user already exists". A
    /// genuine duplicate *email* on a different pubkey still surfaces via the email unique
    /// constraint, which the caller maps to a 409 (keycast#262 finalize-race).
    pub async fn create_with_password_verified(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        email_verified: bool,
        email_verification_token: Option<&str>,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, email_verification_token, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (pubkey) DO NOTHING",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(password_hash)
        .bind(email_verified)
        .bind(email_verification_token)
        .bind(Utc::now())
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ensure a user exists (create if not exists, for API compatibility).
    pub async fn ensure_exists(&self, pubkey: &str, tenant_id: i64) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, $2, NOW(), NOW()) ON CONFLICT (pubkey) DO NOTHING",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Register a new user with email/password and personal key atomically.
    ///
    /// Creates both the user record and personal key in a single transaction,
    /// ensuring consistency if either operation fails.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::Duplicate`] if email already exists.
    /// Returns [`RepositoryError::Database`] if the transaction fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_with_personal_key(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        verification_token: &str,
        verification_expires_at: DateTime<Utc>,
        encrypted_secret: &[u8],
    ) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        // Insert user with email verification token.
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, email_verification_token, email_verification_expires_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(password_hash)
        .bind(false)
        .bind(verification_token)
        .bind(verification_expires_at)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Insert personal key
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    // =========================================================================
    // Email verification methods
    // =========================================================================

    /// Find user by email verification token.
    pub async fn find_by_verification_token(
        &self,
        token: &str,
        tenant_id: i64,
    ) -> Result<Option<VerificationTokenData>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, email_verification_expires_at, password_hash, created_at, email_verified FROM users
             WHERE email_verification_token = $1 AND tenant_id = $2",
        )
        .bind(token)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Mark user's email as verified.
    pub async fn verify_email(&self, pubkey: &str, tenant_id: i64) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users
             SET email_verified = true, updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3",
        )
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Get email verification status.
    pub async fn get_verification_status(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, bool, Option<DateTime<Utc>>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, email_verified, email_verification_sent_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Set new email verification token (for resending verification).
    pub async fn set_verification_token(
        &self,
        pubkey: &str,
        tenant_id: i64,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users
             SET email_verification_token = $1, email_verification_expires_at = $2, email_verification_sent_at = $3, updated_at = $4
             WHERE pubkey = $5 AND tenant_id = $6",
        )
        .bind(token)
        .bind(expires_at)
        .bind(Utc::now())
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Get email_verified status only.
    pub async fn get_email_verified(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<bool>, RepositoryError> {
        sqlx::query_scalar("SELECT email_verified FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(Into::into)
    }

    /// Get email verification status by email address.
    ///
    /// Returns (pubkey, email_verified, last_sent_at) if user exists.
    pub async fn get_verification_status_by_email(
        &self,
        email: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, bool, Option<DateTime<Utc>>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, email_verified, email_verification_sent_at FROM users WHERE email = $1 AND tenant_id = $2",
        )
        .bind(email)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Set new email verification token by email address.
    pub async fn set_verification_token_by_email(
        &self,
        email: &str,
        tenant_id: i64,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users
             SET email_verification_token = $1, email_verification_expires_at = $2, email_verification_sent_at = $3, updated_at = $4
             WHERE email = $5 AND tenant_id = $6",
        )
        .bind(token)
        .bind(expires_at)
        .bind(Utc::now())
        .bind(Utc::now())
        .bind(email)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // =========================================================================
    // Password reset methods
    // =========================================================================

    /// Find the recovery account and whether it requires signed-in setup.
    pub async fn find_password_reset_account(
        &self,
        email: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, bool)>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, password_hash IS NULL AND EXISTS (
                 SELECT 1 FROM user_identities identity
                 WHERE identity.tenant_id = users.tenant_id AND identity.user_pubkey = users.pubkey
             ) FROM users WHERE email = $1 AND tenant_id = $2",
        )
        .bind(email)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Set a reset token only for the requested account and address.
    /// A passwordless provider account must initiate setup from its own session.
    pub async fn set_password_reset_token(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        token: &str,
        expires_at: DateTime<Utc>,
        authenticated_owner: bool,
    ) -> Result<bool, RepositoryError> {
        let result = sqlx::query(
            "UPDATE users
             SET password_reset_token = $1, password_reset_expires_at = $2, updated_at = $3
             WHERE pubkey = $4 AND tenant_id = $5 AND email = $6
               AND ($7 OR password_hash IS NOT NULL OR NOT EXISTS (
                   SELECT 1 FROM user_identities identity
                   WHERE identity.tenant_id = users.tenant_id AND identity.user_pubkey = users.pubkey
               ))",
        )
        .bind(token)
        .bind(expires_at)
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(authenticated_owner)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Find user by password reset token.
    pub async fn find_by_reset_token(
        &self,
        token: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, Option<DateTime<Utc>>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, password_reset_expires_at FROM users
             WHERE password_reset_token = $1 AND tenant_id = $2",
        )
        .bind(token)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Reset user's password.
    /// Also clears the reset token and marks email as verified (password reset proves email ownership).
    pub async fn reset_password(
        &self,
        pubkey: &str,
        tenant_id: i64,
        password_hash: &str,
        token: &str,
    ) -> Result<bool, RepositoryError> {
        let result = sqlx::query(
            "UPDATE users
             SET password_hash = $1,
                 password_reset_token = NULL,
                 password_reset_expires_at = NULL,
                 email_verified = true,
                 email_verification_token = NULL,
                 email_verification_expires_at = NULL,
                 updated_at = $2
             WHERE pubkey = $3 AND tenant_id = $4 AND password_reset_token = $5
               AND (password_reset_expires_at IS NULL OR password_reset_expires_at >= NOW())",
        )
        .bind(password_hash)
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .bind(token)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    // =========================================================================
    // Pending email change (self-serve, dual confirmation)
    // =========================================================================

    /// Store a pending email change (dual-token). Overwrites any existing pending change,
    /// which naturally cancels a prior in-flight change.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_pending_email_change(
        &self,
        pubkey: &str,
        tenant_id: i64,
        new_email: &str,
        old_token: &str,
        new_token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RepositoryError> {
        let now = Utc::now();
        sqlx::query(
            "UPDATE users
             SET pending_email = $1,
                 pending_email_old_token = $2,
                 pending_email_new_token = $3,
                 pending_email_expires_at = $4,
                 pending_email_sent_at = $5,
                 pending_email_old_confirmed_at = NULL,
                 pending_email_new_confirmed_at = NULL,
                 updated_at = $5
             WHERE pubkey = $6 AND tenant_id = $7",
        )
        .bind(new_email)
        .bind(old_token)
        .bind(new_token)
        .bind(expires_at)
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Current pending-change target and the timestamp of its last send.
    /// Used to scope the resend cooldown to re-initiations of the *same* target; a change to a
    /// different address is a new request and should not be rate-limited by a prior one.
    /// Returns `(pending_email, pending_email_sent_at)` for the user, or `None` if no user row.
    pub async fn pending_email_send_state(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(Option<String>, Option<DateTime<Utc>>)>, RepositoryError> {
        let row: Option<(Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT pending_email, pending_email_sent_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Find a pending change by either the old- or new-address token, and report which side
    /// the token belongs to.
    pub async fn find_by_pending_email_token(
        &self,
        token: &str,
        tenant_id: i64,
    ) -> Result<Option<(PendingEmailChange, PendingEmailSide)>, RepositoryError> {
        // Select both token columns so we can decide the side without trusting the caller.
        type Row = (
            String,                // pubkey
            Option<String>,        // pending_email
            Option<DateTime<Utc>>, // pending_email_expires_at
            Option<DateTime<Utc>>, // pending_email_old_confirmed_at
            Option<DateTime<Utc>>, // pending_email_new_confirmed_at
            Option<String>,        // pending_email_old_token
            Option<String>,        // pending_email_new_token
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT pubkey, pending_email, pending_email_expires_at,
                    pending_email_old_confirmed_at, pending_email_new_confirmed_at,
                    pending_email_old_token, pending_email_new_token
             FROM users
             WHERE (pending_email_old_token = $1 OR pending_email_new_token = $1)
               AND tenant_id = $2",
        )
        .bind(token)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(
            |(pubkey, email, expires, old_conf, new_conf, old_tok, _new_tok)| {
                let side = if old_tok.as_deref() == Some(token) {
                    PendingEmailSide::Old
                } else {
                    PendingEmailSide::New
                };
                (
                    PendingEmailChange {
                        pubkey,
                        pending_email: email,
                        pending_email_expires_at: expires,
                        pending_email_old_confirmed_at: old_conf,
                        pending_email_new_confirmed_at: new_conf,
                    },
                    side,
                )
            },
        ))
    }

    /// Record confirmation from one side of a pending email change.
    ///
    /// Token-gated: the UPDATE only applies when the per-side token still matches the row, so a
    /// token whose side was resolved before a concurrent re-initiation rotated the tokens cannot
    /// mark a *different* pending change confirmed. Returns `true` iff a row was updated; `false`
    /// means the change was superseded and the caller should treat the token as no longer valid.
    pub async fn mark_pending_email_confirmed(
        &self,
        pubkey: &str,
        tenant_id: i64,
        side: PendingEmailSide,
        token: &str,
    ) -> Result<bool, RepositoryError> {
        // Column names are a fixed internal mapping, never user input.
        let (confirmed_col, token_col) = match side {
            PendingEmailSide::Old => ("pending_email_old_confirmed_at", "pending_email_old_token"),
            PendingEmailSide::New => ("pending_email_new_confirmed_at", "pending_email_new_token"),
        };
        let sql = format!(
            "UPDATE users SET {confirmed_col} = $1, updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3 AND {token_col} = $4"
        );
        let result = sqlx::query(&sql)
            .bind(Utc::now())
            .bind(pubkey)
            .bind(tenant_id)
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Atomically finalize the pending email change **only if both addresses have confirmed**,
    /// then clear pending state. Evaluating both confirmations and applying the swap in a single
    /// UPDATE avoids a TOCTOU race when the two confirmation links are clicked concurrently.
    ///
    /// Safe to key on pubkey+tenant without a token because [`Self::set_pending_email_change`]
    /// resets **both** `confirmed_at` columns atomically on every (re-)initiation. "Both sides
    /// confirmed" can therefore only ever be true for the *current* change, so this guard cannot
    /// finalize a superseded or partially-approved one. That invariant is load-bearing: if
    /// re-initiation ever stopped clearing confirmations, this path would need token-gating too.
    ///
    /// Returns:
    /// - `Finalized` if the swap was applied.
    /// - `NotReady` if both sides have not yet confirmed (or there is no pending change).
    /// - `EmailTaken` if the target email was registered by someone else in the meantime
    ///   (unique violation); pending state is cleared so the user can restart.
    pub async fn finalize_email_change_if_ready(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<FinalizeEmailOutcome, RepositoryError> {
        let now = Utc::now();
        let mut tx = self.pool.begin().await?;

        // Capture the outgoing address BEFORE the UPDATE below overwrites it. Ordering is
        // load-bearing: afterwards `email` is already the new value and old_email would be
        // meaningless, leaving the sync service unable to find the existing contact. It would then
        // create a duplicate and leave the previous address subscribed indefinitely.
        //
        // The guards mirror the UPDATE's exactly, so a change that is not actually ready records
        // nothing. Only opted-in accounts: those are the only contacts we created. In the same
        // transaction, so a failed finalize leaves no row claiming a move happened.
        sqlx::query(
            // The floor is snapshotted here, not looked up later. A lookup against the old address
            // does not survive a second change: the row would say "B -> C" while the email platform
            // no longer knows B, so the opt-out would be invisible and the sync would subscribe
            // somebody who had asked not to be emailed.
            "INSERT INTO email_marketing_email_changes
                 (tenant_id, pubkey, old_email, new_email, changed_at, global_optout)
             SELECT tenant_id, pubkey, email, pending_email, $1, email_marketing_global_optout
             FROM users
             WHERE pubkey = $2 AND tenant_id = $3
               AND pending_email IS NOT NULL
               AND pending_email_old_confirmed_at IS NOT NULL
               AND pending_email_new_confirmed_at IS NOT NULL
               AND email IS NOT NULL
               AND email IS DISTINCT FROM pending_email
               AND email_marketing_consent = 'opted_in'",
        )
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        let result = sqlx::query(
            "UPDATE users
             SET email = pending_email,
                 email_verified = true,
                 password_reset_token = NULL,
                 password_reset_expires_at = NULL,
                 pending_email = NULL,
                 pending_email_old_token = NULL,
                 pending_email_new_token = NULL,
                 pending_email_expires_at = NULL,
                 pending_email_sent_at = NULL,
                 pending_email_old_confirmed_at = NULL,
                 pending_email_new_confirmed_at = NULL,
                 updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3
               AND pending_email IS NOT NULL
               AND pending_email_old_confirmed_at IS NOT NULL
               AND pending_email_new_confirmed_at IS NOT NULL",
        )
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await;

        match result {
            Ok(r) if r.rows_affected() > 0 => {
                tx.commit().await?;
                Ok(FinalizeEmailOutcome::Finalized)
            }
            Ok(_) => {
                // Not ready: roll back so the tombstone-style row cannot survive a change that
                // never happened.
                tx.rollback().await?;
                Ok(FinalizeEmailOutcome::NotReady)
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                tx.rollback().await?;
                self.clear_pending_email_change(pubkey, tenant_id).await?;
                Ok(FinalizeEmailOutcome::EmailTaken)
            }
            Err(e) => {
                tx.rollback().await?;
                Err(e.into())
            }
        }
    }

    /// Clear a pending email change only if `token` still matches one of its two token columns.
    ///
    /// Used by the cancel path: gating on the token prevents a cancel link whose change was
    /// superseded by a concurrent re-initiation from wiping the fresh, legitimate change. Returns
    /// `true` iff a row was cleared. The unconditional [`Self::clear_pending_email_change`] remains
    /// for the finalize cleanup path, which must clear regardless of token.
    pub async fn clear_pending_email_change_by_token(
        &self,
        pubkey: &str,
        tenant_id: i64,
        token: &str,
    ) -> Result<bool, RepositoryError> {
        let result = sqlx::query(
            "UPDATE users
             SET pending_email = NULL,
                 pending_email_old_token = NULL,
                 pending_email_new_token = NULL,
                 pending_email_expires_at = NULL,
                 pending_email_sent_at = NULL,
                 pending_email_old_confirmed_at = NULL,
                 pending_email_new_confirmed_at = NULL,
                 updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3
               AND (pending_email_old_token = $4 OR pending_email_new_token = $4)",
        )
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .bind(token)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Clear any pending email change (cleanup path: finalize's EmailTaken branch).
    ///
    /// Unconditional by design — the cancel path uses the token-gated
    /// [`Self::clear_pending_email_change_by_token`] instead.
    pub async fn clear_pending_email_change(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users
             SET pending_email = NULL,
                 pending_email_old_token = NULL,
                 pending_email_new_token = NULL,
                 pending_email_expires_at = NULL,
                 pending_email_sent_at = NULL,
                 pending_email_old_confirmed_at = NULL,
                 pending_email_new_confirmed_at = NULL,
                 updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3",
        )
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Update user's password hash (for authenticated password change).
    pub async fn update_password(
        &self,
        pubkey: &str,
        tenant_id: i64,
        password_hash: &str,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users SET password_hash = $1, updated_at = $2 WHERE pubkey = $3 AND tenant_id = $4",
        )
        .bind(password_hash)
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Find user with email, password hash, and email verified status (for key export verification).
    ///
    /// The password hash is `None` for an account that signs in only through Google or Apple.
    pub async fn find_with_password_and_verified(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, Option<String>, bool)>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, password_hash, email_verified FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    // =========================================================================
    // Profile methods
    // =========================================================================

    /// Get user's username.
    pub async fn get_username(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<Option<String>>, RepositoryError> {
        sqlx::query_as("SELECT username FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
            .map(|opt: Option<(Option<String>,)>| opt.map(|r| r.0))
            .map_err(Into::into)
    }

    /// Get username for a globally unique pubkey.
    pub async fn get_username_by_pubkey(
        &self,
        pubkey: &str,
    ) -> Result<Option<Option<String>>, RepositoryError> {
        sqlx::query_as("SELECT username FROM users WHERE pubkey = $1")
            .bind(pubkey)
            .fetch_optional(&self.pool)
            .await
            .map(|opt: Option<(Option<String>,)>| opt.map(|r| r.0))
            .map_err(Into::into)
    }

    /// Get user's email, verified status, and account status.
    /// Returns None if user doesn't exist.
    pub async fn get_account_status(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<AccountStatusRow>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, email_verified, status, suspended_reason FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Like `get_account_status`, but also returns the approved-minor flag and timestamp
    /// (see [`AccountStatusWithMinorRow`]).
    /// Backs `GET /user/account` so clients can detect the protected-minor (13-15) state
    /// directly from Keycast. Kept separate from `get_account_status` so the oauth
    /// login/session paths that share that method are untouched.
    pub async fn get_account_status_with_minor(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<AccountStatusWithMinorRow>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, email_verified, password_hash IS NOT NULL AS has_password, \
                    status, suspended_reason, verified_minor, verified_minor_at, \
                    (vine_id IS NOT NULL) AS is_recovered_vine, \
                    email_marketing_consent \
             FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Record an account owner's initial email marketing consent decision (`opted_in` or
    /// `declined`). Strictly one-time: only transitions rows currently in `never_asked` with a
    /// verified email, so prior answers and unsubscribes are never overwritten.
    pub async fn record_email_marketing_consent(
        &self,
        pubkey: &str,
        tenant_id: i64,
        consent: super::email_marketing::EmailMarketingConsent,
        source: &str,
        app_version: Option<&str>,
    ) -> Result<RecordEmailMarketingConsentOutcome, RepositoryError> {
        use super::email_marketing::EmailMarketingConsent;

        if matches!(consent, EmailMarketingConsent::NeverAsked) {
            return Ok(RecordEmailMarketingConsentOutcome::NotEligible);
        }

        let now = Utc::now();
        let updated: Option<(String,)> = sqlx::query_as(
            "UPDATE users
             SET email_marketing_consent = $1,
                 email_marketing_consent_at = $2,
                 email_marketing_consent_source = $3,
                 email_marketing_consent_app_version = $4,
                 updated_at = $2
             WHERE pubkey = $5
               AND tenant_id = $6
               AND email IS NOT NULL
               AND email_verified = true
               AND email_marketing_consent = 'never_asked'
             RETURNING email_marketing_consent",
        )
        .bind(consent.as_str())
        .bind(now)
        .bind(source)
        .bind(app_version)
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;

        if updated.is_some() {
            return Ok(RecordEmailMarketingConsentOutcome::Recorded(consent));
        }

        let existing: Option<(Option<String>, Option<bool>, String)> = sqlx::query_as(
            "SELECT email, email_verified, email_marketing_consent
             FROM users
             WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((email, email_verified, current_raw)) = existing else {
            return Ok(RecordEmailMarketingConsentOutcome::NotEligible);
        };
        if email.is_none() || email_verified != Some(true) {
            return Ok(RecordEmailMarketingConsentOutcome::NotEligible);
        }
        let current =
            EmailMarketingConsent::from_db(&current_raw).map_err(RepositoryError::Integrity)?;
        match current {
            EmailMarketingConsent::NeverAsked => {
                Ok(RecordEmailMarketingConsentOutcome::NotEligible)
            }
            already => Ok(RecordEmailMarketingConsentOutcome::AlreadyRecorded(already)),
        }
    }

    /// Get user's account status fields for admin queries.
    /// Returns (status, suspended_reason, suspended_at) or None if user not found.
    pub async fn get_user_status(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(UserStatus, Option<String>, Option<DateTime<Utc>>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT status, suspended_reason, suspended_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Set user's account status. Clears suspended_reason/suspended_at when setting to active.
    /// Preserves suspended_at when escalating between non-active states (e.g. suspended → banned).
    /// Returns (old_status, new_status, suspended_reason, suspended_at, status_version)
    /// atomically via CTE.
    pub async fn set_user_status(
        &self,
        pubkey: &str,
        tenant_id: i64,
        status: &UserStatus,
        reason: Option<&str>,
    ) -> Result<StatusTransition, RepositoryError> {
        // With no precondition the only way to write nothing is a missing account,
        // which set_user_status_if already reports as NotFound.
        self.set_user_status_if(pubkey, tenant_id, status, reason, None, None)
            .await?
            .ok_or_else(|| RepositoryError::NotFound("user not found".to_string()))
    }

    /// Like [`Self::set_user_status`], but when `expected` is `Some` the write is a
    /// single compare-and-set: the UPDATE only matches a row whose current status
    /// equals `expected`, so a concurrent ban or other status change cannot be
    /// overwritten between the caller's read and this write. A same-status
    /// re-suspend still matches a status-only compare.
    ///
    /// Every write this applies moves `status_version` by one, same-status writes
    /// included. When `expected_version` is `Some`, the UPDATE also only matches a
    /// row whose counter still equals it, in the same statement, so any status
    /// write since the caller's read (a same-status re-suspend included) refuses
    /// this one.
    ///
    /// Returns `Ok(None)` when the account exists but a precondition failed
    /// (nothing was written), and `NotFound` when the account does not exist.
    pub async fn set_user_status_if(
        &self,
        pubkey: &str,
        tenant_id: i64,
        status: &UserStatus,
        reason: Option<&str>,
        expected: Option<&UserStatus>,
        expected_version: Option<i64>,
    ) -> Result<Option<StatusTransition>, RepositoryError> {
        let now = Utc::now();
        let suspended_reason: Option<&str> = if status.is_active() { None } else { reason };
        // When setting to active, clear suspended_at. When restricting, preserve existing
        // suspended_at if already set (escalation), otherwise set it now.
        // `$7 IS NULL OR status = $7` and `$8 IS NULL OR status_version = $8` keep
        // the unconditional path unchanged. The table's trigger counts status
        // writes that do not bump `status_version` (an instance from before the
        // column existed), and stands down for this statement's explicit bump.
        //
        // The preserve reads the row's own `users.suspended_at`, not the `old` CTE:
        // under READ COMMITTED an UPDATE that waited on a concurrent writer's row
        // lock re-checks its WHERE and evaluates SET against the newly committed
        // row, but `old` keeps the statement-start snapshot and could preserve a
        // stale timestamp.
        let row: Option<StatusTransition> = sqlx::query_as(
            "WITH old AS (SELECT status, suspended_at FROM users WHERE pubkey = $5 AND tenant_id = $6) \
             UPDATE users SET status = $1, suspended_reason = $2, \
               suspended_at = CASE WHEN $1 = 'active' THEN NULL \
                                   WHEN users.suspended_at IS NOT NULL THEN users.suspended_at \
                                   ELSE $3 END, \
               updated_at = $4, \
               status_version = users.status_version + 1 \
             WHERE pubkey = $5 AND tenant_id = $6 AND ($7::text IS NULL OR status = $7) \
               AND ($8::bigint IS NULL OR status_version = $8) \
             RETURNING (SELECT status FROM old), users.status, users.suspended_reason, users.suspended_at, \
               users.status_version",
        )
        .bind(status.as_str())
        .bind(suspended_reason)
        .bind(now)
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .bind(expected.map(UserStatus::as_str))
        .bind(expected_version)
        .fetch_optional(&self.pool)
        .await?;

        if let Some((old_status, new_status, reason, at, version)) = row {
            // RETURNING's old status comes from the `old` CTE's statement-start
            // snapshot. With a status precondition, a written row matched
            // `status = $7` on the current row, so the true old status is `expected`
            // itself. Without one, the snapshot value is returned as it always was
            // (a concurrent unconditional writer can make it stale; pre-existing).
            let old_status = match expected {
                Some(expected) => expected.clone(),
                None => old_status,
            };
            return Ok(Some((old_status, new_status, reason, at, version)));
        }

        // No row updated. Without a precondition that can only mean the account is
        // missing: answer exactly as the single unconditional statement always did,
        // with no follow-up read (which could race an insert into a spurious 409).
        if expected.is_none() && expected_version.is_none() {
            return Err(RepositoryError::NotFound("user not found".to_string()));
        }
        // With a precondition: either the account is missing or a precondition failed.
        // The follow-up read only picks the outcome; nothing is written. An insert
        // or delete landing between the UPDATE and this read can swap 404 and 409;
        // both mean nothing was written and the caller treats either as not done.
        let exists: Option<(i32,)> =
            sqlx::query_as("SELECT 1 FROM users WHERE pubkey = $1 AND tenant_id = $2")
                .bind(pubkey)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        match exists {
            Some(_) => Ok(None),
            None => Err(RepositoryError::NotFound("user not found".to_string())),
        }
    }

    /// Check if username is available (excluding a specific pubkey).
    pub async fn check_username_available(
        &self,
        username: &str,
        exclude_pubkey: &str,
        tenant_id: i64,
    ) -> Result<bool, RepositoryError> {
        let result: Option<(String,)> = sqlx::query_as(
            "SELECT pubkey FROM users WHERE LOWER(username) = LOWER($1) AND pubkey != $2 AND tenant_id = $3",
        )
        .bind(username)
        .bind(exclude_pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(result.is_none())
    }

    /// Update user's username.
    pub async fn update_username(
        &self,
        pubkey: &str,
        username: &str,
        tenant_id: i64,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "UPDATE users SET username = $1, updated_at = $2 WHERE pubkey = $3 AND tenant_id = $4",
        )
        .bind(username)
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Set a username only while the local row still has no username.
    pub async fn update_username_if_missing(
        &self,
        pubkey: &str,
        username: &str,
        tenant_id: i64,
    ) -> Result<bool, RepositoryError> {
        let result = sqlx::query(
            "UPDATE users SET username = $1, updated_at = $2
             WHERE pubkey = $3 AND tenant_id = $4 AND username IS NULL",
        )
        .bind(username)
        .bind(Utc::now())
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Update a user's ATProto lifecycle state.
    pub async fn set_atproto_state(
        &self,
        pubkey: &str,
        tenant_id: i64,
        enabled: bool,
        state: Option<&str>,
        did: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let now = Utc::now();
        let result = sqlx::query(
            "UPDATE users
             SET atproto_enabled = $1,
                 atproto_state = $2,
                 atproto_did = $3,
                 atproto_error = $4,
                 atproto_updated_at = $5,
                 updated_at = $5
             WHERE pubkey = $6 AND tenant_id = $7",
        )
        .bind(enabled)
        .bind(state)
        .bind(did)
        .bind(error)
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound("user not found".to_string()));
        }

        Ok(())
    }

    /// Record an ATProto opt-in ahead of the control-plane trigger, unless the
    /// account is already confirmed live.
    ///
    /// See [`ConditionalWrite`] for why the result distinguishes an ineligible
    /// row from a missing one. [`ConditionalWrite::Ineligible`] here means the
    /// account is already `ready`, so there is nothing to opt in to.
    ///
    /// A confirmed `ready` account is excluded because this write is optimistic:
    /// it moves the row to `pending` before the control plane is called, and a
    /// failed trigger then rolls it back to `failed` with the opt-in off. Doing
    /// that to an account with a live repo would report it as switched off while
    /// it can still publish — the same lie
    /// [`Self::disable_atproto_if_unprovisioned`] exists to prevent on the
    /// disable path. `pending` is deliberately still eligible, so a stuck opt-in
    /// can be retried against the control plane.
    ///
    /// `atproto_did` is deliberately left out of the `SET` clause, for the same
    /// reason as [`Self::roll_back_atproto_enable`]: reading the DID and writing
    /// it back leaves a window in which provisioning can attach one, and the
    /// write then erases the only local record that a live repo exists. That
    /// record is what [`Self::disable_atproto_if_unprovisioned`] reads to decide
    /// whether a local-only release is safe, so losing it would let a later
    /// disable report a live account as switched off. Omitting the column
    /// preserves any DID without a read to go stale.
    pub async fn begin_atproto_enable(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<ConditionalWrite, RepositoryError> {
        let now = Utc::now();
        let (existed, updated): (i64, i64) = sqlx::query_as(
            "WITH target AS (
                 SELECT 1 FROM users WHERE pubkey = $2 AND tenant_id = $3
             ), applied AS (
                 UPDATE users
                 SET atproto_enabled = true,
                     atproto_state = 'pending',
                     atproto_error = NULL,
                     atproto_updated_at = $1,
                     updated_at = $1
                 WHERE pubkey = $2
                   AND tenant_id = $3
                   AND NOT (
                       atproto_enabled
                       AND atproto_state IS NOT DISTINCT FROM 'ready'
                   )
                 RETURNING 1
             )
             SELECT
                 (SELECT COUNT(*) FROM target) AS existed,
                 (SELECT COUNT(*) FROM applied) AS updated",
        )
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(classify_conditional_write(existed, updated))
    }

    /// Roll back an ATProto opt-in, but only while the row is still `pending`.
    ///
    /// See [`ConditionalWrite`] for why the result distinguishes an ineligible
    /// row from a missing one.
    ///
    /// The opt-in is written before the control plane is called, so a failed
    /// trigger has to take it back. Doing that with an unconditional write races
    /// the control plane: if the trigger did land and provisioning reported back
    /// through the internal sync endpoint before the local call failed, a blind
    /// rollback would overwrite a successful `ready` state. Guarding on
    /// `atproto_state = 'pending'` makes the check and the write one step, so a
    /// sync that already moved the row wins.
    ///
    /// `atproto_did` is deliberately left out of the `SET` clause. That preserves
    /// any DID without reading it first, so there is no window between reading
    /// the DID and writing it back.
    ///
    /// The predicate is a state check, **not** a claim of request ownership. The
    /// row carries no operation identity, so this cannot tell its own `pending`
    /// write apart from one left by a later concurrent request, and a rollback
    /// can still compensate a newer opt-in. Distinguishing those needs an
    /// operation generation on the row, which this does not attempt.
    pub async fn roll_back_atproto_enable(
        &self,
        pubkey: &str,
        tenant_id: i64,
        error: Option<&str>,
    ) -> Result<ConditionalWrite, RepositoryError> {
        let now = Utc::now();
        let (existed, updated): (i64, i64) = sqlx::query_as(
            "WITH target AS (
                 SELECT 1 FROM users WHERE pubkey = $3 AND tenant_id = $4
             ), applied AS (
                 UPDATE users
                 SET atproto_enabled = false,
                     atproto_state = 'failed',
                     atproto_error = $1,
                     atproto_updated_at = $2,
                     updated_at = $2
                 WHERE pubkey = $3
                   AND tenant_id = $4
                   AND atproto_state = 'pending'
                 RETURNING 1
             )
             SELECT
                 (SELECT COUNT(*) FROM target) AS existed,
                 (SELECT COUNT(*) FROM applied) AS updated",
        )
        .bind(error)
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(classify_conditional_write(existed, updated))
    }

    /// Release an ATProto opt-in locally, but only while the account has no DID.
    ///
    /// This backs the escape hatch that lets a user switch crossposting off when
    /// the control plane is unreachable. It is only safe without the control
    /// plane's agreement when there is no repo to publish from, so the absence of
    /// a DID is the authorization for the write and must be checked in the same
    /// statement. Reading the DID first and deciding afterwards leaves a window —
    /// as wide as the control-plane request timeout — in which provisioning can
    /// attach a DID and the account is then reported off while still live.
    ///
    /// Anything other than [`ConditionalWrite::Applied`] means the local release
    /// did not happen and the caller must fail closed.
    pub async fn disable_atproto_if_unprovisioned(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<ConditionalWrite, RepositoryError> {
        let now = Utc::now();
        let (existed, updated): (i64, i64) = sqlx::query_as(
            "WITH target AS (
                 SELECT 1 FROM users WHERE pubkey = $2 AND tenant_id = $3
             ), applied AS (
                 UPDATE users
                 SET atproto_enabled = false,
                     atproto_state = 'disabled',
                     atproto_did = NULL,
                     atproto_error = NULL,
                     atproto_updated_at = $1,
                     updated_at = $1
                 WHERE pubkey = $2
                   AND tenant_id = $3
                   AND atproto_did IS NULL
                 RETURNING 1
             )
             SELECT
                 (SELECT COUNT(*) FROM target) AS existed,
                 (SELECT COUNT(*) FROM applied) AS updated",
        )
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(classify_conditional_write(existed, updated))
    }

    /// Update a user's ATProto lifecycle state using globally unique pubkey lookup.
    pub async fn set_atproto_state_by_pubkey(
        &self,
        pubkey: &str,
        enabled: bool,
        state: Option<&str>,
        did: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), RepositoryError> {
        let now = Utc::now();
        let result = sqlx::query(
            "UPDATE users
             SET atproto_enabled = $1,
                 atproto_state = $2,
                 atproto_did = $3,
                 atproto_error = $4,
                 atproto_updated_at = $5,
                 updated_at = $5
             WHERE pubkey = $6",
        )
        .bind(enabled)
        .bind(state)
        .bind(did)
        .bind(error)
        .bind(now)
        .bind(pubkey)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound("user not found".to_string()));
        }

        Ok(())
    }

    /// Get a user's ATProto lifecycle state.
    pub async fn get_atproto_state(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<UserAtprotoState>, RepositoryError> {
        sqlx::query_as::<_, UserAtprotoState>(
            "SELECT
                atproto_enabled AS enabled,
                atproto_state AS state,
                atproto_did AS did,
                atproto_error AS error,
                atproto_updated_at AS updated_at
             FROM users
             WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Get a user's ATProto lifecycle state using globally unique pubkey lookup.
    pub async fn get_atproto_state_by_pubkey(
        &self,
        pubkey: &str,
    ) -> Result<Option<UserAtprotoState>, RepositoryError> {
        sqlx::query_as::<_, UserAtprotoState>(
            "SELECT
                atproto_enabled AS enabled,
                atproto_state AS state,
                atproto_did AS did,
                atproto_error AS error,
                atproto_updated_at AS updated_at
             FROM users
             WHERE pubkey = $1",
        )
        .bind(pubkey)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Get user's email and password hash for credential verification.
    ///
    /// The password hash is `None` for an account that signs in only through Google or Apple.
    pub async fn get_credentials(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, Option<String>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, password_hash FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Get user's email, password hash, and verified status.
    ///
    /// The password hash is `None` for an account that signs in only through Google or Apple.
    pub async fn get_credentials_with_verified(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, Option<String>, bool)>, RepositoryError> {
        sqlx::query_as(
            "SELECT email, password_hash, email_verified FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Get user's email (for token exchange).
    pub async fn get_email(&self, pubkey: &str, tenant_id: i64) -> Result<String, RepositoryError> {
        sqlx::query_scalar("SELECT email FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .fetch_one(&self.pool)
            .await
            .map_err(Into::into)
    }

    // =========================================================================
    // Key change methods
    // =========================================================================

    /// Finalize OAuth registration atomically.
    ///
    /// Creates user and personal key records, then deletes the one-time oauth code.
    /// Used in the token exchange flow to finalize pending registrations.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::Database`] if the transaction fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_oauth_registration(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        verification_token: &str,
        verification_expires_at: DateTime<Utc>,
        encrypted_secret: &[u8],
        oauth_code: &str,
    ) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        // Create users row
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, email_verification_token, email_verification_expires_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(password_hash)
        .bind(false)
        .bind(verification_token)
        .bind(verification_expires_at)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Create personal_keys row
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Delete the oauth code (one-time use)
        sqlx::query("DELETE FROM oauth_codes WHERE tenant_id = $1 AND code = $2")
            .bind(tenant_id)
            .bind(oauth_code)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Fetch the registration-relevant state of an existing users row.
    ///
    /// Returns `None` when no row exists for this pubkey in the tenant.
    pub async fn oauth_registration_state(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<OAuthRegistrationState>, RepositoryError> {
        sqlx::query_as(
            "SELECT u.email,
                    u.email_verified,
                    u.password_hash IS NOT NULL AS has_password_hash,
                    EXISTS(SELECT 1 FROM personal_keys pk WHERE pk.user_pubkey = u.pubkey) AS has_personal_key
             FROM users u WHERE u.pubkey = $1 AND u.tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Insert a missing personal key for an existing OAuth user.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::Database`] if the insert query fails.
    pub async fn backfill_personal_key(
        &self,
        pubkey: &str,
        tenant_id: i64,
        encrypted_secret: &[u8],
    ) -> Result<(), RepositoryError> {
        let now = Utc::now();

        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $4)
             ON CONFLICT (user_pubkey) DO NOTHING",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Apply a pending OAuth registration to an existing users row.
    ///
    /// Sets email/password/verified state on the row and inserts the personal
    /// key if one is pending and none exists yet, all in one transaction.
    /// If the row already carries the pending email (a concurrent request won
    /// the completion race), this is success: existing credentials are never
    /// rewritten and only a missing personal key is backfilled.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::NotFound`] if no row exists for this pubkey.
    /// Returns [`RepositoryError::Duplicate`] if the email is owned by another
    /// user or the row is already bound to a different email.
    ///
    /// `verification_token` is the token kept on the materialized row so the
    /// email link stays idempotently re-resolvable; pass `None` when the
    /// pending registration carries no token.
    pub async fn complete_pending_oauth_registration(
        &self,
        pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        verification_token: Option<&str>,
        encrypted_secret: Option<&[u8]>,
    ) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        let updated = sqlx::query(
            "UPDATE users
             SET email = $1, password_hash = COALESCE(password_hash, $2), email_verified = true,
                 email_verification_token = $3, updated_at = $4
             WHERE pubkey = $5
               AND tenant_id = $6
               AND (
                   email IS NULL
                   OR (email = $1 AND (email_verified = false OR password_hash IS NULL))
               )",
        )
        .bind(email)
        .bind(password_hash)
        .bind(verification_token)
        .bind(now)
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if updated == 0 {
            let existing_state = sqlx::query_as::<_, (Option<String>, bool, bool)>(
                "SELECT email, email_verified, password_hash IS NOT NULL AS has_password_hash
                 FROM users WHERE pubkey = $1 AND tenant_id = $2",
            )
            .bind(pubkey)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?;

            match existing_state {
                // A concurrent request already applied this exact registration;
                // fall through so a missing personal key can still be backfilled.
                Some((Some(existing), true, true)) if existing == email => {}
                Some(_) => return Err(RepositoryError::Duplicate),
                None => {
                    return Err(RepositoryError::NotFound(format!(
                        "no users row for pubkey {} in tenant {}",
                        pubkey, tenant_id
                    )));
                }
            }
        }

        if let Some(secret) = encrypted_secret {
            sqlx::query(
                "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $4)
                 ON CONFLICT (user_pubkey) DO NOTHING",
            )
            .bind(pubkey)
            .bind(secret)
            .bind(tenant_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Change user's key in a single transaction.
    ///
    /// Performs a complete key rotation:
    /// 1. Counts and deletes OAuth authorizations for the old pubkey
    /// 2. Deletes personal_keys for the old pubkey
    /// 3. Orphans the old user identity (clears email/password/username)
    /// 4. Creates new user identity with email/password/username
    /// 5. Moves Google / Apple sign-in links to the new identity
    /// 6. Creates personal_keys for the new identity
    ///
    /// Returns the count of OAuth authorizations that were deleted.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::Database`] if the transaction fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_key_transaction(
        &self,
        old_pubkey: &str,
        new_pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        encrypted_secret: &[u8],
    ) -> Result<i64, RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let oauth_count = self
            .change_key_in_transaction(
                &mut tx,
                old_pubkey,
                new_pubkey,
                tenant_id,
                email,
                password_hash,
                encrypted_secret,
            )
            .await?;
        tx.commit().await?;
        Ok(oauth_count)
    }

    /// Change a user's key inside the caller's transaction.
    ///
    /// Callers can include related audit writes in the same commit.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError::Database`] if any custody mutation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_key_in_transaction(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        old_pubkey: &str,
        new_pubkey: &str,
        tenant_id: i64,
        email: &str,
        password_hash: &str,
        encrypted_secret: &[u8],
    ) -> Result<i64, RepositoryError> {
        let now = Utc::now();

        // Count OAuth authorizations that will be deleted (for logging)
        let oauth_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_authorizations WHERE user_pubkey = $1")
                .bind(old_pubkey)
                .fetch_one(&mut **tx)
                .await?;

        // Delete OAuth authorizations (we can't sign with old nsec anymore)
        sqlx::query("DELETE FROM oauth_authorizations WHERE user_pubkey = $1")
            .bind(old_pubkey)
            .execute(&mut **tx)
            .await?;

        // Delete old personal_keys (we no longer hold old nsec)
        sqlx::query("DELETE FROM personal_keys WHERE user_pubkey = $1")
            .bind(old_pubkey)
            .execute(&mut **tx)
            .await?;

        // Everything that must move with the identity, read before the old row is
        // orphaned. Account restrictions (status/suspension, verified-minor) travel
        // with the username and the AP key: a suspended or banned actor that rotates
        // its Nostr key must stay restricted on the new pubkey, otherwise the
        // replacement row would default to `active` and hand the actor back both
        // Nostr and ActivityPub signing. `FOR UPDATE` so a restriction committed by a
        // concurrent writer (set_verified_minor, a status change) is either copied here
        // or lands on the row after it is orphaned; an unlocked read would copy a stale
        // value onto the live account.
        let old_identity: RotatedIdentityRow = sqlx::query_as(
            "SELECT username, status, suspended_reason, suspended_at, verified_minor, verified_minor_at, \
                    email_marketing_consent, email_marketing_consent_at, \
                    email_marketing_consent_source, email_marketing_consent_app_version, \
                    email_marketing_global_optout, email_marketing_optout_observed_at \
             FROM users WHERE pubkey = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(old_pubkey)
        .bind(tenant_id)
        .fetch_one(&mut **tx)
        .await?;

        // Orphan old identity (transfer email/password/username to NULL). Consent
        // and the suppression floor move with the live account; leaving them on
        // this row would keep a null-email consent event on the sync cursor.
        sqlx::query(
            "UPDATE users SET email = NULL, password_hash = NULL, username = NULL, updated_at = $1,
                 email_marketing_consent = 'never_asked',
                 email_marketing_consent_at = NULL,
                 email_marketing_consent_source = NULL,
                 email_marketing_consent_app_version = NULL,
                 email_marketing_global_optout = NULL,
                 email_marketing_optout_observed_at = NULL
             WHERE pubkey = $2 AND tenant_id = $3",
        )
        .bind(now)
        .bind(old_pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // Create new user identity with email/password/username. The AP gateway
        // resolves actor URLs by username, so it must move with the AP key row.
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, username, \
                                status, suspended_reason, suspended_at, verified_minor, verified_minor_at, \
                                email_marketing_consent, email_marketing_consent_at, \
                                email_marketing_consent_source, email_marketing_consent_app_version, \
                                email_marketing_global_optout, email_marketing_optout_observed_at, \
                                created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)",
        )
        .bind(new_pubkey)
        .bind(tenant_id)
        .bind(email)
        .bind(password_hash)
        .bind(true) // Keep email verified status
        .bind(old_identity.username)
        .bind(old_identity.status.as_str())
        .bind(old_identity.suspended_reason)
        .bind(old_identity.suspended_at)
        .bind(old_identity.verified_minor)
        .bind(old_identity.verified_minor_at)
        .bind(old_identity.email_marketing_consent)
        .bind(old_identity.email_marketing_consent_at)
        .bind(old_identity.email_marketing_consent_source)
        .bind(old_identity.email_marketing_consent_app_version)
        .bind(old_identity.email_marketing_global_optout)
        .bind(old_identity.email_marketing_optout_observed_at)
        .bind(now)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        // Undrained email-change rows have to follow the account. The deletion fold and its
        // cleanup both match on pubkey, so a row left pointing at the retired identity is invisible
        // to them: the old address is never tombstoned, and the row outlives the account it belongs
        // to. That also reintroduces the drain-order dependence the fold exists to remove, because
        // a surviving row can recreate a contact after its tombstone has been acted on.
        sqlx::query(
            "UPDATE email_marketing_email_changes SET pubkey = $1
             WHERE pubkey = $2 AND tenant_id = $3",
        )
        .bind(new_pubkey)
        .bind(old_pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // Google / Apple sign-in links belong to the person, not to the key. Moved after the new
        // users row exists because the link references it.
        sqlx::query(
            "UPDATE user_identities SET user_pubkey = $1
             WHERE user_pubkey = $2 AND tenant_id = $3",
        )
        .bind(new_pubkey)
        .bind(old_pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // Preserve the actor's published ActivityPub RSA public key across
        // Nostr key rotation; remote servers cache publicKeyPem.
        sqlx::query(
            "UPDATE ap_actor_keys
             SET user_pubkey = $1, updated_at = $2
             WHERE user_pubkey = $3 AND tenant_id = $4",
        )
        .bind(new_pubkey)
        .bind(now)
        .bind(old_pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // Create personal_keys for new identity
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(new_pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Ok(oauth_count)
    }

    /// Get verified_minor flag and timestamp for a user.
    pub async fn get_verified_minor(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<VerifiedMinorRow>, RepositoryError> {
        sqlx::query_as(
            "SELECT verified_minor, verified_minor_at FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Fetch the raw-key egress policy flags for a user (`verified_minor` and
    /// whether the account is a preloaded/recovered Vine account).
    pub async fn get_key_egress_policy(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<KeyEgressPolicyRow>, RepositoryError> {
        sqlx::query_as(
            "SELECT verified_minor, (vine_id IS NOT NULL) AS is_recovered_vine \
             FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Clear the verified_minor designation (age-up or revocation).
    /// Idempotent: clearing an already-cleared or never-minor account succeeds.
    /// Returns NotFound only when the user does not exist. Touches only the two
    /// minor columns plus updated_at; never alters status/suspended_reason/suspended_at.
    ///
    /// Returns `true` only when a real transition happened (the flag was set and
    /// is now cleared). A no-op clear (already-cleared or never-minor) returns
    /// `false` and leaves `updated_at` untouched, so callers can audit exactly
    /// the transitions that actually occurred rather than every retry.
    ///
    /// The three cases are distinguished in a single statement so that a missing
    /// user (NotFound) never collapses into an already-cleared no-op: `existing`
    /// probes for the row, `changed` conditionally updates only a set flag, and
    /// the outer SELECT reports both.
    pub async fn clear_verified_minor(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<bool, RepositoryError> {
        let (user_exists, transitioned): (bool, bool) = sqlx::query_as(
            "WITH existing AS ( \
                 SELECT 1 FROM users WHERE pubkey = $1 AND tenant_id = $2 \
             ), changed AS ( \
                 UPDATE users \
                 SET verified_minor = FALSE, verified_minor_at = NULL, updated_at = $3 \
                 WHERE pubkey = $1 AND tenant_id = $2 AND verified_minor = TRUE \
                 RETURNING 1 \
             ) \
             SELECT EXISTS (SELECT 1 FROM existing), EXISTS (SELECT 1 FROM changed)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(Utc::now())
        .fetch_one(&self.pool)
        .await?;

        if !user_exists {
            return Err(RepositoryError::NotFound("user not found".to_string()));
        }
        Ok(transitioned)
    }

    /// Confer the verified_minor designation on an existing account (age-review
    /// approval). The set-direction mirror of [`Self::clear_verified_minor`]. Runs in
    /// one short transaction (no network or hashing inside): the row is read
    /// `FOR UPDATE` first, so a concurrent set that commits while this one waits is
    /// re-read as already set (`AlreadySet`) instead of racing the write. Distinguishes
    /// a missing user, an already-set flag, a refused credential-less row, and a real
    /// transition. Touches only the two minor columns plus updated_at, and only on a
    /// transition.
    pub async fn set_verified_minor(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<SetVerifiedMinorOutcome, RepositoryError> {
        let mut tx = self.pool.begin().await?;

        let existing: Option<(bool, bool)> = sqlx::query_as(
            "SELECT verified_minor, (email IS NULL AND password_hash IS NULL) \
             FROM users WHERE pubkey = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((already_set, credentialless)) = existing else {
            return Err(RepositoryError::NotFound("user not found".to_string()));
        };
        if already_set {
            tx.commit().await?;
            return Ok(SetVerifiedMinorOutcome::AlreadySet);
        }
        // Same "no login credentials" spelling as the unclaimed-minor predicate
        // (`email IS NULL AND password_hash IS NULL`, see `is_unclaimed_minor_in_tx`
        // and `find_user_minor_status_by_username`); revisit this guard if it changes.
        if credentialless {
            tx.commit().await?;
            return Ok(SetVerifiedMinorOutcome::Unclaimed);
        }

        sqlx::query(
            "UPDATE users SET verified_minor = TRUE, verified_minor_at = $3, updated_at = $3 \
             WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(SetVerifiedMinorOutcome::Set)
    }

    /// Combined status + verified_minor + email_unconfirmed query for admin status endpoints.
    ///
    /// `email_unconfirmed` is the same rule as Keycast PR #464's `EMAIL_UNCONFIRMED_SQL`:
    /// a stored email AND `email_verified` explicitly false (NULL or no email is not
    /// unconfirmed).
    // TODO(#469): use EMAIL_UNCONFIRMED_SQL once #464 lands
    pub async fn get_full_admin_status(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<FullAdminStatusRow>, RepositoryError> {
        sqlx::query_as(
            "SELECT status, suspended_reason, suspended_at, verified_minor, verified_minor_at, \
             COALESCE(email IS NOT NULL AND email_verified = false, false) AS email_unconfirmed, \
             (email IS NULL AND password_hash IS NULL AND EXISTS (\
                 SELECT 1 FROM personal_keys pk \
                 WHERE pk.user_pubkey = users.pubkey AND pk.tenant_id = users.tenant_id\
             )) AS unclaimed, \
             status_version \
             FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Look up a user by username, returning enough state to distinguish
    /// unclaimed approved-minors (retryable) from other accounts (conflict).
    /// Returns (pubkey, verified_minor, is_unclaimed) in a single query.
    /// NOTE: `is_unclaimed` relies on email+password_hash being NULL — must stay
    /// in sync with the claim flow that sets both columns on completion. The
    /// `Unclaimed` guard in `set_verified_minor` is a sibling of that predicate
    /// (`email IS NULL AND password_hash IS NULL`, checked on rows not yet
    /// flagged). It refuses to flag a credential-less row because flagging it
    /// would make the row match `verified_minor AND email IS NULL AND
    /// password_hash IS NULL`, so a change to that predicate must revisit the
    /// guard too.
    pub async fn find_user_minor_status_by_username(
        &self,
        username: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, bool, bool)>, RepositoryError> {
        let result: Option<(String, bool, bool)> = sqlx::query_as(
            "SELECT pubkey, verified_minor,
                    (verified_minor = TRUE AND email IS NULL AND password_hash IS NULL) AS is_unclaimed
             FROM users
             WHERE LOWER(username) = LOWER($1) AND tenant_id = $2",
        )
        .bind(username)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(result)
    }

    pub async fn find_user_minor_status_by_username_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        username: &str,
        tenant_id: i64,
    ) -> Result<Option<(String, bool, bool)>, RepositoryError> {
        sqlx::query_as(
            "SELECT pubkey, verified_minor,
                    (verified_minor = TRUE AND email IS NULL AND password_hash IS NULL) AS is_unclaimed
             FROM users
             WHERE LOWER(username) = LOWER($1) AND tenant_id = $2",
        )
        .bind(username)
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(Into::into)
    }

    /// Serialize distinct provisioning operation ids that target one username.
    pub async fn lock_minor_username_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        username: &str,
        tenant_id: i64,
    ) -> Result<(), RepositoryError> {
        let key = format!("service-provisioning-username:{tenant_id}:{username}");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Create an approved minor account with personal key atomically.
    /// Like create_preloaded_user but without vine_id and with verified_minor=true.
    pub async fn create_minor_account(
        &self,
        pubkey: &str,
        tenant_id: i64,
        username: &str,
        display_name: Option<&str>,
        encrypted_secret: &[u8],
    ) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, username, display_name, verified_minor, verified_minor_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, TRUE, $5, $5, $5)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(username)
        .bind(display_name)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Create the protected account and hosted key inside a caller-owned
    /// transaction so provisioning idempotency can commit with them.
    pub async fn create_minor_account_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        pubkey: &str,
        tenant_id: i64,
        username: &str,
        display_name: Option<&str>,
        encrypted_secret: &[u8],
    ) -> Result<(), RepositoryError> {
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, username, display_name, verified_minor, verified_minor_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, TRUE, $5, $5, $5)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(username)
        .bind(display_name)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $4)",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Whether a recorded provisioning account still exists and is claimable.
    /// Missing or claimed rows both return `Some(false)`/`None` and must never
    /// trigger recreation from an old operation id.
    pub async fn is_unclaimed_minor_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<bool>, RepositoryError> {
        sqlx::query_scalar(
            "SELECT (verified_minor = TRUE AND email IS NULL AND password_hash IS NULL)
             FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(Into::into)
    }

    // =========================================================================
    // Preloaded account methods (for Vine import)
    // =========================================================================

    /// Create a preloaded user with personal key atomically.
    ///
    /// Creates a user without email/password for later claiming.
    /// Used for importing users from external systems (e.g., Vine).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_preloaded_user(
        &self,
        pubkey: &str,
        tenant_id: i64,
        vine_id: &str,
        username: &str,
        display_name: Option<&str>,
        encrypted_secret: &[u8],
    ) -> Result<(), RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let now = Utc::now();

        // Insert user with vine_id, username, display_name, but no email/password
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, vine_id, username, display_name, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(vine_id)
        .bind(username)
        .bind(display_name)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Insert personal key
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(pubkey)
        .bind(encrypted_secret)
        .bind(tenant_id)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Find user pubkey by vine_id.
    pub async fn find_pubkey_by_vine_id(
        &self,
        vine_id: &str,
        tenant_id: i64,
    ) -> Result<Option<String>, RepositoryError> {
        let result: Option<(String,)> =
            sqlx::query_as("SELECT pubkey FROM users WHERE vine_id = $1 AND tenant_id = $2")
                .bind(vine_id)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(result.map(|r| r.0))
    }

    /// Check if a user is unclaimed (has no email set).
    /// Returns None if user doesn't exist, Some(true) if unclaimed, Some(false) if claimed.
    pub async fn is_unclaimed(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<bool>, RepositoryError> {
        let result: Option<(Option<String>,)> =
            sqlx::query_as("SELECT email FROM users WHERE pubkey = $1 AND tenant_id = $2")
                .bind(pubkey)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(result.map(|r| r.0.is_none()))
    }

    /// Get user info for claim page (username, display_name).
    pub async fn get_claim_info(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<Option<(Option<String>, Option<String>)>, RepositoryError> {
        sqlx::query_as(
            "SELECT username, display_name FROM users WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Into::into)
    }

    /// Confirm a staged claim: consume the claim token and write the pending
    /// email/password onto the user, atomically. Re-checks token validity under
    /// the row lock (#280) so an invalidation or expiry during the confirmation
    /// window cannot complete a claim.
    /// The caller constructs the audit from the locked staged email and account;
    /// insertion is part of this transaction, before any session work occurs.
    pub async fn confirm_claim_consuming_token<F>(
        &self,
        confirmation_token: &str,
        tenant_id: i64,
        build_audit: F,
    ) -> Result<ClaimConsumeOutcome, RepositoryError>
    where
        F: FnOnce(&str, &str) -> super::AuthEventRecord,
    {
        let mut tx = self.pool.begin().await?;

        // Consume iff the token is still valid AND this confirmation token is the
        // current one. Returns the staged email/hash so the user update needs no
        // second read.
        //
        // The staged values are read via a `FOR UPDATE`-locked CTE rather than
        // the UPDATE's own RETURNING: RETURNING reflects the row *after* the
        // SET is applied, so a naive `RETURNING pending_email` on a statement
        // that also does `SET pending_email = NULL` would return NULL instead
        // of the staged value. Locking in the CTE and joining the UPDATE to it
        // by primary key keeps this one atomic statement while still letting
        // us clear those columns and return their prior contents.
        //
        // `used_at IS NULL` here is defense-in-depth rather than the primary
        // guard: a successful confirm already nulls `confirmation_token`, so a
        // replay of the same link fails the `confirmation_token = $1` match
        // on its own. This conjunct only matters for some future path that
        // marks a token used without also nulling `confirmation_token`.
        let consumed: Option<(String, String, String, String)> = sqlx::query_as(
            "WITH locked AS (
                 SELECT id, user_pubkey, pending_email, pending_password_hash,
                        pending_email_marketing_consent
                 FROM account_claim_tokens
                 WHERE confirmation_token = $1
                   AND tenant_id = $2
                   AND used_at IS NULL
                   AND invalidated_at IS NULL
                   AND expires_at > NOW()
                   AND confirmation_expires_at > NOW()
                 FOR UPDATE
             )
             UPDATE account_claim_tokens t
             SET used_at = NOW(),
                 confirmation_token = NULL,
                 pending_email = NULL,
                 pending_password_hash = NULL,
                 confirmation_expires_at = NULL,
                 confirmation_sent_at = NULL,
                 pending_email_marketing_consent = 'never_asked'
             FROM locked
             WHERE t.id = locked.id
             RETURNING locked.user_pubkey, locked.pending_email, locked.pending_password_hash,
                       locked.pending_email_marketing_consent",
        )
        .bind(confirmation_token)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((user_pubkey, pending_email, pending_password_hash, pending_consent_raw)) =
            consumed
        else {
            tx.rollback().await?;
            return Ok(ClaimConsumeOutcome::TokenNotConsumable);
        };

        let consent = super::email_marketing::EmailMarketingConsent::from_db(&pending_consent_raw)
            .map_err(RepositoryError::Integrity)?;
        let now = Utc::now();
        let consent_state = consent.as_str();
        let consent_at = match consent {
            super::email_marketing::EmailMarketingConsent::NeverAsked => None,
            _ => Some(now),
        };
        let consent_source = match consent {
            super::email_marketing::EmailMarketingConsent::NeverAsked => None,
            _ => Some("account_claim"),
        };

        let result = sqlx::query(
            "UPDATE users
             SET email = $1,
                 password_hash = $2,
                 email_verified = true,
                 updated_at = $3,
                 email_marketing_consent = CASE
                     WHEN email_marketing_consent = 'never_asked' THEN $6
                     ELSE email_marketing_consent
                 END,
                 email_marketing_consent_at = CASE
                     WHEN email_marketing_consent = 'never_asked' THEN $7
                     ELSE email_marketing_consent_at
                 END,
                 email_marketing_consent_source = CASE
                     WHEN email_marketing_consent = 'never_asked' THEN $8
                     ELSE email_marketing_consent_source
                 END
             WHERE pubkey = $4 AND tenant_id = $5 AND email IS NULL",
        )
        .bind(&pending_email)
        .bind(&pending_password_hash)
        .bind(now)
        .bind(&user_pubkey)
        .bind(tenant_id)
        .bind(consent_state)
        .bind(consent_at)
        .bind(consent_source)
        .execute(&mut *tx)
        .await;

        match result {
            Ok(r) if r.rows_affected() == 0 => {
                tx.rollback().await?;
                Ok(ClaimConsumeOutcome::UserNotClaimable)
            }
            Ok(_) => {
                super::AuthEventRepository::record_in_transaction(
                    &mut tx,
                    build_audit(&user_pubkey, &pending_email),
                )
                .await?;
                tx.commit().await?;
                Ok(ClaimConsumeOutcome::Claimed { user_pubkey })
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                tx.rollback().await?;
                Ok(ClaimConsumeOutcome::EmailTaken)
            }
            Err(e) => {
                tx.rollback().await?;
                Err(e.into())
            }
        }
    }

    /// Check if email is already in use.
    pub async fn email_exists(&self, email: &str, tenant_id: i64) -> Result<bool, RepositoryError> {
        let result: Option<(String,)> =
            sqlx::query_as("SELECT pubkey FROM users WHERE email = $1 AND tenant_id = $2")
                .bind(email)
                .bind(tenant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(result.is_some())
    }

    /// Search for users matching an admin-support query.
    ///
    /// An npub or 64-digit hex key only searches by pubkey. Email queries use
    /// case-insensitive substring matching. Other queries combine username,
    /// Vine ID, and email substring matches.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError`] when a database query fails.
    pub async fn find_users_for_admin(
        &self,
        query: &str,
        tenant_id: i64,
    ) -> Result<AdminUserLookup, RepositoryError> {
        self.find_users_for_admin_with_options(query, tenant_id, false)
            .await
    }

    /// Indexed-only admin lookup for automated callers (e.g. reclaim worker).
    /// Matches exact pubkey, npub, LOWER(email), LOWER(username), and vine_id
    /// without running unindexed REGEXP_REPLACE scans or fuzzy email matching.
    pub async fn find_users_for_admin_exact(
        &self,
        query: &str,
        tenant_id: i64,
    ) -> Result<AdminUserLookup, RepositoryError> {
        self.find_users_for_admin_with_options(query, tenant_id, true)
            .await
    }

    async fn find_users_for_admin_with_options(
        &self,
        query: &str,
        tenant_id: i64,
        exact: bool,
    ) -> Result<AdminUserLookup, RepositoryError> {
        let normalized_query = query.to_lowercase();
        let (authoritative_pubkeys, primary_loose_pubkeys, email_loose_pubkeys) = if query
            .contains('@')
        {
            if query.len() < 3 {
                (vec![], vec![], vec![])
            } else {
                let exact_email: Vec<(String,)> = sqlx::query_as(
                    "SELECT pubkey FROM users
                     WHERE LOWER(email) = $1
                       AND tenant_id = $2
                       AND email IS NOT NULL
                     ORDER BY pubkey",
                )
                .bind(&normalized_query)
                .bind(tenant_id)
                .fetch_all(&self.pool)
                .await?;
                let substring_email: Vec<(String,)> = if exact {
                    vec![]
                } else {
                    let email_pattern = format!("%{}%", escape_like_pattern(&normalized_query));
                    sqlx::query_as(
                        "SELECT pubkey FROM users
                         WHERE email ILIKE $1 ESCAPE '\\'
                           AND LOWER(email) <> $2
                           AND tenant_id = $3
                           AND email IS NOT NULL
                         ORDER BY LOWER(email), pubkey
                         LIMIT 20",
                    )
                    .bind(email_pattern)
                    .bind(&normalized_query)
                    .bind(tenant_id)
                    .fetch_all(&self.pool)
                    .await?
                };
                (
                    exact_email.into_iter().map(|row| row.0).collect(),
                    vec![],
                    substring_email.into_iter().map(|row| row.0).collect(),
                )
            }
        } else if query.starts_with("npub") {
            // Decode npub to hex — at most one result
            match PublicKey::parse(query) {
                Ok(pk) => (vec![pk.to_hex()], vec![], vec![]),
                Err(_) => {
                    return Ok(AdminUserLookup {
                        users: vec![],
                        authoritative_match: false,
                        authoritative_count: 0,
                    });
                }
            }
        } else if query.len() == 64 && query.chars().all(|character| character.is_ascii_hexdigit())
        {
            // Direct 64-char hex pubkey — skip username, vine_id, and email scans.
            (vec![normalized_query], vec![], vec![])
        } else {
            // Interactive searches must include all case variants even when one
            // matches literally. Numeric Vine IDs and exact searches can use equality.
            let vine_sql = if exact || !query.chars().any(char::is_alphabetic) {
                "SELECT pubkey FROM users
                 WHERE vine_id = $1 AND tenant_id = $2 AND vine_id IS NOT NULL
                 ORDER BY pubkey LIMIT 20"
            } else {
                "SELECT pubkey FROM users
                 WHERE LOWER(vine_id) = LOWER($1) AND tenant_id = $2 AND vine_id IS NOT NULL
                 ORDER BY pubkey LIMIT 20"
            };
            let by_vine_id: Vec<(String,)> = sqlx::query_as(vine_sql)
                .bind(query)
                .bind(tenant_id)
                .fetch_all(&self.pool)
                .await?;

            if exact {
                // Exact indexed username match (uses idx_users_username_tenant_lower).
                let by_username: Vec<(String,)> = sqlx::query_as(
                    "SELECT pubkey FROM users
                     WHERE LOWER(username) = $1
                       AND tenant_id = $2
                       AND username IS NOT NULL
                     ORDER BY pubkey
                     LIMIT 20",
                )
                .bind(&normalized_query)
                .bind(tenant_id)
                .fetch_all(&self.pool)
                .await?;
                let authoritative = by_username
                    .into_iter()
                    .chain(by_vine_id)
                    .map(|row| row.0)
                    .collect();
                (authoritative, vec![], vec![])
            } else {
                let email_pattern = (query.len() >= 3)
                    .then(|| format!("%{}%", escape_like_pattern(&normalized_query)));
                let by_email: Vec<(String,)> = if let Some(email_pattern) = email_pattern {
                    sqlx::query_as(
                        "SELECT pubkey FROM users
                         WHERE email ILIKE $1 ESCAPE '\\'
                           AND tenant_id = $2
                           AND email IS NOT NULL
                         ORDER BY LOWER(email), pubkey
                         LIMIT 20",
                    )
                    .bind(email_pattern)
                    .bind(tenant_id)
                    .fetch_all(&self.pool)
                    .await?
                } else {
                    vec![]
                };

                // Username: case-insensitive, strip dots, hyphens, and underscores.
                let by_username: Vec<(String,)> = sqlx::query_as(
                    "SELECT pubkey FROM users
                     WHERE LOWER(REGEXP_REPLACE(username, '[._\\-]', '', 'g')) = LOWER(REGEXP_REPLACE($1, '[._\\-]', '', 'g'))
                       AND tenant_id = $2
                       AND username IS NOT NULL
                     ORDER BY pubkey
                     LIMIT 20",
                )
                .bind(query)
                .bind(tenant_id)
                .fetch_all(&self.pool)
                .await?;

                let by_prefix = if by_username.is_empty() && query.len() >= 3 {
                    let normalized: String = query
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .collect::<String>()
                        .to_lowercase();
                    let pattern = format!("{}%", normalized);
                    let by_prefix: Vec<(String,)> = sqlx::query_as(
                        "SELECT pubkey FROM users
                         WHERE LOWER(REGEXP_REPLACE(username, '[._\\-]', '', 'g')) LIKE $1
                           AND tenant_id = $2
                           AND username IS NOT NULL
                         ORDER BY pubkey
                         LIMIT 20",
                    )
                    .bind(&pattern)
                    .bind(tenant_id)
                    .fetch_all(&self.pool)
                    .await?;

                    by_prefix.into_iter().map(|row| row.0).collect()
                } else {
                    vec![]
                };

                let authoritative = by_username
                    .into_iter()
                    .chain(by_vine_id)
                    .map(|row| row.0)
                    .collect();
                (
                    authoritative,
                    by_prefix,
                    by_email.into_iter().map(|row| row.0).collect(),
                )
            }
        };

        let authoritative_pubkey_set: std::collections::HashSet<String> =
            authoritative_pubkeys.iter().cloned().collect();
        let pubkeys = merge_admin_lookup_candidates(
            authoritative_pubkeys,
            primary_loose_pubkeys,
            email_loose_pubkeys,
            vec![],
            Clone::clone,
        );

        if pubkeys.is_empty() {
            return Ok(AdminUserLookup {
                users: vec![],
                authoritative_match: false,
                authoritative_count: 0,
            });
        }

        let mut rows: Vec<AdminUserDetails> = sqlx::query_as(
            "SELECT
                u.pubkey,
                u.email,
                u.email_verified,
                u.username,
                u.display_name,
                u.vine_id,
                (pk.user_pubkey IS NOT NULL) as \"has_personal_key\",
                u.status,
                u.suspended_reason,
                u.verified_minor,
                u.verified_minor_at,
                u.created_at,
                u.updated_at
             FROM users u
             LEFT JOIN personal_keys pk ON pk.user_pubkey = u.pubkey AND pk.tenant_id = u.tenant_id
             WHERE u.pubkey = ANY($1::text[]) AND u.tenant_id = $2
             ORDER BY array_position($1::text[], u.pubkey)",
        )
        .bind(&pubkeys)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        for row in &mut rows {
            row.authoritative = authoritative_pubkey_set.contains(row.pubkey.as_str());
            row.match_kind = if row.authoritative {
                AdminUserMatchKind::Authoritative
            } else {
                AdminUserMatchKind::Partial
            };
        }
        let authoritative_count = rows.iter().filter(|row| row.authoritative).count();

        Ok(AdminUserLookup {
            users: rows,
            authoritative_match: authoritative_count > 0,
            authoritative_count,
        })
    }

    /// Suggest users whose emails contain a typo-near match for an admin query.
    ///
    /// PostgreSQL word similarity supplies a bounded candidate set, then an edit-distance filter
    /// retains only full-address or closest-substring matches within two edits.
    ///
    /// Short queries, npubs, and 64-character hex pubkeys return no suggestions.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryError`] when the database query fails for reasons other than a missing
    /// `pg_trgm` operator or function. Databases without `pg_trgm` return no suggestions.
    pub async fn suggest_users_for_admin(
        &self,
        query: &str,
        tenant_id: i64,
    ) -> Result<Vec<AdminUserDetails>, RepositoryError> {
        let is_hex_pubkey = query.len() == 64 && query.chars().all(|char| char.is_ascii_hexdigit());
        if query.len() < 3 || query.starts_with("npub") || is_hex_pubkey {
            return Ok(vec![]);
        }

        let normalized_query = query.to_lowercase();
        let mut transaction = self.pool.begin().await?;
        sqlx::query_scalar::<_, String>(
            "SELECT set_config('pg_trgm.word_similarity_threshold', $1, true)",
        )
        .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY.to_string())
        .fetch_one(&mut *transaction)
        .await?;
        let rows: Result<Vec<AdminUserDetails>, sqlx::Error> =
            sqlx::query_as(ADMIN_EMAIL_SUGGESTION_QUERY)
                .bind(&normalized_query)
                .bind(tenant_id)
                .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY)
                .bind(ADMIN_EMAIL_SUGGESTION_CANDIDATE_LIMIT)
                .fetch_all(&mut *transaction)
                .await;

        match rows {
            Ok(rows) => {
                let mut close_rows = rows
                    .into_iter()
                    .filter_map(|mut user| {
                        let distance = closest_email_edit_distance(
                            &normalized_query,
                            &user.email.as_ref()?.to_lowercase(),
                            ADMIN_EMAIL_SUGGESTION_MAX_EDIT_DISTANCE,
                        )?;
                        (distance > 0).then(|| {
                            user.authoritative = false;
                            user.match_kind = AdminUserMatchKind::Fuzzy;
                            (distance, user)
                        })
                    })
                    .collect::<Vec<_>>();
                close_rows.sort_by_key(|(distance, _)| *distance);
                transaction.commit().await?;
                Ok(close_rows
                    .into_iter()
                    .map(|(_, user)| user)
                    .take(ADMIN_EMAIL_SUGGESTION_LIMIT)
                    .collect())
            }
            Err(error) if is_undefined_postgres_function(&error) => Ok(vec![]),
            Err(error) => Err(error.into()),
        }
    }

    /// Look up multiple users by email for enrichment (batch).
    /// Returns AdminUserDetails for each email that matches a user in the tenant.
    pub async fn find_users_by_emails(
        &self,
        emails: &[String],
        tenant_id: i64,
    ) -> Result<Vec<AdminUserDetails>, RepositoryError> {
        if emails.is_empty() {
            return Ok(vec![]);
        }

        let lowered: Vec<String> = emails.iter().map(|e| e.to_lowercase()).collect();

        let rows: Vec<AdminUserDetails> = sqlx::query_as(
            "SELECT
                u.pubkey,
                u.email,
                u.email_verified,
                u.username,
                u.display_name,
                u.vine_id,
                (pk.user_pubkey IS NOT NULL) as \"has_personal_key\",
                u.status,
                u.suspended_reason,
                u.verified_minor,
                u.verified_minor_at,
                u.created_at,
                u.updated_at
             FROM users u
             LEFT JOIN personal_keys pk ON pk.user_pubkey = u.pubkey AND pk.tenant_id = u.tenant_id
             WHERE LOWER(u.email) = ANY($1::text[])
               AND u.tenant_id = $2
               AND u.email IS NOT NULL",
        )
        .bind(&lowered)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows)
    }

    /// Look up email-presence and confirmation flags for multiple pubkeys in one query.
    ///
    /// Deliberately does not select the email address column so moderation callers
    /// never receive PII alongside pubkeys.
    ///
    /// `has_email` is true when `email` is non-NULL and non-blank.
    /// `email_verified` is true only when `has_email` is true and `email_verified` is true
    /// (NULL or false both report `false`).
    pub async fn find_email_confirmation_by_pubkeys(
        &self,
        pubkeys: &[String],
        tenant_id: i64,
    ) -> Result<Vec<PubkeyEmailConfirmation>, RepositoryError> {
        if pubkeys.is_empty() {
            return Ok(vec![]);
        }

        let rows: Vec<PubkeyEmailConfirmation> = sqlx::query_as(
            "SELECT
                pubkey,
                (email IS NOT NULL AND BTRIM(email) <> '') AS has_email,
                (email IS NOT NULL AND BTRIM(email) <> '' AND COALESCE(email_verified, false)) AS email_verified
             FROM users
             WHERE pubkey = ANY($1::text[])
               AND tenant_id = $2",
        )
        .bind(pubkeys)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows)
    }

    /// Delete a user account and all associated data.
    ///
    /// This performs a complete account deletion:
    /// 1. Removes user from all teams (team_users)
    /// 2. Clears pending OAuth codes
    /// 3. Deletes AP RSA key material (ap_actor_keys)
    /// 4. Deletes account claim tokens (account_claim_tokens)
    /// 5. Deletes the user (cascades to personal_keys, oauth_authorizations, etc.)
    ///
    /// Returns information about what was deleted for logging.
    ///
    /// Returns [`RepositoryError::NotFound`] when no such account exists. A
    /// caller that needs to treat an absent account as success should use
    /// [`Self::delete_account_in_tx`], which reports it as
    /// [`AccountDeletionOutcome::AlreadyAbsent`] rather than as an error.
    pub async fn delete_account(
        &self,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<DeleteAccountResult, RepositoryError> {
        let mut tx = self.pool.begin().await?;

        match Self::delete_account_in_tx(&mut tx, pubkey, tenant_id).await? {
            AccountDeletionOutcome::Deleted(result) => {
                tx.commit().await?;
                Ok(result)
            }
            AccountDeletionOutcome::AlreadyAbsent => {
                Err(RepositoryError::NotFound("User not found".to_string()))
            }
        }
    }

    /// The account deletion itself, running inside a caller-owned transaction.
    ///
    /// Split out so a caller can commit deletion together with its own record of
    /// having done it. The service deletion path needs that: its idempotency row
    /// and the deletion have to land in the same commit, or a crash between them
    /// leaves a deleted account whose completion nobody can prove.
    ///
    /// Reports an absent account as [`AccountDeletionOutcome::AlreadyAbsent`]
    /// instead of erroring, so the caller can still commit work in the same
    /// transaction. An error here aborts the transaction and cannot be
    /// distinguished from any other failure by the caller.
    pub async fn delete_account_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        pubkey: &str,
        tenant_id: i64,
    ) -> Result<AccountDeletionOutcome, RepositoryError> {
        // Keep group/account lock order consistent with group mutations. New
        // group creation and invitation acceptance share this principal lock.
        crate::groups::lock_group_account(tx, tenant_id, pubkey).await?;
        let _: Vec<i32> = sqlx::query_scalar(
            "SELECT g.id FROM identity_groups g JOIN group_memberships m ON m.group_id=g.id AND m.tenant_id=g.tenant_id WHERE m.tenant_id=$1 AND m.admin_pubkey=$2 ORDER BY g.id FOR UPDATE OF g",
        ).bind(tenant_id).bind(pubkey).fetch_all(&mut **tx).await?;

        // Confirm the account exists in this tenant before deleting anything.
        // Several of the deletes below are keyed on user_pubkey alone, so
        // running them for an account this tenant does not own would destroy
        // another tenant's rows and then report AlreadyAbsent -- which the
        // caller would commit. Locking the row also serializes two concurrent
        // deletions of the same account instead of letting both proceed.
        let owned: Option<i64> = sqlx::query_scalar(
            "SELECT tenant_id FROM users WHERE pubkey = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?;

        if owned.is_none() {
            return Ok(AccountDeletionOutcome::AlreadyAbsent);
        }

        // Recovery ciphertext belongs to this account, unlike the shared group
        // identity. Delete restore receipts first to respect their backup FK.
        sqlx::query("DELETE FROM group_backup_restores WHERE tenant_id=$1 AND admin_pubkey=$2")
            .bind(tenant_id)
            .bind(pubkey)
            .execute(&mut **tx)
            .await?;
        sqlx::query("DELETE FROM group_backups WHERE tenant_id=$1 AND admin_pubkey=$2")
            .bind(tenant_id)
            .bind(pubkey)
            .execute(&mut **tx)
            .await?;

        // Retain membership tombstones and retire grants so account recreation
        // cannot resume a previous device installation or recovery relationship.
        sqlx::query("UPDATE group_memberships SET status='removed',version=version+1,installation_epoch=installation_epoch+1 WHERE tenant_id=$1 AND admin_pubkey=$2 AND status<>'removed'")
            .bind(tenant_id).bind(pubkey).execute(&mut **tx).await?;
        sqlx::query("UPDATE group_grants SET revoked_at=NOW() WHERE tenant_id=$1 AND admin_pubkey=$2 AND revoked_at IS NULL")
            .bind(tenant_id).bind(pubkey).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO group_audit (tenant_id,group_id,admin_pubkey,action) SELECT tenant_id,group_id,admin_pubkey,'account_removed' FROM group_memberships WHERE tenant_id=$1 AND admin_pubkey=$2")
            .bind(tenant_id).bind(pubkey).execute(&mut **tx).await?;

        // Count teams for logging
        let teams_removed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM team_users WHERE user_pubkey = $1")
                .bind(pubkey)
                .fetch_one(&mut **tx)
                .await?;

        // Count OAuth authorizations for logging
        let oauth_authorizations_deleted: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_authorizations WHERE user_pubkey = $1")
                .bind(pubkey)
                .fetch_one(&mut **tx)
                .await?;

        // Get bunker pubkeys for signer daemon notification (before deletion)
        let bunker_pubkeys: Vec<String> = sqlx::query_scalar(
            "SELECT bunker_public_key FROM oauth_authorizations WHERE user_pubkey = $1",
        )
        .bind(pubkey)
        .fetch_all(&mut **tx)
        .await?;

        // 1. Remove from all teams (no CASCADE, would block user delete)
        sqlx::query("DELETE FROM team_users WHERE user_pubkey = $1")
            .bind(pubkey)
            .execute(&mut **tx)
            .await?;

        // 2. Clear pending OAuth codes
        sqlx::query("DELETE FROM oauth_codes WHERE user_pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .execute(&mut **tx)
            .await?;

        // 3. Delete AP RSA key material. The FK cascade also handles this, but
        // keeping it explicit preserves account deletion semantics if an older
        // database has not applied the FK-hardening migration yet.
        sqlx::query("DELETE FROM ap_actor_keys WHERE user_pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .execute(&mut **tx)
            .await?;

        // 4. Delete claim tokens. A token only exists to hand this account to its
        // owner, so it cannot outlive the account. The FK cascade also handles this,
        // but the explicit delete keeps deletion working on a database that has not
        // applied the cascade migration yet, where the old NO ACTION constraint
        // rejects the user delete outright (#296).
        sqlx::query("DELETE FROM account_claim_tokens WHERE user_pubkey = $1")
            .bind(pubkey)
            .execute(&mut **tx)
            .await?;

        // 4b. Record the address so the sync service can remove the contact from the email
        // platform. keycast hard-deletes, so once the row below is gone there is nothing left for a
        // cursor-based sync to notice, and the person would keep receiving marketing after deleting
        // their account.
        //
        // Only for accounts that actually opted in: those are the only contacts we created, and we
        // should not act on records we do not own. Inside the transaction deliberately, so a
        // rolled-back deletion cannot leave a tombstone that removes a live account's contact.
        sqlx::query(
            "INSERT INTO email_marketing_deletions (tenant_id, email, deleted_at)
             SELECT tenant_id, email, NOW() FROM users
             WHERE pubkey = $1 AND tenant_id = $2
               AND email IS NOT NULL
               AND email_marketing_consent = 'opted_in'",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // 4c. Fold any undrained email changes into the deletion.
        //
        // An unacknowledged change row means the sync service has not moved the contact yet, so the
        // email platform still holds one at the OLD address while the account's current address does
        // not exist there. Tombstoning only the current address therefore removes nothing and leaves
        // the old one subscribed for an account that is gone.
        //
        // Resolving it here rather than in the consumer is deliberate. The alternative is a drain
        // order the consumer has to honour forever, which is exactly the kind of invariant that
        // survives review and then quietly fails: the first implementation of this contract ran the
        // two queues concurrently. After this, the queue names every address that may need removing
        // and the order a consumer drains in cannot produce a wrong answer.
        //
        // Not gated on consent, unlike 4b. A change row only exists because the account was opted in
        // when the address changed, so a contact was created at that address; a later withdrawal
        // does not make it disappear.
        sqlx::query(
            "INSERT INTO email_marketing_deletions (tenant_id, email, deleted_at)
             SELECT DISTINCT c.tenant_id, c.old_email, NOW()
             FROM email_marketing_email_changes c
             WHERE c.pubkey = $1 AND c.tenant_id = $2
               AND NOT EXISTS (
                   SELECT 1 FROM email_marketing_deletions d
                   WHERE d.tenant_id = c.tenant_id AND d.email = c.old_email
               )",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // The rows themselves must not outlive the account: replayed after deletion, a change row
        // would move a contact for somebody who no longer exists.
        sqlx::query(
            "DELETE FROM email_marketing_email_changes WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;

        // 4d. Preserve the deletion clock on any retry-safe provisioning operation
        // before the user row disappears. This applies equally to self-service
        // and coordinator-driven deletion, so compaction never has to trust an
        // inferred or externally asserted timestamp.
        super::ServiceProvisioningOperationRepository::mark_account_deleted_in_tx(
            tx,
            tenant_id,
            pubkey,
            Utc::now(),
        )
        .await?;

        // Serialize grant writes before staging the revocations in this transaction.
        sqlx::query(
            "SELECT id FROM user_identities WHERE tenant_id = $1 AND user_pubkey = $2
             AND provider = 'apple' FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(pubkey)
        .fetch_all(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO apple_grant_revocations (client_id, encrypted_token)
             SELECT grant_row.client_id, grant_row.encrypted_token
             FROM apple_identity_grants grant_row JOIN user_identities identity
               ON grant_row.identity_id = identity.id
             WHERE identity.tenant_id = $1 AND identity.user_pubkey = $2",
        )
        .bind(tenant_id)
        .bind(pubkey)
        .execute(&mut **tx)
        .await?;

        // 5. Delete user (cascades to personal_keys, oauth_authorizations -> refresh_tokens,
        //    email_verification_tokens, password_reset_tokens, user_profiles,
        //    account_claim_tokens, user_identities)
        let result = sqlx::query("DELETE FROM users WHERE pubkey = $1 AND tenant_id = $2")
            .bind(pubkey)
            .bind(tenant_id)
            .execute(&mut **tx)
            .await?;

        if result.rows_affected() == 0 {
            return Ok(AccountDeletionOutcome::AlreadyAbsent);
        }

        Ok(AccountDeletionOutcome::Deleted(DeleteAccountResult {
            teams_removed,
            oauth_authorizations_deleted,
            bunker_pubkeys,
        }))
    }

    /// Atomically reverse a claim on a preloaded Vine account (`vine_id IS NOT NULL`),
    /// revoking all active sessions, OAuth/bunker grants, device sessions, ATProto sessions,
    /// linked social identities, and pending verification/reset tokens while preserving
    /// `personal_keys`, `vine_id`, `username`, and `display_name`.
    ///
    /// Optionally mints a fresh claim token in the same transaction when `new_token` is `Some`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reset_claimed_vine_account(
        &self,
        user_pubkey: &str,
        tenant_id: i64,
        actor_pubkey: &str,
        reason: &str,
        new_token: Option<&str>,
        metadata: crate::types::claim_token::ClaimTokenMetadata<'_>,
    ) -> Result<ResetVineClaimOutcome, RepositoryError> {
        let mut tx = self.pool.begin().await?;

        // Follow the same lock order as claim consumption (`account_claim_tokens` before `users`).
        super::ClaimTokenRepository::lock_for_user_in_tx(&mut tx, user_pubkey, tenant_id).await?;

        let user_row: Option<(Option<String>, Option<String>, bool)> = sqlx::query_as(
            "SELECT vine_id, email, (password_hash IS NOT NULL) AS has_password
             FROM users
             WHERE pubkey = $1 AND tenant_id = $2
             FOR UPDATE",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((vine_id_opt, email_opt, has_password)) = user_row else {
            tx.rollback().await?;
            return Ok(ResetVineClaimOutcome::NotFound);
        };

        let Some(vine_id) = vine_id_opt else {
            tx.rollback().await?;
            return Ok(ResetVineClaimOutcome::NotVineAccount);
        };

        if email_opt.is_none() && !has_password {
            tx.rollback().await?;
            return Ok(ResetVineClaimOutcome::NotClaimed);
        }

        // Collect bunker pubkeys before deleting OAuth authorizations so the caller can
        // notify the signer daemon after commit.
        let bunker_pubkeys: Vec<String> = sqlx::query_scalar(
            "SELECT bunker_public_key FROM oauth_authorizations
             WHERE user_pubkey = $1 AND tenant_id = $2",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;

        let oauth_authorizations_revoked = sqlx::query(
            "DELETE FROM oauth_authorizations WHERE user_pubkey = $1 AND tenant_id = $2",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64;

        sqlx::query("DELETE FROM oauth_codes WHERE user_pubkey = $1 AND tenant_id = $2")
            .bind(user_pubkey)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM oauth_device_grants WHERE user_pubkey = $1 AND tenant_id = $2")
            .bind(user_pubkey)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;

        let device_sessions_revoked = sqlx::query(
            "UPDATE oauth_device_sessions
             SET revoked_at = COALESCE(revoked_at, NOW())
             WHERE user_pubkey = $1 AND tenant_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64;

        sqlx::query("DELETE FROM atproto_oauth_sessions WHERE user_pubkey = $1 AND tenant_id = $2")
            .bind(user_pubkey)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM email_verification_tokens WHERE user_pubkey = $1")
            .bind(user_pubkey)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM password_reset_tokens WHERE user_pubkey = $1")
            .bind(user_pubkey)
            .execute(&mut *tx)
            .await?;

        // Stage Apple grant revocations before removing linked social identities.
        sqlx::query(
            "SELECT id FROM user_identities WHERE tenant_id = $1 AND user_pubkey = $2
             AND provider = 'apple' FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(user_pubkey)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO apple_grant_revocations (client_id, encrypted_token)
             SELECT grant_row.client_id, grant_row.encrypted_token
             FROM apple_identity_grants grant_row JOIN user_identities identity
               ON grant_row.identity_id = identity.id
             WHERE identity.tenant_id = $1 AND identity.user_pubkey = $2",
        )
        .bind(tenant_id)
        .bind(user_pubkey)
        .execute(&mut *tx)
        .await?;

        let social_identities_removed =
            sqlx::query("DELETE FROM user_identities WHERE user_pubkey = $1 AND tenant_id = $2")
                .bind(user_pubkey)
                .bind(tenant_id)
                .execute(&mut *tx)
                .await?
                .rows_affected() as i64;

        // Tombstone any opted-in marketing contact for the previous claimant before clearing email.
        sqlx::query(
            "INSERT INTO email_marketing_deletions (tenant_id, email, deleted_at)
             SELECT tenant_id, email, NOW() FROM users
             WHERE pubkey = $1 AND tenant_id = $2
               AND email IS NOT NULL
               AND email_marketing_consent = 'opted_in'",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO email_marketing_deletions (tenant_id, email, deleted_at)
             SELECT DISTINCT c.tenant_id, c.old_email, NOW()
             FROM email_marketing_email_changes c
             WHERE c.pubkey = $1 AND c.tenant_id = $2
               AND NOT EXISTS (
                   SELECT 1 FROM email_marketing_deletions d
                   WHERE d.tenant_id = c.tenant_id AND d.email = c.old_email
               )",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "DELETE FROM email_marketing_email_changes WHERE pubkey = $1 AND tenant_id = $2",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        // Invalidate any still-open claim tokens before optionally issuing a fresh one.
        sqlx::query(
            "UPDATE account_claim_tokens
             SET expires_at = NOW(),
                 invalidated_at = NOW(),
                 invalidated_by = $3,
                 invalidation_reason = 'claim_reset'
             WHERE user_pubkey = $1
               AND tenant_id = $2
               AND used_at IS NULL
               AND invalidated_at IS NULL
               AND expires_at > NOW()",
        )
        .bind(user_pubkey)
        .bind(tenant_id)
        .bind(actor_pubkey)
        .execute(&mut *tx)
        .await?;

        // Reset account credentials and consent back to unclaimed preloaded state while
        // preserving pubkey, vine_id, username, display_name, and personal_keys.
        sqlx::query(
            "UPDATE users
             SET email = NULL,
                 password_hash = NULL,
                 email_verified = false,
                 email_verification_token = NULL,
                 email_verification_expires_at = NULL,
                 email_verification_sent_at = NULL,
                 password_reset_token = NULL,
                 password_reset_expires_at = NULL,
                 pending_email = NULL,
                 pending_email_old_token = NULL,
                 pending_email_new_token = NULL,
                 pending_email_expires_at = NULL,
                 pending_email_sent_at = NULL,
                 pending_email_old_confirmed_at = NULL,
                 pending_email_new_confirmed_at = NULL,
                 email_marketing_consent = 'never_asked',
                 email_marketing_consent_at = NULL,
                 email_marketing_consent_source = NULL,
                 email_marketing_consent_app_version = NULL,
                 email_marketing_global_optout = NULL,
                 email_marketing_optout_observed_at = NULL,
                 status_version = status_version + 1,
                 updated_at = $1
             WHERE pubkey = $2 AND tenant_id = $3 AND vine_id IS NOT NULL",
        )
        .bind(Utc::now())
        .bind(user_pubkey)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        let new_claim_token = match new_token {
            Some(tok) => Some(
                super::ClaimTokenRepository::create_in_tx_with_metadata(
                    &mut tx,
                    tok,
                    user_pubkey,
                    Some(actor_pubkey),
                    tenant_id,
                    metadata,
                )
                .await?,
            ),
            None => None,
        };

        super::AdminAuditEventRepository::record_in_transaction(
            &mut tx,
            super::AdminAuditEventRecord {
                tenant_id,
                actor_pubkey: actor_pubkey.to_string(),
                action: "vine_claim_reset".to_string(),
                target_resource_type: "user".to_string(),
                target_resource_id: Some(user_pubkey.to_string()),
                target_client_id: None,
                metadata_json: serde_json::json!({
                    "vine_id": vine_id,
                    "reason": reason,
                    "oauth_authorizations_revoked": oauth_authorizations_revoked,
                    "device_sessions_revoked": device_sessions_revoked,
                    "social_identities_removed": social_identities_removed,
                    "issued_new_token": new_claim_token.is_some(),
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(ResetVineClaimOutcome::Reset(Box::new(
            ResetVineClaimResult {
                pubkey: user_pubkey.to_string(),
                vine_id,
                oauth_authorizations_revoked,
                device_sessions_revoked,
                social_identities_removed,
                bunker_pubkeys,
                new_claim_token,
            },
        )))
    }
}

/// Result of resetting a claimed preloaded Vine account back to unclaimed state.
#[derive(Debug)]
pub struct ResetVineClaimResult {
    pub pubkey: String,
    pub vine_id: String,
    pub oauth_authorizations_revoked: i64,
    pub device_sessions_revoked: i64,
    pub social_identities_removed: i64,
    pub bunker_pubkeys: Vec<String>,
    pub new_claim_token: Option<crate::types::claim_token::ClaimToken>,
}

/// Outcome of [`UserRepository::reset_claimed_vine_account`].
#[derive(Debug)]
pub enum ResetVineClaimOutcome {
    Reset(Box<ResetVineClaimResult>),
    NotFound,
    NotVineAccount,
    NotClaimed,
}

/// Result of account deletion for logging and signer notification.
#[derive(Debug, Clone)]
pub struct DeleteAccountResult {
    /// Number of teams the user was removed from
    pub teams_removed: i64,
    /// Number of OAuth authorizations that were deleted
    pub oauth_authorizations_deleted: i64,
    /// Bunker public keys for signer daemon notification
    pub bunker_pubkeys: Vec<String>,
}

/// What a deletion attempt found when it ran.
///
/// An idempotent caller needs to tell "I deleted it" apart from "it was already
/// gone" while treating both as success, and needs the second case to stay
/// committable rather than aborting the transaction.
#[derive(Debug, Clone)]
pub enum AccountDeletionOutcome {
    /// The account existed in this tenant and every owned row was removed.
    Deleted(DeleteAccountResult),
    /// No such account in this tenant. Nothing was changed.
    AlreadyAbsent,
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use nostr_sdk::{Keys, ToBech32};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::PgPool;

    async fn setup_pool() -> PgPool {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast".to_string());

        // Safety check: don't run on production
        assert!(
            database_url.contains("localhost") || database_url.contains("127.0.0.1"),
            "Tests must run against localhost database"
        );

        PgPool::connect(&database_url)
            .await
            .expect("Failed to connect to database")
    }

    fn test_suffix() -> String {
        uuid::Uuid::new_v4().to_string()[..8].to_string()
    }

    /// Deleting an opted-in account must leave the address behind for the sync service. keycast
    /// hard-deletes, so without this there is nothing for a cursor-based sync to notice and the
    /// person keeps receiving marketing after deleting their account.
    #[tokio::test]
    async fn test_account_deletion_leaves_a_tombstone_for_opted_in_accounts() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let email = format!("leaver-{}@example.test", test_suffix());
        let pubkey = seed_consented_user(&pool, &email, "opted_in").await;

        repo.delete_account(&pubkey, 1).await.unwrap();

        let recorded: Option<String> =
            sqlx::query_scalar("SELECT email FROM email_marketing_deletions WHERE email = $1")
                .bind(&email)
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(recorded.as_deref(), Some(email.as_str()));

        sqlx::query("DELETE FROM email_marketing_deletions WHERE email = $1")
            .bind(&email)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// We only remove contacts we created. Someone who never opted in has no contact of ours to
    /// delete, and writing a tombstone would have the sync act on a record it does not own.
    #[tokio::test]
    async fn test_account_deletion_leaves_no_tombstone_when_never_opted_in() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let email = format!("browser-{}@example.test", test_suffix());
        let pubkey = seed_consented_user(&pool, &email, "never_asked").await;

        repo.delete_account(&pubkey, 1).await.unwrap();

        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_marketing_deletions WHERE email = $1")
                .bind(&email)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
    }

    /// A declined answer is an answer, but it is not a contact we created, so it gets no tombstone
    /// either. Only opted_in produces one.
    #[tokio::test]
    async fn test_account_deletion_leaves_no_tombstone_when_declined() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let email = format!("declined-{}@example.test", test_suffix());
        let pubkey = seed_consented_user(&pool, &email, "declined").await;

        repo.delete_account(&pubkey, 1).await.unwrap();

        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM email_marketing_deletions WHERE email = $1")
                .bind(&email)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
    }

    async fn seed_consented_user(pool: &PgPool, email: &str, consent: &str) -> String {
        let pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, email_marketing_consent,
                                created_at, updated_at)
             VALUES ($1, 1, $2, $3, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(email)
        .bind(consent)
        .execute(pool)
        .await
        .unwrap();
        pubkey
    }

    /// keycast overwrites users.email in place, so the sync service only ever sees the new address.
    /// The old one has to be captured before the overwrite or the sync cannot find the existing
    /// contact, creates a duplicate, and leaves the previous address subscribed.
    #[tokio::test]
    async fn test_finalizing_an_email_change_records_the_old_address() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_email = format!("before-{}@example.test", test_suffix());
        let new_email = format!("after-{}@example.test", test_suffix());
        let pubkey =
            seed_user_with_confirmed_email_change(&pool, &old_email, &new_email, "opted_in").await;

        let outcome = repo
            .finalize_email_change_if_ready(&pubkey, 1)
            .await
            .unwrap();
        assert!(matches!(outcome, FinalizeEmailOutcome::Finalized));

        let (recorded_old, recorded_new): (String, String) = sqlx::query_as(
            "SELECT old_email, new_email FROM email_marketing_email_changes WHERE pubkey = $1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();

        // The ordering guard: if the INSERT ran after the UPDATE, old_email would already be the
        // new address and the row would be useless.
        assert_eq!(
            recorded_old, old_email,
            "old_email captured after the overwrite"
        );
        assert_eq!(recorded_new, new_email);

        cleanup_email_change(&pool, &pubkey).await;
    }

    /// We only move contacts we created, so an account that never opted in records nothing.
    #[tokio::test]
    async fn test_email_change_records_nothing_when_never_opted_in() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_email = format!("nc-before-{}@example.test", test_suffix());
        let new_email = format!("nc-after-{}@example.test", test_suffix());
        let pubkey =
            seed_user_with_confirmed_email_change(&pool, &old_email, &new_email, "never_asked")
                .await;

        repo.finalize_email_change_if_ready(&pubkey, 1)
            .await
            .unwrap();

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email_marketing_email_changes WHERE pubkey = $1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0);

        cleanup_email_change(&pool, &pubkey).await;
    }

    /// A change that is not ready must record nothing. The INSERT's guards mirror the UPDATE's, and
    /// the whole thing is one transaction, so a NotReady outcome leaves no row behind claiming a
    /// move happened.
    #[tokio::test]
    async fn test_email_change_records_nothing_when_not_ready() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_email = format!("nr-before-{}@example.test", test_suffix());
        let new_email = format!("nr-after-{}@example.test", test_suffix());
        let pubkey =
            seed_user_with_confirmed_email_change(&pool, &old_email, &new_email, "opted_in").await;

        // Only one side confirmed: the change is not ready to finalize.
        sqlx::query("UPDATE users SET pending_email_new_confirmed_at = NULL WHERE pubkey = $1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();

        let outcome = repo
            .finalize_email_change_if_ready(&pubkey, 1)
            .await
            .unwrap();
        assert!(matches!(outcome, FinalizeEmailOutcome::NotReady));

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM email_marketing_email_changes WHERE pubkey = $1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "an unfinalized change must leave no row");

        cleanup_email_change(&pool, &pubkey).await;
    }

    /// The floor is snapshotted onto the email-change row when the change is finalized.
    ///
    /// Looking it up later against the old address does not survive a second change: the row would
    /// say "B -> C" while the email platform no longer knows B, so an opt-out would be invisible and
    /// the sync would subscribe somebody who had asked not to be emailed.
    #[tokio::test]
    async fn test_email_change_snapshots_the_suppression_floor() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_email = format!("snap-before-{}@example.test", test_suffix());
        let new_email = format!("snap-after-{}@example.test", test_suffix());
        let pubkey =
            seed_user_with_confirmed_email_change(&pool, &old_email, &new_email, "opted_in").await;

        sqlx::query("UPDATE users SET email_marketing_global_optout = TRUE WHERE pubkey = $1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();

        repo.finalize_email_change_if_ready(&pubkey, 1)
            .await
            .unwrap();

        let snapshot: Option<bool> = sqlx::query_scalar(
            "SELECT global_optout FROM email_marketing_email_changes WHERE pubkey = $1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            snapshot,
            Some(true),
            "an opt-out must be captured at change time, not reconstructed later"
        );

        cleanup_email_change(&pool, &pubkey).await;
    }

    /// Never observed stays never observed. A NULL snapshot is not "not opted out": it tells the
    /// consumer it has no answer and must fall back rather than assume one.
    #[tokio::test]
    async fn test_email_change_snapshot_is_null_when_the_floor_was_never_observed() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_email = format!("snapnull-before-{}@example.test", test_suffix());
        let new_email = format!("snapnull-after-{}@example.test", test_suffix());
        let pubkey =
            seed_user_with_confirmed_email_change(&pool, &old_email, &new_email, "opted_in").await;

        repo.finalize_email_change_if_ready(&pubkey, 1)
            .await
            .unwrap();

        let snapshot: Option<bool> = sqlx::query_scalar(
            "SELECT global_optout FROM email_marketing_email_changes WHERE pubkey = $1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            snapshot, None,
            "unobserved must not be recorded as not-opted-out"
        );

        cleanup_email_change(&pool, &pubkey).await;
    }

    async fn seed_user_with_confirmed_email_change(
        pool: &PgPool,
        old_email: &str,
        new_email: &str,
        consent: &str,
    ) -> String {
        let pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, email_verified, email_marketing_consent,
                                pending_email, pending_email_old_confirmed_at,
                                pending_email_new_confirmed_at, pending_email_expires_at,
                                created_at, updated_at)
             VALUES ($1, 1, $2, true, $3, $4, NOW(), NOW(), NOW() + interval '1 hour',
                     NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(old_email)
        .bind(consent)
        .bind(new_email)
        .execute(pool)
        .await
        .unwrap();
        pubkey
    }

    /// A Nostr key rotation must take the consent event and the suppression floor with the live
    /// account. Leaving them on the orphaned row would drop tombstones and keep a null-email
    /// record on the sync cursor.
    #[tokio::test]
    async fn test_change_key_carries_marketing_consent_and_clears_the_orphan() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let email = format!("rotate-{}@example.test", test_suffix());
        let old_pubkey = seed_consented_user(&pool, &email, "opted_in").await;
        sqlx::query(
            "UPDATE users SET email_verified = true, password_hash = 'hashed',
                 email_marketing_consent_at = NOW(),
                 email_marketing_global_optout = true,
                 email_marketing_optout_observed_at = NOW()
             WHERE pubkey = $1",
        )
        .bind(&old_pubkey)
        .execute(&pool)
        .await
        .unwrap();
        let new_pubkey = Keys::generate().public_key().to_hex();

        repo.change_key_transaction(&old_pubkey, &new_pubkey, 1, &email, "hashed", b"secret")
            .await
            .unwrap();

        let (consent, floor): (String, Option<bool>) = sqlx::query_as(
            "SELECT email_marketing_consent, email_marketing_global_optout FROM users WHERE pubkey = $1",
        )
        .bind(&new_pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(consent, "opted_in");
        assert_eq!(floor, Some(true));

        let (old_consent, old_at): (String, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT email_marketing_consent, email_marketing_consent_at FROM users WHERE pubkey = $1",
        )
        .bind(&old_pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(old_consent, "never_asked");
        assert!(old_at.is_none());

        sqlx::query("DELETE FROM personal_keys WHERE user_pubkey = $1")
            .bind(&new_pubkey)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE pubkey = ANY($1)")
            .bind(vec![old_pubkey, new_pubkey])
            .execute(&pool)
            .await
            .unwrap();
    }

    async fn cleanup_email_change(pool: &PgPool, pubkey: &str) {
        sqlx::query("DELETE FROM email_marketing_email_changes WHERE pubkey = $1")
            .bind(pubkey)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE pubkey = $1")
            .bind(pubkey)
            .execute(pool)
            .await
            .unwrap();
    }

    /// Smallest cost advantage the trigram plan must hold over the best plan that cannot use it.
    ///
    /// Measured at 8x or better across empty, populated, and index-bloated databases under this
    /// fixture's planner settings. Before #335 the fixture ran at 1.0x to 1.5x, close enough that
    /// ambient rows decided the winner.
    const MIN_TRIGRAM_PLAN_COST_ADVANTAGE: f64 = 4.0;

    fn plan_mentions_index(plan: &serde_json::Value, index_name: &str) -> bool {
        match plan {
            serde_json::Value::Array(values) => values
                .iter()
                .any(|value| plan_mentions_index(value, index_name)),
            serde_json::Value::Object(values) => values.iter().any(|(key, value)| {
                (key == "Index Name" && value.as_str() == Some(index_name))
                    || plan_mentions_index(value, index_name)
            }),
            _ => false,
        }
    }

    fn plan_total_cost(plan: &serde_json::Value) -> f64 {
        plan[0]["Plan"]["Total Cost"]
            .as_f64()
            .unwrap_or_else(|| panic!("EXPLAIN output should carry a total cost: {plan}"))
    }

    async fn create_test_team(pool: &PgPool, name: &str) -> i32 {
        let result: (i32,) = sqlx::query_as(
            "INSERT INTO teams (name, tenant_id, created_at, updated_at)
             VALUES ($1, 1, NOW(), NOW())
             RETURNING id",
        )
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
        result.0
    }

    async fn add_user_to_team(pool: &PgPool, pubkey: &str, team_id: i32, role: &str) {
        sqlx::query(
            "INSERT INTO team_users (team_id, user_pubkey, role, created_at, updated_at)
             VALUES ($1, $2, $3, NOW(), NOW())
             ON CONFLICT (team_id, user_pubkey) DO NOTHING",
        )
        .bind(team_id)
        .bind(pubkey)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_create_with_password_verified_is_idempotent_on_pubkey() {
        // Concurrent finalize of the same pending registration can call this twice for the same
        // pubkey; the second call must be a no-op rather than a unique-violation error so finalize
        // can proceed to re-mint a fresh exchange code (keycast#262 finalize-race).
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        let email = format!("idem-{}@example.com", test_suffix());

        repo.create_with_password_verified(&pubkey, 1, &email, "hash", true, None)
            .await
            .expect("first create should succeed");

        // Second identical create must NOT error (ON CONFLICT (pubkey) DO NOTHING).
        repo.create_with_password_verified(&pubkey, 1, &email, "hash", true, None)
            .await
            .expect("second create on same pubkey must be a no-op, not an error");

        assert!(repo.exists(&pubkey, 1).await.unwrap());

        sqlx::query("DELETE FROM users WHERE pubkey = $1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_find_by_pubkey_returns_user() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();

        // Create user directly
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
             VALUES ($1, 1, NOW(), NOW())",
        )
        .bind(pubkey.to_hex())
        .execute(&pool)
        .await
        .unwrap();

        // Find via repository
        let result = repo.find_by_pubkey(1, &pubkey).await;
        assert!(result.is_ok(), "Should find user");
        assert_eq!(result.unwrap().pubkey, pubkey.to_hex());
    }

    #[tokio::test]
    async fn test_find_by_pubkey_not_found() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool);
        let keys = Keys::generate();
        let pubkey = keys.public_key();

        let result = repo.find_by_pubkey(1, &pubkey).await;
        assert!(matches!(result, Err(RepositoryError::NotFound(_))));
    }

    #[tokio::test]
    async fn test_find_or_create_creates_new() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();

        // User doesn't exist yet
        let find_result = repo.find_by_pubkey(1, &pubkey).await;
        assert!(matches!(find_result, Err(RepositoryError::NotFound(_))));

        // Find or create should create
        let result = repo.find_or_create(1, &pubkey).await;
        assert!(result.is_ok(), "Should create user");
        assert_eq!(result.unwrap().pubkey, pubkey.to_hex());

        // Now user exists
        let find_result = repo.find_by_pubkey(1, &pubkey).await;
        assert!(find_result.is_ok(), "User should exist now");
    }

    #[tokio::test]
    async fn test_find_or_create_returns_existing() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();

        // Create user first
        let first = repo.find_or_create(1, &pubkey).await.unwrap();

        // Call again - should return same user
        let second = repo.find_or_create(1, &pubkey).await.unwrap();
        assert_eq!(first.pubkey, second.pubkey);
    }

    #[tokio::test]
    async fn test_is_team_admin_true_for_admin() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("Admin Test {}", suffix)).await;
        add_user_to_team(&pool, &pubkey.to_hex(), team_id, "admin").await;

        let result = repo.is_team_admin(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(result.unwrap(), "User should be admin");
    }

    #[tokio::test]
    async fn test_is_team_admin_false_for_member() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("Member Test {}", suffix)).await;
        add_user_to_team(&pool, &pubkey.to_hex(), team_id, "member").await;

        let result = repo.is_team_admin(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(!result.unwrap(), "Member should not be admin");
    }

    #[tokio::test]
    async fn test_is_team_member_true() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("Member Test {}", suffix)).await;
        add_user_to_team(&pool, &pubkey.to_hex(), team_id, "member").await;

        let result = repo.is_team_member(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(result.unwrap(), "User should be member");
    }

    #[tokio::test]
    async fn test_is_team_member_false() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team but don't add to team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("No Member Test {}", suffix)).await;

        let result = repo.is_team_member(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(!result.unwrap(), "User should not be member");
    }

    #[tokio::test]
    async fn test_is_team_teammate_true() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("Teammate Test {}", suffix)).await;
        add_user_to_team(&pool, &pubkey.to_hex(), team_id, "admin").await;

        let result = repo.is_team_teammate(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(result.unwrap(), "User should be teammate");
    }

    #[tokio::test]
    async fn test_is_team_teammate_false() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let suffix = test_suffix();

        // Create user and team but don't add to team
        repo.find_or_create(1, &pubkey).await.unwrap();
        let team_id = create_test_team(&pool, &format!("No Teammate Test {}", suffix)).await;

        let result = repo.is_team_teammate(1, &pubkey, team_id).await;
        assert!(result.is_ok());
        assert!(!result.unwrap(), "User should not be teammate");
    }

    async fn create_user_with_email(pool: &PgPool, pubkey: &str, email: &str) {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at)
             VALUES ($1, 1, $2, true, NOW(), NOW())",
        )
        .bind(pubkey)
        .bind(email)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn create_user_with_username(pool: &PgPool, pubkey: &str, username: &str) {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, username, created_at, updated_at)
             VALUES ($1, 1, $2, NOW(), NOW())",
        )
        .bind(pubkey)
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn cleanup_user(pool: &PgPool, pubkey: &str) {
        sqlx::query("DELETE FROM personal_keys WHERE user_pubkey = $1")
            .bind(pubkey)
            .execute(pool)
            .await
            .ok();
        sqlx::query("DELETE FROM users WHERE pubkey = $1")
            .bind(pubkey)
            .execute(pool)
            .await
            .ok();
    }

    #[tokio::test]
    async fn test_find_users_for_admin_normalized_username() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();

        let k1 = Keys::generate();
        let h1 = k1.public_key().to_hex();
        let k2 = Keys::generate();
        let h2 = k2.public_key().to_hex();
        let k3 = Keys::generate();
        let h3 = k3.public_key().to_hex();

        // Three users with equivalent admin-search usernames. They must remain distinct under
        // LOWER(username), because NIP-05 usernames are now case-insensitively unique per tenant.
        create_user_with_username(&pool, &h1, &format!("Lele.Pons-{}", suffix)).await;
        create_user_with_username(&pool, &h2, &format!("lele_pons-{}", suffix)).await;
        create_user_with_username(&pool, &h3, &format!("LELE-PONS-{}", suffix)).await;

        let lookup = repo
            .find_users_for_admin(&format!("lelepons-{}", suffix), 1)
            .await
            .unwrap();
        let results = lookup.users;
        assert_eq!(results.len(), 3, "Should find all 3 normalized matches");

        let found_pubkeys: Vec<&str> = results.iter().map(|u| u.pubkey.as_str()).collect();
        assert!(found_pubkeys.contains(&h1.as_str()));
        assert!(found_pubkeys.contains(&h2.as_str()));
        assert!(found_pubkeys.contains(&h3.as_str()));

        cleanup_user(&pool, &h1).await;
        cleanup_user(&pool, &h2).await;
        cleanup_user(&pool, &h3).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_surfaces_verified_minor() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();

        let pubkey = Keys::generate().public_key().to_hex();
        let username = format!("minoruser-{}", suffix);
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, username, verified_minor, verified_minor_at, created_at, updated_at) \
             VALUES ($1, 1, $2, TRUE, NOW(), NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(&username)
        .execute(&pool)
        .await
        .unwrap();

        let results = repo.find_users_for_admin(&username, 1).await.unwrap().users;
        assert_eq!(results.len(), 1, "should find the verified-minor user");
        assert!(
            results[0].verified_minor,
            "admin lookup must surface verified_minor so support sees the terminal age-review state"
        );
        assert!(
            results[0].verified_minor_at.is_some(),
            "verified_minor_at should accompany a set flag"
        );

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_merges_email_contains_with_username_matches() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("socialp{suffix}");
        let username_pubkey = Keys::generate().public_key().to_hex();
        let email_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_username(&pool, &username_pubkey, &query).await;
        create_user_with_email(
            &pool,
            &email_pubkey,
            &format!("creator+{query}@example.com"),
        )
        .await;

        let results = repo.find_users_for_admin(&query, 1).await.unwrap().users;
        let found_pubkeys: Vec<&str> = results.iter().map(|user| user.pubkey.as_str()).collect();
        assert!(found_pubkeys.contains(&username_pubkey.as_str()));
        assert!(found_pubkeys.contains(&email_pubkey.as_str()));

        cleanup_user(&pool, &username_pubkey).await;
        cleanup_user(&pool, &email_pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_by_email_domain_suffix() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let domain = format!("@lookup-{suffix}.test");
        let first_pubkey = Keys::generate().public_key().to_hex();
        let second_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(&pool, &first_pubkey, &format!("first{domain}")).await;
        create_user_with_email(&pool, &second_pubkey, &format!("second{domain}")).await;

        let results = repo.find_users_for_admin(&domain, 1).await.unwrap().users;
        let found_pubkeys: Vec<&str> = results.iter().map(|user| user.pubkey.as_str()).collect();
        assert_eq!(found_pubkeys.len(), 2);
        assert!(found_pubkeys.contains(&first_pubkey.as_str()));
        assert!(found_pubkeys.contains(&second_pubkey.as_str()));

        cleanup_user(&pool, &first_pubkey).await;
        cleanup_user(&pool, &second_pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_places_exact_email_before_substrings() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("exact-{suffix}@lookup.test");
        let substring_pubkey = Keys::generate().public_key().to_hex();
        let exact_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(&pool, &substring_pubkey, &format!("prefix-{query}")).await;
        create_user_with_email(&pool, &exact_pubkey, &query).await;

        let lookup = repo.find_users_for_admin(&query, 1).await.unwrap();
        assert!(lookup.authoritative_match);
        assert_eq!(lookup.authoritative_count, 1);
        assert_eq!(lookup.users[0].pubkey, exact_pubkey);
        assert!(lookup.users[0].authoritative);
        assert_eq!(lookup.users[1].pubkey, substring_pubkey);
        assert!(!lookup.users[1].authoritative);

        cleanup_user(&pool, &substring_pubkey).await;
        cleanup_user(&pool, &exact_pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_reports_authoritative_and_partial_match_kinds() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("kind-{suffix}@lookup.test");
        let exact_pubkey = Keys::generate().public_key().to_hex();
        let partial_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(&pool, &exact_pubkey, &query).await;
        create_user_with_email(&pool, &partial_pubkey, &format!("prefix-{query}")).await;

        let lookup = repo.find_users_for_admin(&query, 1).await.unwrap();
        assert_eq!(
            lookup.users[0].match_kind,
            AdminUserMatchKind::Authoritative
        );
        assert_eq!(lookup.users[1].match_kind, AdminUserMatchKind::Partial);

        cleanup_user(&pool, &exact_pubkey).await;
        cleanup_user(&pool, &partial_pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_keeps_case_variant_exact_emails() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("duplicate-{suffix}@lookup.test");
        let lowercase_pubkey = Keys::generate().public_key().to_hex();
        let uppercase_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(&pool, &lowercase_pubkey, &query).await;
        create_user_with_email(&pool, &uppercase_pubkey, &query.to_uppercase()).await;

        let lookup = repo.find_users_for_admin(&query, 1).await.unwrap();
        let found_pubkeys: Vec<&str> = lookup
            .users
            .iter()
            .map(|user| user.pubkey.as_str())
            .collect();
        assert!(lookup.authoritative_match);
        assert_eq!(lookup.authoritative_count, 2);
        assert_eq!(found_pubkeys.len(), 2);
        assert!(found_pubkeys.contains(&lowercase_pubkey.as_str()));
        assert!(found_pubkeys.contains(&uppercase_pubkey.as_str()));

        cleanup_user(&pool, &lowercase_pubkey).await;
        cleanup_user(&pool, &uppercase_pubkey).await;
    }

    #[tokio::test]
    async fn test_exact_email_lookup_has_matching_functional_index() {
        let pool = setup_pool().await;
        let index_definition: Option<String> = sqlx::query_scalar(
            "SELECT indexdef
             FROM pg_indexes
             WHERE schemaname = 'public'
               AND tablename = 'users'
               AND indexname = 'idx_users_tenant_lower_email'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();

        let index_definition =
            index_definition.expect("exact email lookup should have a matching functional index");
        assert!(index_definition.contains("(tenant_id, lower(email))"));
        assert!(index_definition.contains("WHERE (email IS NOT NULL)"));
    }

    #[tokio::test]
    async fn test_find_users_for_admin_keeps_username_and_email_candidates_at_limit() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("mixed{suffix}");
        let mut username_pubkeys = Vec::new();
        let mut email_pubkeys = Vec::new();

        for index in 0..20 {
            let username_pubkey = Keys::generate().public_key().to_hex();
            create_user_with_username(
                &pool,
                &username_pubkey,
                &format!("{query}-username-{index:02}"),
            )
            .await;
            username_pubkeys.push(username_pubkey);

            let email_pubkey = Keys::generate().public_key().to_hex();
            create_user_with_email(
                &pool,
                &email_pubkey,
                &format!("owner-{index:02}+{query}@lookup.test"),
            )
            .await;
            email_pubkeys.push(email_pubkey);
        }

        let lookup = repo.find_users_for_admin(&query, 1).await.unwrap();
        assert!(!lookup.authoritative_match);
        assert_eq!(lookup.authoritative_count, 0);
        assert_eq!(lookup.users.len(), 20);
        assert!(lookup
            .users
            .iter()
            .any(|user| username_pubkeys.contains(&user.pubkey)));
        assert!(lookup
            .users
            .iter()
            .any(|user| email_pubkeys.contains(&user.pubkey)));

        for pubkey in username_pubkeys.iter().chain(&email_pubkeys) {
            cleanup_user(&pool, pubkey).await;
        }
    }

    #[tokio::test]
    async fn test_find_users_for_admin_keeps_prefix_and_case_variants_on_vine_id_hit() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let query = format!("vine{}", test_suffix());
        let vine = Keys::generate().public_key().to_hex();
        let variant = Keys::generate().public_key().to_hex();
        let prefix = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, vine_id)
             VALUES ($1, 1, $2), ($3, 1, $4)",
        )
        .bind(&vine)
        .bind(&query)
        .bind(&variant)
        .bind(query.to_uppercase())
        .execute(&pool)
        .await
        .unwrap();
        create_user_with_username(&pool, &prefix, &format!("{query}more")).await;

        let interactive = repo.find_users_for_admin(&query, 1).await.unwrap();
        assert!(interactive.users.iter().any(|user| {
            user.pubkey == prefix && user.match_kind == AdminUserMatchKind::Partial
        }));
        assert_eq!(interactive.authoritative_count, 2);
        for key in [&vine, &variant] {
            assert!(interactive
                .users
                .iter()
                .any(|user| user.pubkey == *key && user.authoritative));
        }

        let exact = repo.find_users_for_admin_exact(&query, 1).await.unwrap();
        assert_eq!(exact.users.len(), 1);
        assert_eq!(exact.users[0].pubkey, vine);
        assert!(exact.users[0].authoritative);

        for key in [&vine, &variant, &prefix] {
            cleanup_user(&pool, key).await;
        }
    }

    #[tokio::test]
    async fn test_find_users_for_admin_exact_skips_partial_and_normalized_scans() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();

        let exact_keys = Keys::generate();
        let exact_pubkey = exact_keys.public_key().to_hex();
        let exact_npub = exact_keys.public_key().to_bech32().unwrap();
        let exact_username = format!("ExactUser-{suffix}");
        let exact_email = format!("exact-{suffix}@lookup.test");
        let exact_vine_id = format!("999{suffix}");

        let dotted_pubkey = Keys::generate().public_key().to_hex();
        let prefix_pubkey = Keys::generate().public_key().to_hex();
        let substring_email_pubkey = Keys::generate().public_key().to_hex();

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, email_verified, username, vine_id, created_at, updated_at)
             VALUES ($1, 1, $2, TRUE, $3, $4, NOW(), NOW())",
        )
        .bind(&exact_pubkey)
        .bind(&exact_email)
        .bind(&exact_username)
        .bind(&exact_vine_id)
        .execute(&pool)
        .await
        .unwrap();

        create_user_with_username(&pool, &dotted_pubkey, &format!("exact.user-{suffix}")).await;
        create_user_with_username(&pool, &prefix_pubkey, &format!("exactuser-{suffix}-more")).await;
        create_user_with_email(
            &pool,
            &substring_email_pubkey,
            &format!("prefix-{exact_email}"),
        )
        .await;

        // Exact username match (case-insensitive) excludes dotted/prefix/substring rows.
        let by_username = repo
            .find_users_for_admin_exact(&exact_username.to_lowercase(), 1)
            .await
            .unwrap();
        assert_eq!(by_username.users.len(), 1);
        assert_eq!(by_username.users[0].pubkey, exact_pubkey);
        assert!(by_username.authoritative_match);

        // Punctuation-stripped query does not match in exact mode.
        let stripped = repo
            .find_users_for_admin_exact(&format!("exactuser{suffix}"), 1)
            .await
            .unwrap();
        assert!(stripped.users.is_empty());

        // Exact email match excludes substring emails.
        let by_email = repo
            .find_users_for_admin_exact(&exact_email.to_uppercase(), 1)
            .await
            .unwrap();
        assert_eq!(by_email.users.len(), 1);
        assert_eq!(by_email.users[0].pubkey, exact_pubkey);

        // Exact vine_id, hex pubkey (upper & lower), and npub all resolve cleanly.
        for query in [
            exact_vine_id.as_str(),
            exact_pubkey.as_str(),
            exact_pubkey.to_uppercase().as_str(),
            exact_npub.as_str(),
        ] {
            let found = repo.find_users_for_admin_exact(query, 1).await.unwrap();
            assert_eq!(found.users.len(), 1, "expected exact match for {query}");
            assert_eq!(found.users[0].pubkey, exact_pubkey);
            assert!(found.authoritative_match);
        }

        // Missing 64-char hex pubkey returns empty without error.
        let missing_hex = Keys::generate().public_key().to_hex();
        let missing = repo
            .find_users_for_admin_exact(&missing_hex, 1)
            .await
            .unwrap();
        assert!(missing.users.is_empty());
        assert!(!missing.authoritative_match);

        cleanup_user(&pool, &exact_pubkey).await;
        cleanup_user(&pool, &dotted_pubkey).await;
        cleanup_user(&pool, &prefix_pubkey).await;
        cleanup_user(&pool, &substring_email_pubkey).await;
    }

    #[tokio::test]
    async fn test_find_users_for_admin_escapes_email_contains_wildcards() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("literal%_{suffix}");
        let literal_pubkey = Keys::generate().public_key().to_hex();
        let wildcard_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(
            &pool,
            &literal_pubkey,
            &format!("owner+{query}@example.com"),
        )
        .await;
        create_user_with_email(
            &pool,
            &wildcard_pubkey,
            &format!("owner+literalXX{suffix}@example.com"),
        )
        .await;

        let results = repo.find_users_for_admin(&query, 1).await.unwrap().users;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].pubkey, literal_pubkey);

        cleanup_user(&pool, &literal_pubkey).await;
        cleanup_user(&pool, &wildcard_pubkey).await;
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_bounds_database_candidates() {
        let pool = setup_pool().await;
        let explain_sql = format!("EXPLAIN (FORMAT JSON) {ADMIN_EMAIL_SUGGESTION_QUERY}");
        let plan: serde_json::Value = sqlx::query_scalar(&explain_sql)
            .bind("missing@example.com")
            .bind(1_i64)
            .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY)
            .bind(ADMIN_EMAIL_SUGGESTION_CANDIDATE_LIMIT)
            .fetch_one(&pool)
            .await
            .unwrap();

        assert_eq!(plan[0]["Plan"]["Node Type"], "Limit");
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_uses_the_email_trigram_index() {
        let pool = setup_pool().await;
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, created_at, updated_at)
             SELECT
                md5('admin-email-trgm-noise-' || value)::text || md5('admin-email-trgm-suffix-' || value)::text,
                1,
                'noise-' || value || '@example.com',
                NOW(),
                NOW()
             FROM generate_series(1, 20000) value",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, created_at, updated_at)
             VALUES (
                md5('admin-email-trgm-match')::text || md5('admin-email-trgm-match-suffix')::text,
                1,
                'socialpublishcommunity@example.com',
                NOW(),
                NOW()
             )",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        // A GIN index buffers new entries in a fastupdate pending list, and the planner charges
        // every scan of the index for a sequential read of that whole list. The rows seeded above
        // land there, so without this flush the fixture inflates the cost of the very index it is
        // asserting on, by an amount that also varies with what other suites left pending in the
        // same shared list — which is how this assertion came to pick idx_users_tenant_id in CI
        // (#335). Flushing moves the seeded rows into the index proper, which is how production
        // reads them. Looking the index up in pg_class rather than naming it directly leaves a
        // missing index for the plan assertion below to report, instead of aborting here on a
        // bare cast error.
        sqlx::query(
            "SELECT gin_clean_pending_list(oid)
             FROM pg_class
             WHERE relname = 'idx_users_email_trgm'",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        sqlx::query("ANALYZE users")
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("SET LOCAL enable_seqscan = off")
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query_scalar::<_, String>(
            "SELECT set_config('pg_trgm.word_similarity_threshold', $1, true)",
        )
        .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY.to_string())
        .fetch_one(&mut *transaction)
        .await
        .unwrap();

        let explain_sql = format!("EXPLAIN (FORMAT JSON) {ADMIN_EMAIL_SUGGESTION_QUERY}");
        let plan: serde_json::Value = sqlx::query_scalar(&explain_sql)
            .bind("publish")
            .bind(1_i64)
            .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY)
            .bind(ADMIN_EMAIL_SUGGESTION_CANDIDATE_LIMIT)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();

        assert!(
            plan_mentions_index(&plan, "idx_users_email_trgm"),
            "the production suggestion query should use idx_users_email_trgm: {plan}"
        );

        // GIN indexes are only reachable through a bitmap scan, so switching bitmap scans off
        // prices the best plan the database can offer without the trigram index while the
        // fixture's sequential scans stay off. Pinning the gap keeps the assertion above honest:
        // it reads a planner preference, and a preference held by the 1.0x to 1.5x this fixture
        // used to run at is not evidence the index does any work.
        sqlx::query("SET LOCAL enable_bitmapscan = off")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let plan_without_trigram_index: serde_json::Value = sqlx::query_scalar(&explain_sql)
            .bind("publish")
            .bind(1_i64)
            .bind(ADMIN_EMAIL_SUGGESTION_MIN_WORD_SIMILARITY)
            .bind(ADMIN_EMAIL_SUGGESTION_CANDIDATE_LIMIT)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();

        assert!(
            !plan_mentions_index(&plan_without_trigram_index, "idx_users_email_trgm"),
            "disabling bitmap scans should price a plan that cannot reach the trigram index: \
             {plan_without_trigram_index}"
        );
        let trigram_cost = plan_total_cost(&plan);
        let fallback_cost = plan_total_cost(&plan_without_trigram_index);
        let cost_advantage = fallback_cost / trigram_cost;
        assert!(
            cost_advantage >= MIN_TRIGRAM_PLAN_COST_ADVANTAGE,
            "with sequential scans off, the trigram index should beat every plan that cannot use \
             it by at least {MIN_TRIGRAM_PLAN_COST_ADVANTAGE}x, got {cost_advantage:.2}x \
             ({trigram_cost} against {fallback_cost})"
        );
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_ranks_close_emails_and_excludes_distant_ones() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("socialpublishllc-{suffix}@lookup.test");
        let closest_pubkey = Keys::generate().public_key().to_hex();
        let two_edits_pubkey = Keys::generate().public_key().to_hex();
        let farther_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(
            &pool,
            &closest_pubkey,
            &format!("socialpulishllc-{suffix}@lookup.test"),
        )
        .await;
        create_user_with_email(
            &pool,
            &two_edits_pubkey,
            &format!("socialpulishllx-{suffix}@lookup.test"),
        )
        .await;
        create_user_with_email(
            &pool,
            &farther_pubkey,
            &format!("socialllc-{suffix}@lookup.test"),
        )
        .await;

        assert!(repo
            .find_users_for_admin(&query, 1)
            .await
            .unwrap()
            .users
            .is_empty());
        let suggestions = repo.suggest_users_for_admin(&query, 1).await.unwrap();
        let closest_position = suggestions
            .iter()
            .position(|user| user.pubkey == closest_pubkey)
            .expect("one-edit email should be suggested");
        let two_edits_position = suggestions
            .iter()
            .position(|user| user.pubkey == two_edits_pubkey)
            .expect("two-edit email should be suggested");
        assert!(closest_position < two_edits_position);
        assert!(!suggestions.iter().any(|user| user.pubkey == farther_pubkey));

        cleanup_user(&pool, &closest_pubkey).await;
        cleanup_user(&pool, &two_edits_pubkey).await;
        cleanup_user(&pool, &farther_pubkey).await;
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_finds_a_typo_near_partial_email_fragment() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("publish{suffix}");
        let partial_pubkey = Keys::generate().public_key().to_hex();
        let fuzzy_pubkey = Keys::generate().public_key().to_hex();

        create_user_with_email(
            &pool,
            &partial_pubkey,
            &format!("social{query}llc@gmail.com"),
        )
        .await;
        create_user_with_email(
            &pool,
            &fuzzy_pubkey,
            &format!("socialpulish{suffix}llc@gmail.com"),
        )
        .await;

        let primary = repo.find_users_for_admin(&query, 1).await.unwrap().users;
        assert_eq!(primary.len(), 1);
        assert_eq!(primary[0].pubkey, partial_pubkey);
        assert_eq!(primary[0].match_kind, AdminUserMatchKind::Partial);

        let suggestions = repo.suggest_users_for_admin(&query, 1).await.unwrap();
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].pubkey, fuzzy_pubkey);
        assert_eq!(suggestions[0].match_kind, AdminUserMatchKind::Fuzzy);

        cleanup_user(&pool, &partial_pubkey).await;
        cleanup_user(&pool, &fuzzy_pubkey).await;
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_keeps_fuzzy_fragments_tenant_scoped() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("publish{suffix}");
        let local_pubkey = Keys::generate().public_key().to_hex();
        let foreign_pubkey = Keys::generate().public_key().to_hex();
        let foreign_tenant_id: i64 = sqlx::query_scalar(
            "INSERT INTO tenants (domain, name, created_at, updated_at)
             VALUES ($1, $2, NOW(), NOW())
             RETURNING id",
        )
        .bind(format!("fuzzy-{suffix}.lookup.test"))
        .bind(format!("Fuzzy tenant {suffix}"))
        .fetch_one(&pool)
        .await
        .unwrap();

        create_user_with_email(
            &pool,
            &local_pubkey,
            &format!("socialpulish{suffix}local@gmail.com"),
        )
        .await;
        sqlx::query(
            "INSERT INTO users
                (pubkey, tenant_id, email, email_verified, created_at, updated_at)
             VALUES ($1, $2, $3, true, NOW(), NOW())",
        )
        .bind(&foreign_pubkey)
        .bind(foreign_tenant_id)
        .bind(format!("socialpulish{suffix}foreign@gmail.com"))
        .execute(&pool)
        .await
        .unwrap();

        let suggestions = repo.suggest_users_for_admin(&query, 1).await.unwrap();
        assert!(suggestions.iter().any(|user| user.pubkey == local_pubkey));
        assert!(!suggestions.iter().any(|user| user.pubkey == foreign_pubkey));

        cleanup_user(&pool, &local_pubkey).await;
        cleanup_user(&pool, &foreign_pubkey).await;
        sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(foreign_tenant_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_filters_edit_distance_before_result_limit() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("socialpublishllc-{suffix}@lookup.test");
        let close_pubkey = Keys::generate().public_key().to_hex();
        let distant_infixes = ["123", "xyz", "uvw", "456", "789"];
        let mut distant_pubkeys = Vec::with_capacity(distant_infixes.len());

        create_user_with_email(
            &pool,
            &close_pubkey,
            &format!("socialpulishllx-{suffix}@lookup.test"),
        )
        .await;

        for infix in distant_infixes {
            let pubkey = Keys::generate().public_key().to_hex();
            create_user_with_email(
                &pool,
                &pubkey,
                &format!("socialpublishllc{infix}-{suffix}@lookup.test"),
            )
            .await;
            distant_pubkeys.push(pubkey);
        }

        let suggestions = repo.suggest_users_for_admin(&query, 1).await.unwrap();
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].pubkey, close_pubkey);

        cleanup_user(&pool, &close_pubkey).await;
        for pubkey in distant_pubkeys {
            cleanup_user(&pool, &pubkey).await;
        }
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_caps_filtered_fuzzy_results() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let query = format!("fuzzycap{suffix}");
        let mut pubkeys = Vec::new();

        for index in 0..6 {
            let mut variant = query.chars().collect::<Vec<_>>();
            variant[index] = 'q';
            let variant = variant.into_iter().collect::<String>();
            let pubkey = Keys::generate().public_key().to_hex();
            create_user_with_email(&pool, &pubkey, &format!("social{variant}llc@gmail.com")).await;
            pubkeys.push(pubkey);
        }

        let suggestions = repo.suggest_users_for_admin(&query, 1).await.unwrap();
        assert_eq!(suggestions.len(), ADMIN_EMAIL_SUGGESTION_LIMIT);
        assert!(suggestions
            .iter()
            .all(|user| user.match_kind == AdminUserMatchKind::Fuzzy));

        for pubkey in pubkeys {
            cleanup_user(&pool, &pubkey).await;
        }
    }

    #[tokio::test]
    async fn test_suggest_users_for_admin_skips_when_pg_trgm_is_unavailable() {
        let administrative_pool = setup_pool().await;
        let schema = format!("no_trgm_{}", test_suffix());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&administrative_pool)
            .await
            .unwrap();

        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast".to_string());
        let isolated_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .unwrap();
        let mut connection = isolated_pool.acquire().await.unwrap();
        sqlx::query(&format!("SET search_path TO {schema}, pg_catalog"))
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE users (
                pubkey TEXT PRIMARY KEY,
                email TEXT,
                email_verified BOOLEAN,
                username TEXT,
                display_name TEXT,
                vine_id TEXT,
                tenant_id BIGINT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                suspended_reason TEXT,
                verified_minor BOOLEAN NOT NULL DEFAULT FALSE,
                verified_minor_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )",
        )
        .execute(&mut *connection)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE personal_keys (
                user_pubkey TEXT NOT NULL,
                tenant_id BIGINT NOT NULL
            )",
        )
        .execute(&mut *connection)
        .await
        .unwrap();
        // A matching row makes this test fail if the isolated connection ever regains access to
        // pg_trgm. The intended path still fails at query planning and returns no suggestions.
        let matching_pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, email, tenant_id, status)
             VALUES ($1, 'missing@example.com', 1, 'active')",
        )
        .bind(&matching_pubkey)
        .execute(&mut *connection)
        .await
        .unwrap();
        drop(connection);

        let repo = UserRepository::new(isolated_pool.clone());
        let suggestions = repo
            .suggest_users_for_admin("missing@example.com", 1)
            .await
            .expect("missing pg_trgm should disable suggestions");
        assert!(suggestions.is_empty());

        isolated_pool.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&administrative_pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_clear_verified_minor_clears_flag_and_timestamp() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, verified_minor, verified_minor_at, created_at, updated_at) \
             VALUES ($1, 1, TRUE, NOW(), NOW(), NOW())",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        let transitioned = repo.clear_verified_minor(&pubkey, 1).await.unwrap();
        assert!(transitioned, "clearing a set flag is a real transition");

        let VerifiedMinorRow {
            verified_minor,
            verified_minor_at,
        } = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert!(!verified_minor);
        assert!(verified_minor_at.is_none());

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_clear_verified_minor_idempotent_on_already_cleared() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, 1, NOW(), NOW())",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        // A never-minor / already-cleared account clears successfully but is not
        // a real transition, so both calls report `false`.
        assert!(!repo.clear_verified_minor(&pubkey, 1).await.unwrap());
        assert!(!repo.clear_verified_minor(&pubkey, 1).await.unwrap());

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_clear_verified_minor_noop_does_not_bump_updated_at() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        // Never-minor account with a fixed, in-the-past updated_at.
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) \
             VALUES ($1, 1, NOW() - INTERVAL '1 day', NOW() - INTERVAL '1 day')",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        let before: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM users WHERE pubkey = $1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();

        // No-op clear: must not report a transition and must not touch updated_at.
        assert!(!repo.clear_verified_minor(&pubkey, 1).await.unwrap());

        let after: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM users WHERE pubkey = $1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(before, after, "a no-op clear must not bump updated_at");

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_clear_verified_minor_is_tenant_scoped() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        // verified-minor under tenant 1
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, verified_minor, verified_minor_at, created_at, updated_at) \
             VALUES ($1, 1, TRUE, NOW(), NOW(), NOW())",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        // Clearing under a different tenant must not match the row.
        let result = repo.clear_verified_minor(&pubkey, 2).await;
        assert!(matches!(result, Err(RepositoryError::NotFound(_))));

        // Tenant-1 flag is untouched.
        let VerifiedMinorRow {
            verified_minor,
            verified_minor_at,
        } = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert!(
            verified_minor,
            "tenant-1 flag must survive a tenant-2 clear attempt"
        );
        assert!(verified_minor_at.is_some());

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_clear_verified_minor_unknown_pubkey_not_found() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool);
        let pubkey = Keys::generate().public_key().to_hex();

        let result = repo.clear_verified_minor(&pubkey, 1).await;
        assert!(matches!(result, Err(RepositoryError::NotFound(_))));
    }

    async fn insert_email_state_user(
        pool: &PgPool,
        email: Option<&str>,
        email_verified: Option<bool>,
    ) -> String {
        let pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at) \
             VALUES ($1, 1, $2, $3, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(email.map(|e| format!("{}-{}", &pubkey[..8], e)))
        .bind(email_verified)
        .execute(pool)
        .await
        .unwrap();
        pubkey
    }

    async fn email_unconfirmed_for(email: Option<&str>, email_verified: Option<bool>) -> bool {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_email_state_user(&pool, email, email_verified).await;
        let row = repo
            .get_full_admin_status(&pubkey, 1)
            .await
            .unwrap()
            .unwrap();
        cleanup_user(&pool, &pubkey).await;
        row.email_unconfirmed
    }

    #[tokio::test]
    async fn test_admin_status_email_unconfirmed_when_email_and_verified_false() {
        assert!(email_unconfirmed_for(Some("a@example.test"), Some(false)).await);
    }

    #[tokio::test]
    async fn test_admin_status_email_confirmed_when_verified_true() {
        assert!(!email_unconfirmed_for(Some("b@example.test"), Some(true)).await);
    }

    #[tokio::test]
    async fn test_admin_status_email_not_unconfirmed_when_verified_null() {
        assert!(!email_unconfirmed_for(Some("c@example.test"), None).await);
    }

    #[tokio::test]
    async fn test_admin_status_no_email_is_not_unconfirmed_even_when_verified_false() {
        assert!(!email_unconfirmed_for(None, Some(false)).await);
    }

    #[tokio::test]
    async fn test_clear_verified_minor_leaves_status_untouched() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, verified_minor, verified_minor_at, status, suspended_reason, suspended_at, created_at, updated_at) \
             VALUES ($1, 1, TRUE, NOW(), 'suspended', 'age_review', NOW(), NOW(), NOW())",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at) \
             VALUES ($1, $2, 1, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(b"test-encrypted-key".as_slice())
        .execute(&pool)
        .await
        .unwrap();

        assert!(repo.clear_verified_minor(&pubkey, 1).await.unwrap());

        let FullAdminStatusRow {
            status,
            suspended_reason,
            suspended_at,
            verified_minor,
            unclaimed,
            ..
        } = repo
            .get_full_admin_status(&pubkey, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.as_str(), "suspended");
        assert_eq!(suspended_reason.as_deref(), Some("age_review"));
        assert!(suspended_at.is_some());
        assert!(!verified_minor);
        assert!(unclaimed);

        cleanup_user(&pool, &pubkey).await;
    }

    async fn insert_user_row(
        pool: &PgPool,
        pubkey: &str,
        tenant_id: i64,
        minor: bool,
        has_email: bool,
        has_password: bool,
    ) {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, verified_minor, verified_minor_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 THEN NOW() - INTERVAL '1 day' END, NOW() - INTERVAL '1 day', NOW() - INTERVAL '1 day')",
        )
        .bind(pubkey)
        .bind(tenant_id)
        .bind(has_email.then(|| format!("{}@example.test", &pubkey[..16])))
        .bind(has_password.then(|| "$2b$04$placeholderhashplaceholderhashplaceholderha".to_string()))
        .bind(minor)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_set_verified_minor_sets_flag_and_timestamp() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, true, true).await;

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::Set);

        let row = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert!(row.verified_minor);
        assert!(row.verified_minor_at.is_some());
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_already_set_is_noop_and_keeps_timestamp() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, true, true, true).await;
        let (before_at, before_updated): (Option<DateTime<Utc>>, DateTime<Utc>) = sqlx::query_as(
            "SELECT verified_minor_at, updated_at FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::AlreadySet);

        let (after_at, after_updated): (Option<DateTime<Utc>>, DateTime<Utc>) = sqlx::query_as(
            "SELECT verified_minor_at, updated_at FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            before_at, after_at,
            "original verified_minor_at must be preserved"
        );
        assert_eq!(
            before_updated, after_updated,
            "a no-op must not bump updated_at"
        );
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_refuses_credentialless_row() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, false, false).await;
        let before_updated: DateTime<Utc> =
            sqlx::query_scalar("SELECT updated_at FROM users WHERE pubkey = $1 AND tenant_id = 1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::Unclaimed);
        let after_updated: DateTime<Utc> =
            sqlx::query_scalar("SELECT updated_at FROM users WHERE pubkey = $1 AND tenant_id = 1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            before_updated, after_updated,
            "a refused set must not write"
        );
        let row = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert!(
            !row.verified_minor,
            "a credential-less row must not be flagged"
        );
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_onboarded_unclaimed_minor_is_already_set() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, true, false, false).await;

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::AlreadySet);
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_is_tenant_scoped() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, true, true).await;

        let err = repo.set_verified_minor(&pubkey, 999_999).await.unwrap_err();
        assert!(matches!(err, RepositoryError::NotFound(_)));
        let row = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert!(
            !row.verified_minor,
            "another tenant's set must not touch this row"
        );
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_unknown_pubkey_not_found() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        let err = repo.set_verified_minor(&pubkey, 1).await.unwrap_err();
        assert!(matches!(err, RepositoryError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_set_verified_minor_leaves_status_untouched() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, true, true).await;
        sqlx::query(
            "UPDATE users SET status = 'suspended', suspended_reason = 'age_review', suspended_at = NOW() \
             WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();

        let before_suspended_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT suspended_at FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();

        repo.set_verified_minor(&pubkey, 1).await.unwrap();

        let (status, reason, suspended_at): (String, Option<String>, Option<DateTime<Utc>>) =
            sqlx::query_as(
            "SELECT status, suspended_reason, suspended_at FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "suspended");
        assert_eq!(reason.as_deref(), Some("age_review"));
        assert!(before_suspended_at.is_some());
        assert_eq!(suspended_at, before_suspended_at);
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_email_only_row_is_not_credentialless() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, true, false).await;

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::Set);
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_set_verified_minor_password_only_row_is_not_credentialless() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, false, true).await;

        let outcome = repo.set_verified_minor(&pubkey, 1).await.unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::Set);
        cleanup_user(&pool, &pubkey).await;
    }

    /// A concurrent set that commits while ours is blocked on the row lock must read
    /// as AlreadySet (and keep the first writer's timestamp), not as an error.
    #[tokio::test]
    async fn test_set_verified_minor_concurrent_set_reports_already_set() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &pubkey, 1, false, true, true).await;

        let mut tx = pool.begin().await.unwrap();
        let tx_at: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE users SET verified_minor = TRUE, verified_minor_at = NOW(), updated_at = NOW() \
             WHERE pubkey = $1 AND tenant_id = 1 RETURNING verified_minor_at",
        )
        .bind(&pubkey)
        .fetch_one(&mut *tx)
        .await
        .unwrap();

        let racer = tokio::spawn({
            let repo = UserRepository::new(pool.clone());
            let pubkey = pubkey.clone();
            async move { repo.set_verified_minor(&pubkey, 1).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!racer.is_finished(), "the racer must block on the row lock");
        tx.commit().await.unwrap();

        let outcome = racer.await.unwrap().unwrap();
        assert_eq!(outcome, SetVerifiedMinorOutcome::AlreadySet);
        let row = repo.get_verified_minor(&pubkey, 1).await.unwrap().unwrap();
        assert_eq!(row.verified_minor_at, Some(tx_at));
        cleanup_user(&pool, &pubkey).await;
    }

    /// A key rotation that starts while a verified_minor set holds the row must carry the
    /// committed flag to the new identity, not a value it read before the set committed.
    #[tokio::test]
    async fn test_change_key_waits_for_concurrent_verified_minor_set() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let old_pubkey = Keys::generate().public_key().to_hex();
        let new_pubkey = Keys::generate().public_key().to_hex();
        insert_user_row(&pool, &old_pubkey, 1, false, true, true).await;
        let email = format!("{}@example.test", &old_pubkey[..16]);

        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE users SET verified_minor = TRUE, verified_minor_at = NOW(), updated_at = NOW() \
             WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&old_pubkey)
        .execute(&mut *tx)
        .await
        .unwrap();

        let rotation = tokio::spawn({
            let repo = UserRepository::new(pool.clone());
            let (old_pubkey, new_pubkey, email) =
                (old_pubkey.clone(), new_pubkey.clone(), email.clone());
            async move {
                repo.change_key_transaction(
                    &old_pubkey,
                    &new_pubkey,
                    1,
                    &email,
                    "hashed",
                    b"secret",
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !rotation.is_finished(),
            "the rotation must block on the row lock"
        );
        tx.commit().await.unwrap();
        rotation.await.unwrap().unwrap();

        let row = repo
            .get_verified_minor(&new_pubkey, 1)
            .await
            .unwrap()
            .unwrap();
        assert!(
            row.verified_minor,
            "the live account must keep the approval committed during rotation"
        );

        sqlx::query("DELETE FROM personal_keys WHERE user_pubkey = $1")
            .bind(&new_pubkey)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE pubkey = ANY($1)")
            .bind(vec![old_pubkey, new_pubkey])
            .execute(&pool)
            .await
            .unwrap();
    }

    async fn create_bare_user(pool: &PgPool, pubkey: &str) {
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
             VALUES ($1, 1, NOW(), NOW())",
        )
        .bind(pubkey)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_oauth_registration_state_none_for_unknown_user() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool);
        let pubkey = Keys::generate().public_key().to_hex();

        let state = repo.oauth_registration_state(&pubkey, 1).await.unwrap();
        assert!(state.is_none(), "Unknown pubkey should have no state");
    }

    #[tokio::test]
    async fn test_oauth_registration_state_reports_email_and_key_presence() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();

        let bare_pubkey = Keys::generate().public_key().to_hex();
        create_bare_user(&pool, &bare_pubkey).await;

        let full_pubkey = Keys::generate().public_key().to_hex();
        let email = format!("oauth-state-{}@example.com", suffix);
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at)
             VALUES ($1, 1, $2, 'hash', true, NOW(), NOW())",
        )
        .bind(&full_pubkey)
        .bind(&email)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, 1, NOW(), NOW())",
        )
        .bind(&full_pubkey)
        .bind(vec![1_u8, 2, 3])
        .execute(&pool)
        .await
        .unwrap();

        let bare_state = repo
            .oauth_registration_state(&bare_pubkey, 1)
            .await
            .unwrap()
            .expect("bare row should have state");
        assert_eq!(bare_state.email, None);
        assert!(!bare_state.email_verified);
        assert!(!bare_state.has_password_hash);
        assert!(!bare_state.has_personal_key);

        let full_state = repo
            .oauth_registration_state(&full_pubkey, 1)
            .await
            .unwrap()
            .expect("full row should have state");
        assert_eq!(full_state.email.as_deref(), Some(email.as_str()));
        assert!(full_state.email_verified);
        assert!(full_state.has_password_hash);
        assert!(full_state.has_personal_key);

        cleanup_user(&pool, &bare_pubkey).await;
        cleanup_user(&pool, &full_pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_applies_pending_to_bare_row() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let pubkey = Keys::generate().public_key().to_hex();
        let email = format!("oauth-complete-{}@example.com", suffix);
        let token = format!("token-{}", suffix);
        let secret = vec![7_u8; 32];

        create_bare_user(&pool, &pubkey).await;

        repo.complete_pending_oauth_registration(
            &pubkey,
            1,
            &email,
            "hash",
            Some(&token),
            Some(&secret),
        )
        .await
        .unwrap();

        let row: (Option<String>, Option<String>, bool, Option<String>) = sqlx::query_as(
            "SELECT email, password_hash, email_verified, email_verification_token
             FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0.as_deref(), Some(email.as_str()));
        assert_eq!(row.1.as_deref(), Some("hash"));
        assert!(row.2, "email_verified should be set");
        assert_eq!(row.3.as_deref(), Some(token.as_str()));

        let stored_secret: (Vec<u8>,) =
            sqlx::query_as("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored_secret.0, secret);

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_keeps_existing_personal_key() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let pubkey = Keys::generate().public_key().to_hex();
        let email = format!("oauth-keep-key-{}@example.com", suffix);
        let existing_secret = vec![9_u8; 32];

        create_bare_user(&pool, &pubkey).await;
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
             VALUES ($1, $2, 1, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(&existing_secret)
        .execute(&pool)
        .await
        .unwrap();

        repo.complete_pending_oauth_registration(
            &pubkey,
            1,
            &email,
            "hash",
            Some("token"),
            Some(&[1_u8; 32]),
        )
        .await
        .unwrap();

        let keys: Vec<(Vec<u8>,)> =
            sqlx::query_as("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(keys.len(), 1, "existing key must not be duplicated");
        assert_eq!(keys[0].0, existing_secret, "existing key must be preserved");

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_backfill_personal_key_is_idempotent() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = Keys::generate().public_key().to_hex();

        create_bare_user(&pool, &pubkey).await;

        repo.backfill_personal_key(&pubkey, 1, &[1_u8; 32])
            .await
            .unwrap();
        repo.backfill_personal_key(&pubkey, 1, &[2_u8; 32])
            .await
            .unwrap();

        let keys: Vec<(Vec<u8>,)> =
            sqlx::query_as("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(keys.len(), 1, "backfill must not duplicate personal keys");
        assert_eq!(keys[0].0, vec![1_u8; 32], "first key must be preserved");

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_duplicate_email_rolls_back() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let email = format!("oauth-dup-{}@example.com", suffix);

        let owner_pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, created_at, updated_at)
             VALUES ($1, 1, $2, NOW(), NOW())",
        )
        .bind(&owner_pubkey)
        .bind(&email)
        .execute(&pool)
        .await
        .unwrap();

        let pubkey = Keys::generate().public_key().to_hex();
        create_bare_user(&pool, &pubkey).await;

        let result = repo
            .complete_pending_oauth_registration(&pubkey, 1, &email, "hash", Some("token"), None)
            .await;
        assert!(
            matches!(result, Err(RepositoryError::Duplicate)),
            "claiming an owned email must fail with Duplicate, got: {result:?}"
        );

        let row: (Option<String>, bool) = sqlx::query_as(
            "SELECT email, email_verified FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0, None, "failed completion must roll back the email");
        assert!(!row.1, "failed completion must roll back email_verified");

        cleanup_user(&pool, &owner_pubkey).await;
        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_bound_row_returns_duplicate() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let pubkey = Keys::generate().public_key().to_hex();
        let existing_email = format!("oauth-bound-existing-{}@example.com", suffix);
        let pending_email = format!("oauth-bound-pending-{}@example.com", suffix);

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at)
             VALUES ($1, 1, $2, 'existing-hash', true, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(&existing_email)
        .execute(&pool)
        .await
        .unwrap();

        let result = repo
            .complete_pending_oauth_registration(
                &pubkey,
                1,
                &pending_email,
                "pending-hash",
                Some("token"),
                Some(&[1_u8; 32]),
            )
            .await;
        assert!(
            matches!(result, Err(RepositoryError::Duplicate)),
            "completing a row already bound to an email must fail with Duplicate, got: {result:?}"
        );

        let row: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT email, password_hash FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0.as_deref(), Some(existing_email.as_str()));
        assert_eq!(row.1.as_deref(), Some("existing-hash"));

        let key_count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(key_count.0, 0, "failed completion must not insert a key");

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_already_applied_email_is_idempotent() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let pubkey = Keys::generate().public_key().to_hex();
        let email = format!("oauth-applied-{}@example.com", suffix);
        let secret = vec![5_u8; 32];

        // Simulate losing the completion race: a concurrent request already
        // bound the row to the pending email, but the personal key is missing.
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at)
             VALUES ($1, 1, $2, 'existing-hash', true, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(&email)
        .execute(&pool)
        .await
        .unwrap();

        repo.complete_pending_oauth_registration(
            &pubkey,
            1,
            &email,
            "pending-hash",
            Some("token"),
            Some(&secret),
        )
        .await
        .expect("row already bound to the pending email must be treated as success");

        let row: (Option<String>,) =
            sqlx::query_as("SELECT password_hash FROM users WHERE pubkey = $1 AND tenant_id = 1")
                .bind(&pubkey)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            row.0.as_deref(),
            Some("existing-hash"),
            "idempotent completion must not rewrite existing credentials"
        );

        let keys: Vec<(Vec<u8>,)> =
            sqlx::query_as("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(keys.len(), 1, "missing personal key must be backfilled");
        assert_eq!(
            keys[0].0, secret,
            "backfilled key must hold the pending secret"
        );

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_completes_same_email_incomplete_row() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let suffix = test_suffix();
        let pubkey = Keys::generate().public_key().to_hex();
        let email = format!("oauth-incomplete-{}@example.com", suffix);
        let secret = vec![6_u8; 32];

        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, password_hash, email_verified, created_at, updated_at)
             VALUES ($1, 1, $2, NULL, false, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(&email)
        .execute(&pool)
        .await
        .unwrap();

        repo.complete_pending_oauth_registration(
            &pubkey,
            1,
            &email,
            "pending-hash",
            Some("token"),
            Some(&secret),
        )
        .await
        .expect("same-email incomplete row should be completed");

        let row: (Option<String>, Option<String>, bool, Option<String>) = sqlx::query_as(
            "SELECT email, password_hash, email_verified, email_verification_token
             FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(&pubkey)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0.as_deref(), Some(email.as_str()));
        assert_eq!(row.1.as_deref(), Some("pending-hash"));
        assert!(row.2, "same-email row must be marked verified");
        assert_eq!(row.3.as_deref(), Some("token"));

        let keys: Vec<(Vec<u8>,)> =
            sqlx::query_as("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
                .bind(&pubkey)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(keys.len(), 1, "missing personal key must be backfilled");
        assert_eq!(keys[0].0, secret);

        cleanup_user(&pool, &pubkey).await;
    }

    #[tokio::test]
    async fn test_complete_pending_oauth_registration_unknown_user_not_found() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool);
        let pubkey = Keys::generate().public_key().to_hex();

        let result = repo
            .complete_pending_oauth_registration(
                &pubkey,
                1,
                "oauth-missing@example.com",
                "hash",
                Some("token"),
                None,
            )
            .await;
        assert!(
            matches!(result, Err(RepositoryError::NotFound(_))),
            "completing a missing row must fail with NotFound, got: {result:?}"
        );
    }

    /// Inserts an active account with an email, so set_verified_minor accepts it
    /// (a credential-less row is refused as unclaimed). Returns its hex pubkey.
    async fn insert_status_version_user(pool: &PgPool) -> String {
        let pubkey = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, email, created_at, updated_at) \
             VALUES ($1, 1, $2, NOW(), NOW())",
        )
        .bind(&pubkey)
        .bind(format!("status-version-{}@example.test", test_suffix()))
        .execute(pool)
        .await
        .unwrap();
        pubkey
    }

    async fn read_status_version_row(pool: &PgPool, pubkey: &str) -> (String, i64, DateTime<Utc>) {
        sqlx::query_as(
            "SELECT status, status_version, updated_at FROM users WHERE pubkey = $1 AND tenant_id = 1",
        )
        .bind(pubkey)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Every status write the repository applies moves the counter, including a
    /// same-status re-suspend: a status-only compare cannot see that write, which
    /// is the whole reason the counter exists.
    #[tokio::test]
    async fn test_status_write_bumps_status_version() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_status_version_user(&pool).await;
        assert_eq!(read_status_version_row(&pool, &pubkey).await.1, 0);

        let first = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();
        assert_eq!(first.4, 1);
        let second = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();
        assert_eq!(
            second.4, 2,
            "a same-status re-suspend must move the counter"
        );

        let row = repo
            .get_full_admin_status(&pubkey, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status_version, 2);
    }

    /// Writes that do not touch status must leave the counter alone, or a correct
    /// reactivation holding the earlier version would be refused.
    #[tokio::test]
    async fn test_unrelated_write_does_not_bump_status_version() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_status_version_user(&pool).await;
        let (_, _, _, _, version) = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();

        assert_eq!(
            repo.set_verified_minor(&pubkey, 1).await.unwrap(),
            SetVerifiedMinorOutcome::Set
        );
        assert!(repo.clear_verified_minor(&pubkey, 1).await.unwrap());
        sqlx::query("UPDATE users SET email = $2 WHERE pubkey = $1 AND tenant_id = 1")
            .bind(&pubkey)
            .bind(format!(
                "status-version-changed-{}@example.test",
                test_suffix()
            ))
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(read_status_version_row(&pool, &pubkey).await.1, version);
    }

    #[tokio::test]
    async fn test_expected_version_mismatch_writes_nothing() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_status_version_user(&pool).await;
        let (_, _, _, _, stale) = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();
        // The re-suspend keeps the status but moves the counter past `stale`.
        repo.set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();
        let before = read_status_version_row(&pool, &pubkey).await;
        assert_eq!(before.1, stale + 1);

        let result = repo
            .set_user_status_if(
                &pubkey,
                1,
                &UserStatus::Active,
                None,
                Some(&UserStatus::Suspended),
                Some(stale),
            )
            .await
            .unwrap();
        assert!(result.is_none(), "a stale version must write nothing");

        let after = read_status_version_row(&pool, &pubkey).await;
        assert_eq!(
            after, before,
            "status, counter and updated_at must be unchanged"
        );
        assert_eq!(after.0, "suspended");
    }

    #[tokio::test]
    async fn test_expected_version_match_applies_and_returns_next() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_status_version_user(&pool).await;
        let (_, _, _, _, current) = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();

        let (old, new, reason, at, version) = repo
            .set_user_status_if(
                &pubkey,
                1,
                &UserStatus::Active,
                None,
                Some(&UserStatus::Suspended),
                Some(current),
            )
            .await
            .unwrap()
            .expect("a current version must apply");
        assert_eq!(old, UserStatus::Suspended);
        assert_eq!(new, UserStatus::Active);
        assert_eq!(reason, None);
        assert_eq!(at, None);
        assert_eq!(version, current + 1);
        assert_eq!(read_status_version_row(&pool, &pubkey).await.1, current + 1);
    }

    /// The trigger counts a status write that does not bump the counter itself,
    /// same-status writes included: during a rolling deploy an instance from
    /// before this column re-suspends with exactly such a statement.
    #[tokio::test]
    async fn test_raw_status_update_bumped_by_trigger() {
        let pool = setup_pool().await;
        let pubkey = insert_status_version_user(&pool).await;

        sqlx::query("UPDATE users SET status = 'banned' WHERE pubkey = $1 AND tenant_id = 1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(read_status_version_row(&pool, &pubkey).await.1, 1);

        sqlx::query("UPDATE users SET status = 'suspended' WHERE pubkey = $1 AND tenant_id = 1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(read_status_version_row(&pool, &pubkey).await.1, 2);

        sqlx::query("UPDATE users SET status = 'suspended' WHERE pubkey = $1 AND tenant_id = 1")
            .bind(&pubkey)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            read_status_version_row(&pool, &pubkey).await.1,
            3,
            "a same-status raw write must move the counter too"
        );
    }

    /// The version does not replace the status check: a current version with a
    /// wrong `expected` status still writes nothing.
    #[tokio::test]
    async fn test_current_version_with_wrong_expected_status_writes_nothing() {
        let pool = setup_pool().await;
        let repo = UserRepository::new(pool.clone());
        let pubkey = insert_status_version_user(&pool).await;
        let (_, _, _, _, current) = repo
            .set_user_status(&pubkey, 1, &UserStatus::Suspended, Some("moderation"))
            .await
            .unwrap();
        let before = read_status_version_row(&pool, &pubkey).await;

        let result = repo
            .set_user_status_if(
                &pubkey,
                1,
                &UserStatus::Active,
                None,
                Some(&UserStatus::Banned),
                Some(current),
            )
            .await
            .unwrap();

        assert!(
            result.is_none(),
            "a wrong expected status must write nothing"
        );
        assert_eq!(read_status_version_row(&pool, &pubkey).await, before);
    }
}
