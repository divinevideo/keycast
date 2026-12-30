// ABOUTME: Repository module for data access operations
// ABOUTME: Provides abstraction layer between handlers and database

mod admin_audit_event;
mod ap_actor_keys;
mod atproto_oauth_session;
mod auth_event;
mod authorization;
mod claim_token;
mod email_marketing;
mod error;
mod oauth_authorization;
mod oauth_code;
pub mod oauth_device;
mod personal_keys;
mod policy;
mod refresh_token;
mod registered_client;
mod service_account_deletion;
mod service_provisioning_operation;
mod stored_key;
mod support_admin;
mod team;
mod user;
mod user_identity;

pub use admin_audit_event::{AdminAuditEventRecord, AdminAuditEventRepository, AdminAuditEventRow};
pub use ap_actor_keys::{ApActorKeyRow, ApActorKeysRepository};
pub use atproto_oauth_session::{
    AtprotoOAuthSession, AtprotoOAuthSessionRepository, CreateAtprotoOAuthSessionParams,
    IssueAtprotoTokensParams,
};
pub use auth_event::{AuthEventRecord, AuthEventRepository, AuthEventRow};
pub use authorization::AuthorizationRepository;
pub use claim_token::{ClaimTokenRepository, PendingClaimSendState, StagePendingOutcome};
pub use email_marketing::EmailMarketingConsent;
pub use error::RepositoryError;
pub use oauth_authorization::{
    CreateOAuthAuthorizationParams, OAuthAuthorizationRepository, RememberedAuthorization,
};
pub use oauth_code::{
    FinalizedPendingRegistration, MaterializePendingRegistrationOutcome, OAuthCodeData,
    OAuthCodeRepository, PinAttemptRelease, PinAttemptReservation, PinResendSnapshot,
    StoreOAuthCodeParams, StoreOAuthCodeWithRegistrationParams, StoredExchangeCode,
    StoredPendingRegistration,
};
pub use personal_keys::PersonalKeysRepository;
pub use policy::PolicyRepository;
pub use refresh_token::{RefreshTokenBinding, RefreshTokenRepository};
pub use registered_client::{
    test_redirect_pattern, RegisteredClient, RegisteredClientRepository, RegisteredClientUpdate,
};
pub use service_account_deletion::{
    verify_deletion_binding, RetentionCompactionStatus, ServiceAccountDeletionOutcome,
    ServiceAccountDeletionRecord, ServiceAccountDeletionReplay, ServiceAccountDeletionRepository,
    ServiceAccountDeletionRow, ServiceAccountDeletionTombstone,
};
pub use service_provisioning_operation::{
    verify_provisioning_fingerprint, ProvisioningCompactionAcknowledgement,
    ServiceProvisioningOperationRecord, ServiceProvisioningOperationReplay,
    ServiceProvisioningOperationRepository, ServiceProvisioningOperationRow,
    ServiceProvisioningOperationTombstone,
};
pub use stored_key::StoredKeyRepository;
pub use support_admin::{SupportAdminRepository, SupportAdminRow};
pub use team::TeamRepository;
pub use user::{
    og_diviner_cutoff, AccountDeletionOutcome, AccountStatusRow, AccountStatusWithMinorRow,
    AdminUserDetails, AdminUserLookup, AdminUserMatchKind, ClaimConsumeOutcome, ConditionalWrite,
    DeleteAccountResult, FinalizeEmailOutcome, FullAdminStatusRow, KeyEgressPolicyRow,
    PendingEmailChange, PendingEmailSide, PubkeyEmailConfirmation,
    RecordEmailMarketingConsentOutcome, ResetVineClaimOutcome, ResetVineClaimResult,
    SetVerifiedMinorOutcome, UserRepository, VerificationTokenData, VerifiedMinorRow,
};
pub use user_identity::{
    CreateSocialAccountOutcome, EmailMatch, LinkSocialIdentityOutcome, LinkedIdentity,
    NewSocialAccount, UserIdentityRepository,
};
