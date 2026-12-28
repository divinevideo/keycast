#![cfg(feature = "integration-tests")]
// ABOUTME: Tests the event kinds the seeded `social` policy lets an app sign, and
// ABOUTME: how its consent text describes them, from a migrated database.

use keycast_core::traits::CustomPermission;
use keycast_core::types::policy::Policy;
use nostr_sdk::{Keys, Kind, Tag, Timestamp, UnsignedEvent};
use sqlx::PgPool;

async fn social_policy_row(pool: &PgPool) -> Policy {
    sqlx::query_as::<_, Policy>(
        "SELECT id, name, team_id, created_at, updated_at, slug, display_name, description
         FROM policies WHERE slug = 'social' AND team_id IS NULL",
    )
    .fetch_one(pool)
    .await
    .expect("the social policy is seeded")
}

async fn social_policy(pool: &PgPool) -> Vec<Box<dyn CustomPermission>> {
    social_policy_row(pool)
        .await
        .permissions(pool)
        .await
        .expect("social policy permissions load")
        .iter()
        .map(|p| p.to_custom_permission().expect("known permission"))
        .collect()
}

// Signing requires every permission on the policy to allow the event. An empty
// list counts as refused here, though signing treats it as allowing everything,
// so the refusal checks below can't pass on a policy that failed to load.
fn allows(permissions: &[Box<dyn CustomPermission>], kind: u16) -> bool {
    let event = UnsignedEvent::new(
        Keys::generate().public_key(),
        Timestamp::now(),
        Kind::from(kind),
        Vec::<Tag>::new(),
        "",
    );
    !permissions.is_empty() && permissions.iter().all(|p| p.can_sign(&event))
}

// Kind 10011 is the NIP-39 list where people publish their linked accounts.
#[sqlx::test(migrations = "../database/migrations")]
async fn social_policy_allows_the_linked_accounts_list(pool: PgPool) {
    let permissions = social_policy(&pool).await;
    assert!(allows(&permissions, 10011));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn social_policy_keeps_its_other_kinds_and_limits(pool: PgPool) {
    let permissions = social_policy(&pool).await;
    // These mirror the seeded social policy; change them with any deliberate
    // change to what it allows.
    for kind in [0, 1, 3, 4, 7, 44, 1059, 9735, 22242] {
        assert!(
            allows(&permissions, kind),
            "kind {kind} should stay allowed"
        );
    }
    for kind in [5, 10002, 30023] {
        assert!(
            !allows(&permissions, kind),
            "kind {kind} should stay refused"
        );
    }
}

const LINKED_ACCOUNTS_MIGRATION: &str = include_str!(
    "../../database/migrations/20261007120000_social_policy_allows_linked_accounts.sql"
);

async fn social_messaging_config(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT config FROM permissions WHERE identifier = 'allowed_kinds_social_messaging'",
    )
    .fetch_one(pool)
    .await
    .expect("social messaging permission exists")
}

#[sqlx::test(migrations = "../database/migrations")]
async fn linked_accounts_migration_is_safe_to_run_again(pool: PgPool) {
    let before = social_messaging_config(&pool).await;
    sqlx::raw_sql(LINKED_ACCOUNTS_MIGRATION)
        .execute(&pool)
        .await
        .expect("migration runs again");
    assert_eq!(social_messaging_config(&pool).await, before);
}

// A missing or null allowed_kinds means any kind; the migration must not narrow that.
#[sqlx::test(migrations = "../database/migrations")]
async fn linked_accounts_migration_leaves_an_unrestricted_permission_alone(pool: PgPool) {
    for unrestricted in [r#"{"allowed_kinds": null}"#, "{}"] {
        sqlx::query(
            "UPDATE permissions SET config = $1
             WHERE identifier = 'allowed_kinds_social_messaging'",
        )
        .bind(unrestricted)
        .execute(&pool)
        .await
        .expect("permission reset to unrestricted");
        sqlx::raw_sql(LINKED_ACCOUNTS_MIGRATION)
            .execute(&pool)
            .await
            .expect("migration runs");
        assert_eq!(social_messaging_config(&pool).await, unrestricted);
        assert!(allows(&social_policy(&pool).await, 30023));
    }
}

// The consent screen lists what a social app can do; linked accounts get their own line.
#[sqlx::test(migrations = "../database/migrations")]
async fn social_policy_consent_text_names_linked_accounts(pool: PgPool) {
    let displays = social_policy_row(&pool)
        .await
        .permission_displays(&pool)
        .await
        .expect("social policy displays load");
    let abilities: Vec<&str> = displays
        .iter()
        .flat_map(|d| d.description.split(", "))
        .collect();
    assert!(
        abilities.contains(&"Update your linked accounts"),
        "consent text: {abilities:?}"
    );
}

const COMMENTS_MIGRATION: &str =
    include_str!("../../database/migrations/20261223120000_social_policy_allows_comments.sql");

async fn permission_config(pool: &PgPool, identifier: &str) -> String {
    sqlx::query_scalar("SELECT config FROM permissions WHERE identifier = $1")
        .bind(identifier)
        .fetch_one(pool)
        .await
        .expect("permission exists")
}

// Kind 1111 is NIP-22 comments.
#[sqlx::test(migrations = "../database/migrations")]
async fn social_policy_allows_nip22_comments(pool: PgPool) {
    let permissions = social_policy(&pool).await;
    assert!(allows(&permissions, 1111));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn social_permission_allows_nip22_comments(pool: PgPool) {
    let permission = sqlx::query_as::<_, keycast_core::types::permission::Permission>(
        "SELECT id, identifier, config, created_at, updated_at
         FROM permissions WHERE identifier = 'allowed_kinds_social'",
    )
    .fetch_one(&pool)
    .await
    .expect("allowed_kinds_social permission is seeded");
    let custom = permission
        .to_custom_permission()
        .expect("known allowed_kinds permission");
    assert!(allows(&[custom], 1111));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn comments_migration_is_safe_to_run_again(pool: PgPool) {
    let before_messaging = permission_config(&pool, "allowed_kinds_social_messaging").await;
    let before_social = permission_config(&pool, "allowed_kinds_social").await;
    sqlx::raw_sql(COMMENTS_MIGRATION)
        .execute(&pool)
        .await
        .expect("migration runs again");
    assert_eq!(
        permission_config(&pool, "allowed_kinds_social_messaging").await,
        before_messaging
    );
    assert_eq!(
        permission_config(&pool, "allowed_kinds_social").await,
        before_social
    );
}

// A missing or null allowed_kinds means any kind; the migration must not narrow that.
#[sqlx::test(migrations = "../database/migrations")]
async fn comments_migration_leaves_unrestricted_permissions_alone(pool: PgPool) {
    for identifier in ["allowed_kinds_social_messaging", "allowed_kinds_social"] {
        for unrestricted in [r#"{"allowed_kinds": null}"#, "{}"] {
            sqlx::query("UPDATE permissions SET config = $1 WHERE identifier = $2")
                .bind(unrestricted)
                .bind(identifier)
                .execute(&pool)
                .await
                .expect("permission reset to unrestricted");
            sqlx::raw_sql(COMMENTS_MIGRATION)
                .execute(&pool)
                .await
                .expect("migration runs");
            assert_eq!(permission_config(&pool, identifier).await, unrestricted);
        }
    }
    assert!(allows(&social_policy(&pool).await, 30023));
}

// The consent screen lists what a social app can do; NIP-22 comments get their own label.
#[sqlx::test(migrations = "../database/migrations")]
async fn social_policy_consent_text_names_comments(pool: PgPool) {
    let displays = social_policy_row(&pool)
        .await
        .permission_displays(&pool)
        .await
        .expect("social policy displays load");
    let abilities: Vec<&str> = displays
        .iter()
        .flat_map(|d| d.description.split(", "))
        .collect();
    assert!(
        abilities.contains(&"Post comments"),
        "consent text: {abilities:?}"
    );
}
