#![cfg(feature = "integration-tests")]
// ABOUTME: Tests that the seeded `send-only` policy can send private messages and
// ABOUTME: post comments, and nothing else, from a migrated database.

use keycast_core::repositories::PolicyRepository;
use keycast_core::traits::CustomPermission;
use nostr_sdk::{Keys, Kind, Tag, Timestamp, UnsignedEvent};
use sqlx::PgPool;

const MIGRATION: &str =
    include_str!("../../database/migrations/20261225120000_add_send_only_policy.sql");

async fn send_only(pool: &PgPool) -> Box<dyn CustomPermission> {
    let policy = PolicyRepository::new(pool.clone())
        .find_by_slug("send-only")
        .await
        .expect("the send-only policy is seeded");
    let mut permissions = policy.permissions(pool).await.expect("permissions load");
    assert_eq!(permissions.len(), 1);
    permissions
        .remove(0)
        .to_custom_permission()
        .expect("known permission")
}

#[sqlx::test(migrations = "../database/migrations")]
async fn signs_only_message_seals_and_comments(pool: PgPool) {
    let permission = send_only(&pool).await;
    let pubkey = Keys::generate().public_key();
    let allowed: Vec<u16> = (0..=u16::MAX)
        .filter(|kind| {
            permission.can_sign(&UnsignedEvent::new(
                pubkey,
                Timestamp::from(1),
                Kind::from(*kind),
                Vec::<Tag>::new(),
                "",
            ))
        })
        .collect();
    assert_eq!(allowed, [13, 1111]);
    assert!(!permission.can_sign_creator_binding(b"{}"));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn encrypts_but_never_decrypts(pool: PgPool) {
    let permission = send_only(&pool).await;
    let (us, them) = (Keys::generate().public_key(), Keys::generate().public_key());
    assert!(permission.can_encrypt("hello", &us, &them));
    assert!(!permission.can_decrypt("ciphertext", &them, &us));
}

#[sqlx::test(migrations = "../database/migrations")]
async fn is_listed_with_accurate_consent_text(pool: PgPool) {
    let policies = PolicyRepository::new(pool.clone())
        .list_public()
        .await
        .expect("policies load");
    let slugs: Vec<_> = policies.iter().filter_map(|p| p.slug.as_deref()).collect();
    assert_eq!(slugs, ["full", "readonly", "send-only", "social", "wallet"]);

    let policy = policies
        .iter()
        .find(|p| p.slug.as_deref() == Some("send-only"))
        .unwrap();
    let displays = policy
        .permission_displays(&pool)
        .await
        .expect("displays load");
    assert_eq!(
        displays[0].description,
        "Send private messages, Post comments. Cannot read private messages"
    );
}

#[sqlx::test(migrations = "../database/migrations")]
async fn migration_is_safe_to_run_again(pool: PgPool) {
    sqlx::raw_sql(MIGRATION)
        .execute(&pool)
        .await
        .expect("migration runs again");
    send_only(&pool).await;
    let policies: i64 =
        sqlx::query_scalar("SELECT count(*) FROM policies WHERE slug = 'send-only'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(policies, 1);
}
