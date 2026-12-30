#![cfg(feature = "integration-tests")]

use sqlx::PgPool;

#[sqlx::test(migrations = "../database/migrations")]
async fn signup_indexes_are_usable_after_migrations(pool: PgPool) {
    for (name, keys, predicate) in [
        ("idx_users_tenant_created_at", "tenant_id, created_at", None),
        (
            "idx_users_legacy_signup_created_at",
            "created_at",
            Some("((password_hash IS NULL) AND (vine_id IS NULL) AND (email IS NOT NULL))"),
        ),
    ] {
        let (definition, filter): (String, Option<String>) = sqlx::query_as(
            "SELECT pg_get_indexdef(indexrelid), pg_get_expr(indpred, indrelid)
             FROM pg_index
             WHERE indrelid = 'public.users'::regclass
               AND indexrelid = to_regclass($1)
               AND indisvalid AND indisready",
        )
        .bind(format!("public.{name}"))
        .fetch_optional(&pool)
        .await
        .expect("inspect users indexes")
        .unwrap_or_else(|| panic!("{name} is missing or unusable"));

        assert!(
            definition.contains(&format!("USING btree ({keys})")),
            "{definition}"
        );
        assert_eq!(filter.as_deref(), predicate, "{name}");
    }
}
