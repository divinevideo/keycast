// ABOUTME: Repository-level integration tests for admin CRUD on registered_clients
// ABOUTME: Verifies list/create/update/delete, per-tenant scoping, uniqueness, and validation

mod common;

use keycast_core::repositories::{RegisteredClient, RegisteredClientRepository, RepositoryError};

const TENANT_A: i64 = 1;
// Tenant B uses an id that does not exist as a real tenant FK; the
// registered_clients table has no FK on tenant_id (see migration 0008),
// so any integer is acceptable here.
const TENANT_B: i64 = 999;

/// Build a repository whose test setup clears the listed client_ids.
/// This prevents cross-test interference in parallel/repeated test execution
/// against a shared database: each test cleans up exactly what it will create.
/// Callers pass every client_id they will insert so that re-running the suite
/// (which leaves rows behind) does not collide on the unique (tenant_id,
/// client_id) constraint.
async fn fresh_repo(client_ids: &[&str]) -> RegisteredClientRepository {
    let pool = common::setup_test_db().await;
    for cid in client_ids {
        sqlx::query("DELETE FROM registered_clients WHERE client_id = $1")
            .bind(cid)
            .execute(&pool)
            .await
            .unwrap();
    }
    RegisteredClientRepository::new(pool)
}

#[tokio::test]
async fn create_then_list_returns_row_for_tenant() {
    let repo = fresh_repo(&["test-client-1"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-client-1",
            "Test Client 1",
            &[
                "https://app.example.com/cb".to_string(),
                "https://*.preview.example.com/cb".to_string(),
            ],
            false,
        )
        .await
        .unwrap();

    assert_eq!(created.tenant_id, TENANT_A);
    assert_eq!(created.client_id, "test-client-1");
    assert_eq!(created.name, "Test Client 1");
    assert_eq!(created.allowed_redirect_uris.len(), 2);
    assert!(!created.is_trusted);

    let listed = repo.list(TENANT_A).await.unwrap();
    assert!(
        listed.iter().any(|c| c.client_id == "test-client-1"),
        "newly created client should appear in list for tenant"
    );
}

#[tokio::test]
async fn list_is_scoped_per_tenant() {
    let repo = fresh_repo(&["tenant-a-client-x", "tenant-b-client-x"]).await;

    repo.create(
        TENANT_A,
        "tenant-a-client-x",
        "A",
        &["https://a.example.com/cb".to_string()],
        false,
    )
    .await
    .unwrap();
    repo.create(
        TENANT_B,
        "tenant-b-client-x",
        "B",
        &["https://b.example.com/cb".to_string()],
        false,
    )
    .await
    .unwrap();

    let a_list = repo.list(TENANT_A).await.unwrap();
    let b_list = repo.list(TENANT_B).await.unwrap();

    assert!(a_list.iter().any(|c| c.client_id == "tenant-a-client-x"));
    assert!(!a_list.iter().any(|c| c.client_id == "tenant-b-client-x"));

    assert!(b_list.iter().any(|c| c.client_id == "tenant-b-client-x"));
    assert!(!b_list.iter().any(|c| c.client_id == "tenant-a-client-x"));
}

#[tokio::test]
async fn create_duplicate_client_id_for_same_tenant_errors() {
    let repo = fresh_repo(&["test-dup"]).await;

    repo.create(
        TENANT_A,
        "test-dup",
        "First",
        &["https://example.com/cb".to_string()],
        false,
    )
    .await
    .unwrap();

    let err = repo
        .create(
            TENANT_A,
            "test-dup",
            "Second",
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Duplicate),
        "expected Duplicate, got {:?}",
        err
    );
}

#[tokio::test]
async fn create_same_client_id_different_tenants_succeeds() {
    let repo = fresh_repo(&["test-shared-id"]).await;

    repo.create(
        TENANT_A,
        "test-shared-id",
        "A version",
        &["https://a.example.com/cb".to_string()],
        false,
    )
    .await
    .unwrap();
    repo.create(
        TENANT_B,
        "test-shared-id",
        "B version",
        &["https://b.example.com/cb".to_string()],
        false,
    )
    .await
    .expect("same client_id under a different tenant must be allowed");
}

#[tokio::test]
async fn create_rejects_empty_redirect_uris() {
    let repo = fresh_repo(&["test-empty-uris"]).await;

    let err = repo
        .create(
            TENANT_A,
            "test-empty-uris",
            "X",
            &Vec::<String>::new(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Integrity(_)),
        "expected Integrity (validation) error, got {:?}",
        err
    );
}

#[tokio::test]
async fn create_rejects_empty_client_id() {
    let repo = fresh_repo(&["test-empty-id"]).await;

    let err = repo
        .create(
            TENANT_A,
            "",
            "X",
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Integrity(_)),
        "expected Integrity (validation) error, got {:?}",
        err
    );
}

#[tokio::test]
async fn create_rejects_empty_name() {
    let repo = fresh_repo(&["test-empty-name"]).await;

    let err = repo
        .create(
            TENANT_A,
            "test-empty-name",
            "   ", // whitespace-only name
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Integrity(_)),
        "expected Integrity (validation) error for empty-after-trim name, got {:?}",
        err
    );
}

#[tokio::test]
async fn create_rejects_multiple_asterisks_in_pattern() {
    let repo = fresh_repo(&["test-multi-star"]).await;

    let err = repo
        .create(
            TENANT_A,
            "test-multi-star",
            "Test",
            &["https://*.foo.com/*/cb".to_string()],
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Integrity(_)),
        "expected Integrity for multiple asterisks, got {:?}",
        err
    );
}

#[tokio::test]
async fn update_renames_and_replaces_uris() {
    let repo = fresh_repo(&["test-update"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-update",
            "Original",
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    let updated = repo
        .update(
            created.id,
            TENANT_A,
            Some("Renamed"),
            Some(&[
                "https://example.com/cb".to_string(),
                "https://*.preview.example.com/cb".to_string(),
            ]),
            None,
        )
        .await
        .unwrap();

    assert_eq!(updated.after.name, "Renamed");
    assert_eq!(updated.after.allowed_redirect_uris.len(), 2);
    assert!(updated.after.updated_at >= created.updated_at);
}

#[tokio::test]
async fn update_cannot_cross_tenants() {
    let repo = fresh_repo(&["test-cross-tenant"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-cross-tenant",
            "A",
            &["https://a.example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    // Attempting to update from a different tenant id MUST return NotFound
    let err = repo
        .update(created.id, TENANT_B, Some("hijacked"), None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::NotFound(_)),
        "expected NotFound across tenants, got {:?}",
        err
    );
}

#[tokio::test]
async fn update_rejects_empty_redirect_uris() {
    let repo = fresh_repo(&["test-update-empty"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-update-empty",
            "X",
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    let err = repo
        .update(
            created.id,
            TENANT_A,
            None,
            Some(&Vec::<String>::new()),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RepositoryError::Integrity(_)),
        "expected Integrity (validation) error, got {:?}",
        err
    );
}

#[tokio::test]
async fn delete_removes_row_and_is_tenant_scoped() {
    let repo = fresh_repo(&["test-delete"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-delete",
            "X",
            &["https://example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    // Wrong tenant: should not delete and should report NotFound
    let err = repo.delete(created.id, TENANT_B).await.unwrap_err();
    assert!(
        matches!(err, RepositoryError::NotFound(_)),
        "expected NotFound across tenants, got {:?}",
        err
    );

    // Right tenant: deletes
    repo.delete(created.id, TENANT_A).await.unwrap();

    let listed = repo.list(TENANT_A).await.unwrap();
    assert!(!listed.iter().any(|c: &RegisteredClient| c.id == created.id));
}

#[test]
fn test_pattern_matches_exact_uri() {
    use keycast_core::repositories::test_redirect_pattern;
    assert!(test_redirect_pattern(
        "https://app.example.com/cb",
        "https://app.example.com/cb"
    ));
    assert!(!test_redirect_pattern(
        "https://app.example.com/cb",
        "https://evil.com/cb"
    ));
}

#[test]
fn test_pattern_matches_wildcard_subdomain() {
    use keycast_core::repositories::test_redirect_pattern;
    assert!(test_redirect_pattern(
        "https://*.example.com/cb",
        "https://staging.example.com/cb"
    ));
    // Wildcard segment cannot contain '/'
    assert!(!test_redirect_pattern(
        "https://*.example.com/cb",
        "https://evil.com/.example.com/cb"
    ));
}

#[tokio::test]
async fn create_trims_redirect_uri_whitespace() {
    let repo = fresh_repo(&["test-whitespace-client"]).await;

    // Create with whitespace around URI - should be trimmed automatically
    let created = repo
        .create(
            TENANT_A,
            "test-whitespace-client",
            "Test",
            &[" https://app.example.com/cb ".to_string()],
            false,
        )
        .await
        .unwrap();

    // The stored URI should be trimmed (not have surrounding whitespace)
    assert_eq!(created.allowed_redirect_uris.len(), 1);
    assert_eq!(
        created.allowed_redirect_uris[0], "https://app.example.com/cb",
        "redirect URIs should be trimmed before persisting"
    );
}

#[tokio::test]
async fn update_trims_redirect_uri_whitespace() {
    let repo = fresh_repo(&["test-update-trim-client"]).await;

    // Create with proper URIs
    let created = repo
        .create(
            TENANT_A,
            "test-update-trim-client",
            "Test",
            &["https://app.example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    // Update with whitespace URI - should be trimmed automatically
    let updated = repo
        .update(
            created.id,
            TENANT_A,
            None,
            Some(&[" https://new.example.com/cb ".to_string()]),
            None,
        )
        .await
        .unwrap();

    assert_eq!(updated.after.allowed_redirect_uris.len(), 1);
    assert_eq!(
        updated.after.allowed_redirect_uris[0], "https://new.example.com/cb",
        "redirect URIs should be trimmed on update"
    );
}

#[tokio::test]
async fn update_returns_before_and_after_snapshots() {
    let repo = fresh_repo(&["test-update-before-after"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-update-before-after",
            "Original",
            &["https://before.example.com/cb".to_string()],
            false,
        )
        .await
        .unwrap();

    let update = repo
        .update(
            created.id,
            TENANT_A,
            Some("Renamed"),
            Some(&["https://after.example.com/cb".to_string()]),
            Some(true),
        )
        .await
        .unwrap();

    // Pre-image carries the original state captured before the UPDATE applied.
    assert_eq!(update.before.id, created.id);
    assert_eq!(update.before.tenant_id, TENANT_A);
    assert_eq!(update.before.client_id, "test-update-before-after");
    assert_eq!(update.before.name, "Original");
    assert!(!update.before.is_trusted);
    assert_eq!(
        update.before.allowed_redirect_uris,
        vec!["https://before.example.com/cb".to_string()]
    );

    // Post-image carries the new state.
    assert_eq!(update.after.id, created.id);
    assert_eq!(update.after.tenant_id, TENANT_A);
    assert_eq!(update.after.client_id, "test-update-before-after");
    assert_eq!(update.after.name, "Renamed");
    assert!(update.after.is_trusted);
    assert_eq!(
        update.after.allowed_redirect_uris,
        vec!["https://after.example.com/cb".to_string()]
    );

    // The CTE uses NOW() in the UPDATE so updated_at must advance.
    assert!(update.after.updated_at >= update.before.updated_at);
}

#[tokio::test]
async fn delete_returns_deleted_row_for_audit() {
    let repo = fresh_repo(&["test-delete-returning"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-delete-returning",
            "Returning Test",
            &["https://example.com/cb".to_string()],
            true,
        )
        .await
        .unwrap();

    let deleted = repo.delete(created.id, TENANT_A).await.unwrap();

    assert_eq!(deleted.id, created.id);
    assert_eq!(deleted.tenant_id, TENANT_A);
    assert_eq!(deleted.client_id, "test-delete-returning");
    assert_eq!(deleted.name, "Returning Test");
    assert!(deleted.is_trusted);
    assert_eq!(
        deleted.allowed_redirect_uris,
        vec!["https://example.com/cb".to_string()]
    );

    // And the row really is gone.
    let listed = repo.list(TENANT_A).await.unwrap();
    assert!(!listed.iter().any(|c| c.id == created.id));
}

#[tokio::test]
async fn find_by_client_id_returns_row_with_is_trusted_and_scopes_by_tenant() {
    let repo = fresh_repo(&["test-find-by-id"]).await;

    let created = repo
        .create(
            TENANT_A,
            "test-find-by-id",
            "Trusted Display Name",
            &["https://trusted.example.com/cb".to_string()],
            true,
        )
        .await
        .unwrap();

    let found = repo
        .find_by_client_id("test-find-by-id", TENANT_A)
        .await
        .unwrap()
        .expect("client should be found in owning tenant");
    assert_eq!(found.id, created.id);
    assert_eq!(found.name, "Trusted Display Name");
    assert!(found.is_trusted);

    assert!(
        repo.find_by_client_id("test-find-by-id", TENANT_B)
            .await
            .unwrap()
            .is_none(),
        "find_by_client_id must be tenant-scoped"
    );
    assert!(repo
        .find_by_client_id("nonexistent-client", TENANT_A)
        .await
        .unwrap()
        .is_none());
}
