# Coding-Box Rules for divinevideo/keycast

## Repository Layout

`keycast` is a Rust workspace implementing Divine's NIP-46 remote signer, OAuth and key-management API, and cluster routing services.

- `core/`: shared Nostr cryptography (`nip04`, `nip44`, `nip46`, `nip49`, `nip59`), encryption, key derivation, and database models (`keycast_core`).
- `api/`: Axum HTTP API for authentication, OAuth authorizations, teams, and bunker endpoints (`keycast_api`).
- `signer/`: NIP-46 bunker signing daemon (`keycast_signer`).
- `keycast/`: unified server binary wiring API and signer services.
- `cluster-hashring/`: consistent-hashing ring coordination for multi-instance signer routing.
- `database/migrations/`: SQLx PostgreSQL migrations.
- `web/`, `keycast-login/`, `e2e/`: TypeScript frontend packages and Playwright end-to-end tests (not run in the Rust Coding-Box container).

## Toolchain and Offline Environment

- Rust toolchain is pinned to `1.93.0` via `rust-toolchain.toml`.
- Phase-1 baseline seeding installs `rustup toolchain install 1.93.0 --profile minimal --component rustfmt --component clippy` and runs `cargo fetch --locked` into `/opt/cargo-home`.
- Phase-2 coder turns and declared checks run offline (`enableInternet: false`, `CARGO_NET_OFFLINE=true`) as unprivileged users with ephemeral loopback PostgreSQL (`DATABASE_URL`, `TEST_DATABASE_URL`, `PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE`) and Redis (`REDIS_URL`, `REDIS_HOST`, `REDIS_PORT`).
- Always pass `--offline` to Cargo commands inside Coding-Box so Cargo resolves strictly from the seeded cache.
- Do not invoke `bun`, `sqlx-cli`, Docker Compose, or Playwright commands inside Coding-Box checks; those require external runtimes or network access.

## Verification Order and Fail-Fast Expectations

Declared checks run in fastest-first order and stop at the first failure:

1. `fmt`: `cargo fmt --all -- --check` verifies rustfmt formatting across all workspace crates without mutating files.
2. `clippy`: `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings -A deprecated` enforces lint-clean builds matching CI.
3. `test`: `cargo test --workspace --offline` runs the workspace unit test suite.

While iterating, narrow to the affected crate (`cargo test -p keycast_core --offline`), then run the full declared check sequence before finishing.

## Protected Files and Security Boundaries

- Never edit protected config or migration files (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `database/migrations/**`) to weaken or silence a check; explain any necessary edit in the pull request summary.
- Adding new unit or regression tests inside crate `src/` modules or new test files is encouraged and is not blocked by `protectedTestPaths`.
- Handle cryptographic keys, master keys, OAuth tokens, and user secrets through `secrecy` and `zeroize`; never log secret values, `nsec` keys, or raw bearer tokens in `tracing` events or error messages.
- Preserve existing SQLx schema compatibility and never modify applied migrations under `database/migrations/`.
- Follow Conventional Commit titles (`feat:`, `fix:`, `chore:`, `refactor:`, `test:`, `docs:`) because `.github/workflows/semantic_pr.yml` enforces semantic pull request titles in CI.
