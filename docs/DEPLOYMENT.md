# Keycast Deployment & Operations Guide

Keycast is mid-migration from the current production Cloud Run service to the shared GKE/ArgoCD platform.

| Environment | Current runtime | Deploy path |
|-------------|-----------------|-------------|
| production (`login.divine.video`) | Cloud Run service `keycast` in `openvine-co`, `us-central1` | `bun run deploy` -> Cloud Build -> Cloud Run |
| staging (`login.staging.divine.video`) | GKE | GitHub Actions -> `divine-iac-coreconfig` dispatch/PR -> ArgoCD |
| poc (`login.poc.dvines.org`) | GKE | GitHub Actions -> `divine-iac-coreconfig` dispatch/PR -> ArgoCD |

The `divine-iac-coreconfig` repo has a staged production overlay for Keycast, but Cloud Run remains authoritative for production traffic until the migration is explicitly completed. Do not use the production overlay's pinned image tag as proof of what is serving `login.divine.video` today.

The former test environment has been decommissioned in the current GKE workflow. Older docs that mention `dv-platform-test` or a `test` overlay are historical unless the IaC repo reintroduces that environment.

---

## System shape

| Component | Purpose | Notes |
|-----------|---------|-------|
| PostgreSQL | Stores encrypted user keys and auth state | Cloud Run production uses Cloud SQL; GKE envs use the platform database setup from IaC. |
| KMS provider | Holds the master encryption key | Production uses GCP KMS through `USE_GCP_KMS=true`; the binary also supports explicit `KMS_PROVIDER=file`, `gcp`, or `aws`. |
| Redis | Cluster coordination | Used for hashring membership, heartbeats, and Pub/Sub. Redis is not used for plaintext secrets. |
| In-memory handler cache | Caches decrypted handlers per instance/pod | Session affinity materially improves cache hit rate and KMS latency/cost. |

Two request paths matter operationally:

1. HTTP API/RPC requests land on the web/API server and use the per-instance handler cache.
2. NIP-46 signer traffic arrives through relay connections; all instances subscribe to the relay set, and the Redis-backed hashring decides which instance processes each request.

Plaintext key material must stay inside the `core` key-manager abstractions and live process memory only.

---

## Production: Cloud Run

Production is deployed with:

```bash
bun run deploy
```

That script runs the clean-source preflight, then `scripts/cloudrun-release.py submit`, which captures the `keycast` service's `metadata.resourceVersion` and submits `cloudbuild.yaml` to project `openvine-co` with it. `bun run deploy:gcp` is the same command. It needs `git`, `gcloud`, and `python3`.

### Cloud Build sequence

Current `cloudbuild.yaml` does the following:

1. Before submitting, `bun run deploy` checks that the uploaded source matches the current Git commit. `scripts/cloudrun-release.py submit` then takes the service's resource version: `KEYCAST_SERVICE_RESOURCE_VERSION` when set (the GitHub workflow passes the one it checked), otherwise the live one. It refuses to submit if the service has moved past that version, a rollout is in progress, the traffic routes are not ones a release keeps (see [Traffic routes](#traffic-routes)), the service or `keycast-migrate` carries a Binary Authorization breakglass annotation, `keycast-migrate` is not a single-container job running either `keycast:latest` (before the first release) or an earlier release's `keycast:<sha>-<build-id>@sha256:…` with the migration guard (after it), the job sets `CLOUD_RUN_EXECUTION` itself, an execution of `keycast-migrate` is unfinished, or any Cloud Build build that pushes to the keycast image repository is pending, queued, or working (see [Build drain](#build-drain)). It submits to the global Cloud Build region (`--region=global`) and passes the full commit SHA as `COMMIT_SHA` and the resource version as `_SERVICE_RESOURCE_VERSION`. Only `--async` and `--format=value(id)` may be added after `bun run deploy --`.
2. Builds the Docker image and tags it as both `us-central1-docker.pkg.dev/${PROJECT_ID}/docker/keycast:${COMMIT_SHA}-${BUILD_ID}` and `:latest`.
3. Pushes the commit-and-build tag only. Each build has its own; rebuilding the same commit gets a new Cloud Build ID, preserving earlier build tags for rollback.
4. `plan`: resolves the digest the unique tag was pushed as, verifies the live service is still at the captured resource version, and renders the service with `gcloud beta run deploy --dry-run --format=json`, the production flags in `cloudbuild.yaml`, and `--image=<tag>@<digest>`. The dry run is validated by Cloud Run and changes nothing. The step re-verifies the live service against the captured resource version, strips output-only fields, pins the captured resource version on the planned service (since Cloud Run's `--dry-run` returns a simulated or omitted `resourceVersion`), checks the result (the `keycast` service in `us-central1`, one container running exactly that `tag@digest`, exactly the traffic routes the service has now, no breakglass annotation, and the captured resource version), repeats the checks from step 1 (excluding this build from the build drain), and keeps it in the build workspace.
5. `run-migrations`, in three phases:
   1. Fails unless the service is still at the captured resource version, no other keycast build is active, and no execution of `keycast-migrate` is unfinished.
   2. If the job is not already guarded for this build's execution, installs the guard without starting anything. A `PUT` to the Cloud Run v1 API carries the job's resource version as read, sets the image to the same `tag@digest`, sets the container's command to the migration guard (below) for `keycast-migrate-<build-id>`, and removes `runExecutionToken` and `startExecutionToken`. Env vars, secrets, service account, Cloud SQL, and network settings stay as read. Cloud Run refuses the write with 409 if the job changed after it was read. The step then waits until Cloud Run reports that generation as observed and `Ready`, with exactly that template, and checks the job again as in step 1. A refused or unclear write, or one Cloud Run does not confirm, stops the build with no migration started.
   3. With the guard in place, checks again that no other keycast build is active, no execution is unfinished, the service is still at the captured resource version, and the job is still exactly the version whose guard was confirmed. Any older-pipeline build that started before the guard is caught here, and the release stops with the guard left on the job. Then a second conditional `PUT`, on that confirmed job version, changes only `spec.runExecutionToken` to the build ID, which starts one execution, `keycast-migrate-<build-id>`.

   The step waits for that execution and fails unless it ran the guard for its own name, on exactly that `tag@digest`, and completed successfully. `./keycast --migrate` (`sqlx::migrate!`) tracks applied versions and takes an advisory lock, as before. A retry after a stopped release is a new build with a new ID: it replaces the earlier guard with its own in phase 2, and the job is guarded throughout.
6. Pushes `:latest`, now that this build's guarded migration has succeeded. `:latest` remains a convenience pointer; nothing in this pipeline runs it.
7. `deploy`: checks that execution again, then writes the planned service with a `PUT` that carries the captured resource version. Cloud Run refuses it with 409, and writes nothing, if anything changed the service since the capture, including while the build or the migrations ran. It waits for the rollout and fails unless the revision serving all traffic is the new one and runs this build's digest.
8. Runs smoke checks:
   - `GET /healthz/ready`
   - CORS preflight for `/api/auth/register`
   - CORS preflight for `/api/headless/login`

The deploy commands derive `COMMIT_SHA` from `git rev-parse HEAD`; Cloud Build supplies its unique `BUILD_ID`. The preflight rejects modified tracked content and untracked upload paths so the commit portion describes the submitted source. Build tags are never reused by this pipeline, including concurrent builds of one commit. This does not enable registry-wide tag immutability: `:latest` remains mutable, and registry writers must not manually reassign historical build tags. Migrations and the service both run the digest, with the unique tag kept beside it for reading and rollback; neither runs `:latest`.

A build submitted without `_SERVICE_RESOURCE_VERSION`, such as a plain `gcloud builds submit`, stops in the `plan` step, before it touches `keycast-migrate`, the service, or `:latest`. It has already pushed its own `<sha>-<build-id>` tag by then. When the build succeeds, Cloud Build pushes both tags again from the `images` list, which changes nothing.

The migration guard is a fixed `/bin/sh` script; the expected execution name is passed to it as an argument, never written into it:

```sh
/bin/sh -c '<guard>' keycast-migrate-guard keycast-migrate-<build-id>
```

It fetches the Cloud SQL IAM OAuth2 access token from the Cloud Run metadata server into `PGPASSWORD` and runs `exec /app/keycast --migrate` only when the `CLOUD_RUN_EXECUTION` variable, which Cloud Run sets to the running execution's name, equals that argument. In any other execution of the job it prints a refusal and exits 1 without fetching a token or migrating. If the metadata token fetch fails or returns no token, it exits 1 without migrating and without logging the token. The guard stays on the job after the release. `keycast-migrate` is therefore only usable through the release that pinned it: `gcloud run jobs execute keycast-migrate` gets an execution with another name and fails. A job that sets `CLOUD_RUN_EXECUTION` in its own env is refused. The guard needs `/bin/sh`, `curl`, `sed`, and `/app/keycast` in the image, which the `Dockerfile` provides (Debian slim, binary in `/app`).

The deploy does not set IAM. The service keeps the invoker bindings it has, including public access (`allUsers` as `roles/run.invoker`). Earlier pipelines passed `--allow-unauthenticated` on every deploy, which re-added that binding if it had been removed; this one does not, so a removed binding stays removed and the smoke checks fail. Change public access by hand.

The helper prints only names, digests, and HTTP status codes. It never prints API responses or job metadata. It gets the access token from `gcloud auth print-access-token` (in Cloud Build, the build's service account) and hands it to `curl` on standard input, never on a command line.

#### Build drain

Every release refuses to start migrations while another keycast build is active, so an older pipeline's build cannot interleave with the first guarded release:

- `bun run deploy` checks before submitting, and the build checks again in `plan` and in `run-migrations`, both before and after the guard is installed. The build leaves out its own build ID, and only that ID.
- Builds are listed with `--filter='status:(PENDING QUEUED WORKING)' --limit=unlimited --region=global`: pending (awaiting approval) as well as queued and working, in full rather than gcloud's first 50, and counted when any of their images is in `us-central1-docker.pkg.dev/openvine-co/docker/keycast`. A listing that fails or cannot be read stops the release.
- Releases always submit to the global region, where the check looks. A build submitted to another Cloud Build region, for example by an operator whose gcloud sets `builds/region`, is not seen. Older pipelines did not pass `--region`, so they use the operator's `builds/region` setting; check that it is unset or `global` on every machine that could still run one, or drain those regions by hand.

The guard does not stop anyone from submitting a build. Once it is installed, an older pipeline's build can still build and push (moving `:latest`), but its migration step fails, so it never reaches its unconditional deploy.

#### Rollout prerequisites

Check these before the first release through this pipeline. The pipeline does not check them.

- Older pipelines' builds are finished or cancelled. The [build drain](#build-drain) refuses to start while one is active in the global region, but cannot see other regions, and cannot undo a build that migrated and deployed before the first guarded release.
- The Cloud Build service account has the permissions listed under [Releasing from GitHub Actions](#releasing-from-github-actions). They apply to terminal releases too, because the build does the writes for both.
- Every operator who releases from a terminal has the read access listed there.

#### Old checkouts and other deploy paths

Pipelines before this one executed `keycast-migrate` by name without setting its image or command, relying on it to run `:latest` with `--migrate`, and then deployed without a condition. The first release through this pipeline installs the guard before it migrates, and does not migrate while an older build is active. After that, an older checkout's `bun run deploy` builds and pushes its images (moving `:latest`), but its migration step fails, because its execution has a name the guard does not accept, so the build stops before its deploy step and changes neither the schema nor the service.

The guard cannot stop or undo an older build that ran its migration before the guard was installed. The build drain makes the first release stop while such a build is still active; one that already finished before the release started has already done what it did. After the cutover, release hotfixes from a branch that contains this pipeline. The GitHub workflow already refuses to release a commit whose release pipeline differs from `main`.

#### Traffic routes

A release keeps the service's traffic routes as they are and moves only the latest revision:

- All traffic must go to the latest revision through one untagged route.
- Any other route must be a zero-percent tag on a named revision (Cloud Run leaves the percent out). It keeps its revision across the release or rollback.
- The requested routes must match the routes in effect: a pending traffic change stops the release.

A pinned or split serving route, a tag on the serving route, a zero-percent route with no tag or no revision, a repeated tag, or a tag that follows the latest revision stops the release before anything is submitted. A tag that follows the latest revision would move to the new revision, so point it at a named revision by hand first. The `plan` step fails if the dry run would change any route, the `deploy` step fails if the routes in effect after the rollout differ from the planned ones, and the GitHub workflow compares the routes before and after a release or rollback. See [Recovering from a pinned rollback](#recovering-from-a-pinned-rollback) for pinned traffic.

#### Schema and rollback

Migrations run before the deploy and are not undone. A release that fails after its `run-migrations` step leaves the schema migrated with the previous revision still serving (on a 409 or a failed rollout) or the new one serving (after a failed smoke check). Every migration must stay compatible with the revision serving before the release. A rollback, by hand or through the workflow, restores an image and never reverses a migration: roll back only to a commit that works with the schema as it is now.

#### Interrupted signup index builds

Migrations `20261230010000` and `20261230010100` each build one index concurrently
outside a transaction. A failed build can leave an invalid index. A disconnect
after the build can also leave a valid index before SQLx records success. A retry
deliberately fails on either name collision so it cannot silently accept a broken index.

With release jobs stopped, use the direct database connection to check both states.

```sql
SELECT m.version, m.name, s.success, i.indisready, i.indisvalid,
       pg_get_indexdef(i.indexrelid) AS definition
FROM (VALUES
    (20261230010000, 'public.idx_users_tenant_created_at'),
    (20261230010100, 'public.idx_users_legacy_signup_created_at')
) AS m(version, name)
LEFT JOIN _sqlx_migrations s ON s.version = m.version
LEFT JOIN pg_index i ON i.indexrelid = to_regclass(m.name);
```

If the migration row is absent, confirm no build is in progress and the leftover
index matches that migration on `public.users`. Drop only that index with
`DROP INDEX CONCURRENTLY` using its qualified name in autocommit mode, then retry
the normal migration job. If both are absent, just retry. Leave recorded successes
alone. Stop for database owner review on a conflicting definition, an inconsistent
recorded migration or an unexpected object. Never edit SQLx history. After the
retry, verify both rows show success, ready and valid.

### Cloud Run service settings

| Setting | Value |
|---------|-------|
| Service | `keycast` |
| Image | `us-central1-docker.pkg.dev/openvine-co/docker/keycast:<full-commit-sha>-<build-id>@sha256:<digest>` (`:latest` also points to the most recently built image) |
| IAM | not set by the deploy; public access is whatever the service already has |
| Region | `us-central1` |
| Port | `3000` |
| CPU / memory | `4` vCPU / `4Gi` |
| Timeout | `300s` request timeout |
| Min / max instances | `3` / `200` |
| Concurrency | `50` |
| Execution environment | Gen2, CPU boost, no CPU throttling |
| Session affinity | enabled |
| HTTP/2 | enabled |
| Startup probe | `GET /healthz/startup` on port 3000 |
| Liveness probe | `GET /livez` on port 3000 |
| Cloud SQL | `openvine-co:us-east1:keycast-db-east` |
| VPC egress | private ranges only |

Cloud Run does not have readiness-probe-driven endpoint removal during shutdown. The production Cloud Run env vars set the shutdown budget to fit Cloud Run's shorter SIGTERM-to-SIGKILL window.

### Production secrets

| Secret Manager secret | Env var |
|-----------------------|---------|
| `keycast-database-url` | `DATABASE_URL` |
| `keycast-ucan-secret` | `SERVER_NSEC` |
| `keycast-sendgrid-api-key` | `SENDGRID_API_KEY` |
| `keycast-redis-url` | `REDIS_URL` |
| `keycast-service-token` | `KEYCAST_SERVICE_TOKEN` |
| `account-deletion-service-token-production` | `KEYCAST_DELETION_SERVICE_TOKEN` |
| `email-marketing-service-token-production` | `KEYCAST_EMAIL_MARKETING_SERVICE_TOKEN` |
| environment-specific retention digest secret | `KEYCAST_RETENTION_DIGEST_KEYS` |

The trusted account-deletion endpoint uses a dedicated credential rather than
`keycast-service-token`. The production coordinator reads the Terraform-managed
value from `dv-platform-prod`, while Cloud Run resolves the unqualified secret
name above in `openvine-co`. Before deploying this mapping, an operator must copy
the same value into `openvine-co` and grant the Cloud Run runtime service account
Secret Manager access. Until the mirrored secret exists and a new revision is
deployed, the endpoint fails closed while unrelated service-token routes remain
available.

The email marketing sync endpoints likewise use a dedicated credential. Before
deploying them, an operator must create `email-marketing-service-token-production`
in `openvine-co`, grant the Cloud Run runtime service account access, and configure
the same token for the marketing sync worker. Because Cloud Build binds this secret
during revision creation, a missing secret or access grant fails the entire deploy;
an unset variable only fails the marketing endpoints closed outside that deploy path.

The read-only minor-status lookup endpoint (`GET /api/admin/users/:pubkey/minor-status`)
likewise uses its own dedicated credential, `KEYCAST_MINOR_STATUS_READ_TOKEN`. Never
reuse `KEYCAST_SERVICE_TOKEN` for it. Before enabling it in production, an operator must
provision a dedicated secret in Secret Manager, grant the Cloud Run runtime service
account access, bind `KEYCAST_MINOR_STATUS_READ_TOKEN` on the Cloud Run service, and
configure the same token for `divine-badges` (production and preview). Until the env var
is configured, the minor-status endpoint fails closed (`500`) without affecting other
routes or deploys.

Retention compaction and replay of compacted operations additionally require a
versioned `KEYCAST_RETENTION_DIGEST_KEYS` secret in the format documented in
`docs/RETENTION.md`. Each environment must generate its own roots and retain old
versions while any tombstone references them. Do not reuse or copy this secret
between Keycast and another service. The compaction endpoint fails closed when
the keyring is absent or malformed; provision the secret before enabling the
Funnelcake retention reconciler.

There is no Cloud Run Sentry secret or `sentry-cli` release step in the current Cloud Build file.

### Production plain env

These are set by `cloudbuild.yaml --set-env-vars`:

| Variable | Value |
|----------|-------|
| `NODE_ENV` | `production` |
| `USE_GCP_KMS` | `true` |
| `GCP_PROJECT_ID` | `${PROJECT_ID}` (`openvine-co` when deployed by `bun run deploy`) |
| `ALLOWED_ORIGINS` | `https://login.divine.video,https://divine.video,https://*.openvine-app.pages.dev` |
| `ALLOWED_TENANT_DOMAINS` | `login.divine.video` |
| `APP_URL` | `https://login.divine.video` |
| `FROM_EMAIL` | `noreply@divine.video` |
| `RUST_LOG` | `info` |
| `ENABLE_EXAMPLES` | `true` |
| `SQLX_STATEMENT_CACHE` | `100` |
| `SQLX_POOL_SIZE` | `50` |
| `ALLOWED_PUBKEYS` | configured in `cloudbuild.yaml` |
| `BUNKER_RELAYS` | `wss://relay.divine.video,wss://relay.primal.net,wss://relay.nsec.app,wss://nos.lol` |
| `ENABLE_DIVINE_NAMES` | `true` |
| `SHOW_TEAMS_FUNCTIONALITY` | `true` |
| `SHUTDOWN_GRACE_PERIOD_CEILING_SECS` | `10` |
| `SHUTDOWN_PRE_DRAIN_SECS` | `0` |
| `SHUTDOWN_HTTP_DRAIN_SECS` | `3` |
| `SHUTDOWN_SIGNER_DRAIN_SECS` | `3` |
| `SHUTDOWN_TEARDOWN_MARGIN_SECS` | `4` |
| `CPU_WORK_CONCURRENCY` | detected CPU count |
| `KMS_CONCURRENCY` | `16` |

Relay NIP-46 admission has optional per-instance tuning controls. Defaults are
used when these variables are unset or invalid:

| Variable | Default | Purpose |
|----------|---------|---------|
| `RELAY_WORKER_COUNT` | `max(CPUs, 4) * 2` | Concurrent relay request workers |
| `RELAY_QUEUE_CAPACITY` | `4096` | Total queued relay requests |
| `RELAY_FLOW_QUEUE_LIMIT` | `64` | Maximum queued requests for one target or client pubkey |
| `NIP46_LOOKUP_CONCURRENCY` | `16` | Concurrent cache-miss authorization lookups. Excess misses fail-fast with no NIP-46 response; clients time out and retry. This is intended, including after a cold deploy when the handler cache is empty. Watch `keycast_nip46_lookup_shed_total`. |
| `NIP46_NEGATIVE_CACHE_SIZE` | `10000` | Maximum cached unknown bunker pubkeys |
| `NIP46_SINGLEFLIGHT_CACHE_SIZE` | `1024` | Maximum short-lived lookup results retained to coalesce concurrent misses |
| `NIP46_NEGATIVE_CACHE_TTL_SECS` | `30` | Unknown-bunker cache lifetime |

Authorizations load on demand. After a rollout the handler cache is empty, so a burst of distinct bunkers can hit `NIP46_LOOKUP_CONCURRENCY` immediately. Saturated lookups do not wait and do not publish a NIP-46 error. The client times out and retries. That is the accepted shed, not an accident of the default.

`RELAY_FLOW_QUEUE_LIMIT` is a queue-occupancy limit, not a worker-occupancy limit. A noisy target or client can still occupy multiple workers after its queued requests are dequeued, but it cannot keep adding more than the configured number of waiting items.

### Production GCP resources

| Resource | Name |
|----------|------|
| Cloud Run service | `keycast` |
| Cloud SQL | `keycast-db-east` (us-east1); connection configured by Cloud Build, engine details managed outside this repo |
| Cloud KMS | key ring `keycast-keys`, key `master-key`, location `global` |
| Redis | URL injected from the `keycast-redis-url` Secret Manager secret; instance details managed outside this repo |
| Artifact Registry | `us-central1-docker.pkg.dev/openvine-co/docker` |
| Runtime service account | `972941478875-compute@developer.gserviceaccount.com` |

The service account needs Secret Manager access for runtime secrets, Cloud KMS encrypt/decrypt, and Cloud SQL client access. Redis access is through the VPC path.

### Production rollback

Cloud Run keeps revision history. A rollback restores an image only; migrations are not reversed (see [Schema and rollback](#schema-and-rollback)), and the `keycast-migrate` job stays pinned and guarded on the newest release's digest, which the next release replaces.

```bash
gcloud run revisions list \
  --service=keycast \
  --region=us-central1 \
  --project=openvine-co

gcloud run services update-traffic keycast \
  --to-revisions=<revision-name>=100 \
  --region=us-central1 \
  --project=openvine-co
```

An earlier build can also be redeployed by its recorded commit-and-build tag. Use the full image reference from that Cloud Run revision or Cloud Build record; a commit may have multiple builds with different dependency versions:

```bash
gcloud run services update keycast \
  --image=us-central1-docker.pkg.dev/openvine-co/docker/keycast:<full-commit-sha>-<build-id> \
  --region=us-central1 \
  --project=openvine-co
```

A rollback with `update-traffic --to-revisions` pins traffic to that revision, and Cloud Run keeps the pin across later deploys. Prefer the GitHub workflow's rollback, which keeps traffic on the latest revision. While traffic is pinned, `bun run deploy` and the workflow both refuse to start, and change nothing: a release would create a revision that gets no traffic while its smoke test passed against the pinned one.

#### Recovering from a pinned rollback

The latest revision is usually the one that was rolled back from. `update-traffic --to-latest` on its own would send traffic straight back to it. Instead, make a known-good revision the latest while traffic stays pinned, check it, then move traffic:

1. Make sure nothing else is releasing: no keycast build is pending, queued, or working, and no `keycast-migrate` execution is unfinished.

   ```bash
   gcloud builds list --project=openvine-co --filter='status:(PENDING QUEUED WORKING)' --limit=unlimited
   gcloud run jobs executions list --job=keycast-migrate --region=us-central1 --project=openvine-co --limit=unlimited
   ```

2. Read the pinned revision and the image it runs. Confirm the digest in `status.imageDigest` belongs to the known-good build. Cloud Run can show only `…/keycast@sha256:<digest>` on the revision. Match it to the [recorded Cloud Build result](https://docs.cloud.google.com/build/docs/api/reference/rest/v1/projects.builds#builtimage) for `…/keycast:<sha>-<build-id>`. Check that the build succeeded and its commit and build ID match that tag. Stop if you cannot establish the match. The current service template can refer to a different revision while traffic is pinned.

   ```bash
   gcloud run services describe keycast --region=us-central1 --project=openvine-co \
     --format='yaml(spec.traffic,status.traffic,status.latestCreatedRevisionName,status.latestReadyRevisionName)'
   gcloud run revisions describe <pinned-revision> --region=us-central1 --project=openvine-co \
     --format='value(spec.containers[0].image,status.imageDigest)'
   ```

3. Create a new latest revision on that same image by digest, keeping traffic pinned. This builds nothing and runs no migrations. The rest of the service configuration stays as it is now, and the new revision gets no traffic:

   ```bash
   gcloud run services update keycast \
     --image=us-central1-docker.pkg.dev/openvine-co/docker/keycast:<sha>-<build-id>@sha256:<digest> \
     --region=us-central1 --project=openvine-co
   ```

4. Check that `status.latestCreatedRevisionName` and `status.latestReadyRevisionName` both name the revision step 3 created, that traffic is still pinned, and that the new revision's `status.imageDigest` is the digest from step 2. If any of that is not so, stop: do not move traffic.

5. Only then send traffic to the latest revision, and confirm it serves 100% of traffic on that digest:

   ```bash
   gcloud run services update-traffic keycast --to-latest \
     --region=us-central1 --project=openvine-co
   ```

Releases work again once traffic follows the latest revision.

### Releasing from GitHub Actions

`.github/workflows/cloudrun-deploy.yaml` releases a commit of `main`, or rolls back to one, on a `cloudrun-deploy` repository dispatch or a manual run from `main`. Only one run proceeds at a time. It stays inactive until `GCP_WIF_PROVIDER_CLOUDRUN_PROD` and `GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD` are set: without them the run stops in its first step and names the missing ones. The project, region, service, migration job, and image repository are the ones in `cloudbuild.yaml`; the test suite checks that the script still matches them.

A release runs `bun run deploy` on the requested commit, the same path as a manual deploy (see [Cloud Build sequence](#cloud-build-sequence)), with the service's resource version as the workflow checked it. A rollback builds nothing and runs no migrations.

| Field | Meaning |
|---|---|
| `source_sha` | Required. Full commit SHA to release or roll back to. It must be on the first-parent history of `main` as of the event. |
| `tag` | Required on a dispatch. 7 to 40 characters of `source_sha`. A manual run uses the first 7. |
| `source_ref` | Required on a dispatch. Must be `main`. |
| `expected_current_tag` | Required. The run stops, changing nothing, unless the revision serving traffic runs this commit. |
| `rollback` | Optional. Restores the image `source_sha` last ran with. No build, no migrations. |
| `skip_migrations` | Optional, dispatch only. Accepted only together with `rollback`. A release always migrates. |
| `correlation_id` | Optional. Echoed into the run summary. |
| `application`, `image`, `environment` | Optional, dispatch only. When present they must be `keycast`, `keycast`, and `production`. |

Any other field stops the run. `scripts/cloudrun-deploy.sh` does the work, always from the commit the event was sent for (the trusted checkout), never from the commit being released.

Before authenticating to Google Cloud, `validate`:

1. Checks every field against a strict pattern, and that `tag` is a prefix of `source_sha`.
2. Checks that `source_sha` is on the first-parent history of the trusted checkout. A commit that reached `main` only through a merge, an unknown commit, and a commit pushed after the event are refused. A shallow checkout is refused because the history cannot be checked.
3. For a release, checks that `cloudbuild.yaml`, `scripts/check-cloudbuild-context.sh`, `scripts/cloudrun-release.py`, `bunfig.toml`, and the `deploy` scripts in `package.json` (with their `pre`/`post` hooks) are identical at `source_sha` and on `main`. These run with cloud access, so an older commit cannot bring older pipeline code. Release a newer commit when they differ.

The release commit is then checked out into its own `source/` directory. The auth step writes its credentials file to the workspace root, outside the directory the build uploads.

A release then:

1. Reads the service once. The run stops if the service has no resource version, a rollout is in progress, the last rollout failed, traffic is split, a traffic change is pending (tagged routes included), traffic is pinned to a named revision, a route is not one a release keeps (see [Traffic routes](#traffic-routes)), or the service carries a Binary Authorization breakglass annotation.
2. Stops unless the serving image is tagged `<full-sha>-<build-id>` in the image repository and that commit starts with `expected_current_tag`. When Cloud Run resolves the revision to a digest alone, the service template supplies the tag only if that revision is the latest created, latest ready and serving all traffic. Any digest on the template must match the revision.
3. Stops unless the serving commit is an ancestor of `source_sha` on `main`. Moving to an older or unrelated commit is a rollback.

The revision list used in step 6 is taken before step 1, and the serving revision found in step 1 must be in it. Otherwise another rollout landed while the run was starting, and the run stops.
4. Stops if a `keycast-migrate` execution is unfinished, or if any Cloud Build build that pushes to the keycast image repository has not finished: pending (awaiting approval), queued, or working. Builds are listed with `--filter='status:(PENDING QUEUED WORKING)'`, which gcloud sends as a server-side filter; `--ongoing` would leave pending builds out. Both lists are read in full (`--limit=unlimited`): gcloud otherwise stops at 50. Builds are read from the global region, where releases submit them (see [Build drain](#build-drain)).
5. Requires the source checkout to be exactly `source_sha` with no extra files, ignored ones included, then runs `KEYCAST_SERVICE_RESOURCE_VERSION=<the resource version read in step 1> bun run deploy -- --async --format=value(id)` in it. Every check and write in the build is bound to that version, so a change made by anyone after step 1 stops the release: before submission, before migrations, or at the service write with HTTP 409. The run follows the build by its status alone. Build logs stay in Cloud Logging, out of the public run log. A failed build is reported with the first step that did not succeed and what its `run-migrations` step reported. The run does not read the service after a failed build, so it does not say which revision serves: check it.
6. Confirms that one revision serves 100% of traffic, that it runs `<source_sha>-<build-id>@<digest>` from this build, and that it is the only revision created since the list taken before step 1. Then requests `/health` and `/healthz/ready`, each of which must answer 200, and reads the service again to confirm the revision still serves.

A rollback:

1. Applies release steps 1, 2, and 4.
2. Finds the newest ready revision whose image is `<source_sha>-<build-id>` from the image repository and takes its digest. For a digest-only revision, the workflow requires a successful global Cloud Build result with the exact digest, image repository, commit substitution and matching commit-and-build tag. A current registry tag alone cannot establish that history. If none exists, the run stops: the image cannot be verified.
3. Replaces the service with the copy read in step 1, changed only in its image, set to that digest. The write carries the copy's resource version, so Cloud Run rejects it if anything changed the service in between. Traffic stays on the latest revision and zero-percent tags keep their revisions, so later releases keep working.
4. Waits for the rollout, confirms the serving revision runs that digest, and runs the same health checks.

Setup requirements (none of this is provisioned by this change; check each account before enabling the workflow):

- The GitHub deployer service account needs to submit, list (`cloudbuild.builds.list`), and read Cloud Build builds in `openvine-co` (including upload to the Cloud Build source bucket and acting as the build's service account), get the `keycast` service, list and read its revisions, and read the `keycast-migrate` job and list its executions. It makes no Cloud Run writes on a release; a rollback updates the `keycast` service.
- The Cloud Build service account, which runs the release for both callers, needs: `artifactregistry.repositories.get` and `artifactregistry.tags.get` on the `docker` repository, which `gcloud artifacts docker images describe` uses to resolve this build's tag to its digest; `run.services.get` and `run.services.update` on `keycast` (the dry run and the conditional write); `run.jobs.get`, `run.jobs.update` (both job writes), `run.jobs.run` (the write that starts an execution), `run.executions.get`, and `run.executions.list` on `keycast-migrate`; `run.revisions.get`; `cloudbuild.builds.list` in `openvine-co` (the build drain); and `iam.serviceAccounts.actAs` on the runtime and `keycast-migrator` service accounts. It needs no IAM-policy permission: the deploy no longer sets IAM.
- A terminal `bun run deploy` now reads Cloud Run before submitting, with the operator's own credentials. Besides submitting builds as before (`cloudbuild.builds.create`, upload to the Cloud Build source bucket, and acting as the build's service account), the operator needs `run.services.get` on `keycast`, `run.jobs.get` on `keycast-migrate`, `run.executions.list` for its executions, and `cloudbuild.builds.list` in `openvine-co`. `roles/run.viewer` covers the first three and `roles/cloudbuild.builds.viewer` (also part of `roles/cloudbuild.builds.editor`) the last. Without them `bun run deploy` stops before submitting, with "Could not read the service", "the migration job", "the migration job's executions", or "Cloud Build builds". The operator makes no Cloud Run writes: the build does.
- The identity provider must only trust this workflow: restrict it to this repository, the `main` branch, and this workflow file, because other workflows in the repository can also request identity tokens. The `main` check in the workflow file is a convenience, not a security boundary.
- The values of the repository variables appear in the public run logs.

Limits:

- The workflow serialises its own runs. It does not lock out a `bun run deploy` from a terminal or a change made by hand, but it no longer overwrites one: every write in the build is conditional on the resource version read in step 1. A competing change landing during the build stops the release before migrations; one landing during migrations makes the service write fail with 409, after the migrations were applied.
- The job write is conditional on the job's own resource version, and the build checks for unfinished executions before it. An execution started by hand in the short window between that check and the job write is not seen, and runs next to this one under the same sqlx advisory lock.
- Cloud Run names an execution started through `runExecutionToken` `<job>-<token>` (the token is a unique suffix) and sets `CLOUD_RUN_EXECUTION` to the execution name. The build waits for `keycast-migrate-<build-id>` by that name and fails closed if it never appears; if the name the runtime reports differs, the guard refuses and the execution fails without migrating.
- The dry run renders the service from the live service, then the write applies it only if the service is still at the captured resource version. A rendering that differs from the vetted state is therefore impossible, but a dry run that Cloud Run accepts can still produce a revision that does not start: the rollout check fails the build, and the previous revision keeps traffic.
- A change that lands after step 6, during or after the health checks, is only caught if it moves traffic before the final read. Anything later is not this run's to see.
- Cancelling a run, or a run that times out, does not cancel its build. The build carries on and may still migrate and deploy, conditionally. The next run refuses to start while that build is running. Check or cancel it in Cloud Build.
- If the build submission fails without a clear answer, the build may have been created. The run reports the outcome as unknown. A job or service write with no clear answer fails the build and says the write may have been applied.
- Migrations run before the deploy and are not undone; see [Schema and rollback](#schema-and-rollback). After any failed or unfinished build, or a release that fails its own checks afterwards, either revision may be serving on the migrated schema. The run says to check which revision serves and does not guess.
- A rollback runs no migrations and does not make an older image compatible with the current schema. Roll back only to a commit that works with the schema as it is now. A migration that drops or renames a column the older code reads makes that commit unsafe, and the workflow cannot detect that.
- A rollback restores the image, not the older revision's configuration. Env vars, secrets, and flags stay as they are now. The image comes from a revision Cloud Run still keeps; it fails closed when that revision has been deleted or its image is not from the keycast image repository. If the registry has deleted the image, the new revision does not become ready and Cloud Run keeps traffic on the previous one. A rollback that fails after its write, or its health checks, may leave the restored revision serving: check which revision serves.
- A release refuses to run while the serving image has no `<full-sha>-<build-id>` tag from the image repository, or while its commit is not on `main`, for example after a hotfix deployed from a branch. Use `bun run deploy` by hand in that case, from a checkout that contains this pipeline.
- The health requests go to the service URL and do not show which revision answered. For a short time after a rollout, a request can still reach the previous revision. Keep deploy-time health checks enabled on the service so a ready rollout shows that the new revision started.
- Revisions that are only reachable through a traffic tag URL keep answering on that URL. Migrations must stay compatible with them too.
- The run log is public, so build logs, job output, and API error bodies are not printed. Look in Cloud Build, the job execution logs, and the revision logs for the detail.
- A failed health check fails the run and leaves the new revision serving. The workflow never rolls back by itself.

### Production logs

```bash
bun run logs
bun run logs:watch

gcloud logging read \
  'resource.type="cloud_run_revision" AND resource.labels.service_name="keycast"' \
  --limit=50 \
  --project=openvine-co
```

---

## Non-production: GKE and ArgoCD

POC and staging currently run on GKE through `divine-iac-coreconfig`. The production GKE overlay exists, but it is staged until production traffic moves off Cloud Run.

### Build and dispatch flow

`.github/workflows/build-test-push.yaml` handles the shared GKE image flow:

1. On PRs, run Rust tests, clippy, and format checks.
2. On pushes to `main` and release tags, build one local Docker image with Buildx.
3. Push to Artifact Registry:
   - POC registry on `main`
   - staging registry on `main`
   - production registry only on `v*` tags or `workflow_dispatch` with `include_production=true`
4. Dispatch `image-deploy` to `divine-iac-coreconfig` with the short source SHA.
5. IaC automation updates the matching overlays and ArgoCD applies the merged IaC change.

The former test push is intentionally removed from this workflow because that GCP project/environment is decommissioned.

### Current GKE manifests

Keycast manifests live under `divine-iac-coreconfig/k8s/applications/keycast/`. The table below is the full set: the eight resources listed in `base/kustomization.yaml`, plus each overlay and the extra manifests its `resources:` list pulls in.

| Path | Purpose |
|------|---------|
| `base/namespace.yaml` | `Namespace` `identity`, ArgoCD-managed, annotated `linkerd.io/inject: enabled` |
| `base/serviceaccount.yaml` | `ServiceAccount` `keycast`, annotated `iam.gke.io/gcp-service-account` for Workload Identity; the GCP service account is patched per overlay |
| `base/deployment.yaml` | `Deployment` in namespace `identity`, sync wave 2 |
| `base/service.yaml` | `ClusterIP` Service on port 3000 |
| `base/httproute.yaml` | HTTP-to-HTTPS redirects and HTTPS routes for login and entryway hosts |
| `base/db-migrate.yaml` | ArgoCD Sync hook, sync wave 1, for DB bootstrap and `./keycast --migrate` |
| `base/external-secret.yaml` | ExternalSecret for `KEYCAST_ATPROTO_TOKEN` |
| `base/auth-events-retention-cronjob.yaml` | Daily 03:17 CronJob that prunes `auth_events` older than 30 days |
| `overlays/poc/kustomization.yaml` | POC project, hostnames, KMS key ring, image tag, relays, Redis |
| `overlays/staging/kustomization.yaml` | staging project, hostnames, KMS key ring, image tag, relays, Redis, resources |
| `overlays/staging/legacy-hostname-redirects.yaml` | Additive HTTPRoutes claiming `login.staging.dvines.org` and `entryway.staging.dvines.org`, 301 to the matching `.staging.divine.video` hosts |
| `overlays/production/kustomization.yaml` | staged production GKE config; not live for prod traffic |
| `overlays/production/hpa.yaml` | `HorizontalPodAutoscaler` for `keycast`, 3-20 replicas at 70% CPU / 75% memory |
| `overlays/production/pdb.yaml` | `PodDisruptionBudget` for `keycast` with `minAvailable: 2` |

### GKE probes

Current IaC config:

| Probe | Path | Notes |
|-------|------|-------|
| startup | `/healthz/startup` | Fast startup endpoint. |
| liveness | `/health` | Current IaC still uses `/health` with an inline note to move to `/livez` after all overlays are on images that contain `/livez`. |
| readiness | `/healthz/ready` | Checks DB readiness and returns 503 during shutdown pre-drain. |

The runtime also exposes `/livez`; Cloud Run already uses it for liveness. Do not use `/health` as readiness. `/health` returns a general 200 OK and does not participate in readiness-based draining.

### GKE shutdown requirement

The binary's built-in GKE-sized shutdown defaults are:

```text
pre_drain 15s + http_drain 40s + signer_drain 10s + teardown_margin 10s = 75s
```

That default is intended to fit a Kubernetes `terminationGracePeriodSeconds: 75`. The current base `Deployment` does not set `terminationGracePeriodSeconds`, so Kubernetes defaults it to 30s. Before moving production traffic to GKE, the IaC overlay must either:

- set `terminationGracePeriodSeconds: 75`, or
- set explicit `SHUTDOWN_*` env vars whose total budget fits the actual pod grace period.

Leaving the current pod default at 30s while using the binary's 75s default risks SIGKILL during a rollout drain.

### GKE session affinity gap

The current GKE `Service` is `ClusterIP` and does not set `spec.sessionAffinity`. Cloud Run has session affinity enabled. Before moving production traffic to GKE, choose and configure the GKE equivalent, such as `Service.spec.sessionAffinity: ClientIP` or a Gateway/backend policy appropriate for the platform.

Without stickiness, Keycast still works, but the in-memory decrypted-handler cache has a lower hit rate. That increases KMS decrypts and can add latency on cache misses.

### GKE overlay summary

Verified from the current IaC repo:

| Env | GCP project | Hosts | Replicas | KMS key ring | Image registry |
|-----|-------------|-------|----------|--------------|----------------|
| poc | `rich-compiler-479518-d2` | `login.poc.dvines.org`, `entryway.poc.dvines.org` | 1 | `app-keys-poc` | `containers-poc` |
| staging | `dv-platform-staging` | `login.staging.divine.video`, `entryway.staging.divine.video` | 2 | `app-keys-staging` | `containers-staging` |
| production (staged) | `dv-platform-prod` | `login.divine.video`, `entryway.divine.video` | 3, HPA 3-20 | `app-keys-production` | `containers-production` |

Base resources are `128Mi`/`100m` requests and `512Mi`/`500m` limits. Staging patches to `256Mi`/`200m` requests and `1Gi`/`1000m` limits. Staged production patches to `2Gi`/`2000m` requests and `4Gi`/`4000m` limits and adds an HPA with min 3, max 20.

### GKE environment variables and secrets

The base deployment reads these secrets:

| Kubernetes Secret | Env var |
|-------------------|---------|
| `keycast-db-credentials` | `DATABASE_URL` |
| `keycast-server-nsec` | `SERVER_NSEC` |
| `keycast-sendgrid-api-key` | `SENDGRID_API_KEY` |
| `keycast-atproto-runtime` | `KEYCAST_ATPROTO_TOKEN` |

The trusted account-deletion endpoint additionally requires
`KEYCAST_DELETION_SERVICE_TOKEN`. Each environment must inject it from a
deletion-specific Kubernetes Secret; do not reuse `KEYCAST_SERVICE_TOKEN`.
Retention compaction additionally requires `KEYCAST_RETENTION_DIGEST_KEYS` from
an environment-specific Kubernetes Secret using the rotation format in
`docs/RETENTION.md`.

The email marketing sync endpoints additionally require
`KEYCAST_EMAIL_MARKETING_SERVICE_TOKEN`. Each environment must inject it from a
marketing-specific Kubernetes Secret; do not reuse `KEYCAST_SERVICE_TOKEN`.

The read-only minor-status lookup endpoint additionally requires
`KEYCAST_MINOR_STATUS_READ_TOKEN`. Each environment must inject it from a
dedicated Kubernetes Secret; do not reuse `KEYCAST_SERVICE_TOKEN`.

The migration job also reads:

| Kubernetes Secret | Env var | Scope |
|-------------------|---------|-------|
| `postgres-superuser-credentials` | `SUPERUSER_URL` | bootstrap init container only |
| `keycast-db-credentials` | `DATABASE_URL_DIRECT` | migration container |

The Deployment sets or patches these runtime env vars:

| Variable | Notes |
|----------|-------|
| `USE_GCP_KMS` | `true` |
| `GCP_PROJECT_ID` | patched per environment |
| `GCP_KMS_LOCATION` | `us-central1` |
| `GCP_KMS_KEY_RING` | patched per environment |
| `GCP_KMS_KEY_NAME` | `keycast-master-key` |
| `ALLOWED_ORIGINS` | patched per environment |
| `BUNKER_RELAYS` | patched per environment |
| `FROM_EMAIL`, `FROM_NAME`, `BASE_URL`, `APP_URL` | patched per environment |
| `EMAIL_DELIVERY_SOURCE_TRUSTED_PROXY_HOPS` | must match trusted addresses after the client in each `X-Forwarded-For` chain; Cloud Run domain mapping pins `0`, and GKE must set its observed Gateway/NGINX suffix depth before cutover |
| `VITE_DOMAIN`, `VITE_NDK_EXPLICIT_RELAYS`, `VITE_NDK_BUNKER_RELAYS` | frontend runtime injection |
| `ALLOWED_PUBKEYS` | patched per environment |
| `ALLOWED_TENANT_DOMAINS` | base value is `login.divine.video`; POC and staging patch it |
| `RUST_LOG` | `info` |
| `NODE_ENV` | `production` |
| `SQLX_POOL_SIZE` | `50` |
| `SQLX_STATEMENT_CACHE` | `100` |
| `DIVINE_SKY_ATPROTO_CONTROL_PLANE_URL` | in-cluster control plane URL |
| `DIVINE_HANDLE_DOMAIN` | `divine.video` |
| `ATPROTO_ENTRYWAY_ENABLED` | `true` in current IaC; not currently consumed by the server |
| `ATPROTO_ENTRYWAY_ORIGIN` | patched per environment; used by server metadata |
| `ATPROTO_ENTRYWAY_HOSTS` | patched per environment; not currently consumed by the server |
| `REDIS_URL` | added by overlays, points at in-cluster Redis DB 1 |
| `ENABLE_DIVINE_NAMES` | staged production overlay only |

Current GKE manifests do not set Sentry env vars.

### GKE migrations

The GKE path runs migrations as an ArgoCD Sync hook before the Deployment rolls:

- `keycast-db-migrate` Job, sync wave 1
- `keycast` Deployment, sync wave 2
- bootstrap init container uses `postgres:16-alpine` and `SUPERUSER_URL`
- migration container runs `./keycast --migrate`

If the migration job fails, ArgoCD should not roll the wave-2 Deployment.

### GKE rollback

Rollback is a GitOps operation:

1. Revert or edit the image tag in the relevant `divine-iac-coreconfig/k8s/applications/keycast/overlays/<env>/kustomization.yaml`.
2. Merge the IaC change.
3. Let ArgoCD sync the overlay.

For a manual pod recycle after config/secret changes:

```bash
kubectl rollout restart deployment/keycast -n identity
```

---

## Sign in with Google and Apple (optional)

`POST /api/headless/social-login` (native apps) and the buttons on the hosted login page
(`POST /api/oauth/social-login`) are off until they are configured; a provider without
configuration answers `503 PROVIDER_UNAVAILABLE`, the login page shows no button for it, and the
server starts normally. Both providers stay disabled in the checked-in deployment until an explicit
cutover. Before the cutover, verify the native and hosted clients, mailbox code delivery (including
private relay), and Apple grant revocation in a non-production environment. Configure both providers
and enable them together in a separately authorized deployment. Merging this code does not enable them.

| Variable | Kind | Purpose |
|----------|------|---------|
| `KEYCAST_SOCIAL_LOGIN_ENABLED` | plain | Set to `true` only for an intentional enablement; absent or any other value disables both providers |
| `GOOGLE_CLIENT_IDS` | plain | Comma-separated Google server (web) OAuth client IDs, the accepted `aud` |
| `GOOGLE_AUTHORIZED_PARTIES` | plain | Comma-separated Google iOS and Android OAuth client IDs, the accepted `azp`. Google stays off unless both Google variables are set |
| `APPLE_CLIENT_IDS` | plain | Comma-separated app bundle IDs (production and staging), the accepted `aud` |
| `GOOGLE_WEB_CLIENT_ID` | plain | Login page: the Google web client ID that renders the button, the accepted `aud` (and `azp`). Usually the same value as `GOOGLE_CLIENT_IDS` |
| `APPLE_SERVICES_ID` | plain | Login page: the Sign in with Apple Services ID, the accepted `aud` |
| `APPLE_WEB_REDIRECT_URI` | plain | Login page: the Return URL registered for the Services ID, e.g. `https://login.divine.video/api/oauth/authorize`. Apple on the login page stays off unless both Apple web variables are set |
| `APPLE_ANDROID_SERVICES_ID` | plain | Android app: its own Sign in with Apple Services ID, accepted as `aud` by `POST /api/headless/social-login` only |
| `APPLE_ANDROID_REDIRECT_URI` | plain | Android app: the Return URL registered for that Services ID, `https://<login domain>/api/headless/social-login/apple/callback` |
| `APPLE_ANDROID_PACKAGES` | plain | Android app: comma-separated packages the return URL may open, normally only the Play package (`co.openvine.app`). Apple on Android stays off unless all three Android variables are set |
| `APPLE_TEAM_ID` | plain | Apple Developer team ID, issuer of the code-exchange client secret |
| `APPLE_KEY_ID` | plain | Key ID of the Sign in with Apple key |
| `APPLE_PRIVATE_KEY` | secret | Contents of the Sign in with Apple `.p8` key (PKCS#8 PEM; `\n` escapes are accepted) |

The three `APPLE_TEAM_ID` / `APPLE_KEY_ID` / `APPLE_PRIVATE_KEY` variables enable the exchange and
revocation of Apple grants. Verified grants are encrypted and stored per client in
`apple_identity_grants`. Account deletion stages them in `apple_grant_revocations`, where the
cleanup task retries failed revocations for up to seven days. Sign in with Apple works without
the variables, but automatic revocation requires them.

The endpoints need Redis (`REDIS_URL`) for their replay guard and attempt limiter and fail closed
without it. Provider keys are fetched from `https://www.googleapis.com/oauth2/v3/certs` and
`https://appleid.apple.com/auth/keys`, and Apple codes are exchanged at
`https://appleid.apple.com/auth/token`. Revocation uses `https://appleid.apple.com/auth/revoke`, so
egress to those hosts must be allowed.

### Console setup for the login page

Google Cloud console, on the web OAuth client whose ID goes into `GOOGLE_WEB_CLIENT_ID`:
- Authorized JavaScript origins: every login domain that serves `/api/oauth/authorize`, e.g.
  `https://login.divine.video` (and staging's). Google Identity Services needs no redirect URI for
  this button.
- The OAuth consent screen must be External and published, or only test users can sign in.

Apple Developer, Certificates, Identifiers & Profiles:
- Create a Services ID (`APPLE_SERVICES_ID`) and enable Sign in with Apple on it.
- Group it with the app's primary App ID, so the website and the app get the same user identifier
  (`sub`) and the same private relay address, and reach the same Keycast account.
- Add each login domain (e.g. `login.divine.video`) and its Return URL
  (`https://login.divine.video/api/oauth/authorize`, the value of `APPLE_WEB_REDIRECT_URI`).
  Apple's popup only answers a page on the Return URL's origin, so the login page hides the Apple
  button on any other domain.
- If Apple asks to verify the domain with a file, it has to be served at
  `https://<login domain>/.well-known/apple-developer-domain-association.txt`; Keycast does not
  serve one yet.
- Register an email source for the private relay service if Keycast's own emails to relay
  addresses should be delivered; that applies to the apps as well.

For Apple in the Android app, create a second Services ID (`APPLE_ANDROID_SERVICES_ID`, e.g.
`co.openvine.app.android`) with Sign in with Apple enabled, grouped with the same primary App ID.
Add the login domain and the Return URL
`https://login.divine.video/api/headless/social-login/apple/callback`
(`APPLE_ANDROID_REDIRECT_URI`). A separate ID keeps tokens from the login page and the Android app
apart; the same Sign in with Apple key exchanges codes for both.

Content Security Policy: Keycast sets none today. A CSP added in front of the login page must allow
scripts from `https://accounts.google.com/gsi/client` and
`https://appleid.cdn-apple.com`, frames and styles from `https://accounts.google.com/gsi/`, and
connections to `https://accounts.google.com/gsi/`. A `Cross-Origin-Opener-Policy` stricter than
`same-origin-allow-popups` breaks both providers' popups.

## Support database reader (deployment prerequisite)

Before deploying an image containing the `20261110180000_support_reader_column_grants`
migration, check the role setup on **each target database cluster**, including
staging, POC and any future GKE production cutover. A role on one cluster does
not provision it on another. Connect through the migration job's direct database
path, using its database identity, and inspect:

```sql
SELECT current_user, rolcreaterole, rolsuper
FROM pg_roles WHERE rolname = current_user;

SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb,
       rolreplication, rolbypassrls
FROM pg_roles WHERE rolname = 'support_reader';
```

If `support_reader` is absent, the migration identity must be able to create
roles. Otherwise a database administrator must provision the `NOLOGIN` role
before deployment, under separate operational authorization. Database ownership
and schema/table grants alone do not confer `CREATEROLE`. Do not deploy until
one of those prerequisites is satisfied: the migration deliberately fails
rather than silently omitting the reader's privilege boundary. In GKE that
failure stops the migration hook before the Deployment rolls; in Cloud Run it
stops the migration job before the serving rollout.

An existing `support_reader` must have no login, elevated role attributes,
ownership or table-level grants, and must not itself be a member of any other
role. A support login may be a member of `support_reader`. The migration preserves
an existing role; it does not repair broader privileges. It grants schema usage and explicit
column reads, excludes the classified secret columns, and revokes schema creation
from `PUBLIC`. It also checks the reader's effective schema creation privilege and
stops if that privilege remains: a successful `REVOKE` statement alone does not
prove the migration identity was able to remove it. In that case, a schema owner
must remove the privilege under separate operational authorization before deployment.
New columns remain unreadable until explicitly classified by a
later migration; the integration test enforces that classification.

This migration does not create a support login, grant membership to a login,
configure IAM or enable a support SQL tool. Those are separate operational steps.
Provisioning and verifying this role is required again on a new cluster during
cutover; successful validation on a local database is not proof of deployment
readiness elsewhere.

---

## Support admin grants (one-time seed)

Support admin grants live in the Postgres `support_admins` table. Before that table existed they lived only in a per-deployment Redis set, which the server no longer reads. The `20261009120000_add_support_admins` migration creates the table empty, so each deployment's existing support admins have to be copied across once:

1. Before deploying, open the support-admin list in the admin UI and record each pubkey (64-character lowercase hex).
2. After the migration job has run, insert them into the deployment's tenant. The seeded tenant `1` is `login.divine.video`.

   ```sql
   INSERT INTO support_admins (tenant_id, pubkey)
   VALUES (1, '<pubkey hex>'), (1, '<pubkey hex>')
   ON CONFLICT DO NOTHING;
   ```

Until the rows exist, support admins keep sessions they already hold, but a new support admin login is refused. Anyone missed can be re-added from the admin UI, which now writes to the table.

---

## Database backups

Production Cloud SQL has automated backups and PITR configured outside this repo. Useful commands:

```bash
gcloud sql backups list \
  --instance=keycast-db-east \
  --project=openvine-co

gcloud sql instances clone keycast-db-east keycast-db-restored \
  --point-in-time="2024-01-15T10:00:00Z" \
  --project=openvine-co
```

---

## Config and secret rotation

Configuration is read at startup. There is no hot reload.

- Cloud Run: update Secret Manager or env config, then run `bun run deploy` so a new revision starts with the new values.
- GKE: update the source secret/config in the platform, wait for External Secrets where applicable, then roll the Deployment if the pods do not restart automatically.
- Production deletion credential: pause production deletion requests before adding new secret versions because Cloud Run resolves `:latest` when each instance starts and autoscaling can temporarily mix versions. Update the Terraform-managed `dv-platform-prod` value and its `openvine-co` mirror to the same value, wait for both GKE ExternalSecrets to report `Ready`, deploy Cloud Run, roll the production Funnelcake API, and wait for old instances to drain before resuming deletion requests.

Live updates that do not require a process restart:

- OAuth authorization create/revoke through the API/signer channel
- cluster membership changes through Redis Pub/Sub

---

## Failure modes

| Dependency | Startup behavior | Runtime behavior |
|------------|------------------|------------------|
| Redis unavailable | Hard failure, app exits | Heartbeat and Pub/Sub reconnect loops retry; stale hashring data can misroute NIP-46 requests while HTTP may continue. ATProto OAuth PAR and token requests fail closed with a retryable `temporarily_unavailable` response while replay-reservation storage is unreachable (see ATProto entryway below). |
| KMS unavailable | Hard failure when using `gcp` or `aws` provider | Cached keys still work; cache misses retry and then fail. |
| Postgres unavailable | startup retries then exits | Requests needing DB return errors; pool reconnects when the database recovers. |
| ATProto control plane unavailable | invalid/missing URL logs a warning and Keycast still starts | ATProto enablement endpoints fail closed with 503; other routes continue. |

---

## ATProto entryway

ATProto OAuth entryway routes are registered unconditionally by the server. The only entryway env var the server currently reads is `ATPROTO_ENTRYWAY_ORIGIN`, which is used when generating OAuth authorization-server metadata. If unset, metadata generation falls back to `APP_URL` or `VITE_DOMAIN`.

Current IaC also sets `ATPROTO_ENTRYWAY_ENABLED` and `ATPROTO_ENTRYWAY_HOSTS`, but those values are not consumed by the server today. Changing them does not gate the routes or host matching in Keycast.

PAR state is stored in shared Postgres in `atproto_oauth_sessions` with a unique `request_uri`, so PAR lookup is replica-safe.

Replay protection for DPoP proofs and `private_key_jwt` client assertions is also shared: every serving instance atomically reserves the validated replay identity (key thumbprint plus `jti`, or client id plus `jti`) in Redis with `SET ... EX ... NX`, so a replay that reaches any other instance inside the replay window is rejected. Reservations are retained for the complete period in which the validator can still accept the proof or assertion: until `iat + 300s` for DPoP proofs and until `exp` (at most `now + 300s`) for client assertions, plus a 30s clock-skew margin (max retention 630s for DPoP proofs, 330s for client assertions). Reservation keys are namespaced (`atproto:oauth:replay:dpop-proof:` / `atproto:oauth:replay:client-assertion:`) and digest-derived, so their size and count stay bounded; because they carry TTLs, the deployment Redis eviction policy (`volatile-lru` on Memorystore by default) applies to them under memory pressure.

Fail-closed behavior: when replay-reservation storage is unavailable or its answer is inconclusive, protected ATProto OAuth endpoints reject the request with HTTP 503 and the OAuth error `temporarily_unavailable` (retryable, no internal details). An outage does not revoke grants: confidential-client sessions and refresh tokens survive it, so the retry the response promises can succeed once storage recovers. Setting `ATPROTO_OAUTH_REPLAY_FAIL_OPEN=true` degrades to per-instance replay protection instead of rejecting — a development-only escape hatch; cross-instance replay is possible while it is active. This variable is independent of the older `DPOP_REPLAY_FAIL_OPEN` (which governs only the UCAN/HTTP-RPC DPoP path): setting one does not change the other path's posture. Monitor `keycast_atproto_oauth_replay_reservations_total{outcome="storage_unavailable"}` (see `docs/MONITORING.md`) to detect degraded replay storage.

---

## Logging

Production (`NODE_ENV=production`) emits structured JSON logs. Development emits plain text logs.

Every HTTP request gets a request/trace id, either from the client `x-trace-id` header or generated server-side.

Useful Cloud Logging queries:

```text
# Cloud Run production
resource.type="cloud_run_revision"
resource.labels.service_name="keycast"
severity>=ERROR

# GKE
resource.type="k8s_container"
resource.labels.namespace_name="identity"
resource.labels.container_name="keycast"
severity>=ERROR

# Request trace
jsonPayload.span.trace_id="a1b2c3d4"
```

Never log secrets, plaintext key material, or plaintext Nostr private keys.

---

## Metrics

Prometheus metrics are exposed at:

```text
GET /api/metrics
```

The endpoint is unauthenticated and reads only in-process state, so a scrape does no database or Redis work. It emits counters, gauges, summaries, and histograms. The table below is the full set of families. Every family's `# HELP`/`# TYPE` lines are written on every scrape; label-keyed families carry no samples until the matching code path has run.

| Metric | Type | Description |
|--------|------|-------------|
| `keycast_cache_hits_total` | counter | Handler found in memory cache |
| `keycast_cache_misses_total` | counter | Handler loaded from DB |
| `keycast_cache_size` | gauge | Current handlers in cache |
| `keycast_nip46_requests_total` | counter | NIP-46 requests received |
| `keycast_nip46_rejected_hashring_total` | counter | Requests assigned to another instance |
| `keycast_nip46_rejected_hashring_prequeue_total` | counter | Peer-owned requests rejected before local queue admission |
| `keycast_nip46_rejected_hashring_worker_total` | counter | Queued requests rejected after ownership changed |
| `keycast_nip46_handler_not_found_total` | counter | Requests whose authorization was not found |
| `keycast_nip46_processed_total` | counter | Requests processed successfully |
| `keycast_nip46_queue_dropped_total` | counter | Requests dropped under backpressure |
| `keycast_nip46_queue_closed_total` | counter | Requests rejected because the queue is closed during graceful shutdown |
| `keycast_nip46_tombstone_responses_total` | counter | Error responses sent for revoked or expired authorizations |
| `keycast_nip46_client_refused_total` | counter | Error responses sent to clients that are not bound to the authorization (they must `connect` with the secret first) |
| `keycast_nip46_queue_depth` / `keycast_nip46_queue_capacity` | gauge | Current and configured relay queue occupancy |
| `keycast_nip46_queue_wait_seconds` | summary | Relay queue wait time |
| `keycast_nip46_workers_active` | gauge | Relay workers currently processing requests |
| `keycast_nip46_worker_duration_seconds` | summary | Relay worker processing time |
| `keycast_nip46_noisy_flow_shed_total` | counter | Requests shed at target/client flow limits, labelled `flow` |
| `keycast_nip46_lookup_in_flight` / `keycast_nip46_lookup_limit` | gauge | Current and configured authorization lookup concurrency |
| `keycast_nip46_lookup_database_total` / `keycast_nip46_lookup_errors_total` | counter | Coalesced authorization DB lookups and failures |
| `keycast_nip46_lookup_shed_total` | counter | Cache misses dropped without a response because lookup admission was full; clients time out and retry |
| `keycast_nip46_lookup_invalidated_total` | counter | In-flight lookup results dropped without a response after an authorization changed; clients time out and retry |
| `keycast_nip46_negative_cache_hits_total` / `keycast_nip46_negative_cache_size` | counter / gauge | Unknown-target cache use and occupancy |
| `keycast_nip46_activity_queued_total` | counter | Relay activity updates accepted by the coalescing writer |
| `keycast_nip46_activity_dropped_total` | counter | Activity updates lost at bounded writer boundaries, labelled `reason` |
| `keycast_nip46_activity_write_failures_total` / `keycast_nip46_activity_pending` | counter / gauge | Activity writer failures and retained authorization IDs |
| `keycast_http_rpc_requests_total` | counter | HTTP RPC requests to `/api/nostr` |
| `keycast_http_rpc_auth_errors_total` | counter | HTTP RPC auth failures |
| `keycast_http_rpc_cache_hits_total` | counter | HTTP RPC handler found in memory cache |
| `keycast_http_rpc_cache_misses_total` | counter | HTTP RPC handler loaded from DB |
| `keycast_http_rpc_cache_size` | gauge | Current HTTP RPC handlers in cache |
| `keycast_http_rpc_success_total` | counter | HTTP RPC requests processed successfully |
| `keycast_http_rpc_timeouts_total` | counter | HTTP RPC 504 timeouts by stage (`body_read`, `handler`, `backstop`) |
| `keycast_http_rpc_body_read_duration_seconds` | histogram | HTTP RPC request-body read and JSON parse latency, labelled `outcome` |
| `keycast_http_rpc_request_duration_seconds` | histogram | Total HTTP RPC request latency (including body read), labelled `method` and `outcome` |
| `keycast_http_rpc_operation_duration_seconds` | histogram | Signing, encryption, decryption, and batch latency excluding authentication and account-status checks, labelled `method` and `outcome` |
| `keycast_http_rpc_status_check_duration_seconds` | histogram | Live account-status check latency, labelled `outcome` |
| `keycast_http_rpc_db_acquire_duration_seconds` | histogram | Database pool acquisition latency, labelled `operation` and `outcome` |
| `keycast_http_rpc_db_pool_size` / `keycast_http_rpc_db_pool_idle` | gauge | Most recently observed SQLx pool size and idle connections |
| `keycast_http_rpc_activity_dropped_total` | counter | OAuth activity updates dropped before reaching the database |
| `keycast_http_request_panics_total` | counter | Panics in HTTP request work that failed only that request instead of exiting the process |
| `keycast_registrations_total` | counter | User registrations |
| `keycast_logins_total` | counter | Successful logins |
| `keycast_login_failures_total` | counter | Failed logins |
| `keycast_account_deletions_total` | counter | Account deletions |
| `keycast_oauth_authorizations_created_total` | counter | OAuth authorizations created |
| `keycast_oauth_authorizations_revoked_total` | counter | OAuth authorizations revoked |
| `keycast_auth_requests_total` | counter | Auth request outcomes, labelled `endpoint`, `outcome`, `reason_code` |
| `keycast_auth_request_duration_seconds` | histogram | Auth request latency, labelled `endpoint` and `outcome`; exposed as `_bucket`/`_sum`/`_count` series |
| `keycast_auth_audit_write_failures_total` | counter | Auth audit writes that failed without failing the user request, labelled `endpoint` |
| `keycast_auth_email_send_failures_total` | counter | Auth email send failures, labelled `template` |
| `keycast_bcrypt_active_work` | gauge | Running bcrypt work, labelled by bounded `workload` and `operation` values |
| `keycast_bcrypt_waiting_work` | gauge | Request bcrypt work waiting for CPU admission, labelled by bounded `workload` and `operation` values |
| `keycast_bcrypt_admission_rejections_total` | counter | Bcrypt work rejected before execution, labelled by bounded `workload`, `operation`, and `reason` values |

High `keycast_cache_misses_total` relative to hits usually points at session affinity or cold-cache behavior. Increasing `keycast_nip46_queue_dropped_total` means the signer path is overloaded.

Relay NIP-46 traffic arrives over WebSockets and does not pass through Keycast's
HTTP ingress controls. Diagnose it separately from HTTP pressure. Queue depth and
wait show backlog; noisy-flow shedding shows isolated target/client bursts;
lookup concurrency, errors, and negative-cache metrics show unknown-target
pressure; activity metrics show whether best-effort usage accounting is being
coalesced or lost. During launch, high CPU or sustained relay shedding should be
handled first by dashboard-level CPU inspection and manual instance scaling.
Change the tuning controls only after measurements show which bounded stage is
the bottleneck.

---

## Performance characteristics

CPU-bound work:

- secp256k1 signing
- NIP-44/NIP-04 encrypt/decrypt
- password, PIN, claim, OAuth-secret, and NIP-46 connection-secret bcrypt work through one bounded blocking-work admission service
- background OAuth-secret precomputation only when that shared service has idle capacity

I/O-bound work:

- relay WebSocket traffic
- Redis Pub/Sub and heartbeats
- KMS API calls on cache miss
- database queries for auth/session/OAuth/user flows

Cloud Run currently targets 50 concurrent requests per instance and `SQLX_POOL_SIZE=50`. Use cache hit rate, p95 latency, CPU, and queue drops together when evaluating scaling.

---

## Quick reference

| Situation | Check |
|-----------|-------|
| Which platform serves production | Cloud Run service `keycast` in `openvine-co` |
| Current Cloud Run commit image | `gcloud run services describe keycast --region=us-central1 --project=openvine-co --format='value(spec.template.spec.containers[0].image)'` |
| Current GKE image | `kubectl -n identity get deployment keycast -o jsonpath='{.spec.template.spec.containers[0].image}'` |
| ArgoCD sync state | ArgoCD app for the relevant keycast overlay in `divine-iac-coreconfig` |
| High latency, low CPU | cache misses, Redis, relay health, KMS latency |
| `keycast_nip46_queue_dropped_total` increasing | signer path overloaded; scale or reduce load |
| Noisy-flow shedding increasing with low queue depth | one target or client is being isolated; unrelated work retains headroom |
| Lookup errors increasing | Postgres/KMS cache-miss path is failing; misses are not cached as absence |
| Relay activity drops increasing | activity accounting is shedding or shutdown flush failed; signing remains bounded |
| Cache misses high vs hits | session affinity or cold-cache problem |
| Config or secret changed | roll Cloud Run revision or GKE pods |
| Before production GKE cutover | fix/verify 75s shutdown budget, session affinity, probe paths, ATProto entryway multi-replica behavior, production overlay tag |
