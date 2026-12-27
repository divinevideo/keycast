#!/usr/bin/env bash
# Validates and runs an automatic (or manual main-branch) Cloud Run production
# deploy of Keycast through `bun run deploy` (`cloudbuild.yaml`).
#
# Usage: auto-deploy-cloudrun.sh validate|deploy
#
# Called by .github/workflows/deploy-production.yaml. The script always runs
# from the trusted `main` checkout (`TRUSTED_DIR`), while `bun run deploy`
# runs inside a clean checkout of the target commit (`SOURCE_DIR`) so the
# Google Cloud auth credentials file in `$GITHUB_WORKSPACE` never pollutes the
# Cloud Build upload context checked by `scripts/check-cloudbuild-context.sh`.

set -euo pipefail

readonly PROJECT="openvine-co"
readonly REGION="us-central1"
readonly SERVICE="keycast"
readonly MIGRATE_JOB="keycast-migrate"
readonly IMAGE_REPOSITORY="us-central1-docker.pkg.dev/openvine-co/docker/keycast"

readonly FULL_SHA_RE='^[0-9a-f]{40}$'
readonly REF_INPUT_RE='^[A-Za-z0-9._/-]{1,128}$'
readonly NAME_RE='^[a-z][a-z0-9-]{0,62}$'
# Accepts both Cloud Build `<full-sha>-<build-id>` tags and bare `7..40` hex
# commit SHA tags deployed by `.github/workflows/cloudrun-deploy.yaml`.
readonly BUILD_TAG_RE='^([0-9a-f]{7,40})(-[A-Za-z0-9-]+)?$'

readonly REQUIRED_VARIABLES=(
  GCP_WIF_PROVIDER_CLOUDRUN_PROD
  GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD
)

# Files that run with cloud credentials during `bun run deploy`. When deploying
# an older commit of main, require these to match trusted `main` so an older
# commit cannot execute older release pipeline code.
readonly PIPELINE_FILES=(
  .gcloudignore
  bunfig.toml
  cloudbuild.yaml
  package.json
  scripts/check-cloudbuild-context.sh
  scripts/cloudrun-release.py
)

die() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

note() {
  printf '%s\n' "$*" >&2
}

summary() {
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s\n' "$*" >>"$GITHUB_STEP_SUMMARY"
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Missing required command: $1"
}

check_required_variables() {
  local name
  local missing=()

  for name in "${REQUIRED_VARIABLES[@]}"; do
    if [[ -z "${!name:-}" ]]; then
      missing+=("$name")
    fi
  done

  if ((${#missing[@]} > 0)); then
    note "Cloud Run auto-deploy is not configured for this repository yet."
    note "Set these GitHub Actions repository variables, then run again:"
    for name in "${missing[@]}"; do
      note "  - $name"
    done
    die "Missing repository variables: ${missing[*]}"
  fi
}

resolve_target_sha() {
  local trusted_dir="$1"
  local raw_ref resolved

  [[ -f "${GITHUB_EVENT_PATH:-}" ]] || die "GITHUB_EVENT_PATH does not name the event file."

  case "${GITHUB_EVENT_NAME:-}" in
    workflow_run)
      raw_ref=$(jq -r '.workflow_run.head_sha // ""' "$GITHUB_EVENT_PATH")
      [[ "$raw_ref" =~ $FULL_SHA_RE ]] ||
        die "workflow_run.head_sha must be a 40-character lowercase hex commit SHA."
      resolved=$(git -C "$trusted_dir" rev-parse --verify "${raw_ref}^{commit}" 2>/dev/null) ||
        die "Target commit from workflow_run was not found in the trusted main checkout."
      ;;
    workflow_dispatch)
      raw_ref=$(jq -r '.inputs.ref // "main"' "$GITHUB_EVENT_PATH")
      if [[ -z "$raw_ref" ]]; then
        raw_ref="main"
      fi
      if [[ "$raw_ref" == -* ]] || [[ ! "$raw_ref" =~ $REF_INPUT_RE ]]; then
        die "Invalid ref input; supply 'main' or a commit SHA on main."
      fi
      if [[ "$raw_ref" == "main" || "$raw_ref" == "refs/heads/main" ]]; then
        resolved=$(git -C "$trusted_dir" rev-parse --verify "HEAD^{commit}" 2>/dev/null) ||
          die "Could not resolve HEAD in trusted checkout."
      else
        resolved=$(git -C "$trusted_dir" rev-parse --verify "${raw_ref}^{commit}" 2>/dev/null) ||
          die "Requested ref was not found in trusted main history."
      fi
      ;;
    *)
      die "This script only handles workflow_run and workflow_dispatch events."
      ;;
  esac

  [[ "$resolved" =~ $FULL_SHA_RE ]] || die "Resolved commit is not a valid 40-character hex SHA."
  printf '%s\n' "$resolved"
}

is_on_first_parent_main() {
  local trusted_dir="$1"
  local sha="$2"
  local first_parents

  if [[ "$(git -C "$trusted_dir" rev-parse --is-shallow-repository)" == "true" ]]; then
    die "Trusted checkout is shallow; full main history is required to verify the target commit."
  fi

  first_parents=$(git -C "$trusted_dir" rev-list --first-parent HEAD)
  grep -Fxq "$sha" <<<"$first_parents"
}

verify_first_parent_main() {
  local trusted_dir="$1"
  local target_sha="$2"

  if ! is_on_first_parent_main "$trusted_dir" "$target_sha"; then
    die "Target commit ${target_sha:0:12} is not on the first-parent history of main."
  fi
}

verify_pipeline_files_match_main() {
  local trusted_dir="$1"
  local target_sha="$2"
  local head_sha path

  head_sha=$(git -C "$trusted_dir" rev-parse HEAD)
  if [[ "$target_sha" == "$head_sha" ]]; then
    return 0
  fi

  for path in "${PIPELINE_FILES[@]}"; do
    local head_blob target_blob
    head_blob=$(git -C "$trusted_dir" rev-parse --verify "HEAD:${path}" 2>/dev/null || true)
    target_blob=$(git -C "$trusted_dir" rev-parse --verify "${target_sha}:${path}" 2>/dev/null || true)
    if [[ "$head_blob" != "$target_blob" ]]; then
      die "Deploy pipeline file '${path}' differs between ${target_sha:0:12} and main (${head_sha:0:12}). Deploy a newer commit on main instead."
    fi
  done
}

validate() {
  local trusted_dir target_sha

  require_cmd git
  require_cmd jq
  check_required_variables

  trusted_dir="${TRUSTED_DIR:-}"
  [[ -n "$trusted_dir" && -d "$trusted_dir" ]] || die "TRUSTED_DIR must point to the trusted main checkout."

  target_sha=$(resolve_target_sha "$trusted_dir")
  verify_first_parent_main "$trusted_dir" "$target_sha"

  # For manual workflow_dispatch runs, reject pipeline drift eagerly before
  # authenticating. For workflow_run, defer this check until deploy() after
  # the already-deployed / stale-commit skip checks so superseded CI runs
  # skip cleanly instead of failing red when a newer commit changed pipeline
  # files (such as package.json or cloudbuild.yaml).
  if [[ "${GITHUB_EVENT_NAME:-}" == "workflow_dispatch" ]]; then
    verify_pipeline_files_match_main "$trusted_dir" "$target_sha"
  fi

  note "Validated Cloud Run deploy target: ${target_sha}"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf 'target_sha=%s\n' "$target_sha" >>"$GITHUB_OUTPUT"
  fi
}

serving_revision=""
serving_image=""
serving_sha=""

inspect_service() {
  local trusted_dir="$1"
  local service_json generation observed ready_status serving latest_ready latest_created
  local containers image_without_digest image_tag tag_sha resolved_sha

  service_json=$(gcloud run services describe "$SERVICE" \
    --region="$REGION" \
    --project="$PROJECT" \
    --format=json \
    --quiet) || die "Could not describe Cloud Run service ${SERVICE}."

  generation=$(jq -r '.metadata.generation // ""' <<<"$service_json")
  observed=$(jq -r '.status.observedGeneration // ""' <<<"$service_json")
  ready_status=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].status // ""' <<<"$service_json")

  [[ -n "$generation" && "$observed" == "$generation" && "$ready_status" != "Unknown" ]] ||
    die "A rollout is currently in progress on ${SERVICE}. Wait for it to finish, then try again."

  [[ "$ready_status" == "True" ]] ||
    die "The last rollout on ${SERVICE} did not succeed (Ready=${ready_status:-missing}). Reconcile the service by hand before deploying."

  serving=$(jq -c '[.status.traffic[]? | select((.percent // 0) > 0)]' <<<"$service_json")
  if [[ $(jq 'length' <<<"$serving") != "1" || $(jq '.[0].percent' <<<"$serving") != "100" ]]; then
    die "Traffic on ${SERVICE} is split across revisions. Finish or undo the manual rollout before deploying."
  fi

  if [[ $(jq -r '.[0].latestRevision // false' <<<"$serving") != "true" ]]; then
    die "Traffic on ${SERVICE} is pinned to a named revision (such as after a manual rollback). Refusing to overwrite a pinned rollback."
  fi

  # Ensure no pending traffic update is waiting to take effect.
  local spec_serving
  spec_serving=$(jq -c '[.spec.traffic[]? | select((.percent // 0) > 0)]' <<<"$service_json")
  if [[ $(jq 'length' <<<"$spec_serving") != "1" || $(jq '.[0].percent' <<<"$spec_serving") != "100" || $(jq -r '.[0].latestRevision // false' <<<"$spec_serving") != "true" ]]; then
    die "Requested traffic routing on ${SERVICE} does not match 100% to latestRevision. Reconcile the service before deploying."
  fi

  serving_revision=$(jq -r '.[0].revisionName // ""' <<<"$serving")
  latest_ready=$(jq -r '.status.latestReadyRevisionName // ""' <<<"$service_json")
  latest_created=$(jq -r '.status.latestCreatedRevisionName // ""' <<<"$service_json")

  [[ "$serving_revision" =~ $NAME_RE ]] || die "Could not determine the serving revision name."
  [[ "$serving_revision" == "$latest_ready" && "$serving_revision" == "$latest_created" ]] ||
    die "Serving revision (${serving_revision}) does not match latestCreated (${latest_created}) and latestReady (${latest_ready}). Reconcile the service before deploying."

  # Cloud Run resolves revision `.spec.containers[0].image` to a digest-only
  # reference, while the service's `.spec.template.spec.containers[0].image`
  # preserves the tagged reference that created `latestCreatedRevisionName`.
  # Because we verified above that the service is Ready,
  # observedGeneration == generation, and 100% of traffic is on
  # latestCreated == latestReady, this template image is the live serving image.
  containers=$(jq '.spec.template.spec.containers | length' <<<"$service_json")
  [[ "$containers" == "1" ]] ||
    die "Service ${SERVICE} template has ${containers} containers; expected 1."

  serving_image=$(jq -r '.spec.template.spec.containers[0].image // ""' <<<"$service_json")
  image_without_digest="${serving_image%%@*}"

  # Use literal prefix comparison (not regex) so dots in IMAGE_REPOSITORY match
  # literally, and avoid echoing unknown external image references in public logs.
  if [[ "$image_without_digest" != "${IMAGE_REPOSITORY}:"* ]]; then
    die "Serving revision ${serving_revision} runs an image outside the expected Keycast repository or without a commit tag. Refusing automatic deploy."
  fi

  image_tag="${image_without_digest#"${IMAGE_REPOSITORY}:"}"
  if [[ ! "$image_tag" =~ $BUILD_TAG_RE ]]; then
    die "Serving revision ${serving_revision} runs an unrecognized image tag format. Refusing automatic deploy."
  fi

  tag_sha="${BASH_REMATCH[1]}"
  if [[ "$tag_sha" =~ $FULL_SHA_RE ]]; then
    serving_sha="$tag_sha"
  else
    resolved_sha=$(git -C "$trusted_dir" rev-parse --verify "${tag_sha}^{commit}" 2>/dev/null) ||
      die "Serving revision ${serving_revision} references a short commit tag that could not be uniquely resolved in main history. Refusing automatic deploy."
    [[ "$resolved_sha" =~ $FULL_SHA_RE ]] ||
      die "Resolved serving commit for ${serving_revision} is invalid. Refusing automatic deploy."
    serving_sha="$resolved_sha"
  fi
}

check_no_inflight_releases() {
  local builds_json active_keycast_builds executions_json active_executions

  builds_json=$(gcloud builds list \
    --project="$PROJECT" \
    --region=global \
    --filter='status:(PENDING QUEUED WORKING)' \
    --limit=unlimited \
    --format=json \
    --quiet) || die "Could not list active Cloud Build builds."

  active_keycast_builds=$(jq --arg repo "$IMAGE_REPOSITORY" '
    [
      .[]?
      | select(
          ([.images[]? | strings | select(startswith($repo + ":") or startswith($repo + "@"))] | length > 0)
          or ([.steps[]?.args[]? | strings | select(contains($repo + ":") or contains($repo + "@"))] | length > 0)
        )
      | .id
    ] | length
  ' <<<"$builds_json")

  if [[ "$active_keycast_builds" != "0" ]]; then
    die "Another Keycast Cloud Build build is currently active (${active_keycast_builds} pending/queued/working). Wait for it to finish, then try again."
  fi

  executions_json=$(gcloud run jobs executions list \
    --job="$MIGRATE_JOB" \
    --region="$REGION" \
    --project="$PROJECT" \
    --limit=unlimited \
    --format=json \
    --quiet) || die "Could not list ${MIGRATE_JOB} executions."

  active_executions=$(jq '[.[]? | select((.status.completionTime // "") == "")] | length' <<<"$executions_json")
  if [[ "$active_executions" != "0" ]]; then
    die "An execution of ${MIGRATE_JOB} is still in progress (${active_executions} unfinished). Wait for it to finish, then try again."
  fi
}

deploy() {
  local trusted_dir source_dir target_sha source_head previous_sha previous_revision

  require_cmd git
  require_cmd jq
  require_cmd gcloud
  require_cmd bun
  check_required_variables

  trusted_dir="${TRUSTED_DIR:-}"
  source_dir="${SOURCE_DIR:-}"
  target_sha="${TARGET_SHA:-}"

  [[ -n "$trusted_dir" && -d "$trusted_dir" ]] || die "TRUSTED_DIR must point to the trusted main checkout."
  [[ -n "$source_dir" && -d "$source_dir" ]] || die "SOURCE_DIR must point to the target commit checkout."
  [[ "$target_sha" =~ $FULL_SHA_RE ]] || die "TARGET_SHA must be a 40-character lowercase hex commit SHA."

  verify_first_parent_main "$trusted_dir" "$target_sha"

  source_head=$(git -C "$source_dir" rev-parse HEAD)
  [[ "$source_head" == "$target_sha" ]] ||
    die "SOURCE_DIR HEAD (${source_head:0:12}) does not match TARGET_SHA (${target_sha:0:12})."

  inspect_service "$trusted_dir"
  previous_sha="$serving_sha"
  previous_revision="$serving_revision"

  if [[ "$previous_sha" == "$target_sha" ]]; then
    note "Production Cloud Run service ${SERVICE} already runs ${target_sha} (${previous_revision}); nothing to deploy."
    summary "## Keycast Cloud Run Deploy Skipped"
    summary ""
    summary "| Field | Value |"
    summary "|-------|-------|"
    summary "| Service | \`${SERVICE}\` (\`${PROJECT}\` / \`${REGION}\`) |"
    summary "| Target Commit | \`${target_sha}\` |"
    summary "| Serving Revision | \`${previous_revision}\` |"
    summary "| Outcome | Already deployed |"
    return 0
  fi

  if ! git -C "$trusted_dir" merge-base --is-ancestor "$previous_sha" "$target_sha" 2>/dev/null; then
    if [[ "${GITHUB_EVENT_NAME:-}" == "workflow_run" ]] &&
      is_on_first_parent_main "$trusted_dir" "$previous_sha" &&
      git -C "$trusted_dir" merge-base --is-ancestor "$target_sha" "$previous_sha" 2>/dev/null; then
      note "Production already runs newer commit ${previous_sha} (${previous_revision}); skipping older commit ${target_sha}."
      summary "## Keycast Cloud Run Deploy Skipped"
      summary ""
      summary "| Field | Value |"
      summary "|-------|-------|"
      summary "| Service | \`${SERVICE}\` (\`${PROJECT}\` / \`${REGION}\`) |"
      summary "| Target Commit | \`${target_sha}\` |"
      summary "| Currently Serving | \`${previous_sha}\` (\`${previous_revision}\`) |"
      summary "| Outcome | Skipped (production already runs a newer commit) |"
      return 0
    fi
    die "Currently serving commit ${previous_sha:0:12} is not an ancestor of ${target_sha:0:12}. Refusing to downgrade or overwrite production; use manual rollback if intended."
  fi

  # Enforce pipeline parity strictly before touching Cloud Build or running
  # any code from SOURCE_DIR (deferred here for workflow_run so superseded
  # commits skip cleanly above when a newer commit changed pipeline files).
  verify_pipeline_files_match_main "$trusted_dir" "$target_sha"

  check_no_inflight_releases

  note "Deploying Keycast ${target_sha} to Cloud Run (${PROJECT}/${REGION}/${SERVICE}), replacing ${previous_sha} (${previous_revision})..."
  (
    cd "$source_dir"
    bun run deploy
  )

  inspect_service "$trusted_dir"
  if [[ "$serving_sha" != "$target_sha" ]]; then
    die "Post-deploy check failed: expected ${SERVICE} to serve ${target_sha}, found ${serving_sha} (${serving_revision})."
  fi

  note "Verified ${SERVICE} serving ${target_sha} on revision ${serving_revision}."
  summary "## Keycast Deployed to Cloud Run"
  summary ""
  summary "| Field | Value |"
  summary "|-------|-------|"
  summary "| Service | \`${SERVICE}\` (\`${PROJECT}\` / \`${REGION}\`) |"
  summary "| Previous Commit | \`${previous_sha}\` (\`${previous_revision}\`) |"
  summary "| Deployed Commit | \`${target_sha}\` |"
  summary "| Serving Revision | \`${serving_revision}\` |"
}

case "${1:-}" in
  validate) validate ;;
  deploy) deploy ;;
  *)
    printf 'Usage: %s validate|deploy\n' "$0" >&2
    exit 2
    ;;
esac
