#!/usr/bin/env bash
# Offline contract tests for scripts/auto-deploy-cloudrun.sh.
# Exercises validation, idempotency, monotonicity, rollback protection,
# in-flight build/migration guards, interoperability with bare-SHA releases,
# and the happy-path deploy flow against stubbed `gcloud` and `bun` binaries
# and temporary Git repositories.

set -euo pipefail

# Clear inherited Git env vars (e.g. when invoked from a git hook) so fixture
# git commands never leak into the outer repository.
while IFS= read -r git_var; do
  unset "$git_var"
done < <(git rev-parse --local-env-vars)

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$repo_root/scripts/auto-deploy-cloudrun.sh"
workflow="$repo_root/.github/workflows/deploy-production.yaml"

for cmd in git jq bash python3; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "missing required command: $cmd" >&2
    exit 1
  }
done

tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT

# Build a miniature Git repo with main history:
#   c1 -> c2 -> c3 (merge of side_branch) -> c4 (HEAD)
# `side_sha` is reachable via second-parent merge, NOT first-parent history.
trusted_repo="$tmp_root/trusted"
mkdir -p "$trusted_repo/scripts"
git -C "$trusted_repo" init -q -b main
git -C "$trusted_repo" config user.email "test@divine.video"
git -C "$trusted_repo" config user.name "Test"
git -C "$trusted_repo" config commit.gpgsign false

printf 'steps: []\n' >"$trusted_repo/cloudbuild.yaml"
printf '{"scripts":{"deploy":"echo deploy"}}\n' >"$trusted_repo/package.json"
printf '#!/usr/bin/env bash\nexit 0\n' >"$trusted_repo/scripts/check-cloudbuild-context.sh"
printf 'target/\n' >"$trusted_repo/.gcloudignore"
printf 'v1\n' >"$trusted_repo/app.txt"
git -C "$trusted_repo" add .
git -C "$trusted_repo" commit -q -m "c1"

printf 'v2\n' >"$trusted_repo/app.txt"
git -C "$trusted_repo" add app.txt
git -C "$trusted_repo" commit -q -m "c2"
c2="$(git -C "$trusted_repo" rev-parse HEAD)"

git -C "$trusted_repo" checkout -q -b side
printf 'side\n' >"$trusted_repo/side.txt"
git -C "$trusted_repo" add side.txt
git -C "$trusted_repo" commit -q -m "side"
side_sha="$(git -C "$trusted_repo" rev-parse HEAD)"

git -C "$trusted_repo" checkout -q main
git -C "$trusted_repo" merge -q --no-ff -m "merge side" side
c3="$(git -C "$trusted_repo" rev-parse HEAD)"

printf 'v4\n' >"$trusted_repo/app.txt"
git -C "$trusted_repo" add app.txt
git -C "$trusted_repo" commit -q -m "c4"
c4="$(git -C "$trusted_repo" rev-parse HEAD)"

# Also create an unmerged branch commit descending from c4 (NOT on main)
git -C "$trusted_repo" checkout -q -b hotfix-unmerged
printf 'hotfix\n' >"$trusted_repo/hotfix.txt"
git -C "$trusted_repo" add hotfix.txt
git -C "$trusted_repo" commit -q -m "unmerged hotfix"
unmerged_hotfix_sha="$(git -C "$trusted_repo" rev-parse HEAD)"
git -C "$trusted_repo" checkout -q main

# Stub bin directory
stub_bin="$tmp_root/bin"
mkdir -p "$stub_bin"

cat >"$stub_bin/gcloud" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
state_dir="${STUB_STATE_DIR:?}"
case "$1 $2 $3" in
  "run services describe")
    cat "$state_dir/service.json"
    ;;
  "builds list --project=openvine-co")
    cat "$state_dir/builds.json"
    ;;
  "run jobs executions")
    cat "$state_dir/executions.json"
    ;;
  *)
    echo "unexpected gcloud call: $*" >&2
    exit 99
    ;;
esac
STUB
chmod +x "$stub_bin/gcloud"

cat >"$stub_bin/bun" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
state_dir="${STUB_STATE_DIR:?}"
printf '%s\n' "$PWD|$*" >>"$state_dir/bun.log"
if [[ -f "$state_dir/post-service.json" ]]; then
  cp "$state_dir/post-service.json" "$state_dir/service.json"
fi
STUB
chmod +x "$stub_bin/bun"

make_service_json_image() {
  local rev="$1"
  local full_image="$2"
  local latest_rev="${3:-true}"
  local ready="${4:-True}"
  local observed_gen="${5:-290}"
  local percent="${6:-100}"
  cat <<EOF
{
  "metadata": { "generation": 290 },
  "spec": {
    "template": {
      "spec": {
        "containers": [
          { "image": "${full_image}" }
        ]
      }
    },
    "traffic": [
      { "percent": ${percent}, "latestRevision": ${latest_rev} }
    ]
  },
  "status": {
    "observedGeneration": ${observed_gen},
    "latestCreatedRevisionName": "${rev}",
    "latestReadyRevisionName": "${rev}",
    "conditions": [ { "type": "Ready", "status": "${ready}" } ],
    "traffic": [
      { "revisionName": "${rev}", "percent": ${percent}, "latestRevision": ${latest_rev} }
    ]
  }
}
EOF
}

make_service_json() {
  local rev="$1"
  local sha="$2"
  local build_id="${3:-890a04f1-fab4-46b9-b353-6cae2106e346}"
  local digest_suffix="${4:-}"
  local latest_rev="${5:-true}"
  local ready="${6:-True}"
  local observed_gen="${7:-290}"
  local percent="${8:-100}"
  make_service_json_image \
    "$rev" \
    "us-central1-docker.pkg.dev/openvine-co/docker/keycast:${sha}-${build_id}${digest_suffix}" \
    "$latest_rev" "$ready" "$observed_gen" "$percent"
}

setup_case() {
  local case_dir="$1"
  local target_sha="$2"
  local repo="${3:-$trusted_repo}"
  rm -rf "$case_dir"
  mkdir -p "$case_dir/state"
  git clone -q "$repo" "$case_dir/source"
  git -C "$case_dir/source" checkout -q "$target_sha"
  echo '[]' >"$case_dir/state/builds.json"
  echo '[]' >"$case_dir/state/executions.json"
}

pass() {
  printf 'PASS: %s\n' "$1"
}

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

assert_fails_with() {
  local name="$1"
  local expected_substring="$2"
  shift 2
  local output rc=0
  output=$("$@" 2>&1) || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    fail "$name (expected non-zero exit)"
  fi
  if ! grep -Fq -- "$expected_substring" <<<"$output"; then
    echo "Expected error containing: $expected_substring" >&2
    echo "Actual output:" >&2
    echo "$output" >&2
    fail "$name (unexpected error message)"
  fi
  pass "$name"
}

export GCP_WIF_PROVIDER_CLOUDRUN_PROD="projects/972941478875/locations/global/workloadIdentityPools/github-actions-production/providers/github-actions-provider"
export GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD="gh-keycast-deployer@openvine-co.iam.gserviceaccount.com"

# --- Test 1: validate succeeds for workflow_run on main HEAD ---
event_file="$tmp_root/event.json"
output_file="$tmp_root/github_output"
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$c4" >"$event_file"
: >"$output_file"
TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate workflow_run main HEAD"
[[ "$(cat "$output_file")" == "target_sha=$c4" ]] || fail "validate workflow_run output mismatch"
pass "validate accepts workflow_run on main HEAD"

# --- Test 2: validate accepts workflow_dispatch default 'main' and explicit SHA ---
printf '{"inputs":{"ref":""}}\n' >"$event_file"
: >"$output_file"
TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate workflow_dispatch default main"
[[ "$(cat "$output_file")" == "target_sha=$c4" ]] || fail "validate workflow_dispatch default output mismatch"
pass "validate resolves empty workflow_dispatch ref to main HEAD"

printf '{"inputs":{"ref":"%s"}}\n' "${c3:0:10}" >"$event_file"
: >"$output_file"
TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate workflow_dispatch explicit short SHA"
[[ "$(cat "$output_file")" == "target_sha=$c3" ]] || fail "validate workflow_dispatch explicit short SHA output mismatch"
pass "validate resolves explicit workflow_dispatch short SHA on main"

# --- Test 3: validate rejects missing WIF variables (with valid workflow_run payload) ---
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$c4" >"$event_file"
assert_fails_with \
  "validate fails closed when required repository variables are missing" \
  "Missing repository variables: GCP_WIF_PROVIDER_CLOUDRUN_PROD" \
  env -u GCP_WIF_PROVIDER_CLOUDRUN_PROD \
    TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate

# --- Test 4: validate rejects merged second-parent commit outside first-parent history ---
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$side_sha" >"$event_file"
assert_fails_with \
  "validate rejects merged second-parent commit outside main first-parent history" \
  "not on the first-parent history of main" \
  env TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate

# --- Test 5: validate rejects option-like workflow_dispatch ref ---
printf '{"inputs":{"ref":"--all"}}\n' >"$event_file"
assert_fails_with \
  "validate rejects flag-like ref input" \
  "Invalid ref input" \
  env TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate

# --- Test 6: pipeline-file parity check on workflow_dispatch vs workflow_run ---
pipeline_repo="$tmp_root/pipeline-drift"
git clone -q "$trusted_repo" "$pipeline_repo"
git -C "$pipeline_repo" config user.email "test@divine.video"
git -C "$pipeline_repo" config user.name "Test"
git -C "$pipeline_repo" config commit.gpgsign false
printf 'steps: [changed]\n' >"$pipeline_repo/cloudbuild.yaml"
git -C "$pipeline_repo" add cloudbuild.yaml
git -C "$pipeline_repo" commit -q -m "change cloudbuild"
c5="$(git -C "$pipeline_repo" rev-parse HEAD)"

printf '{"inputs":{"ref":"%s"}}\n' "$c4" >"$event_file"
assert_fails_with \
  "validate refuses workflow_dispatch for older commit when cloudbuild.yaml differs from main" \
  "Deploy pipeline file 'cloudbuild.yaml' differs" \
  env TRUSTED_DIR="$pipeline_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate

# Superseded workflow_run for c4 when production already runs c5 skips cleanly even though cloudbuild.yaml changed
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$c4" >"$event_file"
: >"$output_file"
TRUSTED_DIR="$pipeline_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate should defer pipeline check for workflow_run"
cdir="$tmp_root/case-stale-pipeline-drift"
setup_case "$cdir" "$c4" "$pipeline_repo"
make_service_json "keycast-00276-xyz" "$c5" "build-c5" "" >"$cdir/state/service.json"
summary_file="$cdir/summary.md"
PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$pipeline_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "stale workflow_run with pipeline drift should skip cleanly"
[[ ! -f "$cdir/state/bun.log" ]] || fail "stale workflow_run with pipeline drift must not run bun"
pass "stale workflow_run skips cleanly even when newer main commit changed pipeline files"

# Non-stale workflow_run for c4 when production still runs c3 MUST fail on pipeline drift before running bun
cdir="$tmp_root/case-forward-pipeline-drift"
setup_case "$cdir" "$c4" "$pipeline_repo"
make_service_json "keycast-00274-abc" "$c3" "build-c3" "" >"$cdir/state/service.json"
assert_fails_with \
  "deploy refuses forward workflow_run when pipeline files differ from main" \
  "Deploy pipeline file 'cloudbuild.yaml' differs" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$pipeline_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "pipeline drift must block bun"

# .gcloudignore drift on main also blocks deploying an older commit
gcloudignore_repo="$tmp_root/gcloudignore-drift"
git clone -q "$trusted_repo" "$gcloudignore_repo"
git -C "$gcloudignore_repo" config user.email "test@divine.video"
git -C "$gcloudignore_repo" config user.name "Test"
git -C "$gcloudignore_repo" config commit.gpgsign false
printf 'target/\n*.secret\n' >"$gcloudignore_repo/.gcloudignore"
git -C "$gcloudignore_repo" add .gcloudignore
git -C "$gcloudignore_repo" commit -q -m "tighten gcloudignore"
printf '{"inputs":{"ref":"%s"}}\n' "$c4" >"$event_file"
assert_fails_with \
  "validate refuses older commit when .gcloudignore differs from main" \
  "Deploy pipeline file '.gcloudignore' differs" \
  env TRUSTED_DIR="$gcloudignore_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate

# --- Test 7: happy-path deploy advances serving commit c3 -> c4 (and accepts bare short-SHA serving tag) ---
cdir="$tmp_root/case-happy"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" >"$cdir/state/service.json"
make_service_json "keycast-00275-def" "$c4" "build-new" "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >"$cdir/state/post-service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "happy path deploy failed"

[[ "$(cat "$cdir/state/bun.log")" == "$cdir/source|run deploy" ]] || fail "bun run deploy was not invoked inside SOURCE_DIR"
grep -q "Keycast Deployed to Cloud Run" "$summary_file" || fail "missing deploy summary"
pass "happy-path deploy runs bun run deploy in SOURCE_DIR and verifies new revision"

# Bare 7-char short SHA tag (as deployed by cloudrun-deploy.yaml) resolves cleanly
cdir="$tmp_root/case-bare-sha"
setup_case "$cdir" "$c4"
make_service_json_image \
  "keycast-00274-bare" \
  "us-central1-docker.pkg.dev/openvine-co/docker/keycast:${c3:0:7}@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  >"$cdir/state/service.json"
make_service_json "keycast-00275-def" "$c4" "build-new" "" >"$cdir/state/post-service.json"
PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy >/dev/null 2>&1 || fail "deploy after bare-SHA cloudrun-deploy release failed"
[[ "$(cat "$cdir/state/bun.log")" == "$cdir/source|run deploy" ]] || fail "bun run deploy should run after bare-SHA release"
pass "accepts bare short-SHA serving image deployed by cloudrun-deploy.yaml"

# Unescaped-dot lookalike repository is rejected without echoing the foreign image
cdir="$tmp_root/case-foreign-repo"
setup_case "$cdir" "$c4"
make_service_json_image \
  "keycast-00274-bad" \
  "us-central1-dockerXpkgXdev/openvine-co/docker/keycast:${c3}-build-old" \
  >"$cdir/state/service.json"
output=$(PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy 2>&1) && fail "foreign lookalike repo must be rejected"
grep -Fq "outside the expected Keycast repository" <<<"$output" || fail "wrong error for foreign repo"
if grep -Fq "dockerXpkgXdev" <<<"$output"; then
  fail "unrecognized external image reference must not be echoed in public logs"
fi
pass "rejects lookalike repository literally and does not echo unknown image reference"

# --- Test 8: idempotent skip when production already runs target commit ---
cdir="$tmp_root/case-idempotent"
setup_case "$cdir" "$c4"
make_service_json "keycast-00275-def" "$c4" "build-cur" "" >"$cdir/state/service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "idempotent skip failed"

[[ ! -f "$cdir/state/bun.log" ]] || fail "bun run deploy must not run when already deployed"
grep -q "Already deployed" "$summary_file" || fail "missing already-deployed summary"
pass "idempotent skip succeeds without calling bun run deploy"

# --- Test 9: stale workflow_run skips cleanly when production runs a newer commit ---
cdir="$tmp_root/case-stale-workflow-run"
setup_case "$cdir" "$c3"
make_service_json "keycast-00275-def" "$c4" "build-newer" "" >"$cdir/state/service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "stale workflow_run should skip cleanly"

[[ ! -f "$cdir/state/bun.log" ]] || fail "stale workflow_run must not downgrade production"
grep -q "newer commit" "$summary_file" || fail "missing newer-commit skip summary"
pass "stale workflow_run skips cleanly instead of downgrading production"

# Unmerged branch commit descending from target_sha must NOT silently skip green
cdir="$tmp_root/case-unmerged-serving"
setup_case "$cdir" "$c4"
make_service_json "keycast-00275-hotfix" "$unmerged_hotfix_sha" "build-hotfix" "" >"$cdir/state/service.json"
assert_fails_with \
  "workflow_run fails closed when production runs an unmerged branch descending from target" \
  "Refusing to downgrade or overwrite production" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "unmerged branch serving must not run bun"

# --- Test 10: manual workflow_dispatch refuses to downgrade production ---
cdir="$tmp_root/case-manual-downgrade"
setup_case "$cdir" "$c3"
make_service_json "keycast-00275-def" "$c4" "build-newer" "" >"$cdir/state/service.json"

assert_fails_with \
  "manual workflow_dispatch refuses to downgrade production" \
  "Refusing to downgrade or overwrite production" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
    GITHUB_EVENT_NAME="workflow_dispatch" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "downgrade attempt must not run bun"

# --- Test 11: service state guards (pinned rollback, rollout in progress, failed rollout, split traffic) ---
cdir="$tmp_root/case-pinned-rollback"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" false >"$cdir/state/service.json"
assert_fails_with \
  "refuses to overwrite traffic pinned to a named revision" \
  "pinned to a named revision" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "pinned rollback must not run bun"

cdir="$tmp_root/case-rollout-in-progress"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" true True 289 100 >"$cdir/state/service.json"
assert_fails_with \
  "refuses to deploy while a rollout is in progress" \
  "rollout is currently in progress" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy

cdir="$tmp_root/case-ready-false"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" true False 290 100 >"$cdir/state/service.json"
assert_fails_with \
  "refuses to deploy after a failed rollout" \
  "did not succeed" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy

cdir="$tmp_root/case-split-traffic"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" true True 290 50 >"$cdir/state/service.json"
assert_fails_with \
  "refuses to deploy while traffic is split" \
  "split across revisions" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy

# --- Test 12: active Keycast build blocks, unrelated build does not ---
cdir="$tmp_root/case-active-build"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" >"$cdir/state/service.json"
cat >"$cdir/state/builds.json" <<'EOF'
[
  {
    "id": "b-running",
    "status": "WORKING",
    "steps": [
      { "args": ["push", "us-central1-docker.pkg.dev/openvine-co/docker/keycast:latest"] }
    ]
  }
]
EOF
assert_fails_with \
  "refuses to start while another Keycast Cloud Build is active" \
  "Another Keycast Cloud Build build is currently active" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "active build must block bun"

cdir="$tmp_root/case-unrelated-build"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" >"$cdir/state/service.json"
make_service_json "keycast-00275-def" "$c4" "build-new" "" >"$cdir/state/post-service.json"
cat >"$cdir/state/builds.json" <<'EOF'
[
  {
    "id": "b-unrelated",
    "status": "WORKING",
    "images": ["us-central1-docker.pkg.dev/openvine-co/docker/keycast-other:latest"],
    "steps": [
      { "args": ["push", "us-central1-docker.pkg.dev/openvine-co/docker/keycast-other:latest"] }
    ]
  }
]
EOF
PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy >/dev/null 2>&1 || fail "unrelated active build should not block keycast deploy"
pass "unrelated active Cloud Build (even with keycast- prefix) does not block deploy"

# --- Test 13: active migration execution blocks; post-deploy SHA mismatch fails ---
cdir="$tmp_root/case-active-migration"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" >"$cdir/state/service.json"
cat >"$cdir/state/executions.json" <<'EOF'
[
  { "metadata": { "name": "keycast-migrate-abc" }, "status": {} }
]
EOF
assert_fails_with \
  "refuses to start while a keycast-migrate execution is in progress" \
  "execution of keycast-migrate is still in progress" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy
[[ ! -f "$cdir/state/bun.log" ]] || fail "active migration must block bun"

cdir="$tmp_root/case-post-deploy-mismatch"
setup_case "$cdir" "$c4"
make_service_json "keycast-00274-abc" "$c3" "build-old" "" >"$cdir/state/service.json"
make_service_json "keycast-00275-wrong" "$c2" "build-wrong" "" >"$cdir/state/post-service.json"
assert_fails_with \
  "fails post-deploy check if live revision serves a different commit" \
  "Post-deploy check failed" \
  env PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
    TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c4" \
    GITHUB_EVENT_NAME="workflow_run" \
    bash "$script" deploy

# --- Test 14: workflow gates auto-deploy and places concurrency at job level ---
python3 - "$workflow" <<'PY'
import sys

text = open(sys.argv[1], encoding="utf-8").read()
lines = text.splitlines()

# Concurrency must NOT appear at top level (0 indentation), and MUST appear
# inside jobs.deploy (4-space indentation) with the shared group.
assert not any(line.startswith("concurrency:") for line in lines), (
    "concurrency must be job-scoped, not workflow-scoped"
)
assert "    concurrency:" in lines, "jobs.deploy must define job-level concurrency"
assert "      group: keycast-cloudrun-production" in lines, (
    "jobs.deploy concurrency must share group keycast-cloudrun-production"
)
assert "      cancel-in-progress: false" in lines, (
    "jobs.deploy concurrency must set cancel-in-progress: false"
)
assert "    timeout-minutes: 60" in lines, (
    "jobs.deploy must allow 60 minutes (headroom above 40m cloudbuild timeout)"
)
assert "          ref: refs/heads/main" in lines, (
    "trusted checkout must pin ref: refs/heads/main (not stale github.sha)"
)
assert "vars.AUTO_DEPLOY_PRODUCTION == 'true'" in text, (
    "deploy-production.yaml must gate workflow_run behind vars.AUTO_DEPLOY_PRODUCTION == 'true'"
)
assert "github.ref == 'refs/heads/main'" in text, (
    "deploy-production.yaml must require github.ref == 'refs/heads/main'"
)
PY
pass "deploy-production.yaml enforces job-level concurrency and AUTO_DEPLOY_PRODUCTION gate"
