#!/usr/bin/env bash
# Offline contract tests for scripts/auto-deploy-cloudrun.sh.
# Exercises validation, idempotency, monotonicity, rollback protection,
# in-flight build/migration guards, and the happy-path deploy flow against
# stubbed `gcloud` and `bun` binaries and a real temporary Git repository.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="$repo_root/scripts/auto-deploy-cloudrun.sh"
workflow="$repo_root/.github/workflows/deploy-production.yaml"

for cmd in git jq bash; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "missing required command: $cmd" >&2
    exit 1
  }
done

tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT

# Build a miniature Git repo with linear main history:
#   c1 -> c2 -> c3 (HEAD)
# plus a side branch commit `side` that is NOT on main's first-parent history,
# and a pipeline-changed commit `c4` on a separate test repo when needed.
trusted_repo="$tmp_root/trusted"
mkdir -p "$trusted_repo/scripts"
git -C "$trusted_repo" init -q -b main
git -C "$trusted_repo" config user.email "test@divine.video"
git -C "$trusted_repo" config user.name "Test"

printf 'steps: []\n' >"$trusted_repo/cloudbuild.yaml"
printf '{"scripts":{"deploy":"echo deploy"}}\n' >"$trusted_repo/package.json"
printf '#!/usr/bin/env bash\nexit 0\n' >"$trusted_repo/scripts/check-cloudbuild-context.sh"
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
printf 'v3\n' >"$trusted_repo/app.txt"
git -C "$trusted_repo" add app.txt
git -C "$trusted_repo" commit -q -m "c3"
c3="$(git -C "$trusted_repo" rev-parse HEAD)"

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

make_service_json() {
  local rev="$1"
  local sha="$2"
  local build_id="${3:-890a04f1-fab4-46b9-b353-6cae2106e346}"
  local digest_suffix="${4:-}"
  local latest_rev="${5:-true}"
  local ready="${6:-True}"
  local observed_gen="${7:-290}"
  local percent="${8:-100}"
  cat <<EOF
{
  "metadata": { "generation": 290 },
  "spec": {
    "template": {
      "spec": {
        "containers": [
          { "image": "us-central1-docker.pkg.dev/openvine-co/docker/keycast:${sha}-${build_id}${digest_suffix}" }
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

setup_case() {
  local case_dir="$1"
  local target_sha="$2"
  rm -rf "$case_dir"
  mkdir -p "$case_dir/state"
  git clone -q "$trusted_repo" "$case_dir/source"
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

export GCP_WIF_PROVIDER_CLOUDRUN_PROD="projects/972941478875/locations/global/workloadIdentityPools/github-actions-production/providers/github-actions-provider"
export GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD="gh-keycast-deployer@openvine-co.iam.gserviceaccount.com"

# --- Test 1: validate succeeds for workflow_run on main HEAD ---
event_file="$tmp_root/event.json"
output_file="$tmp_root/github_output"
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$c3" >"$event_file"
: >"$output_file"
TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate workflow_run main HEAD"
[[ "$(cat "$output_file")" == "target_sha=$c3" ]] || fail "validate workflow_run output mismatch"
pass "validate accepts workflow_run on main HEAD"

# --- Test 2: validate accepts workflow_dispatch default 'main' ---
printf '{"inputs":{"ref":""}}\n' >"$event_file"
: >"$output_file"
TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" GITHUB_OUTPUT="$output_file" \
  bash "$script" validate >/dev/null 2>&1 || fail "validate workflow_dispatch default main"
[[ "$(cat "$output_file")" == "target_sha=$c3" ]] || fail "validate workflow_dispatch default output mismatch"
pass "validate resolves empty workflow_dispatch ref to main HEAD"

# --- Test 3: validate rejects missing WIF variables ---
if (
  unset GCP_WIF_PROVIDER_CLOUDRUN_PROD
  TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" \
    bash "$script" validate >/dev/null 2>&1
); then
  fail "validate should fail when GCP_WIF_PROVIDER_CLOUDRUN_PROD is unset"
fi
pass "validate fails closed when required repository variables are missing"

# --- Test 4: validate rejects commit not on main first-parent history ---
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$side_sha" >"$event_file"
if TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" \
  bash "$script" validate >/dev/null 2>&1; then
  fail "validate should reject commit outside main first-parent history"
fi
pass "validate rejects commit outside main first-parent history"

# --- Test 5: validate rejects option-like workflow_dispatch ref ---
printf '{"inputs":{"ref":"--all"}}\n' >"$event_file"
if TRUSTED_DIR="$trusted_repo" GITHUB_EVENT_NAME="workflow_dispatch" GITHUB_EVENT_PATH="$event_file" \
  bash "$script" validate >/dev/null 2>&1; then
  fail "validate should reject leading-dash ref input"
fi
pass "validate rejects flag-like ref input"

# --- Test 6: validate rejects older commit when pipeline file differs from main ---
pipeline_repo="$tmp_root/pipeline-drift"
git clone -q "$trusted_repo" "$pipeline_repo"
git -C "$pipeline_repo" config user.email "test@divine.video"
git -C "$pipeline_repo" config user.name "Test"
printf 'steps: [changed]\n' >"$pipeline_repo/cloudbuild.yaml"
git -C "$pipeline_repo" add cloudbuild.yaml
git -C "$pipeline_repo" commit -q -m "change cloudbuild"
printf '{"workflow_run":{"head_sha":"%s"}}\n' "$c3" >"$event_file"
if TRUSTED_DIR="$pipeline_repo" GITHUB_EVENT_NAME="workflow_run" GITHUB_EVENT_PATH="$event_file" \
  bash "$script" validate >/dev/null 2>&1; then
  fail "validate should reject older commit whose cloudbuild.yaml differs from main"
fi
pass "validate refuses older commit when deploy pipeline files differ from main"

# --- Test 7: happy-path deploy advances serving commit c2 -> c3 (tag-only and digest-pinned) ---
cdir="$tmp_root/case-happy"
setup_case "$cdir" "$c3"
make_service_json "keycast-00274-abc" "$c2" "build-old" "" >"$cdir/state/service.json"
make_service_json "keycast-00275-def" "$c3" "build-new" "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >"$cdir/state/post-service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "happy path deploy failed"

[[ "$(cat "$cdir/state/bun.log")" == "$cdir/source|run deploy" ]] || fail "bun run deploy was not invoked inside SOURCE_DIR"
grep -q "Keycast Deployed to Cloud Run" "$summary_file" || fail "missing deploy summary"
pass "happy-path deploy runs bun run deploy in SOURCE_DIR and verifies new revision"

# --- Test 8: idempotent skip when production already runs target commit ---
cdir="$tmp_root/case-idempotent"
setup_case "$cdir" "$c3"
make_service_json "keycast-00275-def" "$c3" "build-cur" "" >"$cdir/state/service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "idempotent skip failed"

[[ ! -f "$cdir/state/bun.log" ]] || fail "bun run deploy must not run when already deployed"
grep -q "Already deployed" "$summary_file" || fail "missing already-deployed summary"
pass "idempotent skip succeeds without calling bun run deploy"

# --- Test 9: stale workflow_run skips cleanly when production runs a newer commit ---
cdir="$tmp_root/case-stale-workflow-run"
setup_case "$cdir" "$c2"
make_service_json "keycast-00275-def" "$c3" "build-newer" "" >"$cdir/state/service.json"
summary_file="$cdir/summary.md"

PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c2" \
  GITHUB_EVENT_NAME="workflow_run" GITHUB_STEP_SUMMARY="$summary_file" \
  bash "$script" deploy >/dev/null 2>&1 || fail "stale workflow_run should skip cleanly"

[[ ! -f "$cdir/state/bun.log" ]] || fail "stale workflow_run must not downgrade production"
grep -q "newer commit" "$summary_file" || fail "missing newer-commit skip summary"
pass "stale workflow_run skips cleanly instead of downgrading production"

# --- Test 10: manual workflow_dispatch refuses to downgrade production ---
cdir="$tmp_root/case-manual-downgrade"
setup_case "$cdir" "$c2"
make_service_json "keycast-00275-def" "$c3" "build-newer" "" >"$cdir/state/service.json"

if PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c2" \
  GITHUB_EVENT_NAME="workflow_dispatch" \
  bash "$script" deploy >/dev/null 2>&1; then
  fail "manual workflow_dispatch must refuse to downgrade production"
fi
[[ ! -f "$cdir/state/bun.log" ]] || fail "downgrade attempt must not run bun"
pass "manual workflow_dispatch refuses to downgrade production"

# --- Test 11: refuses to overwrite a manual rollback pinned to a named revision ---
cdir="$tmp_root/case-pinned-rollback"
setup_case "$cdir" "$c3"
make_service_json "keycast-00274-abc" "$c2" "build-old" "" false >"$cdir/state/service.json"

if PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy >/dev/null 2>&1; then
  fail "deploy must refuse to overwrite pinned manual rollback"
fi
[[ ! -f "$cdir/state/bun.log" ]] || fail "pinned rollback must not run bun"
pass "refuses to overwrite traffic pinned to a named revision"

# --- Test 12: refuses when another Keycast Cloud Build is active ---
cdir="$tmp_root/case-active-build"
setup_case "$cdir" "$c3"
make_service_json "keycast-00274-abc" "$c2" "build-old" "" >"$cdir/state/service.json"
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

if PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy >/dev/null 2>&1; then
  fail "deploy must stop while another Keycast Cloud Build is active"
fi
[[ ! -f "$cdir/state/bun.log" ]] || fail "active build must block bun"
pass "refuses to start while another Keycast Cloud Build is active"

# --- Test 13: refuses when a keycast-migrate execution is still running ---
cdir="$tmp_root/case-active-migration"
setup_case "$cdir" "$c3"
make_service_json "keycast-00274-abc" "$c2" "build-old" "" >"$cdir/state/service.json"
cat >"$cdir/state/executions.json" <<'EOF'
[
  { "metadata": { "name": "keycast-migrate-abc" }, "status": {} }
]
EOF

if PATH="$stub_bin:$PATH" STUB_STATE_DIR="$cdir/state" \
  TRUSTED_DIR="$trusted_repo" SOURCE_DIR="$cdir/source" TARGET_SHA="$c3" \
  GITHUB_EVENT_NAME="workflow_run" \
  bash "$script" deploy >/dev/null 2>&1; then
  fail "deploy must stop while a keycast-migrate execution is in progress"
fi
[[ ! -f "$cdir/state/bun.log" ]] || fail "active migration must block bun"
pass "refuses to start while a keycast-migrate execution is in progress"

# --- Test 14: workflow gates auto-deploy behind vars.AUTO_DEPLOY_PRODUCTION == 'true' ---
grep -Fq "vars.AUTO_DEPLOY_PRODUCTION == 'true'" "$workflow" ||
  fail "deploy-production.yaml must gate workflow_run behind vars.AUTO_DEPLOY_PRODUCTION == 'true'"
grep -Fq "group: keycast-cloudrun-production" "$workflow" ||
  fail "deploy-production.yaml must share concurrency group keycast-cloudrun-production"
pass "deploy-production.yaml enforces AUTO_DEPLOY_PRODUCTION gate and shared concurrency group"
