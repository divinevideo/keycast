#!/usr/bin/env bash
# shellcheck disable=SC2016 # Workflow text is matched literally, so $ and ${{ }} stay unexpanded.
# Exercises scripts/cloudrun-deploy.sh against a real Git history, the real
# `bun run deploy` path, and a fake gcloud and curl.
set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
script="$repo_root/scripts/cloudrun-deploy.sh"
fixtures="$repo_root/tests/scripts/fixtures/cloudrun-deploy"
workflow="$repo_root/.github/workflows/cloudrun-deploy.yaml"
repository=us-central1-docker.pkg.dev/openvine-co/docker/keycast
build_id=0f3c9a1e-1111-4222-8333-444455556666
# The digest the fake Cloud Build pushes this build's image as.
build_digest="sha256:$(printf '%s' "$build_id" | sha256sum | cut -c1-64)"
# Step indexes in cloudbuild.yaml, as Cloud Build reports a failing step.
# shellcheck disable=SC2016 # JavaScript, not shell.
build_steps=$(bun -e 'console.log(JSON.stringify(Bun.YAML.parse(await Bun.file(process.argv[1]).text()).steps))' "$repo_root/cloudbuild.yaml")
step_index() {
	jq --arg id "$1" '[.[].id] | index($id)' <<<"$build_steps"
}
plan_step=$(step_index plan)
migrate_step=$(step_index run-migrations)
deploy_step=$(step_index deploy)
smoke_step=$(jq '[.[].entrypoint] | index("bash")' <<<"$build_steps")

command -v bun >/dev/null || {
	echo "cloudrun-deploy-test.sh needs bun on PATH" >&2
	exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/home"
failures=0
case_name=""
state=""
output=""
status=0

git_fixture() {
	git -c user.name=Fixture -c user.email=fixture@example.test -c commit.gpgsign=false \
		-c init.defaultBranch=main -C "$tmp/origin" "$@"
}

# The history main is built from. first-parent: c0 c1 merge c2 c3 c4.
# side is a commit that reached main only through the merge.
mkdir -p "$tmp/origin/scripts"
git_fixture init -q
cp "$repo_root/package.json" "$repo_root/cloudbuild.yaml" "$repo_root/.gcloudignore" "$repo_root/.gitignore" "$tmp/origin/"
cp "$repo_root/scripts/check-cloudbuild-context.sh" "$repo_root/scripts/cloudrun-release.py" "$tmp/origin/scripts/"
commit_app() {
	echo "$1" >"$tmp/origin/app.txt"
	git_fixture add -A
	git_fixture commit -q -m "$1"
	git_fixture rev-parse HEAD
}
c0=$(commit_app c0)
c1=$(commit_app c1)
git_fixture checkout -q -b side
side=$(commit_app side)
git_fixture checkout -q main
git_fixture merge -q --no-ff -m merge side
merge=$(git_fixture rev-parse HEAD)
c2=$(commit_app c2)
printf '# a later pipeline change\n' >>"$tmp/origin/cloudbuild.yaml"
c3=$(commit_app c3)
jq '.scripts.predeploy = "echo extra step"' "$tmp/origin/package.json" >"$tmp/origin/package.tmp"
mv "$tmp/origin/package.tmp" "$tmp/origin/package.json"
c4=$(commit_app c4)
# A first-parent history long enough that the newest commit is found long
# before git has written all of it, as on the real main.
{
	for i in $(seq 1 2000); do
		printf 'commit refs/heads/main\ncommitter Fixture <fixture@example.test> %d +0000\ndata 4\nfill\n' "$((1700000000 + i))"
		if ((i == 1)); then
			printf 'from %s\n' "$c4"
		fi
		printf 'M 644 inline app.txt\ndata %d\n%s\n' "$((${#i} + 1))" "$i"
	done
} | git_fixture fast-import --quiet
git_fixture reset -q --hard main
c5=$(git_fixture rev-parse HEAD)
unknown=$(printf '9%.0s' {1..40})
: "$merge"

fail() {
	printf 'FAIL: %s: %s\n' "$case_name" "$*" >&2
	sed 's/^/    /' "$output" >&2
	failures=$((failures + 1))
}

digest_for() {
	case "$1" in
	"$c0") echo "sha256:$(printf 'a%.0s' {1..64})" ;;
	"$c1") echo "sha256:$(printf 'b%.0s' {1..64})" ;;
	"$c2") echo "sha256:$(printf 'c%.0s' {1..64})" ;;
	*) echo "sha256:$(printf 'd%.0s' {1..64})" ;;
	esac
}

# add_revision NAME COMMIT [READY]
add_revision() {
	jq -n --arg name "$1" --arg image "$repository:$2-build-${2::7}" --arg digest "$(digest_for "$2")" \
		--arg created "2026-11-0$(($(find "$state/revisions" -name '*.json' | wc -l) + 1))T00:00:00Z" \
		--arg ready "${3:-True}" '{
		metadata: {name: $name, creationTimestamp: $created},
		spec: {containers: [{image: $image}]},
		status: {imageDigest: ("us-central1-docker.pkg.dev/openvine-co/docker/keycast@" + $digest),
			conditions: [{type: "Ready", status: $ready}]}
	}' >"$state/revisions/$1.json"
}

# migration_job IMAGE: keycast-migrate as `run jobs describe` prints it.
migration_job() {
	jq -n --arg image "$1" '{
		apiVersion: "run.googleapis.com/v1", kind: "Job",
		metadata: {name: "keycast-migrate", resourceVersion: "job-rv-1", generation: 3,
			annotations: {"run.googleapis.com/launch-stage": "GA"}},
		spec: {template: {metadata: {annotations: {"run.googleapis.com/cloudsql-instances": "p:r:i"}},
			spec: {template: {spec: {containers: [{image: $image, command: ["/app/keycast"], args: ["--migrate"],
				env: [{name: "DATABASE_URL", valueFrom: {secretKeyRef: {name: "SECRET-NAME-PRIVATE", key: "latest"}}}]}]}}}}},
		status: {observedGeneration: 3, conditions: [{type: "Ready", status: "True"}],
			latestCreatedExecution: {name: "keycast-migrate-old"}}
	}'
}

# with_tag [TARGET]: the service gets a settled zero-percent tagged route
# ("canary") to keycast-00001-rev, or to the latest revision with TARGET=latest,
# with percent left out as Cloud Run does for zero.
with_tag() {
	jq --arg target "${1-keycast-00001-rev}" '
		(if $target == "latest" then {tag: "canary", latestRevision: true} else {tag: "canary", revisionName: $target} end) as $route
		| .spec.traffic += [$route]
		| .status.traffic += [$route + (if $target == "latest" then {revisionName: .status.latestReadyRevisionName} else {} end)
			+ {url: "https://canary---keycast.example.test"}]' "$state/service.json" >"$state/s.tmp"
	mv "$state/s.tmp" "$state/service.json"
	cp "$state/service.json" "$state/service-before.json"
}

# Traffic as Cloud Run reports it, normalized: [percent, tag, latest, revision].
routes() {
	jq -c '[.status.traffic[] | [(.percent // 0), (.tag // ""), (.latestRevision // false), .revisionName]] | sort' "$1"
}

# The migration guard the release helper writes into keycast-migrate.
guard_script=$(cd "$repo_root/scripts" && python3 -B -c 'import importlib; print(importlib.import_module("cloudrun-release").GUARD)')
previous_guard_script=$(cd "$repo_root/scripts" && python3 -B -c 'import importlib; print(importlib.import_module("cloudrun-release").PREVIOUS_GUARD)')

# guarded_job IMAGE EXECUTION [GUARD]: keycast-migrate as a release left it.
guarded_job() {
	migration_job "$1" | jq --arg guard "${3-$guard_script}" --arg name "$2" \
		'.spec.template.spec.template.spec.containers[0] |= (.command = ["/bin/sh"] | .args = ["-c", $guard, "keycast-migrate-guard", $name])'
}

# new_state SERVING_COMMIT TRUSTED_COMMIT [SOURCE_COMMIT]
# Revisions exist for c0 up to the serving commit; the last one serves.
new_state() {
	local serving=$1 name="" commit index=1

	state=$(mktemp -d "$tmp/state.XXXXXX")
	output="$state/output"
	mkdir "$state/revisions" "$state/builds" "$state/executions"
	echo '{}' >"$state/registry.json"
	: >"$state/calls.log"
	: >"$state/curl.log"
	: >"$state/curl-args.log"
	: >"$state/summary"
	: >"$state/github-output"
	echo '[]' >"$state/ongoing.json"
	migration_job "$repository:latest" >"$state/job.json"
	echo '[{"status": {"completionTime": "2026-01-01T00:00:00Z"}}]' >"$state/executions.json"
	for commit in "$c0" "$c1" "$c2"; do
		name="keycast-0000$index-rev"
		add_revision "$name" "$commit"
		index=$((index + 1))
		[[ "$commit" == "$serving" ]] && break
	done
	jq -n --arg name "$name" --arg image "$repository:$serving-build-${serving::7}" '{
		apiVersion: "serving.knative.dev/v1",
		kind: "Service",
		metadata: {name: "keycast", namespace: "972941478875", generation: 7, resourceVersion: "rv-7",
			uid: "u-1", creationTimestamp: "2026-01-01T00:00:00Z",
			labels: {"cloud.googleapis.com/location": "us-central1"}},
		spec: {
			template: {
				metadata: {annotations: {"autoscaling.knative.dev/minScale": "3"}},
				spec: {containerConcurrency: 50, containers: [{image: $image,
					env: [{name: "RUST_LOG", value: "info"}]}]}
			},
			traffic: [{percent: 100, latestRevision: true}]
		},
		status: {
			observedGeneration: 7,
			conditions: [{type: "Ready", status: "True"}],
			url: "https://keycast.example.test",
			latestCreatedRevisionName: $name,
			latestReadyRevisionName: $name,
			traffic: [{revisionName: $name, percent: 100, latestRevision: true}]
		}
	}' >"$state/service.json"
	cp "$state/service.json" "$state/service-before.json"

	git clone -q "$tmp/origin" "$state/trusted"
	git -C "$state/trusted" checkout -q --detach "$2"
	trusted_sha=$2
	git clone -q "$tmp/origin" "$state/source"
	git -C "$state/source" checkout -q --detach "${3:-$2}"
}

# run COMMAND REQUEST_JSON [NAME=VALUE...]: REQUEST_JSON is the dispatch payload.
run() {
	local command=$1 request=$2
	shift 2

	jq -n --argjson request "$request" '{action: "cloudrun-deploy", client_payload: $request}' >"$state/event.json"
	run_event "$command" repository_dispatch "$@"
}

run_event() {
	local command=$1 event_name=$2
	shift 2

	status=0
	env -i PATH="$fixtures:$PATH" HOME="$tmp/home" FAKE_STATE="$state" \
		GITHUB_STEP_SUMMARY="$state/summary" GITHUB_OUTPUT="$state/github-output" \
		GITHUB_EVENT_PATH="$state/event.json" GITHUB_EVENT_NAME="$event_name" \
		GITHUB_SHA="$trusted_sha" TRUSTED_DIR="$state/trusted" SOURCE_DIR="$state/source" \
		BUILD_TIMEOUT_SECONDS=0 BUILD_POLL_SECONDS=0 MIGRATION_TIMEOUT_SECONDS=0 MIGRATION_POLL_SECONDS=0 \
		JOB_TIMEOUT_SECONDS=0 JOB_POLL_SECONDS=0 \
		SMOKE_ATTEMPTS=2 SMOKE_DELAY_SECONDS=0 ROLLOUT_TIMEOUT_SECONDS=0 ROLLOUT_POLL_SECONDS=0 \
		GCP_WIF_PROVIDER_CLOUDRUN_PROD=projects/1/locations/global/workloadIdentityPools/p/providers/p \
		GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD=deployer@example-project.iam.gserviceaccount.com \
		"$@" "$script" "$command" >"$output" 2>&1 || status=$?
}

# forward SOURCE EXPECTED [jq args...]: the payload Diva sends for a deploy.
forward() {
	local source=$1 expected=$2
	shift 2
	jq -cn --arg sha "$source" --arg expected "$expected" '{
		application: "keycast", environment: "production", image: "keycast",
		tag: $sha[0:7], expected_current_tag: $expected[0:7], correlation_id: "ride-12",
		source_sha: $sha, source_ref: "main"} + ($ARGS.named | del(.sha, .expected))' "$@"
}

# rollback_request SOURCE EXPECTED: the payload Diva sends for a rollback.
rollback_request() {
	jq -cn --arg sha "$1" --arg expected "$2" '{
		application: "keycast", environment: "production", image: "keycast",
		tag: $sha, expected_current_tag: $expected[0:7], correlation_id: "ride-12",
		source_sha: $sha, source_ref: "main", rollback: true}'
}

expect_success() {
	((status == 0)) || fail "expected success, got exit $status"
}

expect_failure() {
	((status != 0)) || fail "expected failure, got success"
	grep -Fq -- "$1" "$output" || fail "expected output to contain: $1"
}

expect_call() {
	grep -Fq -- "$1" "$state/calls.log" || fail "expected gcloud call: $1"
}

reject_call() {
	if grep -Fq -- "$1" "$state/calls.log"; then
		fail "unexpected gcloud call: $1"
	fi
}

# Nothing was built, written, or health checked.
expect_untouched() {
	reject_call "builds submit"
	[[ ! -e "$state/put-body.json" ]] || fail "the service was replaced"
	[[ ! -s "$state/curl.log" ]] || fail "health checks ran"
	cmp -s "$state/service.json" "$state/service-before.json" || fail "the service changed"
}

# ---------------------------------------------------------------- validate

case_name="validate names every missing variable"
new_state "$c1" "$c2"
run validate "$(forward "$c2" "$c1")" GCP_WIF_PROVIDER_CLOUDRUN_PROD= GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD=
expect_failure "Missing repository variables: GCP_WIF_PROVIDER_CLOUDRUN_PROD GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD"

case_name="validate accepts the deploy payload Diva sends"
new_state "$c1" "$c2"
run validate "$(forward "$c2" "$c1")"
expect_success
grep -Fxq "mode=release" "$state/github-output" || fail "mode output missing"
grep -Fxq "source_sha=$c2" "$state/github-output" || fail "source_sha output missing"
reject_call ""

case_name="validate accepts the newest commit of a long main history"
new_state "$c1" "$c5"
run validate "$(forward "$c5" "$c1")"
expect_success

case_name="validate accepts an old commit of a long main history"
new_state "$c1" "$c5"
run validate "$(rollback_request "$c1" "$c5")"
expect_success

case_name="validate accepts the rollback payload Diva sends"
new_state "$c2" "$c2"
run validate "$(rollback_request "$c1" "$c2")"
expect_success
grep -Fxq "mode=rollback" "$state/github-output" || fail "mode output missing"

case_name="validate accepts a rollback while the pipeline has changed since the target"
new_state "$c2" "$c4"
run validate "$(rollback_request "$c1" "$c2")"
expect_success

case_name="validate accepts manual run inputs"
new_state "$c1" "$c2"
jq -n --arg sha "$c2" --arg expected "${c1::7}" \
	'{inputs: {source_sha: $sha, expected_current_tag: $expected, rollback: "false", correlation_id: ""}}' >"$state/event.json"
run_event validate workflow_dispatch
expect_success
grep -Fxq "mode=release" "$state/github-output" || fail "mode output missing"

case_name="validate rejects a manual run with a field it does not define"
new_state "$c1" "$c2"
jq -n --arg sha "$c2" --arg expected "${c1::7}" \
	'{inputs: {source_sha: $sha, expected_current_tag: $expected, skip_migrations: "true"}}' >"$state/event.json"
run_event validate workflow_dispatch
expect_failure "The request has a field this workflow does not accept"

case_name="validate rejects other events"
new_state "$c1" "$c2"
jq -n '{}' >"$state/event.json"
run_event validate push
expect_failure "only handles repository_dispatch and workflow_dispatch"

case_name="validate rejects a trusted checkout that is not the event commit"
new_state "$c1" "$c2"
git -C "$state/trusted" checkout -q --detach "$c1"
run validate "$(forward "$c1" "$c0")"
expect_failure "The trusted checkout is not the commit this event was sent for"

case_name="validate rejects a shallow trusted checkout"
new_state "$c1" "$c2"
rm -rf "$state/trusted"
git clone -q --depth 1 "file://$tmp/origin" "$state/trusted"
git -C "$state/trusted" checkout -q --detach "$c5"
trusted_sha=$c5
run validate "$(forward "$c5" "$c1")"
expect_failure "The trusted checkout is shallow"

while IFS='|' read -r case_name payload message; do
	new_state "$c1" "$c2"
	payload=${payload//C2/$c2}
	payload=${payload//C1/$c1}
	payload=${payload//SIDE/$side}
	payload=${payload//C3/$c3}
	payload=${payload//UNKNOWN/$unknown}
	run validate "$payload"
	expect_failure "$message"
	if grep -Fq -- 'INJECTED' "$output"; then
		fail "rejected input was echoed"
	fi
	reject_call ""
done <<'CASES'
validate rejects a non-object payload|"abc1234"|source_sha is required
validate rejects a missing source_sha|{"tag": "abc1234", "expected_current_tag": "abc1234", "source_ref": "main"}|source_sha is required
validate rejects a short source_sha|{"tag": "abc1234", "source_sha": "abc1234", "expected_current_tag": "abc1234", "source_ref": "main"}|source_sha is required
validate rejects shell syntax in source_sha|{"source_sha": "$(echo INJECTED)", "tag": "abc1234", "expected_current_tag": "abc1234", "source_ref": "main"}|source_sha is required
validate rejects a missing tag on a dispatch|{"source_sha": "C2", "expected_current_tag": "abc1234", "source_ref": "main"}|tag is required
validate rejects a tag that is not the source commit|{"source_sha": "C2", "tag": "abc1234", "expected_current_tag": "abc1234", "source_ref": "main"}|tag does not name source_sha
validate rejects a short tag|{"source_sha": "C2", "tag": "abc12", "expected_current_tag": "abc1234", "source_ref": "main"}|tag is required
validate rejects a trailing newline in the tag|{"source_sha": "C2", "tag": "abc1234\n", "expected_current_tag": "abc1234", "source_ref": "main"}|tag is required
validate rejects a missing source_ref|{"source_sha": "C2", "tag": "C2", "expected_current_tag": "abc1234"}|source_ref must be main
validate rejects another source_ref|{"source_sha": "C2", "tag": "C2", "expected_current_tag": "abc1234", "source_ref": "feature"}|source_ref must be main
validate rejects a missing expected tag|{"source_sha": "C2", "tag": "C2", "source_ref": "main"}|expected_current_tag is required
validate rejects a bad expected tag|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "$(echo INJECTED)"}|expected_current_tag is required
validate rejects an unknown field|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "INJECTED": 1}|The request has a field this workflow does not accept
validate rejects skip_migrations on a forward release|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "skip_migrations": true}|A forward release always runs migrations
validate rejects a non-boolean rollback|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "rollback": 1}|rollback must be
validate rejects markup in the correlation ID|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "correlation_id": "<b>INJECTED</b>"}|correlation_id may only
validate rejects another application|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "application": "other"}|application is not keycast
validate rejects another environment|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "environment": "staging"}|environment is not production
validate rejects another image|{"source_sha": "C2", "tag": "C2", "source_ref": "main", "expected_current_tag": "abc1234", "image": "other"}|image is not keycast
validate rejects a commit that reached main only through a merge|{"source_sha": "SIDE", "tag": "SIDE", "source_ref": "main", "expected_current_tag": "abc1234"}|is not a commit on the first-parent history of main
validate rejects a commit main does not contain yet|{"source_sha": "C3", "tag": "C3", "source_ref": "main", "expected_current_tag": "abc1234"}|is not a commit on the first-parent history of main
validate rejects an unknown commit|{"source_sha": "UNKNOWN", "tag": "UNKNOWN", "source_ref": "main", "expected_current_tag": "abc1234"}|is not a commit on the first-parent history of main
CASES

case_name="validate rejects a forward release whose cloudbuild.yaml differs from main"
new_state "$c1" "$c3"
run validate "$(forward "$c2" "$c1")"
expect_failure "The release pipeline changed between source_sha and main: cloudbuild.yaml"

case_name="validate rejects a forward release whose deploy scripts differ from main"
new_state "$c1" "$c4"
run validate "$(forward "$c3" "$c1")"
expect_failure "The release pipeline changed between source_sha and main: package.json deploy scripts"

# ------------------------------------------------------------- digest-only

# Cloud Run resolves a tagged service template to repository@digest on
# revisions. Only the settled service template still identifies this tag.
digest_only_revision() {
	local file="$state/revisions/$1.json"
	jq '.spec.containers[0].image = .status.imageDigest' "$file" >"$state/r.tmp"
	mv "$state/r.tmp" "$file"
}

case_name="release accepts resolved revision digests before and after deployment"
new_state "$c1" "$c2"
digest_only_revision keycast-00002-rev
run release "$(forward "$c2" "$c1")" FAKE_RESOLVED_REVISION=1
expect_success

case_name="a digest-only revision cannot inherit a conflicting template digest"
new_state "$c1" "$c2"
digest_only_revision keycast-00002-rev
jq --arg digest "$(digest_for "$c0")" '.spec.template.spec.containers[0].image += ("@" + $digest)' \
	"$state/service.json" >"$state/s.tmp"
mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "template"
expect_untouched

case_name="digest-only rollback binds a successful build result to a ready revision"
new_state "$c2" "$c2"
digest_only_revision keycast-00003-rev
digest_only_revision keycast-00002-rev
jq -n --arg sha "$c1" --arg id "$build_id" --arg repo "$repository" --arg digest "$(digest_for "$c1")" \
	'[{id:$id, status:"SUCCESS", substitutions:{COMMIT_SHA:$sha},
		results:{images:[{name:($repo+":"+$sha+"-"+$id),digest:$digest}]}}]' >"$state/history.json"
run rollback "$(rollback_request "$c1" "$c2")" FAKE_RESOLVED_REVISION=1
expect_success
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/put-body.json") == "$repository:$c1-$build_id@$(digest_for "$c1")" ]] ||
	fail "rollback did not pin the original build digest"

for bad in commit digest repo id status; do
	case_name="digest-only rollback rejects an unproven build ($bad)"
	new_state "$c2" "$c2"
	digest_only_revision keycast-00002-rev
	jq -n --arg sha "$c1" --arg other "$c0" --arg id "$build_id" --arg repo "$repository" \
		--arg digest "$(digest_for "$c1")" --arg bad "$bad" '
		[{id:$id, status:"SUCCESS", substitutions:{COMMIT_SHA:$sha},
			results:{images:[{name:($repo+":"+$sha+"-"+$id),digest:$digest}]}}
			| if $bad == "commit" then .substitutions.COMMIT_SHA = $other
				elif $bad == "digest" then .results.images[0].digest = "sha256:" + ("0" * 64)
				elif $bad == "repo" then .results.images[0].name = "different" + .results.images[0].name
				elif $bad == "id" then .id = "00000000-0000-4000-8000-000000000000"
				else .status = "FAILURE" end]' >"$state/history.json"
	run rollback "$(rollback_request "$c1" "$c2")"
	expect_failure "No ready revision"
	expect_untouched
done

# ----------------------------------------------------------------- release

# The image a release of COMMIT by the fake build runs: its unique tag pinned
# to the digest the build pushed.
release_image() {
	printf '%s\n' "$repository:$1-$build_id@$build_digest"
}

# expect_step STEP TEXT: the build log of that step contains TEXT.
expect_step() {
	grep -Fq -- "$2" "$state/builds/$build_id-step-$1.log" 2>/dev/null ||
		fail "expected build step $1 to report: $2"
}

expect_no_migration() {
	[[ ! -e "$state/job-put-body.json" ]] || fail "a migration was launched"
	[[ ! -e "$state/executions/keycast-migrate-$build_id.json" ]] || fail "a migration execution was started"
	[[ ! -s "$state/migrations.log" ]] || fail "keycast --migrate ran"
}

# The guard was installed without starting anything.
expect_guard_only() {
	[[ -e "$state/job-activate-body.json" ]] || fail "the guard was not installed"
	[[ $(jq -c '.spec | [has("runExecutionToken"), has("startExecutionToken")]' "$state/job-activate-body.json") == '[false,false]' ]] ||
		fail "the guard write carried an execution token"
	expect_no_migration
}

expect_service_not_replaced() {
	[[ $(jq -r '.metadata.resourceVersion' "$state/service.json") != after-replace ]] ||
		fail "the service was replaced"
}

# Nothing private reached the public run log, the summary or the build logs,
# and no access token reached a command line or log.
expect_clean_logs() {
	local file
	for file in "$output" "$state/summary" "$state"/builds/*.log; do
		[[ -e "$file" ]] || continue
		if grep -Eq 'PRIVATE-DETAIL|SECRET-NAME-PRIVATE|fake-iam-db-token' "$file" ||
			grep -Fq fake-access-token < <(grep -v '^::add-mask::' "$file"); then
			fail "private detail or a token reached $(basename "$file")"
		fi
	done
	if grep -Eq 'fake-access-token|fake-iam-db-token' "$state/curl-args.log" "$state/calls.log"; then
		fail "an access token reached a command line"
	fi
}

case_name="release migrates and deploys this build's digest over the vetted resource version"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")"
expect_success
image=$(release_image "$c2")
expect_call "builds submit --config=cloudbuild.yaml --project=openvine-co --region=global --substitutions=COMMIT_SHA=$c2,_SERVICE_RESOURCE_VERSION=rv-7 --async --format=value(id)"
expect_call "builds describe $build_id"
[[ $(cat "$state/submit-dir") == "$state/source" ]] || fail "the build was not submitted from the source checkout"
grep -Fq "Cloud Build context is clean" "$output" || fail "the clean-source preflight did not run"
# keycast-migrate: pinned to the digest with the unique tag kept, by a
# conditional write that starts one execution named by the build.
# First a write that only installs the guard, conditional on the job as read,
# then the launch, conditional on the job as that write left it.
[[ $(jq -r '.metadata.resourceVersion' "$state/job-activate-body.json") == job-rv-1 ]] || fail "the guard write was not conditional"
[[ $(jq -c '.spec | [has("runExecutionToken"), has("startExecutionToken")]' "$state/job-activate-body.json") == '[false,false]' ]] ||
	fail "the guard write carried an execution token"
[[ $(jq -r '.metadata.resourceVersion' "$state/job-put-body.json") == job-rv-4 ]] || fail "the launch was not conditional on the guarded job"
[[ $(jq -cS '.spec.template' "$state/job-activate-body.json") == "$(jq -cS '.spec.template' "$state/job-put-body.json")" ]] ||
	fail "the launched template is not the one whose guard was confirmed"
expect_call "builds list --filter=status:(PENDING QUEUED WORKING) --limit=unlimited --region=global"
[[ $(jq -r '.spec.runExecutionToken' "$state/job-put-body.json") == "$build_id" ]] || fail "the job write did not start an execution"
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].image' "$state/job.json") == "$image" ]] ||
	fail "the migration job is not pinned to this build's digest"
[[ $(jq 'has("status")' "$state/job-put-body.json") == false ]] || fail "the job write carried status"
[[ -e "$state/executions/keycast-migrate-$build_id.json" ]] || fail "the migration did not run"
[[ $(jq -c --arg guard "$guard_script" --arg name "keycast-migrate-$build_id" \
	'.spec.template.spec.template.spec.containers[0] | [.command == ["/bin/sh"], .args == ["-c", $guard, "keycast-migrate-guard", $name]]' \
	"$state/job-put-body.json") == '[true,true]' ]] || fail "the job write did not set the migration guard"
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.name' "$state/job-put-body.json") == SECRET-NAME-PRIVATE ]] ||
	fail "the job write dropped the job's database binding"
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "the guarded execution did not run keycast --migrate once"
[[ $(cat "$state/migrate-pgpassword.log") == fake-iam-db-token ]] || fail "the guarded execution did not export the Cloud SQL IAM token to PGPASSWORD"
# The service: the rendered copy, written conditionally on the vetted version.
[[ $(jq -r '.metadata.resourceVersion' "$state/put-body.json") == rv-7 ]] || fail "the service write was not conditional on rv-7"
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/put-body.json") == "$image" ]] || fail "the service write is not this digest"
[[ $(jq -c '[has("status"), (.metadata | has("uid"), has("generation"), has("creationTimestamp"))]' "$state/put-body.json") == '[false,false,false,false]' ]] ||
	fail "the service write carried output-only fields"
[[ $(jq -c '.spec.traffic' "$state/put-body.json") == '[{"percent":100,"latestRevision":true}]' ]] || fail "the service write moved traffic"
[[ $(jq -r '.metadata.labels["cloud.googleapis.com/location"]' "$state/put-body.json") == us-central1 ]] || fail "the rendered labels were dropped"
expect_call "beta run deploy keycast --image=$image --region=us-central1 --platform=managed"
grep -Fxq -- "--min-instances=3" "$state/dry-run-args" || fail "the dry run did not get the production flags"
grep -Fq -- "--set-secrets=DATABASE_URL=keycast-database-url:latest" "$state/dry-run-args" || fail "the dry run did not get the secrets"
if grep -Eq -- "--(no-)?allow-unauthenticated" "$state/dry-run-args"; then
	fail "the deploy flags still change IAM"
fi
reject_call "run jobs execute"
[[ $(wc -l <"$state/curl-auth.log") -eq 3 ]] || fail "expected three authorized writes: guard, launch, service"
grep -Fxq "https://keycast.example.test/health" "$state/curl.log" || fail "/health was not checked"
grep -Fxq "https://keycast.example.test/healthz/ready" "$state/curl.log" || fail "/healthz/ready was not checked"
grep -Fq "keycast-put-8" "$state/summary" || fail "summary does not name the new revision"
grep -Fq "**Result:** released" "$state/summary" || fail "summary does not report the release"
expect_clean_logs

case_name="release of an older mainline commit with the same pipeline is allowed"
new_state "$c0" "$c2" "$c1"
run release "$(forward "$c1" "$c0")"
expect_success
expect_call "--substitutions=COMMIT_SHA=$c1,_SERVICE_RESOURCE_VERSION=rv-7 --async"

case_name="release accepts a full-length expected tag"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1" --arg expected_current_tag "$c1")"
expect_success

case_name="release stops when the expected tag does not match the serving revision"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c0")"
expect_failure "expected_current_tag does not match the serving revision"
expect_untouched

case_name="release stops when it would move the service backwards"
new_state "$c2" "$c2" "$c1"
run release "$(forward "$c1" "$c2")"
expect_failure "is not an ancestor of source_sha"
expect_untouched

case_name="release stops when the serving commit is unknown to main"
new_state "$c1" "$c2"
jq --arg image "$repository:$unknown-build-x" '.spec.template.spec.containers[0].image = $image' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
jq --arg image "$repository:$unknown-build-x" '.spec.containers[0].image = $image' \
	"$state/revisions/keycast-00002-rev.json" >"$state/r.tmp" && mv "$state/r.tmp" "$state/revisions/keycast-00002-rev.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$unknown")"
expect_failure "is not an ancestor of source_sha"
expect_untouched

case_name="release stops when the serving image has no commit tag"
new_state "$c1" "$c2"
jq --arg image "$repository:latest" '.spec.containers[0].image = $image' \
	"$state/revisions/keycast-00002-rev.json" >"$state/r.tmp" && mv "$state/r.tmp" "$state/revisions/keycast-00002-rev.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The serving image is not tagged with a commit"
expect_untouched

case_name="release stops while another keycast build is running"
new_state "$c1" "$c2"
jq -n --arg image "$repository:$c2-other" '[{id: "x", status: "WORKING", images: [$image]}]' >"$state/ongoing.json"
run release "$(forward "$c2" "$c1")"
expect_failure "Another keycast build is in progress"
expect_untouched

case_name="release sees a keycast build behind 50 other running builds"
new_state "$c1" "$c2"
jq -n --arg image "$repository:$c2-other" '
	[range(0; 50) | {id: "other-\(.)", status: "WORKING", images: ["us-central1-docker.pkg.dev/openvine-co/docker/other:\(.)"]}]
	+ [{id: "keycast", status: "QUEUED", images: [$image]}]' >"$state/ongoing.json"
run release "$(forward "$c2" "$c1")"
expect_failure "Another keycast build is in progress"
expect_call "builds list --filter=status:(PENDING QUEUED WORKING) --limit=unlimited"
expect_untouched

case_name="release stops while a keycast build awaits approval"
new_state "$c1" "$c2"
jq -n --arg image "$repository:$c2-pending" '[{id: "x", status: "PENDING", images: [$image]}]' >"$state/ongoing.json"
run release "$(forward "$c2" "$c1")"
expect_failure "Another keycast build is in progress"
expect_untouched

case_name="release ignores running builds of other images"
new_state "$c1" "$c2"
echo '[{"id": "x", "status": "WORKING", "images": ["us-central1-docker.pkg.dev/openvine-co/docker/other:1"]}]' >"$state/ongoing.json"
run release "$(forward "$c2" "$c1")"
expect_success

case_name="release sees an unfinished migration behind 50 finished ones"
new_state "$c1" "$c2"
jq -n '[range(0; 50) | {status: {completionTime: "2026-01-01T00:00:00Z"}}] + [{status: {}}]' >"$state/executions.json"
run release "$(forward "$c2" "$c1")"
expect_failure "An earlier execution of the migration job has not finished"
expect_untouched

case_name="release stops when a competing rollout lands before the revision snapshot"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_DURING_REVISION_LIST=1
expect_failure "was not in the revision list taken before it"
reject_call "builds submit"

case_name="release stops before submitting when the vetted service is already stale"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_DURING_BUILD_LIST=1
expect_failure "The service changed after its resource version was captured"
reject_call "builds submit"
expect_no_migration

case_name="release stops before migrating when the service changes during the build"
new_state "$c1" "$c2"
# The rollout lands after the submit check read the service.
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_DURING_JOB_DESCRIBE=1
expect_failure "Build $build_id ended with status FAILURE at step $plan_step"
grep -Fq "Migrations did not run" "$output" || fail "did not say migrations did not run"
expect_step "$plan_step" "The service changed after its resource version was captured"
expect_no_migration
expect_service_not_replaced

case_name="release stops in plan when the service changes during dry-run"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_DURING_DRY_RUN=1
expect_failure "at step $plan_step"
expect_step "$plan_step" "The service changed after its resource version was captured"
expect_no_migration
expect_service_not_replaced

case_name="release stops before migrating when the service changes after the plan"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_BEFORE_MIGRATE=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "The service changed after its resource version was captured"
expect_no_migration
expect_service_not_replaced

case_name="release refuses the service write with 409 when the service changes during migration"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_MOVE_SERVICE_DURING_MIGRATION=1
expect_failure "at step $deploy_step"
grep -Fq "Migrations were applied" "$output" || fail "did not say migrations were applied"
expect_step "$deploy_step" "The service changed after its resource version was captured. Migrations were applied. The service was not changed."
[[ -e "$state/put-body.json" ]] || fail "the conditional write was not attempted"
expect_service_not_replaced
[[ $(jq -r '.status.traffic[0].revisionName' "$state/service.json") == keycast-00009-competing ]] ||
	fail "the competing revision was overwritten"
expect_clean_logs

case_name="release refuses the service write with 409 when the service changes at the write"
new_state "$c1" "$c2"
jq '.metadata.resourceVersion = "rv-moved"' "$state/service.json" >"$state/moved.json"
run release "$(forward "$c2" "$c1")" FAKE_MOVE_SERVICE_BEFORE_PUT="$state/moved.json"
expect_failure "at step $deploy_step"
expect_step "$deploy_step" "The service changed after its resource version was captured"
expect_service_not_replaced

case_name="release reports an ambiguous service write as unknown"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_REPLACE_STATUS=lost
expect_failure "at step $deploy_step"
expect_step "$deploy_step" "may or may not have been applied"

case_name="release does not migrate when the job changes at its write"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_MOVE_JOB_BEFORE_PUT=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "The migration job changed after it was read. No migrations ran."
[[ -z $(find "$state/executions" -name "keycast-migrate-$build_id.json") ]] || fail "an execution started"
expect_service_not_replaced
expect_clean_logs

case_name="release does not migrate when the job write is refused"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_JOB_PUT_STATUS=403
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "refused (HTTP status 403). No migrations ran."
expect_service_not_replaced

case_name="release reports an ambiguous job write and does not deploy"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_JOB_PUT_STATUS=lost
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Execution keycast-migrate-$build_id may be running"
expect_service_not_replaced

case_name="release does not deploy after a failed migration"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION=failed
expect_failure "at step $migrate_step (run-migrations)"
grep -Fq "Some migrations may have been applied" "$output" || fail "did not warn about applied migrations"
expect_step "$migrate_step" "failed"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release does not deploy while the migration is pending"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION=pending
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "did not finish in time"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release accepts digest-only execution image refs from Cloud Run"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_RESOLVED_EXECUTION=1
expect_success
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/executions/keycast-migrate-$build_id.json") == "$repository@$build_digest" ]] ||
	fail "fixture did not produce a digest-only execution image"
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "keycast --migrate did not run"
[[ $(cat "$state/migrate-pgpassword.log") == fake-iam-db-token ]] || fail "Cloud SQL IAM token was not exported to PGPASSWORD"
expect_clean_logs

for bad_exec_image in \
	"$repository@sha256:$(printf '0%.0s' {1..64})" \
	"elsewhere.example/keycast@$build_digest" \
	"$repository:other-tag@$build_digest" \
	"$repository:latest"; do
	case_name="release rejects mismatched execution image ($bad_exec_image)"
	new_state "$c1" "$c2"
	run release "$(forward "$c2" "$c1")" FAKE_EXECUTION_IMAGE="$bad_exec_image"
	expect_failure "at step $migrate_step (run-migrations)"
	expect_step "$migrate_step" "did not run this build's image digest"
	[[ ! -e "$state/put-body.json" ]] || fail "the service was written"
done

case_name="release does not deploy when the migration ran another digest"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION_IMAGE="$repository:$c2-$build_id@sha256:$(printf '0%.0s' {1..64})"
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "did not run this build's image digest"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release upgrades a migration job left with the previous guard"
new_state "$c1" "$c2"
guarded_job "$repository:$c1-11111111-1111-4111-8111-111111111111@$(digest_for "$c1")" \
	keycast-migrate-11111111-1111-4111-8111-111111111111 "$previous_guard_script" >"$state/job.json"
run release "$(forward "$c2" "$c1")" FAKE_RESOLVED_EXECUTION=1
expect_success
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].args[1]' "$state/job.json") == "$guard_script" ]] ||
	fail "the previous guard was not upgraded to the IAM-auth guard"
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "keycast --migrate did not run"
[[ $(cat "$state/migrate-pgpassword.log") == fake-iam-db-token ]] || fail "upgraded guard did not export PGPASSWORD"
expect_clean_logs

case_name="check_execution and guarded_for reject the previous guard"
output=$(mktemp "$tmp/output.XXXXXX")
status=0
(cd "$repo_root/scripts" && python3 -B - "$repository:$c2-$build_id@$build_digest" "$build_digest" "keycast-migrate-$build_id" <<'PY'
import importlib, sys
m = importlib.import_module("cloudrun-release")
image, digest, name = sys.argv[1:4]
old_container = {"image": image, "command": ["/bin/sh"], "args": ["-c", m.PREVIOUS_GUARD, m.GUARD_ARGV0, name]}
job = {
    "metadata": {"name": m.JOB, "resourceVersion": "rv-1", "generation": 4},
    "spec": {"template": {"spec": {"template": {"spec": {"containers": [old_container]}}}}},
    "status": {"observedGeneration": 4, "conditions": [{"type": "Ready", "status": "True"}]},
}
m.check_job(job)
assert not m.guarded_for(job, image, name), "guarded_for accepted PREVIOUS_GUARD"
execution = {
    "metadata": {"name": name},
    "spec": {"template": {"spec": {"containers": [{**old_container, "image": f"{m.REPOSITORY}@{digest}"}]}}},
    "status": {"completionTime": "2026-12-29T00:00:00Z", "conditions": [{"type": "Completed", "status": "True"}]},
}
try:
    m.check_execution(execution, name, image, digest)
except m.Stop as exc:
    assert "did not run the migration guard" in str(exc), str(exc)
else:
    raise AssertionError("check_execution accepted PREVIOUS_GUARD")
PY
) >"$output" 2>&1 || status=$?
expect_success

case_name="release does not deploy when the metadata token fetch fails"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_METADATA_FAIL=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Migration execution keycast-migrate-$build_id failed"
[[ ! -s "$state/migrations.log" ]] || fail "keycast --migrate ran without an IAM token"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release stops before migrating when an execution starts during the build"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION_APPEARS=1
expect_failure "at step $plan_step"
expect_step "$plan_step" "An execution of the migration job has not finished"
expect_no_migration

case_name="release replaces a migration job command that exits 0 without migrating"
new_state "$c1" "$c2"
migration_job "$repository:latest" | jq '.spec.template.spec.template.spec.containers[0] |= (.command = ["/bin/true"] | del(.args))' >"$state/job.json"
run release "$(forward "$c2" "$c1")"
expect_success
[[ $(cat "$state/migrations.log" 2>/dev/null) == "keycast-migrate-$build_id --migrate" ]] || fail "keycast --migrate did not run"
[[ $(jq -c '.spec.template.spec.template.spec.containers[0].command' "$state/job.json") == '["/bin/sh"]' ]] || fail "the no-op command was kept"

case_name="release does not deploy when the execution ran another command"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION_TAMPER=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "did not run the migration guard"
[[ ! -s "$state/migrations.log" ]] || fail "keycast --migrate ran"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release does not deploy when keycast --migrate fails"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_MIGRATE_EXIT=3
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Migration execution keycast-migrate-$build_id failed"
[[ ! -e "$state/put-body.json" ]] || fail "the service was written"

case_name="release repins a job an earlier release guarded"
new_state "$c1" "$c2"
guarded_job "$repository:$c1-11111111-1111-4111-8111-111111111111@$(digest_for "$c1")" \
	keycast-migrate-11111111-1111-4111-8111-111111111111 >"$state/job.json"
run release "$(forward "$c2" "$c1")"
expect_success
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].args[3]' "$state/job.json") == "keycast-migrate-$build_id" ]] ||
	fail "the guard was not moved to this build's execution"
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "keycast --migrate did not run"

case_name="an older checkout's build cannot migrate or deploy once a release guarded the job"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")"
expect_success
cp "$state/service.json" "$state/service-released.json"
cp "$fixtures/legacy-cloudbuild.yaml" "$state/legacy.yaml"
status=0
(cd "$state" && env -i PATH="$fixtures:$PATH" HOME="$tmp/home" FAKE_STATE="$state" FAKE_BUILD_ID=22222222-2222-4222-8222-222222222222 \
	gcloud builds submit --config=legacy.yaml --project=openvine-co "--substitutions=COMMIT_SHA=$c1") >"$output" 2>&1 || status=$?
[[ $(jq -r .status "$state/builds/22222222-2222-4222-8222-222222222222.json") == FAILURE ]] || fail "the legacy build did not fail"
[[ $(jq -r '.steps[3].status' "$state/builds/22222222-2222-4222-8222-222222222222.json") == FAILURE ]] ||
	fail "the legacy build did not stop at its migration step"
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "the legacy execution ran keycast --migrate"
cmp -s "$state/service.json" "$state/service-released.json" || fail "the legacy build changed the service"
reject_call "--allow-unauthenticated"

case_name="release refuses a migration job that sets CLOUD_RUN_EXECUTION itself"
new_state "$c1" "$c2"
migration_job "$repository:latest" |
	jq '.spec.template.spec.template.spec.containers[0].env += [{name: "CLOUD_RUN_EXECUTION", value: "x"}]' >"$state/job.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The migration job sets CLOUD_RUN_EXECUTION"
expect_untouched

case_name="release refuses a pinned migration job without the guard"
new_state "$c1" "$c2"
migration_job "$repository:$c1-11111111-1111-4111-8111-111111111111@$(digest_for "$c1")" >"$state/job.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The migration job is pinned but does not run the migration guard"
expect_untouched

case_name="release preserves captured resource version when dry-run omits resourceVersion"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_DRY_RUN=no-rv
expect_success
[[ $(jq -r '.metadata.resourceVersion' "$state/put-body.json") == rv-7 ]] || fail "the service write was not conditional on rv-7"
expect_clean_logs

case_name="load_plan still rejects a tampered plan whose service resourceVersion moved"
new_state "$c1" "$c2"
jq --arg tag "$repository:$c2-$build_id" --arg digest "$build_digest" '{($tag): $digest}' -n >"$state/registry.json"
status=0
(cd "$state/source" && env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" python3 scripts/cloudrun-release.py plan \
	--project=openvine-co "--commit=$c2" "--build-id=$build_id" --expected-resource-version=rv-7 -- --port=3000) >"$output" 2>&1 || status=$?
expect_success
[[ $(jq -r '.service.metadata.resourceVersion' "$state/source/.keycast-release/plan.json") == rv-7 ]] ||
	fail "plan.json did not pin expected resourceVersion rv-7"
jq '.service.metadata.resourceVersion = "rv-tampered"' "$state/source/.keycast-release/plan.json" >"$state/plan.tmp"
mv "$state/plan.tmp" "$state/source/.keycast-release/plan.json"
status=0
(cd "$state/source" && env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" python3 scripts/cloudrun-release.py deploy \
	--project=openvine-co "--commit=$c2" "--build-id=$build_id" --expected-resource-version=rv-7) >"$output" 2>&1 || status=$?
expect_failure "The service changed after its resource version was captured"

while IFS='|' read -r case_name mode message; do
	new_state "$c1" "$c2"
	run release "$(forward "$c2" "$c1")" FAKE_DRY_RUN="$mode"
	expect_failure "at step $plan_step"
	expect_step "$plan_step" "$message"
	expect_no_migration
	expect_service_not_replaced
done <<'CASES'
release stops when the rendered service is another service|other-name|The rendered service is not keycast
release stops when the rendered service runs another image|other-image|does not run this build's image digest alone
release stops when the rendered service splits traffic|split|would change the service's traffic
CASES

case_name="release fails when the deployed revision runs another digest"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_DEPLOYED_DIGEST="sha256:$(printf '0%.0s' {1..64})"
expect_failure "at step $deploy_step"
expect_step "$deploy_step" "does not run this build's image digest"

case_name="release fails when the build's rollout did not become ready"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_ROLLOUT_FAILS=1
expect_failure "at step $deploy_step"
expect_step "$deploy_step" "The new revision did not become ready"
grep -Fq "Migrations were applied" "$output" || fail "did not say migrations were applied"
if grep -Fq "Nothing was changed" "$state/summary"; then
	fail "a release after migrations must not claim nothing changed"
fi

case_name="release stops when the service resource version is not a string"
new_state "$c1" "$c2"
jq '.metadata.resourceVersion = 7' "$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The service has no resource version"
expect_untouched

case_name="release stops when the service has no resource version"
new_state "$c1" "$c2"
jq '.metadata.resourceVersion = ""' "$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The service has no resource version"
expect_untouched

while IFS='|' read -r case_name job message; do
	new_state "$c1" "$c2"
	case "$job" in
	unpinned-digest) migration_job "$repository:$c1-build@sha256:$(printf 'a%.0s' {1..64})" >"$state/job.json" ;;
	foreign) migration_job "elsewhere.example/keycast:latest" >"$state/job.json" ;;
	tag) migration_job "$repository:$c1-11111111-1111-4111-8111-111111111111" >"$state/job.json" ;;
	breakglass) migration_job "$repository:latest" |
		jq '.spec.template.metadata.annotations["run.googleapis.com/binary-authorization-breakglass"] = "x"' >"$state/job.json" ;;
	two) migration_job "$repository:latest" |
		jq '.spec.template.spec.template.spec.containers += [{image: "sidecar"}]' >"$state/job.json" ;;
	no-rv) migration_job "$repository:latest" | jq 'del(.metadata.resourceVersion)' >"$state/job.json" ;;
	missing) echo 'not json' >"$state/job.json" ;;
	esac
	run release "$(forward "$c2" "$c1")"
	expect_failure "$message"
	expect_untouched
	expect_clean_logs
done <<'CASES'
release stops when the migration job is pinned outside this pipeline|unpinned-digest|The migration job does not run
release stops when the migration job uses another repository|foreign|The migration job does not run
release stops when the migration job runs a tag without a digest|tag|The migration job does not run
release stops when the migration job has two containers|two|The migration job does not run a single container
release stops when the migration job carries a breakglass annotation|breakglass|The migration job carries a Binary Authorization breakglass annotation
release stops when the migration job has no resource version|no-rv|The migration job has no usable resource version
release stops when the migration job cannot be read|missing|Could not read the migration job
CASES

case_name="release stops when traffic is split"
new_state "$c1" "$c2"
jq '.status.traffic = [{revisionName: "keycast-00002-rev", percent: 90, latestRevision: true}, {revisionName: "keycast-00001-rev", percent: 10}]
	| .spec.traffic = [{percent: 90, latestRevision: true}, {revisionName: "keycast-00001-rev", percent: 10}]' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "Traffic is split across revisions"
expect_untouched

case_name="release stops when traffic is pinned to a named revision"
new_state "$c1" "$c2"
jq '.status.traffic = [{revisionName: "keycast-00002-rev", percent: 100}]
	| .spec.traffic = [{revisionName: "keycast-00002-rev", percent: 100}]' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "Traffic is pinned to a named revision"
expect_failure "Create and verify a known-good latest revision before moving traffic"
expect_failure "Recovering from a pinned rollback"
expect_untouched

case_name="release stops while a rollout is in progress"
new_state "$c1" "$c2"
jq '.metadata.generation = 8' "$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "A rollout is in progress"
expect_untouched

case_name="release stops after a failed rollout"
new_state "$c1" "$c2"
jq '.status.latestCreatedRevisionName = "keycast-00009-broken" | .status.conditions[0].status = "False"' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The service's last rollout did not succeed"
expect_untouched

case_name="release refuses a source checkout of another commit"
new_state "$c1" "$c2" "$c1"
run release "$(forward "$c2" "$c1")"
expect_failure "The source checkout is not source_sha"
expect_untouched

case_name="release refuses a credentials file inside the source checkout"
new_state "$c1" "$c2"
echo '{}' >"$state/source/gha-creds-0123.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The source checkout has files that are not in source_sha"
expect_untouched

case_name="release refuses ignored files inside the source checkout"
new_state "$c1" "$c2"
mkdir "$state/source/target"
echo x >"$state/source/target/junk"
run release "$(forward "$c2" "$c1")"
expect_failure "The source checkout has files that are not in source_sha"
expect_untouched

case_name="release reports a build that fails before migrations"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_STATUS=FAILURE FAKE_BUILD_FAILED_STEP=0
expect_failure "Build $build_id ended with status FAILURE at step 0"
grep -Fq "Migrations did not run" "$output" || fail "did not say migrations did not run"
grep -Fq "Check which revision is serving" "$output" || fail "did not ask to check which revision serves"
[[ ! -s "$state/curl.log" ]] || fail "health checks ran"

case_name="release reports a build that fails after migrations"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_STATUS=FAILURE FAKE_BUILD_FAILED_STEP="$smoke_step"
expect_failure "at step $smoke_step"
grep -Fq "Migrations were applied" "$output" || fail "did not say migrations were applied"
grep -Fq "Check which revision is serving" "$output" || fail "did not ask to check which revision serves"

case_name="release reports a build that fails after every step succeeded"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_STATUS=FAILURE
expect_failure "ended with status FAILURE at step unknown"
grep -Fq "Check which revision is serving" "$output" || fail "did not ask to check which revision serves"
[[ $(jq -r '.status.traffic[0].revisionName' "$state/service.json") == keycast-put-8 ]] ||
	fail "fixture did not deploy the new revision"

for failed_step in 0 "$migrate_step" "$smoke_step" 99; do
	case_name="failed build at step $failed_step makes no claim about the serving revision"
	new_state "$c1" "$c2"
	run release "$(forward "$c2" "$c1")" FAKE_BUILD_STATUS=FAILURE FAKE_BUILD_FAILED_STEP="$failed_step"
	expect_failure "Check which revision is serving"
	if grep -Eiq "keeps serving|may be serving" "$output" "$state/summary"; then
		fail "a failed build claimed which revision serves without reading it"
	fi
done

case_name="release reports a build that does not finish"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_STATUS=WORKING
expect_failure "did not finish in 0 seconds"
grep -Fq "still running" "$output" || fail "did not say the build may still be running"

case_name="release without a build ID reports an unknown outcome"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_PRINTS_ID=0
expect_failure "did not return one build ID"

case_name="release fails when the build did not deploy its image"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_DEPLOYS=0
expect_failure "does not run this build's image"
[[ ! -s "$state/curl.log" ]] || fail "health checks ran"

case_name="release fails when another release deployed after this build"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_RACE=1
expect_failure "does not run this build's image"

case_name="release fails when the health checks fail"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_SMOKE_STATUS=503
expect_failure "GET /health did not succeed"

case_name="release refuses a rollback request"
new_state "$c2" "$c2"
run release "$(rollback_request "$c1" "$c2")"
expect_failure "This request is a rollback"
expect_untouched

case_name="release reports a failed submission as unknown"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_SUBMIT_FAILS=1
expect_failure "a build may have been created"
if grep -Fq "Nothing was changed" "$state/summary"; then
	fail "a failed submission must not claim nothing changed"
fi

# ---------------------------------------------------------------- rollback

case_name="rollback restores the known-good image without building or migrating"
new_state "$c2" "$c2"
run rollback "$(rollback_request "$c1" "$c2")"
expect_success
reject_call "builds submit"
reject_call "run jobs execute"
target="$repository:$c1-build-${c1::7}@$(digest_for "$c1")"
if ! diff <(jq -S --arg image "$target" 'del(.status) | .spec.template.spec.containers[0].image = $image' "$state/service-before.json") \
	<(jq -S . "$state/put-body.json") >"$state/body.diff"; then
	fail "replace body changed more than the image: $(cat "$state/body.diff")"
fi
[[ $(jq -c '.status.traffic' "$state/service.json") == '[{"percent":100,"latestRevision":true,"revisionName":"keycast-put-8"}]' ]] ||
	fail "rollback did not keep traffic on the latest revision"
[[ $(cat "$state/put-url") == "https://us-central1-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/openvine-co/services/keycast" ]] ||
	fail "unexpected replace URL"
grep -Fxq "https://keycast.example.test/healthz/ready" "$state/curl.log" || fail "/healthz/ready was not checked"
grep -Fq "**Result:** rolled back" "$state/summary" || fail "summary does not report the rollback"
grep -Fq "**Migrations:** not run" "$state/summary" || fail "summary does not say migrations were not run"
if grep -Fq "fake-access-token" "$state/curl-args.log" || grep -Fq "fake-access-token" < <(grep -v '^::add-mask::' "$output"); then
	fail "the access token leaked"
fi

case_name="rollback picks the newest ready revision of the commit"
new_state "$c2" "$c2"
add_revision keycast-00004-rev "$c1" False
run rollback "$(rollback_request "$c1" "$c2")"
expect_success
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/put-body.json") == "$repository:$c1-build-${c1::7}@$(digest_for "$c1")" ]] ||
	fail "rollback did not use the ready revision"

case_name="rollback works from a manual run"
new_state "$c2" "$c2"
jq -n --arg sha "$c1" --arg expected "${c2::7}" \
	'{inputs: {source_sha: $sha, expected_current_tag: $expected, rollback: true, correlation_id: ""}}' >"$state/event.json"
run_event rollback workflow_dispatch
expect_success

case_name="rollback stops when no ready revision ran the commit"
new_state "$c2" "$c2"
jq '.status.conditions[0].status = "False"' "$state/revisions/keycast-00002-rev.json" >"$state/r.tmp"
mv "$state/r.tmp" "$state/revisions/keycast-00002-rev.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "No ready revision of the service ran source_sha"
expect_untouched

case_name="rollback ignores revisions of the commit from another registry"
new_state "$c2" "$c2"
jq --arg image "elsewhere.example/keycast:$c1-build" '.spec.containers[0].image = $image' \
	"$state/revisions/keycast-00002-rev.json" >"$state/r.tmp" && mv "$state/r.tmp" "$state/revisions/keycast-00002-rev.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "No ready revision of the service ran source_sha"
expect_untouched

case_name="rollback stops when the expected tag does not match the serving revision"
new_state "$c2" "$c2"
run rollback "$(rollback_request "$c0" "$c1")"
expect_failure "expected_current_tag does not match the serving revision"
expect_untouched

case_name="rollback stops while a keycast build is running"
new_state "$c2" "$c2"
jq -n --arg image "$repository:$c2-other" '[{id: "x", status: "QUEUED", images: [$image]}]' >"$state/ongoing.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "Another keycast build is in progress"
expect_untouched

case_name="rollback stops when the service has no resource version"
new_state "$c2" "$c2"
jq 'del(.metadata.resourceVersion)' "$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "The service has no resource version"
expect_untouched

case_name="release stops when the service has no resource version"
new_state "$c1" "$c2"
jq '.metadata.resourceVersion = ""' "$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run release "$(forward "$c2" "$c1")"
expect_failure "The service has no resource version"
expect_untouched

case_name="rollback stops while a keycast build awaits approval"
new_state "$c2" "$c2"
jq -n --arg image "$repository:$c2-pending" '[{id: "x", status: "PENDING", images: [$image]}]' >"$state/ongoing.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "Another keycast build is in progress"
expect_untouched

case_name="rollback stops when traffic is pinned to a named revision"
new_state "$c2" "$c2"
jq '.status.traffic = [{revisionName: "keycast-00003-rev", percent: 100}]
	| .spec.traffic = [{revisionName: "keycast-00003-rev", percent: 100}]' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
run rollback "$(rollback_request "$c1" "$c2")"
expect_failure "Traffic is pinned to a named revision"
expect_failure "Create and verify a known-good latest revision before moving traffic"
expect_failure "Recovering from a pinned rollback"
expect_untouched

case_name="rollback to the serving commit changes nothing"
new_state "$c2" "$c2"
run rollback "$(rollback_request "$c2" "$c2")"
expect_failure "source_sha is already serving"
expect_untouched

case_name="rollback is rejected by the conditional replace when the service changed"
new_state "$c2" "$c2"
# The service's resource version moves after the run read it.
jq '.metadata.resourceVersion = "rv-moved"' "$state/service.json" >"$state/moved.json"
run rollback "$(rollback_request "$c1" "$c2")" FAKE_MOVE_SERVICE_BEFORE_PUT="$state/moved.json"
expect_failure "The service changed while this run was in progress"

case_name="rollback fails when the restored revision runs another digest"
new_state "$c2" "$c2"
run rollback "$(rollback_request "$c1" "$c2")" FAKE_DEPLOYED_DIGEST="sha256:$(printf '0%.0s' {1..64})"
expect_failure "does not run the requested image"

case_name="rollback with a lost answer is reported as unknown"
new_state "$c2" "$c2"
run rollback "$(rollback_request "$c1" "$c2")" FAKE_REPLACE_STATUS=lost
expect_failure "may or may not have been applied"

case_name="rollback refuses a forward request"
new_state "$c1" "$c2"
run rollback "$(forward "$c2" "$c1")"
expect_failure "This request is not a rollback"
expect_untouched

# ------------------------------------------------------- manual bun deploy

# manual_deploy [NAME=VALUE...] [-- ARGS]: `bun run deploy` from a terminal in
# the source checkout, with the fakes.
manual_deploy() {
	local settings=()
	while (($# > 0)) && [[ "$1" != -- ]]; do
		settings+=("$1")
		shift
	done
	[[ "${1:-}" == -- ]] && shift
	status=0
	(cd "$state/source" && env -i PATH="$fixtures:$PATH" HOME="$tmp/home" FAKE_STATE="$state" \
		MIGRATION_TIMEOUT_SECONDS=0 MIGRATION_POLL_SECONDS=0 ROLLOUT_TIMEOUT_SECONDS=0 ROLLOUT_POLL_SECONDS=0 \
		JOB_TIMEOUT_SECONDS=0 JOB_POLL_SECONDS=0 \
		"${settings[@]}" bun run deploy "$@") >"$output" 2>&1 || status=$?
}

case_name="manual bun run deploy migrates and deploys over the live resource version"
new_state "$c1" "$c2"
manual_deploy
expect_success
expect_call "builds submit --config=cloudbuild.yaml --project=openvine-co --region=global --substitutions=COMMIT_SHA=$c2,_SERVICE_RESOURCE_VERSION=rv-7"
reject_call "--async"
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].image' "$state/job.json") == "$(release_image "$c2")" ]] ||
	fail "the migration job is not pinned to this build's digest"
[[ $(jq -r '.metadata.resourceVersion' "$state/put-body.json") == rv-7 ]] || fail "the service write was not conditional"
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/service.json") == "$(release_image "$c2")" ]] ||
	fail "the service does not run this build's digest"
expect_clean_logs

case_name="manual bun run deploy refuses pinned traffic before any write"
new_state "$c1" "$c2"
jq '.status.traffic = [{revisionName: "keycast-00001-rev", percent: 100}]
	| .spec.traffic = [{revisionName: "keycast-00001-rev", percent: 100}]' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
cp "$state/service.json" "$state/service-before.json"
manual_deploy
expect_failure "Traffic is pinned to a named revision or split"
grep -Fq "docs/DEPLOYMENT.md" "$output" || fail "the refusal does not point to the recovery steps"
reject_call "builds submit"
expect_no_migration
expect_untouched

case_name="the plan step refuses pinned traffic the dry run preserves"
new_state "$c1" "$c2"
jq '.status.traffic = [{revisionName: "keycast-00001-rev", percent: 100}]
	| .spec.traffic = [{revisionName: "keycast-00001-rev", percent: 100}]' \
	"$state/service.json" >"$state/s.tmp" && mv "$state/s.tmp" "$state/service.json"
echo '{}' >"$state/registry.json"
jq --arg tag "$repository:$c2-$build_id" --arg digest "$build_digest" '{($tag): $digest}' -n >"$state/registry.json"
status=0
(cd "$state/source" && env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" python3 scripts/cloudrun-release.py plan \
	--project=openvine-co "--commit=$c2" "--build-id=$build_id" --expected-resource-version=rv-7 -- --port=3000) >"$output" 2>&1 || status=$?
expect_failure "Traffic is pinned to a named revision or split"
reject_call "run jobs describe"
[[ ! -e "$state/source/.keycast-release" ]] || fail "a plan was written"

case_name="manual bun run deploy keeps the clean-source preflight"
new_state "$c1" "$c2"
echo x >"$state/source/gha-creds-0123.json"
manual_deploy FAKE_UPLOAD_ALL=1
expect_failure "Cloud Build would upload files that are not tracked by Git"
reject_call "builds submit"

case_name="manual bun run deploy refuses while a migration execution is unfinished"
new_state "$c1" "$c2"
echo '[{"status": {}}]' >"$state/executions.json"
manual_deploy
expect_failure "An execution of the migration job has not finished"
reject_call "builds submit"

case_name="manual bun run deploy refuses a malformed vetted resource version"
new_state "$c1" "$c2"
manual_deploy 'KEYCAST_SERVICE_RESOURCE_VERSION=rv-7,_X=1'
expect_failure "KEYCAST_SERVICE_RESOURCE_VERSION is not a resource version"
reject_call "builds submit"

case_name="manual bun run deploy refuses a stale vetted resource version"
new_state "$c1" "$c2"
manual_deploy KEYCAST_SERVICE_RESOURCE_VERSION=rv-6
expect_failure "The service changed after its resource version was captured"
reject_call "builds submit"

case_name="manual bun run deploy refuses extra gcloud arguments"
new_state "$c1" "$c2"
manual_deploy -- --substitutions=_SERVICE_RESOURCE_VERSION=rv-1
expect_failure "bun run deploy only accepts"
reject_call "builds submit"

case_name="a build submitted without the captured resource version stops before migrating"
new_state "$c1" "$c2"
(cd "$state/source" && env -i PATH="$fixtures:$PATH" HOME="$tmp/home" FAKE_STATE="$state" \
	gcloud builds submit --config=cloudbuild.yaml --project=openvine-co "--substitutions=COMMIT_SHA=$c2") >"$output" 2>&1
expect_step "$plan_step" "_SERVICE_RESOURCE_VERSION is missing"
expect_no_migration
expect_service_not_replaced

case_name="the plan step refuses deploy flags it owns"
new_state "$c1" "$c2"
status=0
(cd "$state/source" && env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" python3 scripts/cloudrun-release.py plan \
	--project=openvine-co "--commit=$c2" "--build-id=$build_id" --expected-resource-version=rv-7 \
	-- --allow-unauthenticated) >"$output" 2>&1 || status=$?
expect_failure "passes a deploy flag this helper owns"
reject_call "artifacts"

# ------------------------------------------------------ tags and cutover

case_name="release keeps a settled zero-percent tag on its revision"
new_state "$c1" "$c2"
with_tag
run release "$(forward "$c2" "$c1")"
expect_success
[[ $(routes "$state/service.json") == '[[0,"canary",false,"keycast-00001-rev"],[100,"",true,"keycast-put-8"]]' ]] ||
	fail "traffic after the release: $(routes "$state/service.json")"
[[ $(jq -c '[.spec.traffic[] | select(.tag)]' "$state/put-body.json") == '[{"tag":"canary","revisionName":"keycast-00001-rev"}]' ]] ||
	fail "the service write did not carry the tag as it was"

case_name="manual bun run deploy keeps a settled zero-percent tag"
new_state "$c1" "$c2"
with_tag
manual_deploy
expect_success
[[ $(routes "$state/service.json") == '[[0,"canary",false,"keycast-00001-rev"],[100,"",true,"keycast-put-8"]]' ]] ||
	fail "traffic after the release: $(routes "$state/service.json")"

case_name="rollback keeps a settled zero-percent tag"
new_state "$c2" "$c2"
with_tag
run rollback "$(rollback_request "$c1" "$c2")"
expect_success
[[ $(routes "$state/service.json") == '[[0,"canary",false,"keycast-00001-rev"],[100,"",true,"keycast-put-8"]]' ]] ||
	fail "traffic after the rollback: $(routes "$state/service.json")"

case_name="rollback fails when a tag is lost"
new_state "$c2" "$c2"
with_tag
run rollback "$(rollback_request "$c1" "$c2")" FAKE_TAGS_LOST=1
expect_failure "requested traffic does not match the traffic in effect"

# Release, rollback and a manual bun run deploy refuse the same routes
# before anything is submitted or written.
set_traffic() {
	jq --argjson spec "$1" --argjson status "$2" '.spec.traffic = $spec | .status.traffic = $status' \
		"$state/service.json" >"$state/s.tmp"
	mv "$state/s.tmp" "$state/service.json"
	cp "$state/service.json" "$state/service-before.json"
}
while IFS='|' read -r name setup message; do
	for kind in manual release rollback; do
		case_name="$kind $name"
		if [[ $kind == rollback ]]; then new_state "$c2" "$c2"; else new_state "$c1" "$c2"; fi
		serving=$(jq -c '.status.traffic[0]' "$state/service.json")
		case "$setup" in
		latest-tag) with_tag latest ;;
		tagged-serving) set_traffic '[{"percent": 100, "latestRevision": true, "tag": "live"}]' \
			"[$(jq -c '. + {tag: "live"}' <<<"$serving")]" ;;
		pending-tag) with_tag && set_traffic "$(jq -c .spec.traffic "$state/service.json")" "[$serving]" ;;
		empty-target) with_tag "" ;;
		untagged-zero) set_traffic '[{"percent": 100, "latestRevision": true}, {"revisionName": "keycast-00001-rev", "percent": 0}]' \
			"[$serving, {\"revisionName\": \"keycast-00001-rev\", \"percent\": 0}]" ;;
		duplicate-tag) set_traffic '[{"percent": 100, "latestRevision": true}, {"tag": "a", "revisionName": "keycast-00001-rev"}, {"tag": "a", "revisionName": "keycast-00002-rev"}]' \
			"[$serving, {\"tag\": \"a\", \"revisionName\": \"keycast-00001-rev\"}, {\"tag\": \"a\", \"revisionName\": \"keycast-00002-rev\"}]" ;;
		esac
		case $kind in
		manual) manual_deploy ;;
		release) run release "$(forward "$c2" "$c1")" ;;
		rollback) run rollback "$(rollback_request "$c1" "$c2")" ;;
		esac
		expect_failure "$message"
		expect_untouched
	done
done <<'CASES'
refuses a tag that follows the latest revision|latest-tag|A tag follows the latest revision
refuses a tag on the serving route|tagged-serving|The route serving traffic carries a tag
refuses a pending tag change|pending-tag|requested traffic does not match the traffic in effect
refuses an untagged zero-percent route|untagged-zero|A zero-percent route has no tag
refuses a tag without a revision|empty-target|A traffic route names no revision
refuses a tag used twice|duplicate-tag|A traffic tag is used twice
CASES

while IFS='|' read -r case_name mode; do
	new_state "$c1" "$c2"
	with_tag
	run release "$(forward "$c2" "$c1")" FAKE_DRY_RUN="$mode"
	expect_failure "at step $plan_step"
	expect_step "$plan_step" "The rendered service would change the service's traffic"
	expect_no_migration
	expect_service_not_replaced
done <<'CASES'
release stops when the dry run drops a tag|drop-tag
release stops when the dry run moves a tag|retarget-tag
CASES

case_name="release fails when the deployed service lost a tag"
new_state "$c1" "$c2"
with_tag
run release "$(forward "$c2" "$c1")" FAKE_TAGS_LOST=1
expect_failure "at step $deploy_step"
expect_step "$deploy_step" "The traffic after the rollout is not the planned traffic"

case_name="manual bun run deploy refuses while an older keycast build is active"
new_state "$c1" "$c2"
jq -n '[{id: "legacy-build", status: "WORKING", images: ["us-central1-docker.pkg.dev/openvine-co/docker/keycast:legacy"]}]' >"$state/ongoing.json"
manual_deploy
expect_failure "Another keycast build is pending, queued or working"
reject_call "builds submit"
expect_untouched

case_name="manual bun run deploy sees a keycast build awaiting approval behind 50 other builds"
new_state "$c1" "$c2"
jq -n '[range(0; 50) | {id: "other-\(.)", status: "WORKING", images: ["us-central1-docker.pkg.dev/openvine-co/docker/other:\(.)"]}]
	+ [{id: "legacy-build", status: "PENDING", images: ["us-central1-docker.pkg.dev/openvine-co/docker/keycast:legacy"]}]' >"$state/ongoing.json"
manual_deploy
expect_failure "Another keycast build is pending, queued or working"
expect_call "builds list --filter=status:(PENDING QUEUED WORKING) --limit=unlimited --region=global --format=json --project=openvine-co --quiet"
reject_call "builds submit"

case_name="manual bun run deploy counts a keycast build without an ID"
new_state "$c1" "$c2"
jq -n '[{status: "QUEUED", images: ["us-central1-docker.pkg.dev/openvine-co/docker/keycast:legacy"]}]' >"$state/ongoing.json"
manual_deploy
expect_failure "Another keycast build is pending, queued or working"
reject_call "builds submit"

case_name="manual bun run deploy fails closed when builds cannot be listed"
new_state "$c1" "$c2"
echo 'not json' >"$state/ongoing.json"
manual_deploy
expect_failure "Could not read Cloud Build builds"
reject_call "builds submit"

case_name="the build ignores itself behind 50 other builds"
new_state "$c1" "$c2"
jq -n '[range(0; 50) | {id: "other-\(.)", status: "WORKING", images: ["us-central1-docker.pkg.dev/openvine-co/docker/other:\(.)"]}]' >"$state/ongoing.json"
run release "$(forward "$c2" "$c1")"
expect_success

case_name="release stops before touching the job when an older build is queued after the plan"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_LEGACY_BUILD_BEFORE_MIGRATE=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Another keycast build is pending, queued or working"
[[ ! -e "$state/job-activate-body.json" ]] || fail "the guard was installed while an older build was queued"
expect_no_migration
expect_service_not_replaced

case_name="release stops after installing the guard when an older build is queued"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_LEGACY_BUILD_DURING_ACTIVATION=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Another keycast build is pending, queued or working"
expect_guard_only
[[ $(jq -r '.spec.template.spec.template.spec.containers[0].args[3]' "$state/job.json") == "keycast-migrate-$build_id" ]] ||
	fail "the guard was not left in place"
expect_service_not_replaced

case_name="an older build that runs the job after the guard is installed cannot migrate, and the release stops"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_LEGACY_EXECUTE_AFTER_ACTIVATION=1
expect_failure "at step $migrate_step (run-migrations)"
[[ $(cat "$state/legacy-execute.status") == 1 ]] || fail "the older build's execution did not fail"
expect_guard_only
expect_service_not_replaced

case_name="release stops after installing the guard when an execution starts"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_EXECUTION_DURING_ACTIVATION=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "An execution of the migration job has not finished"
expect_guard_only

case_name="release stops when the job changes after the guard is installed"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_MOVE_JOB_AFTER_ACTIVATION=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "The migration job changed after the guard was installed. No migrations ran."
expect_guard_only

while IFS='|' read -r case_name mode message; do
	new_state "$c1" "$c2"
	run release "$(forward "$c2" "$c1")" FAKE_JOB_AFTER_ACTIVATION="$mode"
	expect_failure "at step $migrate_step (run-migrations)"
	expect_step "$migrate_step" "$message"
	expect_guard_only
	expect_service_not_replaced
done <<'CASES'
release stops when the guarded job reads back without a resource version|no-rv|The migration job has no usable resource version
release stops when the guarded job reads back with a breakglass annotation|breakglass|Binary Authorization breakglass
CASES

case_name="release stops when the guard write is not confirmed"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_JOB_NOT_READY=1
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "Cloud Run did not confirm the guarded migration job"
expect_guard_only

case_name="release reports an ambiguous guard write and starts nothing"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_JOB_ACTIVATE_STATUS=lost
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "The guard write got no clear answer"
expect_guard_only

case_name="release does not start anything when the guard write is refused"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_JOB_ACTIVATE_STATUS=403
expect_failure "at step $migrate_step (run-migrations)"
expect_step "$migrate_step" "refused (HTTP status 403). No migrations ran."
expect_guard_only

case_name="release retries over a job an aborted release left guarded"
new_state "$c1" "$c2"
run release "$(forward "$c2" "$c1")" FAKE_LEGACY_BUILD_DURING_ACTIVATION=1
expect_failure "at step $migrate_step"
# The older build finishes; the release is retried as a new build.
jq 'map(.status = "SUCCESS")' "$state/ongoing.json" >"$state/o.tmp" && mv "$state/o.tmp" "$state/ongoing.json"
rm -f "$state/job-activate-body.json"
rm -rf "$state/source/.keycast-release"
run release "$(forward "$c2" "$c1")" FAKE_BUILD_ID=33333333-3333-4333-8333-333333333333
expect_success
[[ $(cat "$state/migrations.log") == "keycast-migrate-33333333-3333-4333-8333-333333333333 --migrate" ]] ||
	fail "the retry did not migrate once in its own execution"

# ---------------------------------------------------------------- workflow

case_name="script constants match cloudbuild.yaml, package.json and the release helper"
output=$(mktemp "$tmp/output.XXXXXX")
helper="$repo_root/scripts/cloudrun-release.py"
grep -Fq "'us-central1-docker.pkg.dev/\${PROJECT_ID}/docker/keycast:\${COMMIT_SHA}-\${BUILD_ID}'" "$repo_root/cloudbuild.yaml" ||
	fail "cloudbuild.yaml no longer tags images <commit>-<build id> in the repository the script reads"
[[ $(jq -r '.scripts.deploy' "$repo_root/package.json") == "bun run deploy:preflight && python3 scripts/cloudrun-release.py submit" ]] ||
	fail "package.json deploy no longer submits through the release helper"
grep -Fxq "readonly PROJECT=openvine-co" "$script" || fail "script project constant changed"
grep -Fxq "readonly REGION=us-central1" "$script" || fail "script region constant changed"
grep -Fxq "readonly MIGRATE_JOB=keycast-migrate" "$script" || fail "script job constant changed"
grep -Fxq "readonly IMAGE_REPOSITORY=us-central1-docker.pkg.dev/\$PROJECT/docker/keycast" "$script" || fail "script repository constant changed"
for constant in 'PROJECT = "openvine-co"' 'REGION = "us-central1"' 'SERVICE = "keycast"' 'JOB = "keycast-migrate"' \
	'REPOSITORY = f"{REGION}-docker.pkg.dev/{PROJECT}/docker/keycast"'; do
	grep -Fxq "$constant" "$helper" || fail "helper constant changed: $constant"
done
grep -Fq 'PIPELINE_FILES=(cloudbuild.yaml scripts/check-cloudbuild-context.sh scripts/cloudrun-release.py' "$script" ||
	fail "the release helper is not a pipeline file that must match main"

case_name="cloudbuild.yaml plans and migrates before it moves :latest, then deploys"
# shellcheck disable=SC2016
steps=$(bun -e 'console.log(JSON.stringify(Bun.YAML.parse(await Bun.file(process.argv[1]).text())))' "$repo_root/cloudbuild.yaml")
[[ $(jq -r '.substitutions._SERVICE_RESOURCE_VERSION' <<<"$steps") == "" ]] || fail "_SERVICE_RESOURCE_VERSION has a default"
cloud_sdk_python='/usr/lib/google-cloud-sdk/platform/bundledpythonunix/bin/python3'
[[ $(jq -c --arg py "$cloud_sdk_python" '[.steps[] | if .entrypoint == $py then "\(.id):\(.args[1])" elif .entrypoint == "bash" then "smoke"
	elif .args[0] == "push" and (.args[1] | endswith(":latest")) then "push-latest" else .args[0] end]' <<<"$steps") == \
	'["build","push","plan:plan","run-migrations:migrate","push-latest","deploy:deploy","smoke"]' ]] ||
	fail "cloudbuild.yaml steps are not build, push, plan, run-migrations, push :latest, deploy, smoke"
[[ $(jq -c --arg py "$cloud_sdk_python" '[.steps[] | select(.entrypoint == $py) | .args[0:1] + .args[2:6]] | unique' <<<"$steps") == \
	'[["scripts/cloudrun-release.py","--project=${PROJECT_ID}","--commit=${COMMIT_SHA}","--build-id=${BUILD_ID}","--expected-resource-version=${_SERVICE_RESOURCE_VERSION}"]]' ]] ||
	fail "the helper steps do not all get the build's project, commit, build ID and captured resource version"
[[ $(jq -c --arg py "$cloud_sdk_python" '[.steps[] | select(.entrypoint == $py and .id != "plan") | .args | length] | unique' <<<"$steps") == '[6]' ]] || fail "only the plan step takes deploy flags"
if grep -Eq -- "jobs'?,? *- *'?execute|'execute'|allow-unauthenticated|'--image=" "$repo_root/cloudbuild.yaml"; then
	fail "cloudbuild.yaml still executes the job by name, sets IAM, or deploys an image directly"
fi

case_name="workflow keeps request fields out of expressions and validates before auth"
if grep -nE '\$\{\{[^}]*(client_payload|inputs\.|github\.event\.inputs)' "$workflow" >"$output"; then
	fail "workflow expands request fields in an expression"
fi
validate_line=$(grep -n 'cloudrun-deploy.sh validate' "$workflow" | cut -d: -f1 || true)
auth_line=$(grep -n 'google-github-actions/auth@' "$workflow" | cut -d: -f1 || true)
deploy_line=$(grep -n 'trusted/scripts/cloudrun-deploy.sh "\$MODE"' "$workflow" | cut -d: -f1 || true)
[[ -n "$validate_line" && -n "$auth_line" && -n "$deploy_line" ]] || fail "workflow steps not found"
((validate_line < auth_line && auth_line < deploy_line)) 2>/dev/null || fail "validation must run before auth, and the release after it"
grep -Fq 'ref: ${{ github.sha }}' "$workflow" || fail "trusted checkout is not pinned to the event commit"
grep -Fq 'fetch-depth: 0' "$workflow" || fail "trusted checkout is shallow"
grep -Fq 'path: source' "$workflow" || fail "source is not checked out into its own directory"
if grep -nE '^\s*(skip_migrations|tag):' "$workflow" >"$output"; then
	fail "manual run still offers removed inputs"
fi

# ------------------------------------------------------------------- guard

# The guard script itself, under /bin/sh, with only /app/keycast swapped for
# the stub and fake curl on PATH for the Cloud Run metadata endpoint.
# Arguments: CLOUD_RUN_EXECUTION value ("-" for unset), then knobs.
run_guard() {
	local name=$1
	shift
	state=$(mktemp -d "$tmp/guard.XXXXXX")
	output="$state/output"
	status=0
	if [[ "$name" == - ]]; then
		env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" "$@" \
			/bin/sh -c "${guard_script//\/app\/keycast/$fixtures/keycast-stub}" keycast-migrate-guard "keycast-migrate-$build_id" >"$output" 2>&1 || status=$?
	else
		env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" CLOUD_RUN_EXECUTION="$name" "$@" \
			/bin/sh -c "${guard_script//\/app\/keycast/$fixtures/keycast-stub}" keycast-migrate-guard "keycast-migrate-$build_id" >"$output" 2>&1 || status=$?
	fi
}

case_name="guard script runs exactly /app/keycast --migrate and takes no data"
[[ $(grep -o '/app/keycast' <<<"$guard_script" | wc -l) -eq 1 ]] || fail "the guard does not run /app/keycast once"
[[ "$guard_script" == *'exec /app/keycast --migrate' ]] || fail "the guard does not end by exec'ing keycast --migrate"
[[ "$guard_script" != *keycast-migrate-[0-9a-f]* ]] || fail "the guard script embeds an execution name"

case_name="guard migrates in the execution it names with Cloud SQL IAM token"
run_guard "keycast-migrate-$build_id"
expect_success
[[ $(cat "$state/migrations.log") == "keycast-migrate-$build_id --migrate" ]] || fail "keycast --migrate did not run"
[[ $(cat "$state/migrate-pgpassword.log") == fake-iam-db-token ]] || fail "PGPASSWORD did not receive the IAM access token"
if grep -Fq fake-iam-db-token "$output"; then
	fail "the IAM access token leaked to guard output"
fi

case_name="guard parses spaced JSON access_token from metadata server"
run_guard "keycast-migrate-$build_id" 'FAKE_METADATA_BODY={"access_token": "spaced-iam-token", "expires_in": 3599}'
expect_success
[[ $(cat "$state/migrate-pgpassword.log") == spaced-iam-token ]] || fail "PGPASSWORD did not parse spaced JSON access_token"

case_name="guard fails closed when metadata server returns an error"
run_guard "keycast-migrate-$build_id" FAKE_METADATA_FAIL=1
expect_failure "failed to obtain Cloud SQL IAM access token"
[[ ! -e "$state/migrations.log" ]] || fail "keycast --migrate ran when metadata fetch failed"

case_name="guard fails closed when metadata response has no access_token"
run_guard "keycast-migrate-$build_id" 'FAKE_METADATA_BODY={"expires_in":3599}'
expect_failure "failed to obtain Cloud SQL IAM access token"
[[ ! -e "$state/migrations.log" ]] || fail "keycast --migrate ran with empty PGPASSWORD"

case_name="guard passes keycast's failure through"
run_guard "keycast-migrate-$build_id" FAKE_MIGRATE_EXIT=3
((status == 3)) || fail "expected exit 3, got $status"

while IFS='|' read -r case_name name; do
	run_guard "$name"
	expect_failure "refusing to migrate"
	[[ ! -e "$state/migrations.log" ]] || fail "keycast --migrate ran"
	[[ ! -e "$state/metadata-curl.log" ]] || fail "unauthorized execution contacted metadata server"
done <<CASES
guard refuses another execution|keycast-migrate-legacy123
guard refuses a longer name|keycast-migrate-$build_id-x
guard refuses an empty name|
guard refuses an unset name|-
CASES

if ((failures > 0)); then
	printf '%d cloudrun-deploy test(s) failed\n' "$failures" >&2
	exit 1
fi
echo "cloudrun-deploy tests passed"
