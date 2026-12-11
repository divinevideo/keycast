#!/usr/bin/env bash
# Exercises scripts/cloudrun-deploy.sh against a fake gcloud and curl.
set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
script="$repo_root/scripts/cloudrun-deploy.sh"
fixtures="$repo_root/tests/scripts/fixtures/cloudrun-deploy"
workflow="$repo_root/.github/workflows/cloudrun-deploy.yaml"

old_commit=1111111111111111111111111111111111111111
new_commit=2222222222222222222222222222222222222222
old_digest="sha256:$(printf 'a%.0s' {1..64})"
new_digest="sha256:$(printf 'b%.0s' {1..64})"
repository=region-docker.pkg.dev/example-project/images/keycast
job_digest="sha256:$(printf 'c%.0s' {1..64})"
job_image="$repository:0000000@$job_digest"
tagged_old="$repository:$old_commit-0b1c2d3e-build"
target="$repository:${new_commit::7}@$new_digest"
latest_traffic='[{"revisionName": "keycast-old", "percent": 100, "latestRevision": true}]'

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
case_name=""
state=""
output=""
status=0

fail() {
	printf 'FAIL: %s: %s\n' "$case_name" "$*" >&2
	sed 's/^/    /' "$output" >&2
	failures=$((failures + 1))
}

# template IMAGE [ENV_VALUE]: a revision template with settings worth keeping.
template() {
	jq -n --arg image "$1" --arg value "${2:-info}" '{
		metadata: {
			annotations: {"autoscaling.knative.dev/minScale": "3", "example.test/database": "attached"},
			labels: {"cost-center": "identity"}
		},
		spec: {
			containerConcurrency: 50,
			serviceAccountName: "runtime@example-project.iam.gserviceaccount.com",
			containers: [{
				image: $image,
				env: [
					{name: "LOG_LEVEL", value: $value},
					{name: "DATABASE_URL", valueFrom: {secretKeyRef: {name: "database-url", key: "latest"}}}
				],
				resources: {limits: {cpu: "4", memory: "4Gi"}}
			}]
		}
	}'
}

# new_state SERVING_IMAGE [TRAFFIC_JSON]
new_state() {
	state=$(mktemp -d "$tmp/state.XXXXXX")
	output="$state/output"
	mkdir "$state/revisions" "$state/executions"
	: >"$state/calls.log"
	: >"$state/curl.log"
	: >"$state/curl-args.log"
	: >"$state/summary"
	jq -n --argjson template "$(template "$1")" --argjson traffic "${2:-$latest_traffic}" '{
		apiVersion: "serving.knative.dev/v1",
		kind: "Service",
		metadata: {name: "keycast", generation: 7, resourceVersion: "before-replace", labels: {team: "identity"}},
		spec: {template: $template, traffic: [$traffic[] | if .latestRevision then del(.revisionName) else . end]},
		status: {
			observedGeneration: 7,
			conditions: [{type: "Ready", status: "True"}],
			url: "https://keycast.example.test",
			latestCreatedRevisionName: "keycast-old",
			latestReadyRevisionName: "keycast-old",
			traffic: $traffic
		}
	}' >"$state/service.json"
	template "$1" | jq --arg digest "repo@$old_digest" \
		'{metadata: {
			annotations: (.metadata.annotations + {"serving.knative.dev/creator": "someone"}),
			labels: (.metadata.labels + {"serving.knative.dev/service": "keycast", "cloud.googleapis.com/location": "example-region1"})
		}, spec: .spec, status: {imageDigest: $digest}}' \
		>"$state/revisions/keycast-old"
	printf '%s %s\n%s %s\n' "${old_commit::7}" "$old_digest" "${new_commit::7}" "$new_digest" >"$state/registry"
	printf '%s\n' "$job_image" >"$state/job-image"
	echo 3 >"$state/job-generation"
	echo '[{"status": {"completionTime": "2026-01-01T00:00:00Z"}}]' >"$state/executions.json"
	cp "$state/service.json" "$state/service-before.json"
}

# Makes keycast-newer the newest revision, built from a template that may
# differ from the serving one, while keycast-old keeps all traffic.
park_newer_revision() {
	jq --argjson template "$(template "$repository:${new_commit::7}" "$1")" \
		'.spec.template = $template | .status.latestCreatedRevisionName = "keycast-newer"' \
		"$state/service.json" >"$state/service.tmp"
	mv "$state/service.tmp" "$state/service.json"
	cp "$state/service.json" "$state/service-before.json"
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
	env -i PATH="$fixtures:$PATH" FAKE_STATE="$state" GITHUB_STEP_SUMMARY="$state/summary" \
		GITHUB_EVENT_PATH="$state/event.json" GITHUB_EVENT_NAME="$event_name" \
		GITHUB_RUN_ID=4242 GITHUB_RUN_ATTEMPT=2 \
		SMOKE_ATTEMPTS=2 SMOKE_DELAY_SECONDS=0 ROLLOUT_TIMEOUT_SECONDS=0 ROLLOUT_POLL_SECONDS=0 \
		MIGRATION_TIMEOUT_SECONDS=0 MIGRATION_POLL_SECONDS=0 \
		GCP_WIF_PROVIDER_CLOUDRUN_PROD=projects/1/locations/global/workloadIdentityPools/p/providers/p \
		GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD=deployer@example-project.iam.gserviceaccount.com \
		GCP_PROJECT_ID_CLOUDRUN_PROD=example-project \
		CLOUDRUN_REGION=example-region1 \
		CLOUDRUN_SERVICE=keycast \
		CLOUDRUN_MIGRATE_JOB=keycast-migrate \
		CLOUDRUN_IMAGE_REPOSITORY="$repository" \
		"$@" "$script" "$command" >"$output" 2>&1 || status=$?
}

request() {
	jq -cn --arg tag "${new_commit::7}" '{tag: $tag} + $ARGS.named' "$@"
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

expect_untouched() {
	expect_job_unchanged
	[[ ! -e "$state/put-body.json" ]] || fail "the service was replaced"
	[[ ! -s "$state/curl.log" ]] || fail "smoke test ran"
}

expect_not_deployed() {
	cmp -s "$state/service.json" "$state/service-before.json" || fail "the service changed"
}

expect_job_unchanged() {
	[[ $(cat "$state/job-image") == "$job_image" ]] || fail "the migration job image changed"
}

# The replace body must be the service as first read, with only the image
# changed.
expect_only_image_changed() {
	if ! diff \
		<(jq -S --arg image "$target" 'del(.status) | .spec.template.spec.containers[0].image = $image' "$state/service-before.json") \
		<(jq -S . "$state/put-body.json") >"$state/body.diff"; then
		fail "replace body changed more than the image: $(cat "$state/body.diff")"
	fi
}

case_name="validate names every missing variable"
new_state "$tagged_old"
run validate "$(request)" CLOUDRUN_SERVICE= CLOUDRUN_IMAGE_REPOSITORY= GCP_WIF_PROVIDER_CLOUDRUN_PROD=
expect_failure "Missing repository variables: GCP_WIF_PROVIDER_CLOUDRUN_PROD CLOUDRUN_SERVICE CLOUDRUN_IMAGE_REPOSITORY"

case_name="validate accepts the full dispatch payload"
new_state "$tagged_old"
run validate "$(jq -cn --arg tag "$new_commit" --arg expected "$old_commit" '{
	application: "keycast", environment: "production", image: "keycast", tag: $tag,
	expected_current_tag: $expected, correlation_id: "ride-12:0123abcd",
	source_sha: $tag, source_ref: "main", rollback: true, skip_migrations: true}')"
expect_success

case_name="validate accepts manual run inputs"
new_state "$tagged_old"
jq -n --arg tag "${new_commit::7}" \
	'{inputs: {tag: $tag, expected_current_tag: "", skip_migrations: "false", correlation_id: ""}}' >"$state/event.json"
run_event validate workflow_dispatch
expect_success

case_name="validate rejects other events"
new_state "$tagged_old"
jq -n '{}' >"$state/event.json"
run_event validate push
expect_failure "only handles repository_dispatch and workflow_dispatch"

while IFS='|' read -r case_name payload message; do
	new_state "$tagged_old"
	run validate "$payload"
	expect_failure "$message"
	if grep -Fq -- 'INJECTED' "$output"; then
		fail "rejected input was echoed"
	fi
done <<'CASES'
validate rejects a missing tag|{}|tag is required
validate rejects a non-object payload|"abc1234"|tag is required
validate rejects a short tag|{"tag": "abc123"}|tag is required
validate rejects an uppercase tag|{"tag": "ABCDEF1"}|tag is required
validate rejects a numeric tag|{"tag": 1234567}|tag is required
validate rejects a nested tag|{"tag": ["abc1234"]}|tag is required
validate rejects shell syntax in the tag|{"tag": "abc1234;echo INJECTED"}|tag is required
validate rejects a flag after the tag|{"tag": "abc1234 --image=INJECTED"}|tag is required
validate rejects a trailing newline in the tag|{"tag": "abc1234\n"}|tag is required
validate rejects a quote in the tag|{"tag": "abc1234\""}|tag is required
validate rejects a bad expected tag|{"tag": "abc1234", "expected_current_tag": "$(echo INJECTED)"}|expected_current_tag must be
validate rejects a non-boolean skip_migrations|{"tag": "abc1234", "skip_migrations": "yes"}|skip_migrations must be
validate rejects a non-boolean rollback|{"tag": "abc1234", "rollback": 1}|rollback must be
validate rejects markup in the correlation ID|{"tag": "abc1234", "correlation_id": "<b>INJECTED</b>"}|correlation_id may only
validate rejects a newline in the correlation ID|{"tag": "abc1234", "correlation_id": "ride\n::error::INJECTED"}|correlation_id may only
validate rejects another application|{"tag": "abc1234", "application": "other"}|application is not keycast
validate rejects another environment|{"tag": "abc1234", "environment": "staging"}|environment is not production
validate rejects another image|{"tag": "abc1234", "image": "other"}|image is not keycast
CASES

case_name="validate rejects a repository with a tag"
new_state "$tagged_old"
run validate "$(request)" CLOUDRUN_IMAGE_REPOSITORY=host/project/image:latest
expect_failure "CLOUDRUN_IMAGE_REPOSITORY must be"

case_name="validate rejects a flag as the service name"
new_state "$tagged_old"
run validate "$(request)" CLOUDRUN_SERVICE=--image=x
expect_failure "CLOUDRUN_SERVICE is not"

case_name="forward deploy migrates, replaces only the image, and smoke tests"
new_state "$tagged_old"
run deploy "$(request --arg expected_current_tag "${old_commit::7}" --arg correlation_id "ride-12:0123abcd")"
expect_success
expect_call "run jobs executions describe keycast-migrate-r4242a2 --region=example-region1"
[[ $(cat "$state/job-put-url") == "https://example-region1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/example-project/jobs/keycast-migrate" ]] ||
	fail "unexpected job replace URL"
[[ $(jq -c 'del(.spec.template.spec.template.spec.containers[0].image)' "$state/job-put-body.json") == '{"metadata":{"name":"keycast-migrate","generation":3,"resourceVersion":"job-3"},"spec":{"template":{"spec":{"template":{"spec":{"containers":[{"args":["--migrate"]}]}}}},"runExecutionToken":"r4242a2"}}' ]] ||
	fail "job replace body changed more than the image and the execution token"
[[ $(jq -r '.spec.template.spec.containers[0].image' "$state/executions/keycast-migrate-r4242a2") == "$target" ]] ||
	fail "migrations did not run on the target digest"
[[ $(cat "$state/job-image") == "$target" ]] || fail "the migration job is not pinned to the target digest"
expect_only_image_changed
[[ $(cat "$state/put-url") == "https://example-region1-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/example-project/services/keycast" ]] ||
	fail "unexpected replace URL"
[[ $(jq -r '.metadata.resourceVersion' "$state/put-body.json") == before-replace ]] ||
	fail "replace body does not carry the resource version that was checked"
grep -Fxq "https://keycast.example.test/health" "$state/curl.log" || fail "/health was not checked"
grep -Fxq "https://keycast.example.test/healthz/ready" "$state/curl.log" || fail "/healthz/ready was not checked"
grep -Fq 'ride-12:0123abcd' "$state/summary" || fail "correlation ID missing from the summary"
grep -Fq '**Result:** deployed.' "$state/summary" || fail "summary does not report the deploy"
if grep -Fq "$tagged_old" "$output" "$state/summary"; then
	fail "the live image reference was printed"
fi
if grep -Fq 'fake-access-token' "$state/curl-args.log" "$state/calls.log" "$state/summary"; then
	fail "the access token reached a command line or the summary"
fi

case_name="expected tag mismatch changes nothing"
new_state "$tagged_old"
run deploy "$(request --arg expected_current_tag 3333333)"
expect_failure "expected_current_tag does not match"
expect_untouched

case_name="expected tag matches a full-length tag by prefix"
new_state "$repository:$old_commit"
run deploy "$(request --arg expected_current_tag "${old_commit::12}")"
expect_success

case_name="expected tag longer than the serving tag falls back to the digest"
new_state "$repository:${old_commit::7}"
run deploy "$(request --arg expected_current_tag "${old_commit::7}ffff")"
expect_failure "expected_current_tag does not match"
expect_untouched

case_name="expected tag matches a digest-only serving image"
new_state "$repository@$old_digest"
run deploy "$(request --arg expected_current_tag "${old_commit::7}")"
expect_success

case_name="expected tag that resolves to another digest fails"
new_state "$repository@$old_digest"
run deploy "$(request --arg expected_current_tag "${new_commit::7}")"
expect_failure "expected_current_tag does not match"
expect_untouched

case_name="missing target image changes nothing"
new_state "$tagged_old"
run deploy '{"tag": "4444444"}'
expect_failure "No image is tagged 4444444"
expect_untouched

case_name="split traffic changes nothing"
new_state "$tagged_old" '[{"revisionName": "keycast-old", "percent": 90}, {"revisionName": "keycast-canary", "percent": 10}]'
run deploy "$(request)"
expect_failure "Traffic is split"
expect_untouched

case_name="rollout in progress changes nothing"
new_state "$tagged_old"
jq '.metadata.generation = 8' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "A rollout is in progress"
expect_untouched

case_name="skip_migrations skips the migration job"
new_state "$tagged_old"
run deploy "$(request --argjson skip_migrations true)"
expect_success
[[ ! -e "$state/job-put-body.json" ]] || fail "the migration job was replaced"
expect_only_image_changed
grep -Fq '**Migrations:** skipped' "$state/summary" || fail "summary does not report skipped migrations"

case_name="rollback skips the migration job"
new_state "$tagged_old"
run deploy "$(request --argjson rollback true --argjson skip_migrations false)"
expect_success
[[ ! -e "$state/job-put-body.json" ]] || fail "the migration job was replaced"
expect_only_image_changed

case_name="migration job on a mutable tag changes nothing"
new_state "$tagged_old"
printf '%s\n' "$repository:latest" >"$state/job-image"
run deploy "$(request)"
expect_failure "The migration job is not pinned to an image digest"
[[ ! -e "$state/job-put-body.json" ]] || fail "the migration job was replaced"
[[ $(cat "$state/job-image") == "$repository:latest" ]] || fail "the migration job image changed"
expect_not_deployed

case_name="breakglass annotation on the migration job changes nothing"
new_state "$tagged_old"
run deploy "$(request)" FAKE_JOB_BREAKGLASS=1
expect_failure "The migration job carries a Binary Authorization breakglass annotation"
expect_untouched

case_name="rejected job update stops before migrations and the service deploy"
new_state "$tagged_old"
run deploy "$(request)" FAKE_JOB_PUT_STATUS=403
expect_failure "Could not update the migration job (HTTP status 403). No migrations ran"
expect_job_unchanged
expect_not_deployed

case_name="lost answer to the job update is reported as unknown"
new_state "$tagged_old"
run deploy "$(request)" FAKE_JOB_PUT_STATUS=lost
expect_failure "Execution keycast-migrate-r4242a2 may be running. Check it before running again or rolling back."
if grep -Fq "No migrations ran" "$output"; then
	fail "claimed that no migrations ran"
fi
[[ -e "$state/executions/keycast-migrate-r4242a2" ]] || fail "the fixture did not start the execution"
expect_not_deployed

case_name="migration job edited after it was read stops before migrations"
new_state "$tagged_old"
run deploy "$(request)" FAKE_JOB_EDITED_BEFORE_PIN=1
expect_failure "The migration job changed while this run was reading it"
expect_job_unchanged
expect_not_deployed
[[ -z $(ls "$state/executions") ]] || fail "an execution was started"
if grep -Fq "PRIVATE-DETAIL" "$output"; then
	fail "an API error body reached the log"
fi

case_name="failed migration stops before the service deploy"
new_state "$tagged_old"
run deploy "$(request)" FAKE_MIGRATE_RESULT=False
expect_failure "Migration execution keycast-migrate-r4242a2 failed. The service was not deployed."
expect_not_deployed
if grep -Fq "PRIVATE-DETAIL" "$output" "$state/summary"; then
	fail "execution detail reached the log"
fi

case_name="migration that does not finish stops before the service deploy"
new_state "$tagged_old"
run deploy "$(request)" FAKE_MIGRATE_RESULT=running
expect_failure "did not finish in 0 seconds"
expect_not_deployed

case_name="migration execution that never appears stops before the service deploy"
new_state "$tagged_old"
run deploy "$(request)" FAKE_MIGRATE_RESULT=missing
expect_failure "did not finish in 0 seconds"
expect_not_deployed

case_name="migration that ran another image stops before the service deploy"
new_state "$tagged_old"
run deploy "$(request)" FAKE_EXECUTED_IMAGE="$job_image"
expect_failure "did not run the requested image"
expect_not_deployed

case_name="service change after the guard is rejected by the conditional replace"
new_state "$tagged_old"
run deploy "$(request)" FAKE_CHANGE_AFTER_GUARD=1
expect_failure "The service changed while this run was in progress"
expect_failure "This run's migrations were applied before that"
[[ $(jq -r '.metadata.resourceVersion' "$state/service.json") == changed-elsewhere ]] || fail "the service was replaced"

case_name="rejected replace reports the status and not the response"
new_state "$tagged_old"
run deploy "$(request --argjson skip_migrations true)" FAKE_REPLACE_STATUS=403
expect_failure "rejected with HTTP status 403"
if grep -Fq "migrations were applied" "$output"; then
	fail "reported migrations that did not run"
fi

case_name="lost answer to the service update is reported as unknown"
new_state "$tagged_old"
run deploy "$(request --argjson skip_migrations true)" FAKE_REPLACE_STATUS=lost
expect_failure "It may or may not have been applied"
if grep -Fq "was not deployed" "$output"; then
	fail "claimed that the service was not deployed"
fi

case_name="unreadable answer to an accepted service update is reported as unknown"
new_state "$tagged_old"
run deploy "$(request --argjson skip_migrations true)" FAKE_REPLACE_STATUS=truncated
expect_failure "The service update was accepted, but its answer could not be read. Check which revision is serving"

case_name="change by something else after the replace fails the run"
new_state "$tagged_old"
run deploy "$(request)" FAKE_SUPERSEDE_AFTER_REPLACE=1
expect_failure "Something else changed the service after this run updated it"
[[ ! -s "$state/curl.log" ]] || fail "smoke test ran"

case_name="traffic pinned to a named revision changes nothing"
new_state "$tagged_old" '[{"revisionName": "keycast-old", "percent": 100}, {"revisionName": "keycast-old", "tag": "stable"}]'
run deploy "$(request)"
expect_failure "Traffic is pinned to a named revision"
expect_untouched

case_name="tagged route with no traffic is kept"
new_state "$tagged_old" '[{"revisionName": "keycast-old", "percent": 100, "latestRevision": true}, {"revisionName": "keycast-older", "tag": "stable"}]'
run deploy "$(request)"
expect_success
expect_only_image_changed

case_name="pending tagged route change changes nothing"
new_state "$tagged_old" '[{"revisionName": "keycast-old", "percent": 100, "latestRevision": true}, {"revisionName": "keycast-older", "tag": "stable"}]'
jq '.spec.traffic[1].revisionName = "keycast-other"' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "requested traffic does not match the traffic in effect"
expect_untouched

case_name="pending tag rename changes nothing"
new_state "$tagged_old" '[{"revisionName": "keycast-old", "percent": 100, "latestRevision": true}, {"revisionName": "keycast-older", "tag": "stable"}]'
jq '.spec.traffic[1].tag = "canary"' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "requested traffic does not match the traffic in effect"
expect_untouched

case_name="service without a resource version changes nothing"
new_state "$tagged_old"
jq 'del(.metadata.resourceVersion)' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "The service has no resource version"
expect_untouched

case_name="unreadable migration job executions change nothing"
new_state "$tagged_old"
rm "$state/executions.json"
run deploy "$(request)"
expect_failure "Could not read the migration job's executions"
expect_untouched

case_name="newest revision that is not serving changes nothing"
new_state "$tagged_old"
park_newer_revision info
run deploy "$(request)"
expect_failure "The service's last rollout did not succeed"
expect_untouched

case_name="revision that does not become ready fails the run"
new_state "$tagged_old"
run deploy "$(request)" FAKE_ROLLOUT_READY=False
expect_failure "The new revision did not become ready (reason: FakeReason)"
if grep -Fq "PRIVATE-DETAIL" "$output" "$state/summary"; then
	fail "the readiness message was printed"
fi
[[ ! -s "$state/curl.log" ]] || fail "smoke test ran"

case_name="rollout that does not finish fails the run"
new_state "$tagged_old"
run deploy "$(request)" FAKE_ROLLOUT_READY=Unknown
expect_failure "The rollout did not finish"

case_name="wrong serving digest after the update fails"
new_state "$tagged_old"
run deploy "$(request)" FAKE_DEPLOYED_DIGEST="$old_digest"
expect_failure "does not run the requested image"
[[ ! -s "$state/curl.log" ]] || fail "smoke test ran"

for smoke_status in 503 302; do
	case_name="smoke test answering $smoke_status fails the run"
	new_state "$tagged_old"
	run deploy "$(request)" FAKE_SMOKE_STATUS="$smoke_status"
	expect_failure "Smoke test failed: GET /health did not succeed"
	[[ $(wc -l <"$state/curl.log") == 2 ]] || fail "smoke test did not retry"
done

case_name="rollout still reconciling changes nothing"
new_state "$tagged_old"
jq '.status.conditions[0].status = "Unknown"' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "A rollout is in progress"
expect_untouched

case_name="pending traffic change changes nothing"
new_state "$tagged_old"
jq '.spec.traffic = [{"revisionName": "keycast-other", "percent": 100}]' "$state/service.json" >"$state/service.tmp" && mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "requested traffic does not match the traffic in effect"
expect_untouched

case_name="failed rollout changes nothing"
new_state "$tagged_old"
jq '.status.conditions[0].status = "False"' "$state/service.json" >"$state/service.tmp"
mv "$state/service.tmp" "$state/service.json"
run deploy "$(request)"
expect_failure "The service's last rollout did not succeed"
expect_untouched

for skip in true false; do
	case_name="unfinished migration execution changes nothing (skip_migrations=$skip)"
	new_state "$tagged_old"
	echo '[{"status": {"completionTime": "2026-01-01T00:00:00Z"}}, {"status": {"runningCount": 1}}]' >"$state/executions.json"
	run deploy "$(request --argjson skip_migrations "$skip")"
	expect_failure "An earlier execution of the migration job has not finished"
	expect_untouched
done

# The workflow must leave the request to the script, which reads the event file.
case_name="workflow keeps request fields out of expressions"
output="$workflow"
if grep -En '\$\{\{[^}]*(client_payload|inputs\.)' "$workflow"; then
	fail "the workflow interpolates a request field"
fi
if grep -En '^\s+run:.*\$\{\{' "$workflow"; then
	fail "a run step interpolates an expression"
fi

if ((failures > 0)); then
	printf '%d cloudrun-deploy check(s) failed\n' "$failures" >&2
	exit 1
fi
echo "cloudrun-deploy tests passed"
