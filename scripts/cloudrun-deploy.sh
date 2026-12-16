#!/usr/bin/env bash
# Deploys an already-built image to the Cloud Run service.
#
# Usage: cloudrun-deploy.sh validate|deploy
#
# Called by .github/workflows/cloudrun-deploy.yaml. The request is read from the
# GitHub event file and the target from repository variables in the
# environment. Every value is checked against a strict pattern before it
# reaches a command line. `validate` needs no cloud credentials. `deploy`
# validates again and then:
#
#   1. Reads the service once and requires one revision serving 100% of
#      traffic, with no rollout in progress.
#   2. Applies the optional expected_current_tag guard to that revision.
#   3. Resolves the tag to an immutable digest in the image repository.
#   4. Unless migrations are skipped, writes the workflow's own migration job
#      back with that digest and a new execution token, on the condition that
#      the job has not changed, and waits for the execution this starts.
#   5. Replaces the service with the copy read in step 1, changed only in its
#      image. The write carries that copy's resource version, so Cloud Run
#      rejects it if anything changed the service since step 1.
#   6. Waits for the rollout, confirms the serving revision runs the requested
#      digest, and requests the health endpoints.
#
# It never rolls back on its own. A failed run reports the failure to the
# caller.
set -euo pipefail

readonly TAG_PATTERN='[0-9a-f]{7,40}'
readonly CORRELATION_PATTERN='[A-Za-z0-9._:/@-]{1,200}'
readonly DIGEST_RE='^sha256:[0-9a-f]{64}$'
readonly NAME_RE='^[a-z][a-z0-9-]{0,62}$'
readonly PROJECT_RE='^[a-z][a-z0-9-]{4,28}[a-z0-9]$'
readonly REPOSITORY_RE='^[a-z0-9][a-z0-9.-]*(/[a-z0-9][a-z0-9._-]*)+$'
readonly BUILD_TAG_RE='^([0-9a-f]{7,40})(-[A-Za-z0-9-]+)?$'

readonly REQUIRED_VARIABLES=(
	GCP_WIF_PROVIDER_CLOUDRUN_PROD
	GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD
	GCP_PROJECT_ID_CLOUDRUN_PROD
	CLOUDRUN_REGION
	CLOUDRUN_SERVICE
	CLOUDRUN_MIGRATE_JOB
	CLOUDRUN_IMAGE_REPOSITORY
)

# Messages never include a rejected input value, so untrusted text cannot reach
# the log as a workflow command.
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

request_source=""

# Prints one request field as compact JSON, or null when it is absent. Working
# on the JSON text keeps quotes, escapes, and trailing newlines visible to the
# patterns below.
request_json() {
	jq -c --arg field "$1" \
		"$request_source | if type == \"object\" then .[\$field] else null end" \
		"$GITHUB_EVENT_PATH"
}

# Prints a string field that matches the given pattern, or nothing when the
# field is absent or empty. Returns 1 on anything else.
request_string() {
	local raw

	raw=$(request_json "$1") || return 1
	if [[ "$raw" == null || "$raw" == '""' ]]; then
		return 0
	fi
	[[ "$raw" =~ ^\"($2)\"$ ]] || return 1
	printf '%s\n' "${BASH_REMATCH[1]}"
}

# Prints true or false for a boolean field. An absent field is false.
request_boolean() {
	local raw

	raw=$(request_json "$1") || return 1
	case "$raw" in
	true | '"true"') echo true ;;
	false | '"false"' | null | '""') echo false ;;
	*) return 1 ;;
	esac
}

deploy_tag=""
expected_current_tag=""
skip_migrations=false
rollback=false
correlation_id=""

validate() {
	local name
	local missing=()

	for name in "${REQUIRED_VARIABLES[@]}"; do
		if [[ -z "${!name:-}" ]]; then
			missing+=("$name")
		fi
	done
	if ((${#missing[@]} > 0)); then
		note "Cloud Run deploys are not set up for this repository yet."
		note "Set these GitHub Actions repository variables, then run again:"
		for name in "${missing[@]}"; do
			note "  - $name"
		done
		die "Missing repository variables: ${missing[*]}"
	fi

	[[ -f "${GITHUB_EVENT_PATH:-}" ]] || die "GITHUB_EVENT_PATH does not name the event file."
	case "${GITHUB_EVENT_NAME:-}" in
	repository_dispatch) request_source='.client_payload' ;;
	workflow_dispatch) request_source='.inputs' ;;
	*) die "This script only handles repository_dispatch and workflow_dispatch events." ;;
	esac

	deploy_tag=$(request_string tag "$TAG_PATTERN") || deploy_tag=""
	[[ -n "$deploy_tag" ]] ||
		die "tag is required and must be a 7 to 40 character lowercase hex commit SHA."
	expected_current_tag=$(request_string expected_current_tag "$TAG_PATTERN") ||
		die "expected_current_tag must be a 7 to 40 character lowercase hex commit SHA."
	skip_migrations=$(request_boolean skip_migrations) ||
		die "skip_migrations must be true or false."
	rollback=$(request_boolean rollback) ||
		die "rollback must be true or false."
	correlation_id=$(request_string correlation_id "$CORRELATION_PATTERN") ||
		die "correlation_id may only contain letters, digits, and . _ : / @ - (200 characters at most)."

	# A dispatch meant for another application or environment must not deploy here.
	request_string application keycast >/dev/null || die "application is not keycast."
	request_string image keycast >/dev/null || die "image is not keycast."
	request_string environment production >/dev/null || die "environment is not production."

	[[ "$GCP_PROJECT_ID_CLOUDRUN_PROD" =~ $PROJECT_RE ]] ||
		die "GCP_PROJECT_ID_CLOUDRUN_PROD is not a valid project ID."
	[[ "$CLOUDRUN_REGION" =~ $NAME_RE ]] || die "CLOUDRUN_REGION is not a valid region."
	[[ "$CLOUDRUN_SERVICE" =~ $NAME_RE ]] || die "CLOUDRUN_SERVICE is not a valid service name."
	[[ "$CLOUDRUN_MIGRATE_JOB" =~ $NAME_RE ]] || die "CLOUDRUN_MIGRATE_JOB is not a valid job name."
	[[ "$CLOUDRUN_IMAGE_REPOSITORY" =~ $REPOSITORY_RE ]] ||
		die "CLOUDRUN_IMAGE_REPOSITORY must be an image path such as REGION-docker.pkg.dev/PROJECT/REPOSITORY/IMAGE, without a tag or digest."
}

migrations_skipped() {
	[[ "$skip_migrations" == true || "$rollback" == true ]]
}

run_gcloud() {
	gcloud "$@" --project="$GCP_PROJECT_ID_CLOUDRUN_PROD" --quiet
}

# Sets service_json, serving_revision, service_generation, service_ready and
# service_url from the live service. Fails unless Cloud Run has finished applying the current
# configuration and exactly one revision serves all traffic.
read_service() {
	local serving observed

	service_json=$(run_gcloud run services describe "$CLOUDRUN_SERVICE" \
		--region="$CLOUDRUN_REGION" --format=json)
	service_generation=$(jq -r '.metadata.generation // ""' <<<"$service_json")
	observed=$(jq -r '.status.observedGeneration // ""' <<<"$service_json")
	[[ "$service_generation" =~ ^[0-9]+$ ]] || die "Could not read the service generation."
	service_ready=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].status // "Unknown"' <<<"$service_json")
	[[ "$observed" == "$service_generation" && "$service_ready" != Unknown ]] ||
		die "A rollout is in progress on the service. Wait for it to finish, then run again."

	# The update is conditional on this value, so it is required before
	# anything is changed.
	[[ -n $(jq -r '.metadata.resourceVersion // ""' <<<"$service_json") ]] ||
		die "The service has no resource version, so the update cannot be made conditional. Nothing was changed."

	serving=$(jq -c '[.status.traffic[]? | select((.percent // 0) > 0)]' <<<"$service_json")
	if [[ $(jq 'length' <<<"$serving") != 1 || $(jq '.[0].percent' <<<"$serving") != 100 ]]; then
		die "Traffic is split across revisions. Finish or undo the manual rollout, then run again."
	fi

	# A Binary Authorization breakglass annotation left on the service would be
	# sent back with the update and exempt this deploy from policy too.
	if [[ $(jq '[.metadata.annotations // {}, .spec.template.metadata.annotations // {}]
		| any(has("run.googleapis.com/binary-authorization-breakglass"))' <<<"$service_json") != false ]]; then
		die "The service carries a Binary Authorization breakglass annotation. Remove it by hand, then run again. Nothing was changed."
	fi

	# The requested routing, tagged entries included, must be the routing in
	# effect. Otherwise the copy of the service that gets written back would
	# carry a pending traffic change that this run never checked.
	if [[ $(jq '
		def routes: [.[]? | {
			percent: (.percent // 0),
			tag: (.tag // ""),
			latest: (.latestRevision // false),
			revision: (if .latestRevision then null else .revisionName end)
		}];
		(.spec.traffic | routes) == (.status.traffic | routes)
	' <<<"$service_json") != true ]]; then
		die "The service's requested traffic does not match the traffic in effect. Finish or undo the pending change, then run again."
	fi

	# Traffic pinned to a named revision is a manual rollback. A new revision
	# would get no traffic, and routing to the latest ready revision could put
	# the rolled-back one into service again. That decision is left to a person.
	if [[ $(jq -r '.[0].latestRevision // false' <<<"$serving") != true ]]; then
		die "Traffic is pinned to a named revision, as after a manual rollback. Deploy the wanted image and route traffic to the latest revision by hand, then run again. Nothing was changed."
	fi

	serving_revision=$(jq -r '.[0].revisionName // ""' <<<"$serving")
	service_url=$(jq -r '.status.url // ""' <<<"$service_json")
	[[ "$serving_revision" =~ $NAME_RE ]] || die "Could not read the serving revision name."
}

# Sets revision_json, revision_image and revision_digest for the given revision.
read_revision() {
	local containers

	revision_json=$(run_gcloud run revisions describe "$1" \
		--region="$CLOUDRUN_REGION" --format=json)
	containers=$(jq '.spec.containers | length' <<<"$revision_json")
	[[ "$containers" == 1 ]] ||
		die "The serving revision has $containers containers. This workflow only handles a single container."

	revision_image=$(jq -r '.spec.containers[0].image // ""' <<<"$revision_json")
	revision_digest=$(jq -r '.status.imageDigest // ""' <<<"$revision_json")
	revision_digest=${revision_digest##*@}
	[[ "$revision_digest" =~ $DIGEST_RE ]] || die "Could not read the serving revision's image digest."
}

# The new revision is built from the service's current configuration. That is
# only known to be the configuration in service when the last rollout succeeded
# and its revision is the one serving. After a failed rollout the service can
# hold settings that never took effect, and writing it back with a new image
# could put them into service.
require_last_rollout_serving() {
	local latest_created

	latest_created=$(jq -r '.status.latestCreatedRevisionName // ""' <<<"$service_json")
	if [[ "$service_ready" != True || "$latest_created" != "$serving_revision" ]]; then
		summary "**Result:** stopped. The service's last rollout did not succeed, so its configuration is not known to be the one serving. Nothing was changed."
		die "The service's last rollout did not succeed, so its configuration is not known to be the one serving. Reconcile the service by hand, then run again. Nothing was changed."
	fi
}

# Prints the digest a tag points to in the image repository, or nothing.
resolve_digest() {
	local digest

	digest=$(run_gcloud artifacts docker images describe "$CLOUDRUN_IMAGE_REPOSITORY:$1" \
		--format='value(image_summary.digest)' 2>/dev/null) || return 0
	if [[ "$digest" =~ $DIGEST_RE ]]; then
		printf '%s\n' "$digest"
	fi
}

# Prints the commit an image reference was tagged with, or nothing. Accepts
# both REPO:<sha> and the REPO:<sha>-<build-id> form used by Cloud Build.
commit_from_image() {
	local reference name_and_tag

	reference=${1%%@*}
	name_and_tag=${reference##*/}
	if [[ "$name_and_tag" == *:* && "${name_and_tag##*:}" =~ $BUILD_TAG_RE ]]; then
		printf '%s\n' "${BASH_REMATCH[1]}"
	fi
}

# The guard passes when the serving image tag carries at least the expected
# commit characters, or when the expected tag resolves to the digest that is
# serving. A serving tag shorter than the expected commit cannot prove a match,
# so it falls through to the digest. Anything else fails closed.
check_expected_current_tag() {
	local live_commit expected_digest

	if [[ -z "$expected_current_tag" ]]; then
		note "No expected_current_tag supplied. The serving revision is not checked against a commit."
		return 0
	fi

	live_commit=$(commit_from_image "$revision_image")
	if [[ -n "$live_commit" && "$live_commit" == "$expected_current_tag"* ]]; then
		note "Serving image tag matches expected_current_tag."
		return 0
	fi

	expected_digest=$(resolve_digest "$expected_current_tag")
	if [[ -n "$expected_digest" && "$expected_digest" == "$revision_digest" ]]; then
		note "Serving image digest matches expected_current_tag."
		return 0
	fi

	summary "**Result:** stopped. The serving revision \`$serving_revision\` does not run \`$expected_current_tag\`. Nothing was changed."
	die "expected_current_tag does not match the serving revision $serving_revision. Something else was released since this deploy was planned. Nothing was changed."
}

# A migration execution keeps running in Cloud Run when the run that started it
# is cancelled or times out. Deploying next to it, with or without migrations,
# would choose an image for a schema that is about to change.
require_no_running_migration() {
	local running

	# Errors from the job commands are not printed: these logs are public.
	running=$(run_gcloud run jobs executions list --job="$CLOUDRUN_MIGRATE_JOB" \
		--region="$CLOUDRUN_REGION" --limit=50 --format=json 2>/dev/null |
		jq '[.[]? | select((.status.completionTime // "") == "")] | length') || running=""
	[[ "$running" =~ ^[0-9]+$ ]] || die "Could not read the migration job's executions. Nothing was changed."
	if ((running > 0)); then
		summary "**Result:** stopped. An earlier migration execution has not finished. Nothing was changed."
		die "An earlier execution of the migration job has not finished. Wait for it or cancel it, then run again. Nothing was changed."
	fi
}

# Sends a resource back to the Cloud Run API with a PUT and prints the HTTP
# status. The body carries the metadata.resourceVersion it was read with, so
# the API answers 409 if the resource changed after that read. gcloud cannot do
# this: its update commands read the resource again and write whatever they
# find. Arguments: API path, request body file, response file.
#
# Returns 1 without sending anything if no access token is available. Prints
# 000 when the request was sent and no response came back: the write may or may
# not have been applied.
conditional_put() {
	local token

	token=$(run_gcloud auth print-access-token 2>/dev/null) || token=""
	[[ -n "$token" ]] || return 1
	echo "::add-mask::$token" >&2

	# The token is passed through a config file descriptor, not the command line.
	curl --silent --max-time 60 --request PUT \
		--config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
		--header 'Content-Type: application/json' \
		--data-binary "@$2" --output "$3" --write-out '%{http_code}' \
		"https://$CLOUDRUN_REGION-run.googleapis.com/apis/$1" || true
}

# The job named by CLOUDRUN_MIGRATE_JOB belongs to this workflow. It is pinned
# to the target digest and left there. A job that references a mutable tag is
# taken to be one that another deploy path executes without setting an image,
# and pinning that one would make the other path run old migrations.
#
# The job is read once and written back with two changes: the image, and a new
# spec.runExecutionToken, which makes Cloud Run start an execution as part of
# that same write. The write is conditional on the job not having changed since
# the read. The execution therefore runs exactly the job that was read, plus
# the new image. A separate "execute" request could not promise that, because
# it runs whatever the job is when the request arrives.
run_migrations() {
	local workdir job_json job_image token execution execution_json code="" completed executed_image
	local timeout=${MIGRATION_TIMEOUT_SECONDS:-1800}
	local delay=${MIGRATION_POLL_SECONDS:-10}
	local deadline

	# Output from the job commands can quote provider messages that name
	# private resources. These logs are public, so it is discarded: the detail
	# is in the job's own logs.
	job_json=$(run_gcloud run jobs describe "$CLOUDRUN_MIGRATE_JOB" \
		--region="$CLOUDRUN_REGION" --format=json 2>/dev/null) || job_json='{}'
	job_image=$(jq -r '.spec.template.spec.template.spec.containers[0].image // ""' <<<"$job_json")
	if [[ ! "${job_image##*@}" =~ $DIGEST_RE ]]; then
		summary "**Result:** stopped. The migration job is not pinned to a digest, so it is not a job this workflow owns. Nothing was changed."
		die "The migration job is not pinned to an image digest. CLOUDRUN_MIGRATE_JOB must name a job that only this workflow executes, created with a digest-pinned image. Nothing was changed."
	fi
	# The write sends the job's annotations back as read, so a breakglass
	# annotation left on it would exempt the migration image from policy.
	if [[ $(jq '[.metadata.annotations // {}, .spec.template.metadata.annotations // {}]
		| any(has("run.googleapis.com/binary-authorization-breakglass"))' <<<"$job_json") != false ]]; then
		die "The migration job carries a Binary Authorization breakglass annotation. Remove it by hand, then run again. Nothing was changed."
	fi
	[[ -n $(jq -r '.metadata.resourceVersion // ""' <<<"$job_json") ]] ||
		die "The migration job has no resource version, so it cannot be updated conditionally. Nothing was changed."

	# The token names the execution, so it must be new for every attempt.
	token="r${GITHUB_RUN_ID:-$(date +%s)}a${GITHUB_RUN_ATTEMPT:-1}"
	execution="$CLOUDRUN_MIGRATE_JOB-$token"
	[[ "$token" =~ ^[a-z0-9]+$ && ${#execution} -lt 63 ]] ||
		die "Could not build a name for the migration execution. Nothing was changed."

	workdir=$(mktemp -d)
	jq --arg image "$target_image" --arg token "$token" '
		del(.status)
		| del(.spec.startExecutionToken)
		| .spec.runExecutionToken = $token
		| .spec.template.spec.template.spec.containers[0].image = $image
	' <<<"$job_json" >"$workdir/request.json"
	code=$(conditional_put \
		"run.googleapis.com/v1/namespaces/$GCP_PROJECT_ID_CLOUDRUN_PROD/jobs/$CLOUDRUN_MIGRATE_JOB" \
		"$workdir/request.json" "$workdir/response.json") || code=unsent
	rm -rf "$workdir"
	[[ "$code" =~ ^([0-9]{3}|unsent)$ ]] || code=000
	if [[ "$code" == 409 ]]; then
		die "The migration job changed while this run was reading it. No migrations ran and the service was not deployed."
	fi
	if [[ "$code" == unsent || "$code" =~ ^4 ]]; then
		die "Could not update the migration job (HTTP status $code). No migrations ran and the service was not deployed."
	fi
	if [[ "$code" != 200 ]]; then
		# No answer, or a server error: the write that starts the migration
		# may have been applied.
		summary "**Result:** stopped. It is not known whether migration execution \`$execution\` started. The service was not deployed."
		die "The request that starts the migration got no clear answer (HTTP status $code). Execution $execution may be running. Check it before running again or rolling back. The service was not deployed."
	fi

	note "Waiting for migration execution $execution."
	deadline=$((SECONDS + timeout))
	while true; do
		execution_json=$(run_gcloud run jobs executions describe "$execution" \
			--region="$CLOUDRUN_REGION" --format=json 2>/dev/null) || execution_json='{}'
		if [[ -n $(jq -r '.status.completionTime // ""' <<<"$execution_json") ]]; then
			break
		fi
		if ((SECONDS >= deadline)); then
			summary "**Result:** stopped. Migration execution \`$execution\` did not finish in $timeout seconds, so the service was not deployed. It may still be running."
			die "Migration execution $execution did not finish in $timeout seconds. The service was not deployed. The execution may still be running."
		fi
		sleep "$delay"
	done

	completed=$(jq -r '[.status.conditions[]? | select(.type == "Completed")][0].status // "Unknown"' <<<"$execution_json")
	executed_image=$(jq -r '.spec.template.spec.containers[0].image // ""' <<<"$execution_json")
	if [[ "$completed" != True ]]; then
		summary "**Result:** stopped. Migration execution \`$execution\` failed, so the service was not deployed. Some migrations may have been applied."
		die "Migration execution $execution failed. The service was not deployed. Some migrations may have been applied. The execution's logs have the detail."
	fi
	if [[ "${executed_image##*@}" != "$target_digest" ]]; then
		summary "**Result:** stopped. Migration execution \`$execution\` did not run the requested image, so the service was not deployed. The schema may have changed."
		die "Migration execution $execution did not run the requested image. The service was not deployed. The schema may have changed."
	fi
	migrations_ran=true
}

# Replaces the service with the copy read at the start of the run, changed only
# in its image, on the condition that it has not changed since that read. Sets
# replaced_generation.
replace_service() {
	local workdir code schema_note=""

	workdir=$(mktemp -d)
	# Traffic is sent back as read: it already follows the latest revision.
	jq --arg image "$target_image" '
		del(.status)
		| del(.spec.template.metadata.name)
		| .spec.template.spec.containers[0].image = $image
	' <<<"$service_json" >"$workdir/request.json"

	code=$(conditional_put \
		"serving.knative.dev/v1/namespaces/$GCP_PROJECT_ID_CLOUDRUN_PROD/services/$CLOUDRUN_SERVICE" \
		"$workdir/request.json" "$workdir/response.json") ||
		die "Could not get an access token for the service update. The service was not deployed."
	[[ "$code" =~ ^[0-9]{3}$ ]] || code=000

	if [[ "$migrations_ran" == true ]]; then
		schema_note=" This run's migrations were applied before that, so check that the serving revision works with the current schema."
	fi
	if [[ "$code" == 409 ]]; then
		rm -rf "$workdir"
		summary "**Result:** stopped. The service changed while this run was in progress, so it was not deployed.$schema_note"
		die "The service changed while this run was in progress. The service was not deployed.$schema_note"
	fi
	if [[ "$code" =~ ^4 ]]; then
		# The response body is not printed: these logs are public.
		rm -rf "$workdir"
		summary "**Result:** stopped. The service update was rejected, so it was not deployed.$schema_note"
		die "The service update was rejected with HTTP status $code. The service was not deployed.$schema_note"
	fi
	if [[ "$code" != 200 ]]; then
		rm -rf "$workdir"
		summary "**Result:** unknown. The service update got no clear answer, so it may or may not have been applied.$schema_note"
		die "The service update got no clear answer (HTTP status $code). It may or may not have been applied. Check which revision is serving before running again.$schema_note"
	fi

	replaced_generation=$(jq -r '.metadata.generation // ""' "$workdir/response.json" 2>/dev/null) ||
		replaced_generation=""
	rm -rf "$workdir"
	if [[ ! "$replaced_generation" =~ ^[0-9]+$ ]]; then
		summary "**Result:** unknown. The service update was accepted, but its answer could not be read.$schema_note"
		die "The service update was accepted, but its answer could not be read. Check which revision is serving before running again.$schema_note"
	fi
}

# Fails unless the service is still at the generation this run wrote. A later
# generation means something else changed the service, and whatever is serving
# is then not this run's result to report.
require_own_generation() {
	local generation

	generation=$(jq -r '.metadata.generation // ""' <<<"$service_json")
	if [[ "$generation" != "$replaced_generation" ]]; then
		summary "**Result:** failed. Something else changed the service after this run updated it."
		die "Something else changed the service after this run updated it. Check which revision is serving."
	fi
}

# Waits until Cloud Run has applied the generation written by replace_service.
wait_for_rollout() {
	local observed ready reason
	local timeout=${ROLLOUT_TIMEOUT_SECONDS:-900}
	local delay=${ROLLOUT_POLL_SECONDS:-5}
	local deadline=$((SECONDS + timeout))

	while true; do
		service_json=$(run_gcloud run services describe "$CLOUDRUN_SERVICE" \
			--region="$CLOUDRUN_REGION" --format=json)
		require_own_generation
		observed=$(jq -r '.status.observedGeneration // 0' <<<"$service_json")
		ready=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].status // "Unknown"' <<<"$service_json")
		if [[ "$observed" == "$replaced_generation" && "$ready" == True ]]; then
			return 0
		fi
		if [[ "$observed" == "$replaced_generation" && "$ready" == False ]]; then
			# Only the reason code is printed. The full message stays in Cloud
			# Logging: these logs are public.
			reason=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].reason // ""' <<<"$service_json")
			[[ "$reason" =~ ^[A-Za-z0-9]{1,80}$ ]] || reason=unknown
			summary "**Result:** failed. The new revision did not become ready (reason: $reason)."
			die "The new revision did not become ready (reason: $reason). Check which revision is serving."
		fi
		if ((SECONDS >= deadline)); then
			summary "**Result:** failed. The rollout did not finish in $timeout seconds."
			die "The rollout did not finish in $timeout seconds. Check which revision is serving."
		fi
		sleep "$delay"
	done
}

smoke_test() {
	local path attempt code
	local attempts=${SMOKE_ATTEMPTS:-10}
	local delay=${SMOKE_DELAY_SECONDS:-6}

	[[ "$service_url" =~ ^https://[A-Za-z0-9.-]+$ ]] || die "Could not read the service URL."

	for path in /health /healthz/ready; do
		for ((attempt = 1; attempt <= attempts; attempt++)); do
			# Only 200 counts. A redirect or any other status is a failure.
			code=$(curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' \
				"$service_url$path") || code=000
			if [[ "$code" == 200 ]]; then
				note "GET $path returned 200."
				continue 2
			fi
			[[ "$code" =~ ^[0-9]{3}$ ]] || code=000
			note "GET $path returned $code (attempt $attempt of $attempts)."
			if ((attempt < attempts)); then
				sleep "$delay"
			fi
		done
		summary "**Result:** failed. The new revision is serving, but \`GET $path\` did not succeed. Nothing was rolled back."
		die "Smoke test failed: GET $path did not succeed. The new revision is serving. Nothing was rolled back."
	done
}

deploy() {
	local service_json serving_revision service_generation service_ready service_url
	local revision_json revision_image revision_digest
	local target_digest target_image replaced_generation deployed_revision
	local previous_revision migrations migrations_ran=false

	validate
	summary "## Cloud Run deploy"
	summary ""
	summary "- **Tag:** \`$deploy_tag\`"
	summary "- **Expected current tag:** \`${expected_current_tag:-not supplied}\`"
	summary "- **Correlation ID:** \`${correlation_id:-not supplied}\`"

	note "::group::Inspect the serving revision"
	read_service
	read_revision "$serving_revision"
	previous_revision=$serving_revision
	# The image reference itself is not printed: after an out-of-band deploy
	# it can name a registry this repository does not otherwise disclose.
	note "Serving revision: $serving_revision ($revision_digest)"
	summary "- **Previous revision:** \`$previous_revision\` running \`$revision_digest\`"
	check_expected_current_tag
	require_last_rollout_serving
	require_no_running_migration
	note "::endgroup::"

	note "::group::Resolve the target image"
	target_digest=$(resolve_digest "$deploy_tag")
	if [[ -z "$target_digest" ]]; then
		summary "**Result:** stopped. No image is tagged \`$deploy_tag\` in the image repository. Nothing was changed."
		die "No image is tagged $deploy_tag in the image repository. Nothing was changed."
	fi
	# The tag stays in the reference so the serving commit is readable. The
	# digest is what Cloud Run pulls.
	target_image="$CLOUDRUN_IMAGE_REPOSITORY:$deploy_tag@$target_digest"
	note "Target image: $target_image"
	summary "- **Image digest:** \`$target_digest\`"
	note "::endgroup::"

	if migrations_skipped; then
		migrations="skipped"
		note "Skipping migrations as requested."
	else
		migrations="applied"
		note "::group::Run migrations"
		run_migrations
		note "::endgroup::"
	fi
	summary "- **Migrations:** $migrations"

	note "::group::Deploy the service"
	# service_json is still the copy read before the guard ran. Nothing but the
	# image is changed in it, so env vars, secrets, scaling, concurrency, and
	# network and database attachments carry over exactly.
	replace_service
	wait_for_rollout
	read_service
	require_own_generation
	read_revision "$serving_revision"
	if [[ "$revision_digest" != "$target_digest" ]]; then
		summary "**Result:** failed. Revision \`$serving_revision\` is serving, and it does not run the requested image."
		die "After the update, revision $serving_revision is serving and it does not run the requested image."
	fi
	note "Serving revision: $serving_revision ($revision_digest)"
	summary "- **New revision:** \`$serving_revision\`"
	note "::endgroup::"

	note "::group::Smoke test"
	deployed_revision=$serving_revision
	smoke_test
	# The health requests only describe this deploy if it still owns traffic.
	read_service
	require_own_generation
	[[ "$serving_revision" == "$deployed_revision" ]] ||
		die "Traffic moved to another revision during the smoke test. Check which revision is serving."
	note "::endgroup::"

	summary ""
	summary "**Result:** deployed. Revision \`$serving_revision\` serves 100% of traffic."
}

case "${1:-}" in
validate)
	validate
	note "The request and repository variables are valid."
	;;
deploy)
	deploy
	;;
*)
	echo "usage: $0 validate|deploy" >&2
	exit 2
	;;
esac
