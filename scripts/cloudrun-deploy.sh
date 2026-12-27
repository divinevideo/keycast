#!/usr/bin/env bash
# Releases keycast to production Cloud Run, or rolls it back.
#
# Usage: cloudrun-deploy.sh validate|release|rollback
#
# Called by .github/workflows/cloudrun-deploy.yaml from a checkout of the
# commit the event was sent for (the trusted checkout). The request is read
# from the GitHub event file and every field is checked against a strict
# pattern before it reaches a command line.
#
# validate   Needs no cloud access. Checks the request, checks that source_sha
#            is on the first-parent history of main as of the event, and, for
#            a release, that the release pipeline at source_sha is the one on
#            main. Writes mode and source_sha to $GITHUB_OUTPUT.
# release    Checks the serving revision against expected_current_tag, then
#            runs `bun run deploy` in the source checkout with the service's
#            resource version as checked here. That is the same path as a
#            manual deploy: the clean-source preflight, the release helper's
#            submit checks, then cloudbuild.yaml (build, push <sha>-<build id>,
#            plan, keycast-migrate pinned to the build's digest, a deploy
#            conditional on that resource version, smoke test). Then it
#            confirms that the revision serving all traffic runs this build's
#            image by digest and that it is healthy.
# rollback   Builds nothing and runs no migrations. Finds the newest ready
#            revision that ran source_sha and puts its image digest back into
#            service, with the rest of the service as it is now and traffic
#            still on the latest revision. Confirms the digest is serving and
#            that it is healthy.
#
# Neither command rolls back on its own. A failed run reports the failure.
set -euo pipefail

# These match cloudbuild.yaml and package.json. The test suite checks that.
readonly PROJECT=openvine-co
readonly REGION=us-central1
readonly SERVICE=keycast
readonly MIGRATE_JOB=keycast-migrate
readonly IMAGE_REPOSITORY=us-central1-docker.pkg.dev/$PROJECT/docker/keycast

readonly SHA_RE='^[0-9a-f]{40}$'
readonly TAG_PATTERN='[0-9a-f]{7,40}'
readonly SHA_PATTERN='[0-9a-f]{40}'
readonly CORRELATION_PATTERN='[A-Za-z0-9._:/@-]{1,200}'
readonly DIGEST_RE='^sha256:[0-9a-f]{64}$'
readonly NAME_RE='^[a-z][a-z0-9-]{0,62}$'
readonly BUILD_ID_RE='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
# The tag cloudbuild.yaml gives every image: <full commit>-<build id>.
readonly BUILD_TAG_RE='^([0-9a-f]{40})-([A-Za-z0-9-]+)$'

# Normalized traffic routes: a route that follows the latest revision has no
# fixed revision, whatever revisionName the status reports for it.
# shellcheck disable=SC2016 # jq program.
readonly ROUTES_DEF='def routes: [.[]? | {
	percent: (.percent // 0),
	tag: (.tag // ""),
	latest: (.latestRevision // false),
	revision: (if .latestRevision then null else .revisionName end)
}] | sort;'

readonly REQUIRED_VARIABLES=(
	GCP_WIF_PROVIDER_CLOUDRUN_PROD
	GCP_SERVICE_ACCOUNT_CLOUDRUN_PROD
)
readonly DISPATCH_FIELDS='["application","environment","image","tag","expected_current_tag","correlation_id","source_sha","source_ref","rollback","skip_migrations"]'
readonly MANUAL_FIELDS='["source_sha","expected_current_tag","rollback","correlation_id"]'

# Files that run with cloud access during a release. They must be the same at
# source_sha as at the trusted commit, so an older commit cannot bring older
# pipeline code. The Dockerfile and the application are not on this list: they
# are what is being released.
readonly PIPELINE_FILES=(cloudbuild.yaml scripts/check-cloudbuild-context.sh scripts/cloudrun-release.py bunfig.toml)
# The package.json scripts that `bun run deploy` runs, lifecycle hooks included.
# shellcheck disable=SC2016
readonly DEPLOY_SCRIPTS_FILTER='.scripts // {} | with_entries(select(.key | test("^(pre|post)?deploy(:preflight)?$")))'

trusted_dir=${TRUSTED_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}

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

# Summary line and error together, for a run that stops.
stop() {
	summary "**Result:** $1"
	die "$2"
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

git_trusted() {
	git -C "$trusted_dir" "$@"
}

source_sha=""
tag=""
expected_current_tag=""
rollback=false
correlation_id=""

validate() {
	local name allowed skip_migrations source_ref
	local missing=()

	for name in "${REQUIRED_VARIABLES[@]}"; do
		if [[ -z "${!name:-}" ]]; then
			missing+=("$name")
		fi
	done
	if ((${#missing[@]} > 0)); then
		note "Cloud Run releases are not set up for this repository yet."
		note "Set these GitHub Actions repository variables, then run again:"
		for name in "${missing[@]}"; do
			note "  - $name"
		done
		die "Missing repository variables: ${missing[*]}"
	fi

	[[ -f "${GITHUB_EVENT_PATH:-}" ]] || die "GITHUB_EVENT_PATH does not name the event file."
	case "${GITHUB_EVENT_NAME:-}" in
	repository_dispatch) request_source='.client_payload' allowed=$DISPATCH_FIELDS ;;
	workflow_dispatch) request_source='.inputs' allowed=$MANUAL_FIELDS ;;
	*) die "This script only handles repository_dispatch and workflow_dispatch events." ;;
	esac

	# A field this workflow does not know could be a request it would ignore.
	if [[ $(jq --argjson allowed "$allowed" \
		"$request_source | if type == \"object\" then (keys - \$allowed | length) else 0 end" \
		"$GITHUB_EVENT_PATH") != 0 ]]; then
		die "The request has a field this workflow does not accept."
	fi

	source_sha=$(request_string source_sha "$SHA_PATTERN") || source_sha=""
	[[ -n "$source_sha" ]] || die "source_sha is required and must be a full 40 character lowercase hex commit SHA."

	if [[ "$GITHUB_EVENT_NAME" == repository_dispatch ]]; then
		tag=$(request_string tag "$TAG_PATTERN") || tag=""
		[[ -n "$tag" ]] || die "tag is required and must be a 7 to 40 character lowercase hex commit SHA."
		source_ref=$(request_string source_ref main) || source_ref=""
		[[ "$source_ref" == main ]] || die "source_ref must be main."
	else
		tag=${source_sha::7}
	fi
	[[ "$source_sha" == "$tag"* ]] || die "tag does not name source_sha. Nothing was changed."

	expected_current_tag=$(request_string expected_current_tag "$TAG_PATTERN") || expected_current_tag=""
	[[ -n "$expected_current_tag" ]] ||
		die "expected_current_tag is required and must be a 7 to 40 character lowercase hex commit SHA."
	rollback=$(request_boolean rollback) || die "rollback must be true or false."
	skip_migrations=$(request_boolean skip_migrations) || die "skip_migrations must be true or false."
	if [[ "$skip_migrations" == true && "$rollback" != true ]]; then
		die "A forward release always runs migrations. skip_migrations is only accepted with rollback."
	fi
	correlation_id=$(request_string correlation_id "$CORRELATION_PATTERN") ||
		die "correlation_id may only contain letters, digits, and . _ : / @ - (200 characters at most)."

	# A dispatch meant for another application or environment must not run here.
	request_string application keycast >/dev/null || die "application is not keycast."
	request_string image keycast >/dev/null || die "image is not keycast."
	request_string environment production >/dev/null || die "environment is not production."

	validate_history
}

# The trusted checkout is main as of the event. Its history is the evidence
# for what is on main: a later push to main cannot change it.
validate_history() {
	local path first_parents

	[[ "${GITHUB_SHA:-}" =~ $SHA_RE ]] || die "GITHUB_SHA is not a commit SHA."
	[[ $(git_trusted rev-parse HEAD 2>/dev/null) == "$GITHUB_SHA" ]] ||
		die "The trusted checkout is not the commit this event was sent for."
	[[ $(git_trusted rev-parse --is-shallow-repository) == false ]] ||
		die "The trusted checkout is shallow, so main's history cannot be checked."

	# First parent only: a commit that reached main through a merge was never
	# the state of main, so it was never tested as main.
	# The history is read in full before it is searched: grep -q in a pipe
	# would stop reading at the first match and fail the pipeline with SIGPIPE.
	first_parents=$(git_trusted rev-list --first-parent "$GITHUB_SHA") ||
		die "Could not read the history of main."
	if ! grep -Fx -- "$source_sha" <<<"$first_parents" >/dev/null; then
		die "source_sha is not a commit on the first-parent history of main. Nothing was changed."
	fi

	[[ "$rollback" == true ]] && return 0
	for path in "${PIPELINE_FILES[@]}"; do
		if ! git_trusted diff --quiet "$source_sha" "$GITHUB_SHA" -- "$path"; then
			die "The release pipeline changed between source_sha and main: $path. Release a newer commit."
		fi
	done
	if [[ $(git_trusted show "$source_sha:package.json" | jq -cS "$DEPLOY_SCRIPTS_FILTER") != \
		$(git_trusted show "$GITHUB_SHA:package.json" | jq -cS "$DEPLOY_SCRIPTS_FILTER") ]]; then
		die "The release pipeline changed between source_sha and main: package.json deploy scripts. Release a newer commit."
	fi
}

run_gcloud() {
	gcloud "$@" --project="$PROJECT" --quiet
}

# Sets service_json, serving_revision, service_generation, service_ready and
# service_url from the live service. Fails unless Cloud Run has finished
# applying the current configuration and exactly one revision serves all
# traffic, routed as the latest revision.
read_service() {
	local serving observed

	service_json=$(run_gcloud run services describe "$SERVICE" --region="$REGION" --format=json)
	service_generation=$(jq -r '.metadata.generation // ""' <<<"$service_json")
	observed=$(jq -r '.status.observedGeneration // ""' <<<"$service_json")
	[[ "$service_generation" =~ ^[0-9]+$ ]] || die "Could not read the service generation."
	service_ready=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].status // "Unknown"' <<<"$service_json")
	[[ "$observed" == "$service_generation" && "$service_ready" != Unknown ]] ||
		die "A rollout is in progress on the service. Wait for it to finish, then run again."

	# A rollback's write is conditional on this value, and a release compares
	# it before and after, so it is required before anything is changed.
	[[ $(jq '.metadata.resourceVersion | type == "string" and length > 0' <<<"$service_json") == true ]] ||
		die "The service has no resource version, so a change to it cannot be made conditional. Nothing was changed."

	serving=$(jq -c '[.status.traffic[]? | select((.percent // 0) > 0)]' <<<"$service_json")
	if [[ $(jq 'length' <<<"$serving") != 1 || $(jq '.[0].percent' <<<"$serving") != 100 ]]; then
		die "Traffic is split across revisions. Finish or undo the manual rollout, then run again."
	fi

	# A Binary Authorization breakglass annotation would be carried into the
	# next revision and exempt it from policy.
	if [[ $(jq '[.metadata.annotations // {}, .spec.template.metadata.annotations // {}]
		| any(has("run.googleapis.com/binary-authorization-breakglass"))' <<<"$service_json") != false ]]; then
		die "The service carries a Binary Authorization breakglass annotation. Remove it by hand, then run again."
	fi

	# The requested routing, tagged entries included, must be the routing in
	# effect, or the next write would carry a traffic change nobody checked.
	if [[ $(jq "$ROUTES_DEF"' (.spec.traffic | routes) == (.status.traffic | routes)' <<<"$service_json") != true ]]; then
		die "The service's requested traffic does not match the traffic in effect. Finish or undo the pending change, then run again."
	fi
	# Cloud Run keeps a named-revision assignment across later deploys, so a
	# new revision would get no traffic. Routing back to the latest revision
	# is left to a person: see docs/DEPLOYMENT.md.
	if [[ $(jq -r '.[0].latestRevision // false' <<<"$serving") != true ]]; then
		die "Traffic is pinned to a named revision, as after a manual rollback. Create and verify a known-good latest revision before moving traffic. Follow the Recovering from a pinned rollback section in docs/DEPLOYMENT.md. Nothing was changed."
	fi

	# Every other route must be a zero-percent tag on a named revision, which
	# keeps its target. A tag that follows the latest revision, the serving
	# route's included, would move to the revision this run creates. The same
	# checks as check_routes in scripts/cloudrun-release.py.
	case $(jq -r "$ROUTES_DEF"' .spec.traffic | routes
		| (map(select(.percent == 0) | .tag)) as $tags
		| if any(.[]; .percent > 0 and .tag != "") then "tagged-serving"
		elif any($tags[]; . == "") then "untagged"
		elif ($tags | length) != ($tags | unique | length) then "duplicate"
		elif any(.[]; (.latest | not) and ((.revision | type) != "string" or .revision == "")) then "unnamed"
		elif any(.[]; .percent == 0 and .latest) then "latest-tag"
		else "ok" end' <<<"$service_json") in
	ok) ;;
	tagged-serving) die "The route serving traffic carries a tag, which this run would move to another revision. Remove it by hand, then run again." ;;
	untagged) die "A zero-percent route has no tag. Remove it by hand, then run again." ;;
	duplicate) die "A traffic tag is used twice. Fix the routes by hand, then run again." ;;
	unnamed) die "A traffic route names no revision. Fix the routes by hand, then run again." ;;
	*) die "A tag follows the latest revision, so this run would move it. Point it at a named revision by hand, then run again." ;;
	esac

	serving_revision=$(jq -r '.[0].revisionName // ""' <<<"$serving")
	service_url=$(jq -r '.status.url // ""' <<<"$service_json")
	[[ "$serving_revision" =~ $NAME_RE ]] || die "Could not read the serving revision name."
}

# Sets revision_image, revision_reference (the image without a digest),
# revision_digest and revision_commit for the given revision.
read_revision() {
	local revision_json containers template_image

	revision_json=$(run_gcloud run revisions describe "$1" --region="$REGION" --format=json)
	containers=$(jq '.spec.containers | length' <<<"$revision_json")
	[[ "$containers" == 1 ]] ||
		die "The serving revision has $containers containers. This workflow only handles a single container."

	revision_image=$(jq -r '.spec.containers[0].image // ""' <<<"$revision_json")
	revision_digest=$(jq -r '.status.imageDigest // ""' <<<"$revision_json")
	revision_digest=${revision_digest##*@}
	[[ "$revision_digest" =~ $DIGEST_RE ]] || die "Could not read the serving revision's image digest."
	# Cloud Run resolves a revision's image to repository@digest. The
	# template's tag identifies this revision only on a settled latest route.
	if [[ "$revision_image" == "$IMAGE_REPOSITORY@$revision_digest" ]]; then
		[[ "$service_ready" == True && "$1" == "$serving_revision" ]] ||
			die "Cannot bind the service template to the serving revision."
		template_image=$(jq -er --arg name "$1" '
			select(.status.latestReadyRevisionName == $name and .status.latestCreatedRevisionName == $name)
			| .spec.template.spec.containers | select(length == 1) | .[0].image
		' <<<"$service_json") || die "Cannot bind the service template to the serving revision."
		[[ "$template_image" != *@* || "${template_image#*@}" == "$revision_digest" ]] ||
			die "The service template digest differs from the serving revision."
		revision_image=$template_image
	fi
	revision_reference=${revision_image%%@*}
	revision_commit=""
	if [[ "$revision_reference" == "$IMAGE_REPOSITORY:"* && "${revision_reference#"$IMAGE_REPOSITORY:"}" =~ $BUILD_TAG_RE ]]; then
		revision_commit=${BASH_REMATCH[1]}
	fi
}

# The new revision inherits the service's current configuration. That is only
# known to be the configuration in service when the last rollout succeeded and
# its revision is the one serving.
require_last_rollout_serving() {
	local latest_created

	latest_created=$(jq -r '.status.latestCreatedRevisionName // ""' <<<"$service_json")
	if [[ "$service_ready" != True || "$latest_created" != "$serving_revision" ]]; then
		stop "stopped. The service's last rollout did not succeed. Nothing was changed." \
			"The service's last rollout did not succeed, so its configuration is not known to be the one serving. Reconcile the service by hand, then run again. Nothing was changed."
	fi
}

# The serving image must carry the commit this request was planned against.
check_expected_current_tag() {
	if [[ -z "$revision_commit" ]]; then
		stop "stopped. The serving image is not tagged with a commit. Nothing was changed." \
			"The serving image is not tagged with a commit from $IMAGE_REPOSITORY, so expected_current_tag cannot be checked. Nothing was changed."
	fi
	if [[ "$revision_commit" != "$expected_current_tag"* ]]; then
		stop "stopped. The serving revision \`$serving_revision\` does not run \`$expected_current_tag\`. Nothing was changed." \
			"expected_current_tag does not match the serving revision $serving_revision. Something else was released since this request was planned. Nothing was changed."
	fi
	note "Serving revision runs the expected commit."
}

# Another keycast build would deploy when it finishes, over this run's result.
# That includes a `bun run deploy` from a terminal and a build left running by
# a cancelled run.
require_no_ongoing_build() {
	local count

	# Every build that has not finished: PENDING (awaiting approval), QUEUED,
	# and WORKING. --ongoing would leave PENDING out. gcloud turns this filter
	# into the server-side filter status="PENDING" OR status="QUEUED" OR
	# status="WORKING" (api_lib/cloudbuild/filter_rewrite.py). gcloud lists 50
	# builds unless told otherwise, so --limit=unlimited pages through all of
	# them, in the global region where `gcloud builds submit` without --region
	# sends them. The keycast match runs here, on the full list.
	count=$(run_gcloud builds list '--filter=status:(PENDING QUEUED WORKING)' --limit=unlimited --region=global --format=json 2>/dev/null |
		jq --arg prefix "$IMAGE_REPOSITORY:" \
			'[.[]? | select(any(.images[]?; startswith($prefix)))] | length') || count=""
	[[ "$count" =~ ^[0-9]+$ ]] || die "Could not list running Cloud Build builds. Nothing was changed."
	if ((count > 0)); then
		stop "stopped. Another keycast build is in progress. Nothing was changed." \
			"Another keycast build is in progress. Wait for it to finish or cancel it, then run again. Nothing was changed."
	fi
}

# A migration execution keeps running when the build that started it is
# cancelled. Releasing or rolling back next to it would pick an image for a
# schema that is about to change.
require_no_running_migration() {
	local running

	# Errors from the job commands are not printed: these logs are public.
	running=$(run_gcloud run jobs executions list --job="$MIGRATE_JOB" \
		--region="$REGION" --limit=unlimited --format=json 2>/dev/null |
		jq '[.[]? | select((.status.completionTime // "") == "")] | length') || running=""
	[[ "$running" =~ ^[0-9]+$ ]] || die "Could not read the migration job's executions. Nothing was changed."
	if ((running > 0)); then
		stop "stopped. An earlier migration execution has not finished. Nothing was changed." \
			"An earlier execution of the migration job has not finished. Wait for it or cancel it, then run again. Nothing was changed."
	fi
}

# Reads the service and its serving revision, and applies every check that
# must pass before anything is changed.
inspect_before_change() {
	note "::group::Inspect the serving revision"
	read_service
	routes_before=$(service_routes)
	read_revision "$serving_revision"
	previous_revision=$serving_revision
	previous_commit=$revision_commit
	note "Serving revision: $serving_revision ($revision_digest)"
	summary "- **Previous revision:** \`$previous_revision\` running \`$revision_digest\`"
	check_expected_current_tag
	require_last_rollout_serving
	require_no_running_migration
	require_no_ongoing_build
	note "::endgroup::"
}

# Prints revision names, one per line.
list_revisions() {
	run_gcloud run revisions list --service="$SERVICE" --region="$REGION" --format=json |
		jq -r '.[]?.metadata.name // empty' | sort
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
		stop "failed. The new revision is serving, but \`GET $path\` did not succeed. Nothing was rolled back." \
			"Smoke test failed: GET $path did not succeed. The new revision is serving. Nothing was rolled back."
	done
}

# The routes in effect, normalized.
service_routes() {
	jq -c "$ROUTES_DEF"' .status.traffic | routes' <<<"$service_json"
}

# Fails unless the routes in effect are still those read before the change:
# zero-percent tags keep their revisions, and all traffic follows the latest.
require_routes_kept() {
	if [[ $(service_routes) != "$routes_before" ]]; then
		stop "failed. The traffic routes changed during the run." \
			"The traffic routes changed during the run, for example a tag was lost or moved. Check the service's traffic."
	fi
}

# Health checks, then a last read: the checks only describe this run's
# revision if it still serves all traffic afterwards.
verify_health() {
	local deployed=$serving_revision

	note "::group::Health checks"
	smoke_test
	read_service
	[[ "$serving_revision" == "$deployed" ]] ||
		stop "failed. Traffic moved to another revision during the health checks." \
			"Traffic moved to another revision during the health checks. Check which revision is serving."
	note "::endgroup::"
}

write_request_summary() {
	summary "## Cloud Run $1"
	summary ""
	summary "- **Commit:** \`$source_sha\`"
	summary "- **Expected current tag:** \`$expected_current_tag\`"
	summary "- **Correlation ID:** \`${correlation_id:-not supplied}\`"
}

# Says what a failed build did to the schema, from the state of its
# run-migrations step.
migration_outcome() {
	case "$1" in
	SUCCESS) echo "Migrations were applied." ;;
	QUEUED | PENDING | "") echo "Migrations did not run." ;;
	*) echo "Some migrations may have been applied." ;;
	esac
}

# Waits for the build and fails unless it succeeded.
wait_for_build() {
	local build_json status failed_index failed_label migrations_status outcome
	local timeout=${BUILD_TIMEOUT_SECONDS:-2700}
	local delay=${BUILD_POLL_SECONDS:-15}
	local deadline=$((SECONDS + timeout))

	while true; do
		# Only the status fields are read. The build record is not printed:
		# these logs are public.
		build_json=$(run_gcloud builds describe "$build_id" --format=json 2>/dev/null) || build_json='{}'
		status=$(jq -r '.status // ""' <<<"$build_json")
		[[ "$status" =~ ^[A-Z_]{1,40}$ ]] || status=UNKNOWN
		case "$status" in
		SUCCESS) break ;;
		FAILURE | INTERNAL_ERROR | TIMEOUT | CANCELLED | EXPIRED)
			failed_index=$(jq -r '[.steps // [] | to_entries[] | select(.value.status != "SUCCESS")][0].key // "unknown"' <<<"$build_json")
			[[ "$failed_index" =~ ^[0-9]+$ ]] || failed_index=unknown
			failed_label=""
			if [[ $(jq -r --arg i "$failed_index" '.steps[($i | tonumber? // -1)].id // ""' <<<"$build_json") == run-migrations ]]; then
				failed_label=" (run-migrations)"
			fi
			migrations_status=$(jq -r '[.steps[]? | select(.id == "run-migrations")][0].status // ""' <<<"$build_json")
			outcome=$(migration_outcome "$migrations_status")
			# Which revision serves was not read, and a build can fail after
			# its deploy step, even after every step succeeded.
			outcome="$outcome Check which revision is serving."
			stop "failed. Build \`$build_id\` ended with status $status. $outcome" \
				"Build $build_id ended with status $status at step $failed_index$failed_label. $outcome The build logs have the detail."
			;;
		esac
		if ((SECONDS >= deadline)); then
			stop "unknown. Build \`$build_id\` did not finish in $timeout seconds. It may still be running and deploy." \
				"Build $build_id did not finish in $timeout seconds. It is still running and may still migrate and deploy. Check it before running again."
		fi
		sleep "$delay"
	done
	[[ $(jq -r '.substitutions.COMMIT_SHA // ""' <<<"$build_json") == "$source_sha" ]] ||
		stop "failed. Build \`$build_id\` did not build source_sha." \
			"Build $build_id did not build source_sha. Check which revision is serving."
}

release() {
	local service_json serving_revision service_generation service_ready service_url
	local revision_image revision_reference revision_digest revision_commit
	local previous_revision previous_commit source_dir build_output build_id build_ids routes_before
	local revisions_before new_revisions expected_image vetted_resource_version

	validate
	[[ "$rollback" != true ]] || die "This request is a rollback. Use the rollback command."
	write_request_summary release

	# The source checkout must be exactly source_sha with nothing added: the
	# build uploads that directory.
	source_dir=${SOURCE_DIR:-}
	[[ -n "$source_dir" && -d "$source_dir" ]] || die "SOURCE_DIR does not name the source checkout."
	[[ $(git -C "$source_dir" rev-parse HEAD 2>/dev/null) == "$source_sha" ]] ||
		die "The source checkout is not source_sha. Nothing was changed."
	[[ -z $(git -C "$source_dir" status --porcelain --ignored) ]] ||
		die "The source checkout has files that are not in source_sha. Nothing was changed."

	# Listed before the state that authorizes the build is read, so the
	# serving revision found next must already be in it. A revision created
	# after this list is then this build's or a competing one.
	revisions_before=$(list_revisions)
	inspect_before_change
	# The resource version of the state just checked. The build's writes are
	# all conditional on it, so a change made after this read, by anyone,
	# stops the release before migrations or makes the service write fail.
	vetted_resource_version=$(jq -r '.metadata.resourceVersion' <<<"$service_json")
	if ! grep -Fx -- "$previous_revision" <<<"$revisions_before" >/dev/null; then
		stop "stopped. The serving revision changed while the run was starting. Nothing was changed." \
			"Serving revision $previous_revision was not in the revision list taken before it was checked: another rollout landed during the checks. Nothing was changed."
	fi
	# Releasing a commit older than the serving one is a rollback that would
	# also run migrations. Rollbacks have their own path.
	if ! git_trusted merge-base --is-ancestor "$previous_commit" "$source_sha" 2>/dev/null; then
		stop "stopped. The serving commit is not an ancestor of \`$source_sha\`. Nothing was changed." \
			"The serving commit is not an ancestor of source_sha on main, so this release would move the service backwards or sideways. Use a rollback instead. Nothing was changed."
	fi

	note "::group::Build, migrate, and deploy with bun run deploy"
	# --async makes gcloud print the build ID and return, so the build is
	# followed by its status alone and its logs stay out of this public log.
	# The release helper stops before submitting if the service has already
	# moved past the vetted resource version.
	build_output=$(cd "$source_dir" &&
		KEYCAST_SERVICE_RESOURCE_VERSION="$vetted_resource_version" bun run deploy -- --async '--format=value(id)') ||
		stop "unknown. The build submission failed, and a build may still have been created." \
			"The build submission failed. If the preflight refused, nothing was submitted; otherwise a build may have been created, so check the keycast builds before running again."
	# The preflight's report shares stdout with the build ID.
	grep -Ev "$BUILD_ID_RE" <<<"$build_output" >&2 || true
	build_ids=$(grep -E "$BUILD_ID_RE" <<<"$build_output" || true)
	if [[ $(grep -c . <<<"$build_ids") != 1 ]]; then
		stop "unknown. The build submission did not return one build ID." \
			"The build submission did not return one build ID. A build may be running: check the keycast builds before running again."
	fi
	build_id=$build_ids
	note "Build: $build_id"
	summary "- **Build:** \`$build_id\`"
	wait_for_build
	note "::endgroup::"
	summary "- **Migrations:** applied by execution \`$MIGRATE_JOB-$build_id\` on this build's digest"

	note "::group::Confirm the serving revision"
	read_service
	require_routes_kept
	if [[ "$service_ready" != True || $(jq -r '.status.latestCreatedRevisionName // ""' <<<"$service_json") != "$serving_revision" ]]; then
		stop "failed. The build succeeded, but the service's last rollout did not." \
			"The build succeeded, but the service's last rollout did not. Migrations were applied. Check which revision is serving."
	fi
	read_revision "$serving_revision"
	# The build deploys its unique tag pinned to the digest it migrated with.
	expected_image="$IMAGE_REPOSITORY:$source_sha-$build_id"
	new_revisions=$(comm -13 <(printf '%s\n' "$revisions_before") <(list_revisions))
	if [[ "$revision_image" != "$expected_image@$revision_digest" || "$new_revisions" != "$serving_revision" ]]; then
		stop "failed. Revision \`$serving_revision\` is serving, and it does not run this build's image or was not the only new revision." \
			"After the build, revision $serving_revision is serving and it does not run this build's image, or another revision was created during the release. Check which revision is serving."
	fi
	note "Serving revision: $serving_revision ($revision_digest)"
	summary "- **New revision:** \`$serving_revision\` running \`$revision_digest\`"
	note "::endgroup::"

	verify_health
	summary ""
	summary "**Result:** released. Revision \`$serving_revision\` serves 100% of traffic."
}

# Sends the service back to the Cloud Run API with a PUT and prints the HTTP
# status. The body carries the metadata.resourceVersion it was read with, so
# the API answers 409 if the service changed after that read. gcloud cannot
# do this: its update commands read the service again and write whatever they
# find. Arguments: request body file, response file.
#
# Returns 1 without sending anything if no access token is available. Prints
# 000 when the request was sent and no response came back.
conditional_put() {
	local token

	token=$(run_gcloud auth print-access-token 2>/dev/null) || token=""
	[[ -n "$token" ]] || return 1
	echo "::add-mask::$token" >&2

	# The token is passed through a config file descriptor, not the command line.
	curl --silent --max-time 60 --request PUT \
		--config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
		--header 'Content-Type: application/json' \
		--data-binary "@$1" --output "$2" --write-out '%{http_code}' \
		"https://$REGION-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/$PROJECT/services/$SERVICE" || true
}

# Prints the image reference and digest of the newest ready revision that ran
# source_sha from the image repository, or nothing.
find_rollback_image() {
	local revisions digest_groups group builds='[]' page
	revisions=$(run_gcloud run revisions list --service="$SERVICE" --region="$REGION" --format=json) || return 1
	# An older digest-only revision has no service template to consult.
	# Require the original successful build's result, never today's tag.
	# Filter on indexed digest fields in small batches. Substitutions alone
	# are filtered client-side, which would fetch the project's entire history.
	digest_groups=$(jq -r --arg repo "$IMAGE_REPOSITORY" --arg digest_re "$DIGEST_RE" '
		[.[]? | (.status.imageDigest // "" | split("@") | last) as $digest
			| select((.spec.containers[0].image == ($repo + "@" + $digest)) and ($digest | test($digest_re)))
			| $digest] | unique | range(0;length;20) as $i
			| .[$i:$i+20] | map(@json) | join(" ")' <<<"$revisions") || return 1
	while IFS= read -r group; do
		[[ -n "$group" ]] || continue
		page=$(run_gcloud builds list --region=global --limit=unlimited \
			--filter="status=SUCCESS AND results.images.digest:($group)" \
			--format='json(id,status,substitutions.COMMIT_SHA,results.images)') || return 1
		builds=$(printf '%s\n' "$builds" "$page" | jq -cs 'add') || return 1
	done <<<"$digest_groups"
	printf '%s\n' "$revisions" "$builds" |
		jq -sr --arg repo "$IMAGE_REPOSITORY" --arg sha "$source_sha" --arg id_re "$BUILD_ID_RE" '
			($repo + ":" + $sha + "-") as $prefix
			| [.[1][]? | select(.status == "SUCCESS" and .substitutions.COMMIT_SHA == $sha)
				| select((.id // "") | test($id_re)) | .id as $id
				| .results.images[]? | select(.name == $prefix + $id)] as $images
			| [.[0][]?
				| select((.spec.containers | length) == 1)
				| select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
				| (.metadata.creationTimestamp // "") as $created
				| (.spec.containers[0].image // "") as $image
				| (.status.imageDigest // "" | split("@") | last) as $digest
				| if $image == ($repo + "@" + $digest) then
					$images[] | select(.digest == $digest) | .name
				else
					$image | split("@")[0] | select(startswith($prefix))
				end | {created: $created, reference: ., digest: $digest}]
			| sort_by(.created) | last // empty
			| "\(.reference) \(.digest)"'
}

rollback() {
	local service_json serving_revision service_generation service_ready service_url
	local revision_image revision_reference revision_digest revision_commit
	local previous_revision previous_commit found target_reference target_digest target_image routes_before
	local workdir code replaced_generation observed ready
	local timeout=${ROLLOUT_TIMEOUT_SECONDS:-900}
	local delay=${ROLLOUT_POLL_SECONDS:-5}
	local deadline

	validate
	[[ "$rollback" == true ]] || die "This request is not a rollback. Use the release command."
	write_request_summary rollback

	inspect_before_change
	if [[ "$previous_commit" == "$source_sha" ]]; then
		stop "stopped. \`$source_sha\` is already serving. Nothing was changed." \
			"source_sha is already serving. Nothing was changed."
	fi

	note "::group::Find the known-good image"
	found=$(find_rollback_image) || found=""
	target_reference=${found%% *}
	target_digest=${found##* }
	if [[ -z "$found" || ! "$target_digest" =~ $DIGEST_RE || ! "${target_reference#"$IMAGE_REPOSITORY:"}" =~ $BUILD_TAG_RE ]]; then
		stop "stopped. No ready revision ran \`$source_sha\`. Nothing was changed." \
			"No ready revision of the service ran source_sha from $IMAGE_REPOSITORY, so the image to restore cannot be verified. Nothing was changed."
	fi
	# The tag keeps the commit readable. The digest is what Cloud Run pulls.
	target_image="$target_reference@$target_digest"
	note "Target image: $target_image"
	summary "- **Image digest:** \`$target_digest\`"
	summary "- **Migrations:** not run"
	note "::endgroup::"

	note "::group::Restore the image"
	# The service as read before the checks, changed only in its image. Traffic
	# is sent back as read, so it stays on the latest revision.
	workdir=$(mktemp -d)
	jq --arg image "$target_image" '
		del(.status)
		| del(.spec.template.metadata.name)
		| .spec.template.spec.containers[0].image = $image
	' <<<"$service_json" >"$workdir/request.json"
	code=$(conditional_put "$workdir/request.json" "$workdir/response.json") ||
		die "Could not get an access token for the service update. Nothing was changed."
	[[ "$code" =~ ^[0-9]{3}$ ]] || code=000
	if [[ "$code" == 200 ]]; then
		replaced_generation=$(jq -r '.metadata.generation // ""' "$workdir/response.json" 2>/dev/null) ||
			replaced_generation=""
	fi
	rm -rf "$workdir"
	if [[ "$code" == 409 ]]; then
		stop "stopped. The service changed while this run was in progress. Nothing was changed." \
			"The service changed while this run was in progress. Nothing was changed."
	fi
	if [[ "$code" =~ ^4 ]]; then
		# The response body is not printed: these logs are public.
		stop "stopped. The service update was rejected. Nothing was changed." \
			"The service update was rejected with HTTP status $code. Nothing was changed."
	fi
	if [[ "$code" != 200 || ! "${replaced_generation:-}" =~ ^[0-9]+$ ]]; then
		stop "unknown. The service update got no clear answer." \
			"The service update got no clear answer (HTTP status $code). It may or may not have been applied. Check which revision is serving before running again."
	fi

	deadline=$((SECONDS + timeout))
	while true; do
		service_json=$(run_gcloud run services describe "$SERVICE" --region="$REGION" --format=json)
		[[ $(jq -r '.metadata.generation // ""' <<<"$service_json") == "$replaced_generation" ]] ||
			stop "failed. Something else changed the service after this run updated it." \
				"Something else changed the service after this run updated it. Check which revision is serving."
		observed=$(jq -r '.status.observedGeneration // 0' <<<"$service_json")
		ready=$(jq -r '[.status.conditions[]? | select(.type == "Ready")][0].status // "Unknown"' <<<"$service_json")
		[[ "$observed" == "$replaced_generation" && "$ready" == True ]] && break
		if [[ "$observed" == "$replaced_generation" && "$ready" == False ]]; then
			stop "failed. The restored revision did not become ready." \
				"The restored revision did not become ready. Check which revision is serving."
		fi
		if ((SECONDS >= deadline)); then
			stop "failed. The rollout did not finish in $timeout seconds." \
				"The rollout did not finish in $timeout seconds. Check which revision is serving."
		fi
		sleep "$delay"
	done
	read_service
	require_routes_kept
	[[ $(jq -r '.metadata.generation' <<<"$service_json") == "$replaced_generation" ]] ||
		stop "failed. Something else changed the service after this run updated it." \
			"Something else changed the service after this run updated it. Check which revision is serving."
	read_revision "$serving_revision"
	if [[ "$revision_digest" != "$target_digest" || "$revision_commit" != "$source_sha" ]]; then
		stop "failed. Revision \`$serving_revision\` is serving, and it does not run the requested image." \
			"After the update, revision $serving_revision is serving and it does not run the requested image."
	fi
	note "Serving revision: $serving_revision ($revision_digest)"
	summary "- **New revision:** \`$serving_revision\`"
	note "::endgroup::"

	verify_health
	summary ""
	summary "**Result:** rolled back. Revision \`$serving_revision\` serves 100% of traffic."
}

case "${1:-}" in
validate)
	validate
	mode=release
	[[ "$rollback" == true ]] && mode=rollback
	if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
		printf 'mode=%s\nsource_sha=%s\n' "$mode" "$source_sha" >>"$GITHUB_OUTPUT"
	fi
	note "The request is valid: $mode of $source_sha."
	;;
release)
	release
	;;
rollback)
	rollback
	;;
*)
	echo "usage: $0 validate|release|rollback" >&2
	exit 2
	;;
esac
