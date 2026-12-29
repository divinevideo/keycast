#!/usr/bin/env bash
set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
cloudbuild="$repo_root/cloudbuild.yaml"
package_json="$repo_root/package.json"
helper="$repo_root/scripts/cloudrun-release.py"
# shellcheck disable=SC2016 # Cloud Build substitutions, matched literally in cloudbuild.yaml.
build_image='us-central1-docker.pkg.dev/${PROJECT_ID}/docker/keycast:${COMMIT_SHA}-${BUILD_ID}'
# shellcheck disable=SC2016 # Cloud Build substitution, matched literally in cloudbuild.yaml.
latest_image='us-central1-docker.pkg.dev/${PROJECT_ID}/docker/keycast:latest'

require_text() {
	local file=$1
	local text=$2

	if ! grep -Fq -- "$text" "$file"; then
		printf 'FAIL: expected %s to contain %s\n' "$file" "$text" >&2
		exit 1
	fi
}

reject_text() {
	local file=$1
	local text=$2

	if grep -Fq -- "$text" "$file"; then
		printf 'FAIL: expected %s not to contain %s\n' "$file" "$text" >&2
		exit 1
	fi
}

require_text "$cloudbuild" "- '$build_image'"
require_text "$cloudbuild" "- '$latest_image'"
# The release helper deploys and migrates <commit>-<build id> pinned to its digest.
require_text "$cloudbuild" "- '--commit=\${COMMIT_SHA}'"
require_text "$cloudbuild" "- '--build-id=\${BUILD_ID}'"
reject_text "$cloudbuild" "--image="
require_text "$helper" 'tag = f"{REPOSITORY}:{commit}-{build_id}"'
require_text "$helper" 'f"--substitutions=COMMIT_SHA={commit},_SERVICE_RESOURCE_VERSION={expected}"'
require_text "$helper" '["git", "rev-parse", "HEAD"]'
require_text "$package_json" '"deploy": "bun run deploy:preflight && python3 scripts/cloudrun-release.py submit"'
require_text "$package_json" '"deploy:gcp": "bun run deploy"'

bun test "$repo_root/tests/scripts/cloudbuild-image-tags.test.ts"
