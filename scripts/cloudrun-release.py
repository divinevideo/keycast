#!/usr/bin/env python3
"""Forward release of keycast to production Cloud Run, shared by every caller.

`bun run deploy` (a terminal, or the GitHub workflow) runs `submit`.
cloudbuild.yaml runs `plan`, `migrate` and `deploy`, in that order, in the
cloud-sdk image. The service's metadata.resourceVersion is captured once,
before the build, and every write is made conditional on it:

submit   Takes the resource version to release over: KEYCAST_SERVICE_RESOURCE_VERSION
         when set (the GitHub workflow passes the one it vetted), otherwise the
         live one (a terminal release). Checks that it is still current, that
         no rollout is in progress, that keycast-migrate is a job this pipeline
         can pin, and that none of its executions is unfinished. Then submits
         cloudbuild.yaml with COMMIT_SHA and _SERVICE_RESOURCE_VERSION.
plan     Resolves the digest of this build's <commit>-<build id> tag and
         renders the service as `gcloud beta run deploy --dry-run` would write
         it with the flags in cloudbuild.yaml and that tag@digest. Checks the
         result and writes it to .keycast-release/plan.json. Changes nothing.
migrate  Fails unless the service is still at the captured resource version.
         Updates keycast-migrate to the planned tag@digest with a conditional
         PUT that also starts one execution, named by the build ID, and waits
         for that execution to succeed on that digest.
deploy   Checks that execution again, then replaces the service with the
         planned copy through a PUT that carries the captured resource
         version, so Cloud Run refuses it with HTTP 409 if anything changed
         the service since. Waits for the rollout and checks that the serving
         revision runs the planned digest.

IAM is not touched: the service keeps the invoker bindings it has. Nothing
read from the API is printed, only names, digests and HTTP status codes. The
access token goes to curl on standard input, never on a command line.
"""

import json
import os
import re
import subprocess
import sys
import time

PROJECT = "openvine-co"
REGION = "us-central1"
SERVICE = "keycast"
JOB = "keycast-migrate"
REPOSITORY = f"{REGION}-docker.pkg.dev/{PROJECT}/docker/keycast"
API = f"https://{REGION}-run.googleapis.com/apis"
PLAN_DIR = ".keycast-release"
PLAN_FILE = f"{PLAN_DIR}/plan.json"
BREAKGLASS = "run.googleapis.com/binary-authorization-breakglass"
LOCATION_LABEL = "cloud.googleapis.com/location"

SHA_RE = re.compile(r"[0-9a-f]{40}")
BUILD_ID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
BUILD_ID_RE = re.compile(BUILD_ID_PATTERN)
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
# Opaque to clients. This keeps it to characters that are safe in a Cloud
# Build substitution list and a log line.
RESOURCE_VERSION_RE = re.compile(r"[A-Za-z0-9+/=_.:-]{1,256}")
# The images keycast-migrate may run before a release pins it: the :latest
# that pipelines before this one executed it with, or an earlier release's pin.
JOB_IMAGE_RE = re.compile(
    re.escape(REPOSITORY)
    + r"(:latest|:[0-9a-f]{40}-"
    + BUILD_ID_PATTERN
    + r"@sha256:[0-9a-f]{64})"
)
# Flags the helper sets itself, or that would make the render something else.
OWNED_FLAGS = (
    "--image",
    "--region",
    "--platform",
    "--project",
    "--format",
    "--dry-run",
    "--async",
    "--quiet",
    "--source",
    "--no-traffic",
    "--tag",
    "--allow-unauthenticated",
    "--no-allow-unauthenticated",
    "--invoker-iam-check",
    "--no-invoker-iam-check",
)
SUBMIT_PASSTHROUGH = ("--async", "--format=value(id)")

# The command keycast-migrate runs once a release has pinned it. Cloud Run sets
# CLOUD_RUN_EXECUTION to the name of the running execution; the guard only
# migrates in the one execution the release started and named, given as $1.
# Any other execution of the job, such as `gcloud run jobs execute` from an
# older pipeline, fails without migrating. The script is fixed text: the
# expected name is passed as an argument, never interpolated into it.
GUARD = (
    'if [ -z "${CLOUD_RUN_EXECUTION:-}" ] || [ "$CLOUD_RUN_EXECUTION" != "$1" ]; then '
    'echo "keycast-migrate: this execution was not started by the release that pinned the job;'
    ' refusing to migrate. Release with bun run deploy from a current checkout." >&2; exit 1; fi; '
    "exec /app/keycast --migrate"
)
GUARD_ARGV0 = "keycast-migrate-guard"
EXECUTION_RE = re.compile(r"keycast-migrate-" + BUILD_ID_PATTERN)
PINNED_TRAFFIC_MESSAGE = (
    "Traffic is pinned to a named revision or split, as after a manual rollback. A release would create a"
    " revision that gets no traffic. Follow \"Recovering from a pinned rollback\" in docs/DEPLOYMENT.md."
    " Nothing was changed."
)


class Stop(Exception):
    """A failure whose message is safe to print in a public log."""


def note(message):
    print(message, file=sys.stderr, flush=True)


def seconds(name, default):
    value = os.environ.get(name, "")
    return int(value) if value.isdigit() else default


def gcloud(*args, project=True):
    """Runs gcloud and returns its stdout. Its stderr is discarded: provider
    messages can name private resources."""
    command = ["gcloud", *args]
    if project:
        command += [f"--project={PROJECT}", "--quiet"]
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    if result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, args[:3])
    return result.stdout


def gcloud_json(what, *args):
    try:
        value = json.loads(gcloud(*args, "--format=json"))
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        raise Stop(f"Could not read {what}.") from None
    if not isinstance(value, (dict, list)):
        raise Stop(f"Could not read {what}.")
    return value


def dig(value, *path, default=None):
    for key in path:
        if isinstance(key, int):
            if not isinstance(value, list) or len(value) <= key:
                return default
        elif not isinstance(value, dict) or key not in value:
            return default
        value = value[key]
    return value


def condition(resource, kind):
    for entry in dig(resource, "status", "conditions", default=[]) or []:
        if isinstance(entry, dict) and entry.get("type") == kind:
            return entry.get("status", "Unknown")
    return "Unknown"


def annotation_keys(resource):
    """Every annotation key anywhere in the resource."""
    found = []
    if isinstance(resource, dict):
        for key, value in resource.items():
            if key == "annotations" and isinstance(value, dict):
                found += list(value)
            found += annotation_keys(value)
    elif isinstance(resource, list):
        for value in resource:
            found += annotation_keys(value)
    return found


def check_resource_version(value, what):
    if not isinstance(value, str) or not RESOURCE_VERSION_RE.fullmatch(value):
        raise Stop(
            f"{what} has no usable resource version, so a change to it cannot be made conditional."
        )
    return value


def check_arguments(arguments):
    if arguments.get("project") != PROJECT:
        raise Stop(f"This pipeline only releases to project {PROJECT}.")
    if not SHA_RE.fullmatch(arguments.get("commit", "")):
        raise Stop("--commit must be a full commit SHA.")
    if not BUILD_ID_RE.fullmatch(arguments.get("build-id", "")):
        raise Stop("--build-id must be a Cloud Build ID.")
    if not arguments.get("expected-resource-version"):
        raise Stop(
            "_SERVICE_RESOURCE_VERSION is missing. Submit the build with `bun run deploy`, which captures it."
        )
    check_resource_version(arguments["expected-resource-version"], "The captured service")


def parse(argv, names):
    arguments, rest = {}, []
    if "--" in argv:
        index = argv.index("--")
        argv, rest = argv[:index], argv[index + 1 :]
    for arg in argv:
        name, _, value = arg.partition("=")
        if not name.startswith("--") or name[2:] not in names or name[2:] in arguments:
            raise Stop("Unexpected argument.")
        arguments[name[2:]] = value
    return arguments, rest


# ------------------------------------------------------------------- reads


def read_service():
    return gcloud_json(
        "the service", "run", "services", "describe", SERVICE, f"--region={REGION}"
    )


def read_job():
    return gcloud_json(
        "the migration job", "run", "jobs", "describe", JOB, f"--region={REGION}"
    )


def guard_command(name):
    return ["/bin/sh"], ["-c", GUARD, GUARD_ARGV0, name]


def runs_guard(container, name_re=None, name=None):
    """True when the container runs the guard for name (or any release
    execution name) and does not set CLOUD_RUN_EXECUTION itself."""
    args = container.get("args")
    if container.get("command") != ["/bin/sh"] or not isinstance(args, list) or len(args) != 4:
        return False
    if args[:3] != ["-c", GUARD, GUARD_ARGV0] or sets_execution_name(container):
        return False
    return args[3] == name if name else bool(isinstance(args[3], str) and name_re.fullmatch(args[3]))


def sets_execution_name(container):
    return any(isinstance(e, dict) and e.get("name") == "CLOUD_RUN_EXECUTION" for e in container.get("env") or [])


def check_service(service, expected):
    """Fails unless the service is settled and still at the captured version."""
    current = check_resource_version(dig(service, "metadata", "resourceVersion"), "The service")
    if current != expected:
        raise Stop(
            "The service changed after its resource version was captured. Nothing was changed by this step."
        )
    generation = dig(service, "metadata", "generation")
    if generation is None or dig(service, "status", "observedGeneration") != generation:
        raise Stop("A rollout is in progress on the service. Nothing was changed by this step.")
    if BREAKGLASS in annotation_keys({"m": service.get("metadata"), "s": service.get("spec")}):
        raise Stop("The service carries a Binary Authorization breakglass annotation. Remove it by hand.")
    traffic = dig(service, "spec", "traffic")
    if not isinstance(traffic, list) or len(traffic) != 1 or not (
        traffic[0].get("latestRevision") is True and traffic[0].get("percent") == 100 and not traffic[0].get("tag")
    ):
        raise Stop(PINNED_TRAFFIC_MESSAGE)


def check_job(job):
    """Fails unless keycast-migrate is a job this pipeline may pin."""
    if dig(job, "metadata", "name") != JOB:
        raise Stop("The migration job is not keycast-migrate.")
    check_resource_version(dig(job, "metadata", "resourceVersion"), "The migration job")
    if BREAKGLASS in annotation_keys({"m": job.get("metadata"), "s": job.get("spec")}):
        raise Stop("The migration job carries a Binary Authorization breakglass annotation. Remove it by hand.")
    containers = dig(job, "spec", "template", "spec", "template", "spec", "containers")
    if not isinstance(containers, list) or len(containers) != 1:
        raise Stop("The migration job does not run a single container.")
    image = dig(containers, 0, "image")
    if not isinstance(image, str) or not JOB_IMAGE_RE.fullmatch(image):
        raise Stop(
            f"The migration job does not run {REPOSITORY}:latest or an earlier release's pinned image."
        )
    if sets_execution_name(containers[0]):
        raise Stop("The migration job sets CLOUD_RUN_EXECUTION itself. Remove it by hand.")
    # Before the first release the job runs :latest with whatever command it
    # had; the release replaces that command. After it, the job must still be
    # as a release left it.
    if not image.endswith(":latest") and not runs_guard(containers[0], name_re=EXECUTION_RE):
        raise Stop("The migration job is pinned but does not run the migration guard. Reconcile it by hand.")


def require_no_unfinished_execution():
    executions = gcloud_json(
        "the migration job's executions",
        "run",
        "jobs",
        "executions",
        "list",
        f"--job={JOB}",
        f"--region={REGION}",
        "--limit=unlimited",
    )
    if not isinstance(executions, list):
        raise Stop("Could not read the migration job's executions.")
    if any(not dig(e, "status", "completionTime") for e in executions):
        raise Stop("An execution of the migration job has not finished. Wait for it or cancel it.")


def resolve_image(commit, build_id):
    """This build's unique tag, pinned to the digest it was pushed as."""
    tag = f"{REPOSITORY}:{commit}-{build_id}"
    described = gcloud_json(
        "this build's image", "artifacts", "docker", "images", "describe", tag
    )
    digest = dig(described, "image_summary", "digest")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise Stop("Could not resolve the digest of this build's image.")
    return f"{tag}@{digest}", digest


def execution_name(build_id):
    # Cloud Run names the execution a runExecutionToken starts <job>-<token>.
    return f"{JOB}-{build_id}"


def read_execution(name):
    try:
        return gcloud_json(
            "the migration execution", "run", "jobs", "executions", "describe", name, f"--region={REGION}"
        )
    except Stop:
        return None


def check_execution(execution, name, image):
    """Fails unless the execution ran the guard for itself on exactly image,
    and finished successfully."""
    containers = dig(execution, "spec", "template", "spec", "containers")
    if not isinstance(containers, list) or len(containers) != 1 or dig(containers, 0, "image") != image:
        raise Stop(
            f"Migration execution {name} did not run this build's image digest. The schema may have changed."
        )
    if not runs_guard(containers[0], name=name):
        raise Stop(f"Migration execution {name} did not run the migration guard. The schema may not be migrated.")
    if condition(execution, "Completed") != "True":
        raise Stop(f"Migration execution {name} failed. Some migrations may have been applied.")


# ------------------------------------------------------------------ writes


def conditional_put(path, body):
    """PUTs body to the Cloud Run API and returns (HTTP status, parsed body or
    None). The body carries metadata.resourceVersion, so the API answers 409
    when the resource changed since that version. Status "unsent" means no
    request was made; "000" means no answer came back."""
    try:
        token = gcloud("auth", "print-access-token", project=False).strip()
    except subprocess.CalledProcessError:
        token = ""
    if not token or "\n" in token or '"' in token:
        return "unsent", None
    request = f"{PLAN_DIR}/request.json"
    response = f"{PLAN_DIR}/response.json"
    with open(request, "w", encoding="utf-8") as handle:
        json.dump(body, handle)
    try:
        result = subprocess.run(
            [
                "curl",
                "--silent",
                "--max-time",
                "60",
                "--request",
                "PUT",
                "--config",
                "-",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                f"@{request}",
                "--output",
                response,
                "--write-out",
                "%{http_code}",
                f"{API}/{path}",
            ],
            input=f'header = "Authorization: Bearer {token}"\n',
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        code = result.stdout.strip()
        if not re.fullmatch(r"[0-9]{3}", code):
            code = "000"
        parsed = None
        if code == "200":
            try:
                with open(response, encoding="utf-8") as handle:
                    parsed = json.load(handle)
            except (OSError, json.JSONDecodeError):
                parsed = None
        return code, parsed
    finally:
        for leftover in (request, response):
            if os.path.exists(leftover):
                os.remove(leftover)


def without_output_only(resource):
    resource = json.loads(json.dumps(resource))
    resource.pop("status", None)
    metadata = resource.get("metadata", {})
    for key in ("uid", "selfLink", "creationTimestamp", "generation", "managedFields", "deletionTimestamp"):
        metadata.pop(key, None)
    return resource


# -------------------------------------------------------------------- plan


def check_desired(service, image, expected):
    """Fails unless service is keycast, running image alone, at the captured
    resource version, with all traffic on the latest revision."""
    if service.get("apiVersion") != "serving.knative.dev/v1" or service.get("kind") != "Service":
        raise Stop("The rendered service is not a Cloud Run service.")
    if dig(service, "metadata", "name") != SERVICE:
        raise Stop("The rendered service is not keycast.")
    if dig(service, "metadata", "labels", LOCATION_LABEL) != REGION:
        raise Stop(f"The rendered service is not in {REGION}.")
    # Cloud Run reports the namespace as the project number.
    namespace = dig(service, "metadata", "namespace")
    if namespace is not None and namespace != PROJECT and not str(namespace).isdigit():
        raise Stop(f"The rendered service is not in project {PROJECT}.")
    if check_resource_version(dig(service, "metadata", "resourceVersion"), "The rendered service") != expected:
        raise Stop("The service changed after its resource version was captured.")
    containers = dig(service, "spec", "template", "spec", "containers")
    if not isinstance(containers, list) or len(containers) != 1 or dig(containers, 0, "image") != image:
        raise Stop("The rendered service does not run this build's image digest alone.")
    if BREAKGLASS in annotation_keys({"m": service.get("metadata"), "s": service.get("spec")}):
        raise Stop("The rendered service carries a Binary Authorization breakglass annotation.")
    traffic = dig(service, "spec", "traffic")
    if not isinstance(traffic, list) or len(traffic) != 1 or not (
        traffic[0].get("latestRevision") is True and traffic[0].get("percent") == 100 and not traffic[0].get("tag")
    ):
        raise Stop("The rendered service does not send all traffic to the latest revision.")


def plan(argv):
    arguments, flags = parse(argv, ("project", "commit", "build-id", "expected-resource-version"))
    check_arguments(arguments)
    for flag in flags:
        if not flag.startswith("--") or flag.split("=", 1)[0] in OWNED_FLAGS:
            raise Stop("cloudbuild.yaml passes a deploy flag this helper owns.")
    expected = arguments["expected-resource-version"]

    image, digest = resolve_image(arguments["commit"], arguments["build-id"])
    note(f"Image: {image}")
    check_service(read_service(), expected)
    try:
        rendered = json.loads(
            gcloud(
                "beta",
                "run",
                "deploy",
                SERVICE,
                f"--image={image}",
                f"--region={REGION}",
                "--platform=managed",
                *flags,
                "--dry-run",
                "--format=json",
            )
        )
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        raise Stop("gcloud could not render the service with the deploy flags.") from None
    if not isinstance(rendered, dict):
        raise Stop("gcloud could not render the service with the deploy flags.")
    check_desired(rendered, image, expected)
    desired = without_output_only(rendered)
    desired.get("spec", {}).get("template", {}).get("metadata", {}).pop("name", None)

    check_job(read_job())
    require_no_unfinished_execution()

    # The directory is new, so the plan can only come from this step.
    try:
        os.mkdir(PLAN_DIR)
    except FileExistsError:
        raise Stop(f"{PLAN_DIR} already exists in the build workspace.") from None
    with open(PLAN_FILE, "x", encoding="utf-8") as handle:
        json.dump(
            {
                "commit": arguments["commit"],
                "build_id": arguments["build-id"],
                "resource_version": expected,
                "image": image,
                "digest": digest,
                "service": desired,
            },
            handle,
        )
    note("Planned the service update. Nothing was changed.")


def load_plan(argv):
    arguments, rest = parse(argv, ("project", "commit", "build-id", "expected-resource-version"))
    if rest:
        raise Stop("Unexpected argument.")
    check_arguments(arguments)
    try:
        with open(PLAN_FILE, encoding="utf-8") as handle:
            planned = json.load(handle)
    except (OSError, json.JSONDecodeError):
        raise Stop("The release plan is missing. The plan step must run first.") from None
    if (
        not isinstance(planned, dict)
        or planned.get("commit") != arguments["commit"]
        or planned.get("build_id") != arguments["build-id"]
        or planned.get("resource_version") != arguments["expected-resource-version"]
    ):
        raise Stop("The release plan is not for this build.")
    # The unique tag must still name the planned digest.
    image, digest = resolve_image(arguments["commit"], arguments["build-id"])
    if planned.get("image") != image or planned.get("digest") != digest:
        raise Stop("This build's image tag no longer names the planned digest.")
    check_desired(planned.get("service"), image, planned["resource_version"])
    return planned


# ----------------------------------------------------------------- migrate


def migrate(argv):
    planned = load_plan(argv)
    image, build_id = planned["image"], planned["build_id"]
    name = execution_name(build_id)

    check_service(read_service(), planned["resource_version"])
    job = read_job()
    check_job(job)
    require_no_unfinished_execution()

    body = without_output_only(job)
    spec = body.setdefault("spec", {})
    spec.pop("startExecutionToken", None)
    # Starts exactly one execution of the job as written here.
    spec["runExecutionToken"] = build_id
    container = body["spec"]["template"]["spec"]["template"]["spec"]["containers"][0]
    container["image"] = image
    # Replaces whatever the job ran, so this execution migrates, and only it.
    # Env, secrets, service account, Cloud SQL and network stay as read.
    container["command"], container["args"] = guard_command(name)
    code, _ = conditional_put(f"run.googleapis.com/v1/namespaces/{PROJECT}/jobs/{JOB}", body)
    if code == "409":
        raise Stop("The migration job changed after it was read. No migrations ran.")
    if code == "unsent" or code.startswith("4"):
        raise Stop(f"The migration job update was refused (HTTP status {code}). No migrations ran.")
    if code != "200":
        raise Stop(
            f"The migration job update got no clear answer (HTTP status {code}). Execution {name} may be running."
        )

    note(f"Waiting for migration execution {name}.")
    deadline = time.monotonic() + seconds("MIGRATION_TIMEOUT_SECONDS", 1200)
    while True:
        execution = read_execution(name)
        if execution is not None and dig(execution, "status", "completionTime"):
            break
        if time.monotonic() >= deadline:
            raise Stop(f"Migration execution {name} did not finish in time. It may still be running.")
        time.sleep(seconds("MIGRATION_POLL_SECONDS", 10))
    check_execution(execution, name, image)
    note(f"Migration execution {name} succeeded on {planned['digest']}.")


# ------------------------------------------------------------------ deploy


def deploy(argv):
    planned = load_plan(argv)
    image, digest = planned["image"], planned["digest"]
    name = execution_name(planned["build_id"])

    execution = read_execution(name)
    if execution is None or not dig(execution, "status", "completionTime"):
        raise Stop(f"Migration execution {name} has not finished. The service was not changed.")
    check_execution(execution, name, image)

    code, response = conditional_put(
        f"serving.knative.dev/v1/namespaces/{PROJECT}/services/{SERVICE}", planned["service"]
    )
    if code == "409":
        raise Stop(
            "The service changed after its resource version was captured. Migrations were applied. The service was not changed."
        )
    if code == "unsent" or code.startswith("4"):
        raise Stop(
            f"The service update was refused (HTTP status {code}). Migrations were applied. The service was not changed."
        )
    generation = dig(response, "metadata", "generation")
    if code != "200" or not isinstance(generation, int):
        raise Stop(
            f"The service update got no clear answer (HTTP status {code}). It may or may not have been applied."
        )

    deadline = time.monotonic() + seconds("ROLLOUT_TIMEOUT_SECONDS", 600)
    while True:
        service = read_service()
        if dig(service, "metadata", "generation") != generation:
            raise Stop("Something else changed the service after this build updated it.")
        observed = dig(service, "status", "observedGeneration") == generation
        ready = condition(service, "Ready")
        if observed and ready == "True":
            break
        if observed and ready == "False":
            raise Stop("The new revision did not become ready.")
        if time.monotonic() >= deadline:
            raise Stop("The rollout did not finish in time.")
        time.sleep(seconds("ROLLOUT_POLL_SECONDS", 5))

    traffic = [t for t in dig(service, "status", "traffic", default=[]) or [] if (t.get("percent") or 0) > 0]
    revision = dig(traffic, 0, "revisionName")
    if (
        len(traffic) != 1
        or traffic[0].get("percent") != 100
        or traffic[0].get("latestRevision") is not True
        or revision != dig(service, "status", "latestReadyRevisionName")
        or revision != dig(service, "status", "latestCreatedRevisionName")
    ):
        raise Stop("The new revision does not serve all traffic.")
    described = gcloud_json(
        "the serving revision", "run", "revisions", "describe", revision, f"--region={REGION}"
    )
    containers = dig(described, "spec", "containers")
    served = str(dig(described, "status", "imageDigest", default="")).rpartition("@")[2]
    if not isinstance(containers, list) or len(containers) != 1 or dig(containers, 0, "image") != image or served != digest:
        raise Stop(f"Revision {revision} serves, and it does not run this build's image digest.")
    note(f"Revision {revision} serves 100% of traffic on {digest}.")


# ------------------------------------------------------------------ submit


def submit(argv):
    for arg in argv:
        if arg not in SUBMIT_PASSTHROUGH:
            raise Stop(f"bun run deploy only accepts {' and '.join(SUBMIT_PASSTHROUGH)}.")
    service = read_service()
    if "KEYCAST_SERVICE_RESOURCE_VERSION" in os.environ:
        expected = os.environ["KEYCAST_SERVICE_RESOURCE_VERSION"]
        if not RESOURCE_VERSION_RE.fullmatch(expected):
            raise Stop("KEYCAST_SERVICE_RESOURCE_VERSION is not a resource version. Nothing was submitted.")
    else:
        expected = check_resource_version(dig(service, "metadata", "resourceVersion"), "The service")
    check_service(service, expected)
    check_job(read_job())
    require_no_unfinished_execution()

    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    ).stdout.strip()
    if not SHA_RE.fullmatch(commit):
        raise Stop("Could not read the commit to release.")
    note(f"Releasing over service resource version {expected}.")
    sys.stdout.flush()
    return subprocess.run(
        [
            "gcloud",
            "builds",
            "submit",
            "--config=cloudbuild.yaml",
            f"--project={PROJECT}",
            f"--substitutions=COMMIT_SHA={commit},_SERVICE_RESOURCE_VERSION={expected}",
            *argv,
        ]
    ).returncode


COMMANDS = {"submit": submit, "plan": plan, "migrate": migrate, "deploy": deploy}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        note(f"usage: {sys.argv[0]} {'|'.join(COMMANDS)} [arguments]")
        return 2
    try:
        return COMMANDS[sys.argv[1]](sys.argv[2:]) or 0
    except Stop as stop:
        note(f"::error::{stop}" if os.environ.get("GITHUB_ACTIONS") else f"ERROR: {stop}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
