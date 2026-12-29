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
#
# keycast-migrate authenticates to Cloud SQL via IAM (DATABASE_URL has no
# password), so the guard fetches the service account's OAuth2 access token
# from the Cloud Run metadata server into PGPASSWORD before exec'ing keycast.
GUARD = (
    'if [ -z "${CLOUD_RUN_EXECUTION:-}" ] || [ "$CLOUD_RUN_EXECUTION" != "$1" ]; then '
    'echo "keycast-migrate: this execution was not started by the release that pinned the job;'
    ' refusing to migrate. Release with bun run deploy from a current checkout." >&2; exit 1; fi; '
    'PGPASSWORD=$(curl -fsS --max-time 15 -H "Metadata-Flavor: Google" '
    'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token '
    "| sed -n 's/.*\"access_token\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p'); "
    'if [ -z "$PGPASSWORD" ]; then '
    'echo "keycast-migrate: failed to obtain Cloud SQL IAM access token." >&2; exit 1; fi; '
    "export PGPASSWORD; "
    "exec /app/keycast --migrate"
)
# Previous guard installed before Cloud SQL IAM token fetch was restored.
# Accepted on an existing job by check_job() so the next release upgrades the
# live job without manual reconciliation; never installed or accepted on a new
# execution.
PREVIOUS_GUARD = (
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


def runs_guard(container, name_re=None, name=None, allow_previous=False):
    """True when the container runs the guard for name (or any release
    execution name) and does not set CLOUD_RUN_EXECUTION itself."""
    args = container.get("args")
    if container.get("command") != ["/bin/sh"] or not isinstance(args, list) or len(args) != 4:
        return False
    accepted = (GUARD, PREVIOUS_GUARD) if allow_previous else (GUARD,)
    if args[0] != "-c" or args[1] not in accepted or args[2] != GUARD_ARGV0 or sets_execution_name(container):
        return False
    return args[3] == name if name else bool(isinstance(args[3], str) and name_re.fullmatch(args[3]))


def sets_execution_name(container):
    return any(isinstance(e, dict) and e.get("name") == "CLOUD_RUN_EXECUTION" for e in container.get("env") or [])


def routes(traffic):
    """Traffic routes as comparable lists [percent, tag, latest, revision].
    A route that follows the latest revision has no fixed revision, whatever
    revisionName Cloud Run reports for it. Cloud Run leaves out zero percent."""
    if not isinstance(traffic, list) or not all(isinstance(t, dict) for t in traffic):
        return None
    return sorted(
        [
            t.get("percent") or 0,
            t.get("tag") or "",
            t.get("latestRevision") is True,
            None if t.get("latestRevision") is True else t.get("revisionName"),
        ]
        for t in traffic
    )


def check_routes(found):
    """Fails unless all traffic goes, untagged, to the latest revision, and
    every other route is a zero-percent tag on a named revision. Those keep
    their target across a release; a tag following the latest revision would
    move to the new one."""
    if found is None:
        raise Stop("Could not read the service's traffic.")
    serving = [r for r in found if r[0] > 0]
    if len(serving) != 1 or serving[0][0] != 100 or not serving[0][2]:
        raise Stop(PINNED_TRAFFIC_MESSAGE)
    if serving[0][1]:
        raise Stop("The route serving traffic carries a tag, which would move to the new revision. Remove it by hand.")
    tags = [r[1] for r in found if r[0] == 0]
    if "" in tags:
        raise Stop("A zero-percent route has no tag. Remove it by hand.")
    if len(set(tags)) != len(tags):
        raise Stop("A traffic tag is used twice.")
    if any(not r[2] and not (isinstance(r[3], str) and r[3]) for r in found):
        raise Stop("A traffic route names no revision.")
    if any(r[2] for r in found if r[0] == 0):
        raise Stop(
            "A tag follows the latest revision, so a release would move it to the new revision. Point it at a named revision by hand."
        )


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
    requested = routes(dig(service, "spec", "traffic"))
    if requested != routes(dig(service, "status", "traffic")):
        raise Stop(
            "The service's requested traffic does not match the traffic in effect. Finish or undo the pending change. Nothing was changed by this step."
        )
    check_routes(requested)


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
    # as a release left it (including an earlier release's guard, which Phase 1
    # upgrades to GUARD before running).
    if not image.endswith(":latest") and not runs_guard(containers[0], name_re=EXECUTION_RE, allow_previous=True):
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


def require_no_other_build(own_build_id=None):
    """Fails while any Cloud Build build other than own_build_id that pushes
    to the keycast repository is pending (awaiting approval), queued or
    working. --ongoing would leave pending builds out. Builds are listed in
    the global region, where `bun run deploy` submits them, and in full:
    gcloud otherwise stops at 50."""
    builds = gcloud_json(
        "Cloud Build builds",
        "builds",
        "list",
        "--filter=status:(PENDING QUEUED WORKING)",
        "--limit=unlimited",
        "--region=global",
    )
    if not isinstance(builds, list):
        raise Stop("Could not list Cloud Build builds.")
    prefix = f"{REPOSITORY}:"
    for build in builds:
        if not isinstance(build, dict):
            raise Stop("Could not list Cloud Build builds.")
        images = build.get("images") or []
        own = own_build_id is not None and build.get("id") == own_build_id
        if not own and any(isinstance(i, str) and i.startswith(prefix) for i in images):
            raise Stop(
                "Another keycast build is pending, queued or working. Wait for it or cancel it, then run again. No migrations ran."
            )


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


def guarded_for(job, image, name):
    """True when the job runs image with the guard for name, starts nothing,
    and Cloud Run has applied its current generation."""
    spec = job.get("spec") or {}
    containers = dig(spec, "template", "spec", "template", "spec", "containers")
    generation = dig(job, "metadata", "generation")
    return (
        isinstance(containers, list)
        and len(containers) == 1
        and containers[0].get("image") == image
        and runs_guard(containers[0], name=name)
        and "runExecutionToken" not in spec
        and "startExecutionToken" not in spec
        and generation is not None
        and dig(job, "status", "observedGeneration") == generation
        and condition(job, "Ready") == "True"
    )


def job_body(job, image, name):
    """The job as read, pinned to image with the guard for name, and with no
    execution token, so writing it starts nothing. Env, secrets, service
    account, Cloud SQL and network stay as read."""
    body = without_output_only(job)
    spec = body.setdefault("spec", {})
    spec.pop("runExecutionToken", None)
    spec.pop("startExecutionToken", None)
    container = spec["template"]["spec"]["template"]["spec"]["containers"][0]
    container["image"] = image
    container["command"], container["args"] = guard_command(name)
    return body


def wait_for_job(generation, image, name):
    """Waits until Cloud Run reports the guarded job at generation as applied."""
    deadline = time.monotonic() + seconds("JOB_TIMEOUT_SECONDS", 120)
    while True:
        job = read_job()
        if dig(job, "metadata", "generation") != generation:
            raise Stop("The migration job changed after the guard was installed. No migrations ran.")
        if guarded_for(job, image, name):
            return job
        if time.monotonic() >= deadline:
            raise Stop("Cloud Run did not confirm the guarded migration job in time. No migrations ran.")
        time.sleep(seconds("JOB_POLL_SECONDS", 2))


def check_execution(execution, name, image, digest):
    """Fails unless the execution ran the guard for itself on this build's
    image digest, and finished successfully. Cloud Run Job Executions resolve
    the container image to repository@digest, so both tag@digest and
    repository@digest are accepted."""
    containers = dig(execution, "spec", "template", "spec", "containers")
    if (
        not isinstance(containers, list)
        or len(containers) != 1
        or dig(containers, 0, "image") not in (image, f"{REPOSITORY}@{digest}")
    ):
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


def check_desired(service, image, expected, traffic):
    """Fails unless service is keycast, running image alone, at the captured
    resource version, with exactly the given (vetted) traffic routes."""
    if not isinstance(service, dict):
        raise Stop("The rendered service is not a Cloud Run service.")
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
    if routes(dig(service, "spec", "traffic")) != traffic:
        raise Stop("The rendered service would change the service's traffic.")
    check_routes(traffic)


def plan(argv):
    arguments, flags = parse(argv, ("project", "commit", "build-id", "expected-resource-version"))
    check_arguments(arguments)
    for flag in flags:
        if not flag.startswith("--") or flag.split("=", 1)[0] in OWNED_FLAGS:
            raise Stop("cloudbuild.yaml passes a deploy flag this helper owns.")
    expected = arguments["expected-resource-version"]

    image, digest = resolve_image(arguments["commit"], arguments["build-id"])
    note(f"Image: {image}")
    live = read_service()
    check_service(live, expected)
    traffic = routes(dig(live, "spec", "traffic"))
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
    if not isinstance(rendered, dict) or not isinstance(rendered.get("metadata"), dict):
        raise Stop("gcloud could not render the service with the deploy flags.")
    # Re-verify the live service after dry-run so the render is known to have
    # been built against the captured resource version, then pin that captured
    # version on the planned object: Cloud Run's --dry-run returns a simulated
    # (or omitted) metadata.resourceVersion instead of echoing the live one.
    check_service(read_service(), expected)
    desired = without_output_only(rendered)
    desired["metadata"]["resourceVersion"] = expected
    template_metadata = dig(desired, "spec", "template", "metadata")
    if isinstance(template_metadata, dict):
        template_metadata.pop("name", None)
    check_desired(desired, image, expected, traffic)

    check_job(read_job())
    require_no_unfinished_execution()
    require_no_other_build(arguments["build-id"])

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
                "traffic": traffic,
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
    check_desired(planned.get("service"), image, planned["resource_version"], planned.get("traffic"))
    return planned


# ----------------------------------------------------------------- migrate


def migrate(argv):
    planned = load_plan(argv)
    image, digest, build_id = planned["image"], planned["digest"], planned["build_id"]
    name = execution_name(build_id)

    check_service(read_service(), planned["resource_version"])
    require_no_other_build(build_id)
    require_no_unfinished_execution()
    job = read_job()
    check_job(job)

    # Phase 1: put the guard for this execution on the job, without starting
    # anything, and wait until Cloud Run has applied it. From then on no
    # other execution of the job, such as an older pipeline's
    # `gcloud run jobs execute`, can migrate.
    if not guarded_for(job, image, name):
        body = job_body(job, image, name)
        code, response = conditional_put(f"run.googleapis.com/v1/namespaces/{PROJECT}/jobs/{JOB}", body)
        if code == "409":
            raise Stop("The migration job changed after it was read. No migrations ran.")
        if code == "unsent" or code.startswith("4"):
            raise Stop(f"The migration job update was refused (HTTP status {code}). No migrations ran.")
        generation = dig(response, "metadata", "generation")
        if code != "200" or not isinstance(generation, int):
            raise Stop(
                f"The guard write got no clear answer (HTTP status {code}). It may have been applied. No migrations ran."
            )
        job = wait_for_job(generation, image, name)
        check_job(job)
        note("Installed the migration guard. Nothing was started.")

    # Phase 2: with the guard in place, nothing that started before it may
    # still be running, and nothing may have changed since.
    require_no_other_build(build_id)
    require_no_unfinished_execution()
    check_service(read_service(), planned["resource_version"])
    current = read_job()
    check_job(current)
    if dig(current, "metadata", "resourceVersion") != dig(job, "metadata", "resourceVersion") or not guarded_for(
        current, image, name
    ):
        raise Stop("The migration job changed after the guard was installed. No migrations ran.")

    # Phase 3: launch, conditional on the job version whose guard was
    # confirmed. Only runExecutionToken changes.
    body = without_output_only(current)
    body["spec"]["runExecutionToken"] = build_id
    code, _ = conditional_put(f"run.googleapis.com/v1/namespaces/{PROJECT}/jobs/{JOB}", body)
    if code == "409":
        raise Stop("The migration job changed after the guard was installed. No migrations ran.")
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
    check_execution(execution, name, image, digest)
    note(f"Migration execution {name} succeeded on {digest}.")


# ------------------------------------------------------------------ deploy


def deploy(argv):
    planned = load_plan(argv)
    image, digest = planned["image"], planned["digest"]
    name = execution_name(planned["build_id"])

    execution = read_execution(name)
    if execution is None or not dig(execution, "status", "completionTime"):
        raise Stop(f"Migration execution {name} has not finished. The service was not changed.")
    check_execution(execution, name, image, digest)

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

    if routes(dig(service, "status", "traffic")) != planned["traffic"]:
        raise Stop("The traffic after the rollout is not the planned traffic.")
    revision = next(t.get("revisionName") for t in service["status"]["traffic"] if (t.get("percent") or 0) > 0)
    if revision != dig(service, "status", "latestReadyRevisionName") or revision != dig(
        service, "status", "latestCreatedRevisionName"
    ):
        raise Stop("The new revision does not serve all traffic.")
    described = gcloud_json(
        "the serving revision", "run", "revisions", "describe", revision, f"--region={REGION}"
    )
    containers = dig(described, "spec", "containers")
    served = str(dig(described, "status", "imageDigest", default="")).rpartition("@")[2]
    # The latest, serving revision can expose only its resolved digest.
    # Its service template must still be the exact planned tag and digest.
    template = dig(service, "spec", "template", "spec", "containers")
    if (
        not isinstance(template, list)
        or len(template) != 1
        or dig(template, 0, "image") != image
        or not isinstance(containers, list)
        or len(containers) != 1
        or dig(containers, 0, "image") not in (image, f"{REPOSITORY}@{digest}")
        or served != digest
    ):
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
    require_no_other_build()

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
            "--region=global",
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
