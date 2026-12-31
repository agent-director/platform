#!/usr/bin/env bash
# Renders the toolkit template and checks the result end to end.
#
#   mise exec -- tools/toolkit-template/scripts/e2e.sh
#   TOOLKIT_E2E_IMAGES=1 mise exec -- tools/toolkit-template/scripts/e2e.sh
#
# Normally run through Nx: `pnpm exec nx run toolkit-template:e2e`. It needs the
# tools mise installs for the platform (actionlint, kubeconform, and trivy with
# images), uv, git and make; the images also need docker.
#
# What it does, in order:
#   1  snapshot the platform virtual environment
#   2  render the template into a scratch directory
#   3  lock, record a history, list the tools, test and validate the rendered
#      repository, scan its committed tree for secrets and check what it would commit;
#      then follow the README's first run in a second render and check the tool
#      versions over several releases of it
#   4  check that the negative definitions are rejected by the JSON Schemas
#   5  check that hostile answers are refused, and that include_examples=false
#      renders no definitions
#   6  update a rendered repository to a newer template commit and check which
#      side wins for each kind of file, including files the user renamed or deleted,
#      check the Nexus-only and MCP-only renders and their updates, and switch an
#      artifact off in an existing repository
#   7  audit the rendered files, and scan template, schemas and render for
#      references to private material
#   8  with TOOLKIT_E2E_IMAGES=1, run `make publish` against a local registry (it
#      builds, scans and pushes both images), smoke-test the images, check that
#      planted secrets stay out of them and that the recorded digests match
#   9  check that the platform virtual environment and workspaces are unchanged
#
# TOOLKIT_E2E_REMOTE_CONTRACTS=1 adds one validation run that fetches the validator
# and the schemas from GitHub at the platform's HEAD, which must be a public commit.
#
# Every step asserts something that can fail. A step that expects a refusal also
# checks the reason, so a tool that crashes for another reason does not pass.
#
# Everything is created under .cache/toolkit-template-e2e/. The directory is removed
# when the script succeeds and kept when it fails. The images and the registry
# container of step 8 are removed on both paths; nothing else in docker is touched.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
E2E="$ROOT/.cache/toolkit-template-e2e"
DUMMY="$E2E/dummy"
LOGS="$E2E/logs"
# Working directory for commands that are not about one particular repository.
WORK="$E2E/work"
TEMPLATE="$ROOT/tools/toolkit-template"
CONTRACTS_LOCAL="$ROOT/libs/contracts"
SCHEMAS_LOCAL="$CONTRACTS_LOCAL/schemas/v1"
COPIER="copier==9.19.1"

# The toolkit every render below is made for.
NAME="Dummy Project"
SLUG=dummy-project
MODULE=dummy_project
ANSWERS=(--data "project_name=$NAME" --data "repo_url=https://github.com/example/$SLUG")

# A dependency the template does not ship, used to prove that the `toolkit`
# dependency group is installed by the images. It must not be in the lock file
# of the rendered repository before the test adds it.
USER_DEP_NAME=tomli-w
USER_DEP_VERSION=1.2.0
USER_DEP_MODULE=tomli_w
USER_DEP_LINE="toolkit = [\"$USER_DEP_NAME==$USER_DEP_VERSION\"]"

# The registry that step 8 publishes to, pinned by digest.
REGISTRY_IMAGE="docker.io/library/registry:3.1.5@sha256:4462e9291b968e7103f505f94c7613450e6939a5e74809470b3984353f116e8e"

# Reads a switch that is "1" or unset (or "0").
switch() {
    case "${!1:-}" in
        1) return 0 ;;
        "" | 0) return 1 ;;
        *)
            printf 'e2e: %s must be 1 or unset, got "%s"\n' "$1" "${!1}" >&2
            exit 2
            ;;
    esac
}
IMAGES=0
REMOTE=0
if switch TOOLKIT_E2E_IMAGES; then IMAGES=1; fi
if switch TOOLKIT_E2E_REMOTE_CONTRACTS; then REMOTE=1; fi

# The names are unique per run, so the cleanup can only ever remove what this run made.
# The registry listens on the loopback interface of the host network, the only address
# the docker daemon always accepts without TLS, also when the daemon runs in a VM.
REGISTRY_CONTAINER="toolkit-e2e-registry-$$"
REGISTRY_PORT=$((20000 + $$ % 20000))
PUBLISH_REGISTRY="127.0.0.1:$REGISTRY_PORT/toolkit-e2e"
NEXUS_IMAGE="$PUBLISH_REGISTRY/$SLUG-nexus:v0.0.1"
MCP_IMAGE="$PUBLISH_REGISTRY/$SLUG-mcp:v0.0.1"
BUILT_IMAGES=("$NEXUS_IMAGE" "$MCP_IMAGE")

# Every scratch repository gets this identity: CI runners have none.
export GIT_AUTHOR_NAME=toolkit-e2e GIT_AUTHOR_EMAIL=toolkit-e2e@invalid
export GIT_COMMITTER_NAME=toolkit-e2e GIT_COMMITTER_EMAIL=toolkit-e2e@invalid

# Environment of every command that runs inside the rendered repository. The mise
# environment points uv at the platform virtual environment and turns its
# configuration off; without this a `uv sync` in the render would replace the
# platform's environment. uv rejects a blank UV_NO_CONFIG, so it is removed.
DUMMY_ENV=(env -u UV_NO_CONFIG -u VIRTUAL_ENV "UV_PROJECT_ENVIRONMENT=$DUMMY/.venv" UV_PYTHON=3.14)

STARTED=$SECONDS
E2E_PHYS=""
DOCKER_STARTED=0

die() {
    printf 'e2e: FAIL: %s\n' "$*" >&2
    exit 1
}

step() {
    printf '\n==> [%ss] %s\n' "$((SECONDS - STARTED))" "$*"
}

note() {
    printf '    %s\n' "$*"
}

cleanup() {
    local status=$?
    trap - EXIT
    if [ "$DOCKER_STARTED" -eq 1 ] && command -v docker > /dev/null 2>&1; then
        docker rm -fv "$REGISTRY_CONTAINER" > /dev/null 2>&1 || true
        docker rmi --force "${BUILT_IMAGES[@]}" > /dev/null 2>&1 || true
    fi
    if [ "$status" -eq 0 ]; then
        rm -rf "$E2E"
    else
        printf 'e2e: failed with status %d after %ss; scratch directory kept at %s\n' \
            "$status" "$((SECONDS - STARTED))" "$E2E" >&2
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------- helpers

# Runs a command with its output in a log file. Sets CAPTURE_RC and CAPTURE_LOG and
# never stops the script, so the caller decides what the exit status must be.
capture() {
    local name="$1"
    shift
    CAPTURE_LOG="$LOGS/$name.log"
    CAPTURE_RC=0
    "$@" > "$CAPTURE_LOG" 2>&1 || CAPTURE_RC=$?
}

# Runs a command that must succeed. On failure the end of its log is shown.
run() {
    local name="$1"
    capture "$@"
    if [ "$CAPTURE_RC" -ne 0 ]; then
        tail -n 60 "$CAPTURE_LOG" >&2
        die "$name exited with status $CAPTURE_RC; full log: $CAPTURE_LOG"
    fi
}

# grep that tells "no match" (status 1) from "could not search" (anything else).
# Returns 0 when something matches and 1 when nothing does; stops the script on error.
search() {
    local mode="$1" pattern="$2" status=0
    shift 2
    grep -q"$mode" -e "$pattern" -- "$@" > /dev/null 2>&1 || status=$?
    case "$status" in
        0) return 0 ;;
        1) return 1 ;;
        *) die "grep failed with status $status searching for '$pattern' in $*" ;;
    esac
}

has_fixed() { search F "$2" "$1"; }
has_regex() { search E "$2" "$1"; }

# Runs a command in a directory below $E2E with a git configuration that ignores
# the host's: no signing, hooks, editor or templates. Only scratch repositories get
# this; commands on the platform repository keep the user's configuration.
scratch() {
    local dir="$1" phys
    shift
    phys="$(cd "$dir" 2> /dev/null && pwd -P)" || die "scratch directory $dir does not exist"
    case "$phys" in
        "$E2E_PHYS") die "refusing to run '$*' in the scratch root itself" ;;
        "$E2E_PHYS"/*) ;;
        *) die "refusing to run '$*' outside $E2E_PHYS: $phys" ;;
    esac
    (cd "$phys" && env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 "$@")
}

# Runs a command in a rendered repository with the uv environment it needs, kept
# inside that repository. It keeps the user's git configuration, because nothing it
# runs is about git.
in_repo() {
    local repo="$1"
    shift
    (cd "$repo" && env -u UV_NO_CONFIG -u VIRTUAL_ENV "UV_PROJECT_ENVIRONMENT=$repo/.venv" UV_PYTHON=3.14 "$@")
}

in_dummy() {
    in_repo "$DUMMY" "$@"
}

dummy_make() {
    in_dummy make "$@"
}

# Applies a sed expression to a file and fails when it changes nothing.
edit_file() {
    sed "$2" "$1" > "$1.tmp" || die "sed '$2' failed on $1"
    if cmp -s "$1" "$1.tmp"; then
        rm -f "$1.tmp"
        die "'$2' changed nothing in $1"
    fi
    mv "$1.tmp" "$1"
}

sha256_of_text() {
    if command -v sha256sum > /dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | cut -d' ' -f1
    else
        printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1
    fi
}

# Copies the working tree's copier.yml and template over a clone of the platform, so
# that a render from the clone sees uncommitted work as well as committed work.
overlay_working_tree() {
    local dest="$1" list="$E2E/overlay.list" file count=0
    git -C "$ROOT" ls-files -z --cached --others --exclude-standard -- copier.yml tools/toolkit-template > "$list"
    rm -rf "$dest/tools/toolkit-template" "$dest/copier.yml"
    while IFS= read -r -d '' file; do
        # A tracked file that was deleted in the working tree is still listed.
        if [ -f "$ROOT/$file" ] || [ -L "$ROOT/$file" ]; then
            mkdir -p "$dest/$(dirname "$file")"
            cp -pP "$ROOT/$file" "$dest/$file"
            count=$((count + 1))
        fi
    done < "$list"
    [ "$count" -gt 20 ] || die "overlay copied only $count files; the template looks empty"
}

# Renders the template into <dest> from the platform repository, expecting Copier to
# refuse. The refusal must name the question whose validator rejected the answer.
expect_render_rejected() {
    local name="$1" question="$2" dest="$E2E/hostile/$1" arg
    local -a data=()
    shift 2
    for arg in "$@"; do
        data+=(--data "$arg")
    done
    capture "hostile-$name" uvx "$COPIER" copy --defaults --vcs-ref HEAD "${data[@]}" "$ROOT" "$dest"
    case "$CAPTURE_RC" in
        0) die "hostile answer '$name' was accepted" ;;
        126 | 127) die "could not run copier for '$name' (status $CAPTURE_RC)" ;;
    esac
    has_fixed "$CAPTURE_LOG" "Validation error for question '$question'" \
        || die "'$name' was refused for another reason than the $question validator; see $CAPTURE_LOG"
    [ ! -e "$dest" ] || die "'$name' was refused but still created $dest"
    note "refused: $name"
}

# module_name is derived from the slug and is never asked. A value given with --data
# must either be refused by its validator or be ignored: the render then holds the
# derived module and nothing outside src/.
expect_module_name_contained() {
    local name="$1" payload="$2" dest="$E2E/hostile/$1"
    capture "hostile-$name" uvx "$COPIER" copy --defaults --vcs-ref HEAD "${ANSWERS[@]}" \
        --data "module_name=$payload" "$ROOT" "$dest"
    if [ "$CAPTURE_RC" -ne 0 ]; then
        has_fixed "$CAPTURE_LOG" "Validation error for question 'module_name'" \
            || die "'$name' was refused for another reason than the module_name validator; see $CAPTURE_LOG"
        [ ! -e "$dest" ] || die "'$name' was refused but still created $dest"
        note "refused: $name"
    else
        [ "$(ls "$dest/src")" = "$MODULE" ] && [ ! -e "$dest/x" ] \
            || die "'$name' changed the module directory: $(ls "$dest/src")"
        note "ignored: $name (the render holds only src/$MODULE)"
    fi
}

# Checks the output of a `make validate-definitions` run, the log of the last capture,
# for the given number of definition kinds (7 unless a kind was left out).
expect_definitions_valid() {
    has_regex "$CAPTURE_LOG" '^[1-9][0-9]* file\(s\) valid$' || die "contracts.validate did not report valid files; see $CAPTURE_LOG"
    local kinds want="${1:-7}"
    kinds="$(grep -c '^ok -- validation done' "$CAPTURE_LOG" || true)"
    [ "$kinds" -eq "$want" ] || die "check-jsonschema validated $kinds kinds, expected $want; see $CAPTURE_LOG"
}

# expect_absent REPO NAME PATH...: none of the paths belongs in the repository.
expect_absent() {
    local repo="$1" name="$2" path
    shift 2
    for path in "$@"; do
        [ ! -e "$repo/$path" ] || die "$name: $path belongs to the artifact that was left out"
    done
}

# ---------------------------------------------------------------- preflight

for tool in git uv uvx make actionlint kubeconform; do
    command -v "$tool" > /dev/null 2>&1 \
        || die "$tool is not on PATH; run this through 'mise exec --' (the Nx target does)"
done
if ! command -v sha256sum > /dev/null 2>&1 && ! command -v shasum > /dev/null 2>&1; then
    die "sha256sum or shasum is required"
fi
if [ "$IMAGES" -eq 1 ]; then
    for tool in docker trivy; do
        command -v "$tool" > /dev/null 2>&1 || die "$tool is required when TOOLKIT_E2E_IMAGES=1"
    done
    docker info > /dev/null 2>&1 || die "the docker daemon is not reachable"
fi
[ -x "$ROOT/.venv/bin/python" ] || die "$ROOT/.venv does not exist; run 'make setup' first"
[ -f "$TEMPLATE/scripts/leak-scan.sh" ] || die "missing $TEMPLATE/scripts/leak-scan.sh"

case "$E2E" in
    "$ROOT/.cache/toolkit-template-e2e") ;;
    *) die "unexpected scratch directory $E2E" ;;
esac
rm -rf "$E2E"
mkdir -p "$E2E/tmp" "$LOGS" "$E2E/hostile" "$WORK"
E2E_PHYS="$(cd "$E2E" && pwd -P)"
export TMPDIR="$E2E/tmp"
# Copier keeps a mirror of every git+file:// template, keyed by its URL, in a cache
# that outlives the run. The template repository below always has the same URL,
# so a mirror from an earlier run would serve that run's commits and tags.
export COPIER_CACHE_DIR="$E2E/copier-cache"
note "images: $IMAGES, remote contracts: $REMOTE, scratch directory: $E2E"

# ---------------------------------------------------------------- 1 snapshot

step "1. Snapshot the platform virtual environment"
uv pip list --python "$ROOT/.venv/bin/python" --format freeze > "$E2E/venv-before.txt"
venv_packages="$(grep -c '' "$E2E/venv-before.txt" || true)"
[ "$venv_packages" -gt 20 ] || die "the platform virtual environment lists only $venv_packages packages"
note "$venv_packages packages"

# ---------------------------------------------------------------- 2 render

step "2. Render"
# A render of a working tree with uncommitted changes records a commit that exists
# nowhere else, so the validator and the schemas are always given explicitly.
run render uvx "$COPIER" copy --defaults --vcs-ref HEAD "${ANSWERS[@]}" "$ROOT" "$DUMMY"
has_fixed "$DUMMY/.copier-answers.yml" "project_slug: $SLUG" || die "the render did not record its answers"
has_fixed "$DUMMY/pyproject.toml" "name = \"$SLUG\"" || die "the render has the wrong project name"

# ---------------------------------------------------------------- 3 test

step "3. Lock, record a history, test and validate the render"
scratch "$DUMMY" git init -q
run lock-record-test dummy_make lock record-history test
has_regex "$CAPTURE_LOG" '[1-9][0-9]* passed' || die "the rendered tests did not report a passing test; see $CAPTURE_LOG"
[ -s "$DUMMY/tests/nexus/histories/example.json" ] || die "make record-history wrote no history"
# The recorder runs under a fixed identity; the history never carries the host's.
has_fixed "$DUMMY/tests/nexus/histories/example.json" "toolkit-history-recorder" \
    || die "the recorded history does not carry the fixed identity"

# A local contracts path makes the Makefile bypass uv's cache.
LOCAL_CONTRACTS=(CONTRACTS_SPEC="$CONTRACTS_LOCAL" SCHEMA_BASE="file://$SCHEMAS_LOCAL")
run validate dummy_make validate-definitions "${LOCAL_CONTRACTS[@]}"
expect_definitions_valid
note "contracts.validate and the JSON Schemas accept every sample"

if [ "$REMOTE" -eq 1 ]; then
    # The defaults of a render fetch the validator and the schemas from GitHub at
    # CONTRACTS_REF; only the ref is given, because the platform commit under test
    # is not the one the render recorded.
    run validate-remote dummy_make validate-definitions CONTRACTS_REF="$(git -C "$ROOT" rev-parse HEAD)"
    expect_definitions_valid
    note "the default validator and schema URLs work at the platform's HEAD"
fi

# There is no commit yet, so there is no earlier release to compare with.
run snapshot-tools dummy_make snapshot-tools "${LOCAL_CONTRACTS[@]}"
has_regex "$DUMMY/tools.json" '^    "name": "echo",$' && has_regex "$DUMMY/tools.json" '^    "version": "1\.0\.0"$' \
    || die "make snapshot-tools did not write echo 1.0.0 to tools.json"
run check-tools dummy_make check-tools "${LOCAL_CONTRACTS[@]}"
note "make snapshot-tools lists the sample tool, and make check-tools accepts it before the first commit"

for goal in validate-definitions snapshot-tools check-tools; do
    capture "$goal-no-ref" dummy_make "$goal" CONTRACTS_REF=
    [ "$CAPTURE_RC" -ne 0 ] && has_fixed "$CAPTURE_LOG" "CONTRACTS_REF is empty and CONTRACTS_SPEC is not set" \
        || die "make $goal should ask for a platform commit without CONTRACTS_REF; see $CAPTURE_LOG"
    capture "$goal-bad-ref" dummy_make "$goal" CONTRACTS_REF="-x;y"
    [ "$CAPTURE_RC" -ne 0 ] && has_fixed "$CAPTURE_LOG" "CONTRACTS_REF is not a valid git ref" \
        || die "make $goal should refuse a malformed CONTRACTS_REF; see $CAPTURE_LOG"
done
note "every target that uses the platform contracts checks CONTRACTS_REF"

run tools dummy_make tools
[ -x "$DUMMY/.cache/bin/betterleaks" ] || die "make tools did not install betterleaks"

scratch "$DUMMY" git add -A
scratch "$DUMMY" git status --porcelain --ignored > "$E2E/dummy-status.txt"
ignored=0
unexpected=""
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        "!! "*)
            ignored=$((ignored + 1))
            path="${line#!! }"
            case "$path" in
                .venv/ | .pytest_cache/ | .cache/ | __pycache__/ | */__pycache__/) ;;
                *) unexpected="$unexpected $path" ;;
            esac
            ;;
    esac
done < "$E2E/dummy-status.txt"
[ -z "$unexpected" ] || die "ignored paths outside the allowlist in the render:$unexpected"
[ "$ignored" -gt 0 ] || die "the render has no ignored paths at all; the ignore check did not see its .venv"
scratch "$DUMMY" git ls-files -z > "$E2E/dummy-files.list"
tracked=0
while IFS= read -r -d '' file; do
    tracked=$((tracked + 1))
    case "/$file" in
        */.venv/* | */.pytest_cache/* | */.cache/* | */__pycache__/* | */dist/* | */.env | */.env.*)
            die "a file that must stay out of the repository is staged: $file"
            ;;
    esac
done < "$E2E/dummy-files.list"
[ "$tracked" -gt 20 ] || die "only $tracked files are staged in the render"
note "$tracked files staged, $ignored ignored paths, all of them expected"

scratch "$DUMMY" git commit -q -m "Render"
# betterleaks reads the history of the scratch repository with git.
run scan-secrets scratch "$DUMMY" "${DUMMY_ENV[@]}" make scan-secrets
note "betterleaks found nothing in the committed render"

# The recorder replaces the value of every nexus-operation-token, the one field of a
# history that a scanner reads as a credential, so no scanner exemption is needed.
HISTORY_FILE="$DUMMY/tests/nexus/histories/example.json"
tokens="$(grep -c '"nexus-operation-token"' "$HISTORY_FILE" || true)"
placeholders="$(grep -c '"nexus-operation-token": "operation-token-placeholder"' "$HISTORY_FILE" || true)"
{ [ "$tokens" -ge 1 ] && [ "$tokens" -eq "$placeholders" ]; } \
    || die "the recorded history has $tokens nexus-operation-token values and $placeholders placeholders; every one must be the placeholder"

# A scan that cannot find anything proves nothing. Put a token-shaped value into a copy
# of the recorded history, next to the real one, and expect that value alone to be
# reported. It is assembled here and never written to this file.
CANARY="$E2E/canary"
mkdir -p "$CANARY/tests/nexus/histories"
scratch "$CANARY" git init -q
cp "$HISTORY_FILE" "$CANARY/tests/nexus/histories/example.json"
{
    printf '{\n  "note": "%s%s",\n' "gh""p_" \
        "$(sha256_of_text "nonfunctional scanner positive control" | cut -c1-36)"
    tail -n +2 "$HISTORY_FILE"
} > "$CANARY/tests/nexus/histories/canary.json"
scratch "$CANARY" git add -A
# Without .cache/bin/betterleaks the staged scan must fail closed, not pass.
capture canary-missing-bin scratch "$CANARY" make -f "$DUMMY/Makefile" scan-secrets-staged
[ "$CAPTURE_RC" -ne 0 ] && has_fixed "$CAPTURE_LOG" "betterleaks is not installed; run 'make tools' first." \
    || die "make scan-secrets-staged should fail with require-tools message without .cache/bin/betterleaks; see $CAPTURE_LOG"
# With the installed binary the staged scan must report the canary token.
ln -s "$DUMMY/.cache" "$CANARY/.cache"
capture canary-staged scratch "$CANARY" make -f "$DUMMY/Makefile" scan-secrets-staged
[ "$CAPTURE_RC" -ne 0 ] || die "make scan-secrets-staged did not fail on the staged canary token; see $CAPTURE_LOG"
has_regex "$CAPTURE_LOG" 'leaks found: 1([^0-9]|$)' \
    || die "make scan-secrets-staged should report the staged canary token and nothing else; see $CAPTURE_LOG"
has_fixed "$CAPTURE_LOG" "tests/nexus/histories/canary.json" \
    || die "make scan-secrets-staged did not name the canary file; see $CAPTURE_LOG"
rm -f "$CANARY/.cache"
scratch "$CANARY" git commit -q -m "chore: canary"
capture canary scratch "$CANARY" "$DUMMY/.cache/bin/betterleaks" git . --no-banner --redact \
    --output "$E2E/canary-report.json"
[ "$CAPTURE_RC" -eq 1 ] || die "betterleaks should report the canary token (status 1), got status $CAPTURE_RC; see $CAPTURE_LOG"
has_regex "$CAPTURE_LOG" 'leaks found: 1([^0-9]|$)' || die "betterleaks should report the canary token and nothing else; see $CAPTURE_LOG"
has_regex "$E2E/canary-report.json" '"path": "tests/nexus/histories/canary\.json"' \
    || die "betterleaks reported something other than the canary file; see $E2E/canary-report.json"
# A clean staged archive passes, while a staged archive holding the canary is caught by scan-secrets-staged.
CANARY_ARCHIVE="$E2E/canary-archive"
mkdir -p "$CANARY_ARCHIVE"
scratch "$CANARY_ARCHIVE" git init -q
ln -s "$DUMMY/.cache" "$CANARY_ARCHIVE/.cache"
tar -czf "$CANARY_ARCHIVE/clean.tar.gz" -C "$CANARY/tests/nexus/histories" example.json
scratch "$CANARY_ARCHIVE" git add clean.tar.gz
capture canary-staged-clean-archive scratch "$CANARY_ARCHIVE" make -f "$DUMMY/Makefile" scan-secrets-staged
[ "$CAPTURE_RC" -eq 0 ] || die "make scan-secrets-staged failed on a clean staged archive; see $CAPTURE_LOG"
tar -czf "$CANARY_ARCHIVE/bundle.tar.gz" -C "$CANARY/tests/nexus/histories" canary.json
scratch "$CANARY_ARCHIVE" git add bundle.tar.gz
capture canary-staged-archive scratch "$CANARY_ARCHIVE" make -f "$DUMMY/Makefile" scan-secrets-staged
[ "$CAPTURE_RC" -ne 0 ] || die "make scan-secrets-staged did not fail on a staged archive holding a canary; see $CAPTURE_LOG"
has_regex "$CAPTURE_LOG" 'leaks found: 1([^0-9]|$)' \
    || die "make scan-secrets-staged should report the canary inside the staged archive; see $CAPTURE_LOG"
has_fixed "$CAPTURE_LOG" "bundle.tar.gz!canary.json" \
    || die "make scan-secrets-staged did not name the canary archive member; see $CAPTURE_LOG"
rm -f "$CANARY_ARCHIVE/.cache"
note "betterleaks reports a token planted in a recorded history (staged, archived, and committed) and not the history itself"

# publish refuses dev before it builds anything: this run has no docker image to scan.
capture publish-dev dummy_make publish VERSION=dev
[ "$CAPTURE_RC" -ne 0 ] || die "make publish VERSION=dev was accepted"
has_fixed "$CAPTURE_LOG" "Refusing to publish VERSION=dev" || die "make publish VERSION=dev was refused for another reason; see $CAPTURE_LOG"
[ ! -e "$DUMMY/dist" ] || die "make publish VERSION=dev left a dist/ directory"
# For a release version the last steps are always build, scan, push, also when a scan or
# a build was asked for earlier on the same command line.
for goals in publish "scan-local publish" "build-image publish"; do
    # shellcheck disable=SC2086 # the goals are separate words
    capture publish-plan dummy_make -n $goals VERSION=v0.0.1
    [ "$CAPTURE_RC" -eq 0 ] || die "make -n $goals failed; see $CAPTURE_LOG"
    plan="$(sed -n -e 's/^[[:space:]]*docker build .*/build/p' -e 's/^[[:space:]]*bash scripts\/scan-local.sh .*/scan/p' \
        -e 's/^[[:space:]]*docker push .*/push/p' "$CAPTURE_LOG" | tr '\n' ' ')"
    case "$plan" in
        *"build scan push ") ;;
        *) die "make $goals must end with build, scan, push, but runs: $plan" ;;
    esac
done
note "make publish refuses VERSION=dev, and builds, scans and pushes in that order"

# A second render follows the "First run" block of its own README, without the remote,
# and must then pass `make check`, which is what CI runs.
TOOLS="$E2E/tools"
SERVER_PY="$TOOLS/src/$MODULE/mcp/server.py"
run render-tools uvx "$COPIER" copy --defaults --vcs-ref HEAD "${ANSWERS[@]}" "$ROOT" "$TOOLS"
tools_make() {
    scratch "$TOOLS" env -u UV_NO_CONFIG -u VIRTUAL_ENV "UV_PROJECT_ENVIRONMENT=$TOOLS/.venv" UV_PYTHON=3.14 \
        make "$@" "${LOCAL_CONTRACTS[@]}"
}
awk '/^## / { part = ($0 == "## First run"); next }
    part && /^```/ { if (open) exit; open = 1; next }
    part && open' "$TOOLS/README.md" > "$E2E/first-run.txt"
first_run_makes=0
while IFS= read -r line; do
    case "$line" in
        "git remote "* | "git push "*) ;;
        "git "*) run first-run-git scratch "$TOOLS" bash -c "$line" ;;
        "make "*)
            read -r -a words <<< "$line"
            run first-run-make tools_make "${words[@]:1}"
            first_run_makes=$((first_run_makes + 1))
            ;;
        *) die "the README's first run holds a command this script does not know: $line" ;;
    esac
done < "$E2E/first-run.txt"
[ "$first_run_makes" -gt 0 ] || die "found no make command in the README's first run"
[ -z "$(scratch "$TOOLS" git status --porcelain)" ] || die "the README's first run left uncommitted files"
run first-run-check tools_make check
has_fixed "$CAPTURE_LOG" "1 tool(s) valid" || die "make check did not check the tools; see $CAPTURE_LOG"
note "the README's first run leaves a repository that passes make check"

tools_commit() {
    scratch "$TOOLS" git add -A
    scratch "$TOOLS" git commit -q --allow-empty -m "$1"
}
# expect_tools_refused NAME TEXT: check-tools must fail and say TEXT.
expect_tools_refused() {
    capture "check-tools-$1" tools_make check-tools
    [ "$CAPTURE_RC" -ne 0 ] || die "check-tools accepted: $1"
    has_fixed "$CAPTURE_LOG" "$2" || die "check-tools refused '$1' without saying '$2'; see $CAPTURE_LOG"
    note "refused: $1"
}
# snapshot_and_commit NAME: what a developer does after a change to a tool.
snapshot_and_commit() {
    run "snapshot-$1" tools_make snapshot-tools
    tools_commit "$1"
}

mv "$TOOLS/tools.json" "$E2E/tools-saved.json"
expect_tools_refused missing-file "run 'make snapshot-tools' first"
# A release from before the toolkit had a tool list. It is skipped below.
tools_commit "without a tool list"
scratch "$TOOLS" git tag v0.9.0
mv "$E2E/tools-saved.json" "$TOOLS/tools.json"
tools_commit "with a tool list"
cp "$SERVER_PY" "$E2E/server-first.py"
scratch "$TOOLS" git tag -a -m "First release" v1.0.0

edit_file "$SERVER_PY" 's/^def echo(text: str)/def echo(text: str, times: int)/'
tools_commit "new required input"
expect_tools_refused stale-file "tools.json"
expect_tools_refused required-input-without-bump "must be 2.0.0 or higher"
snapshot_and_commit required-input
expect_tools_refused required-input-without-bump "must be 2.0.0 or higher"
edit_file "$SERVER_PY" 's/version="1.0.0"/version="2.0.0"/'
snapshot_and_commit required-input-bumped
run check-tools-major tools_make check-tools

# The major version above was never tagged, so 1.0.0 is still the last release.
cp "$E2E/server-first.py" "$SERVER_PY"
edit_file "$SERVER_PY" 's/^def echo(text: str)/def echo(text: str, times: int = 1)/'
snapshot_and_commit optional-input
expect_tools_refused optional-input-without-bump "must be 1.1.0 or higher"

cp "$E2E/server-first.py" "$SERVER_PY"
edit_file "$SERVER_PY" 's/"""Return the text unchanged."""/"""Return the same text."""/'
snapshot_and_commit description
expect_tools_refused description-without-bump "must be 1.0.1 or higher"
# The commit is compared with its own tag too. That must not hide that the version is
# too low after v1.0.0.
scratch "$TOOLS" git tag v1.0.1
expect_tools_refused low-version-on-its-own-tag "must be 1.0.1 or higher"
# That tag stays. The refused change must not pass on the next commit because of it.
tools_commit "after a refused release"
expect_tools_refused refused-change-after-its-tag "must be 1.0.1 or higher"
edit_file "$SERVER_PY" 's/version="1.0.0"/version="1.0.1"/'
snapshot_and_commit description-bumped
run check-tools-patch tools_make check-tools

# Another branch releases echo 1.0.1 with another content. A commit without a tag
# ignores it, but only one of the two contents can be released.
scratch "$TOOLS" git switch -q -c maintenance v1.0.0
edit_file "$SERVER_PY" 's/"""Return the text unchanged."""/"""Return the given text."""/; s/version="1.0.0"/version="1.0.1"/'
snapshot_and_commit maintenance
scratch "$TOOLS" git tag v1.0.2
scratch "$TOOLS" git switch -q main
run check-tools-other-branch tools_make check-tools
scratch "$TOOLS" git tag v1.1.0
expect_tools_refused low-version-beside-another-branch "must be 1.0.2 or higher"
scratch "$TOOLS" git switch -q maintenance
expect_tools_refused version-with-two-contents "must be 1.0.2 or higher"
edit_file "$SERVER_PY" 's/version="1.0.1"/version="1.0.2"/'
snapshot_and_commit maintenance-bumped
scratch "$TOOLS" git tag -f v1.0.2 > /dev/null
# expect_compared NAME COUNT: check-tools must pass and compare with COUNT releases.
expect_compared() {
    run "check-tools-$1" tools_make check-tools
    has_fixed "$CAPTURE_LOG" "compared with $2 release(s)" || die "check-tools should compare with $2 releases: $1; see $CAPTURE_LOG"
}
# v1.0.0 and its own tag, v1.0.2, are in its history. v1.0.1 and v1.1.0 are beside it.
expect_compared maintenance 4
# The releases built on the first one do not count against it, also not the refused one.
scratch "$TOOLS" git switch -q --detach v1.0.0
# A tag of another form is no release and does not change the commit's number.
scratch "$TOOLS" git tag v9.0.0-rc.1
expect_compared first-release-again 1
has_fixed "$CAPTURE_LOG" "note: releases that are built on this commit do not fit." \
    || die "check-tools should name the later release that does not fit; see $CAPTURE_LOG"
# Unless this older commit gets a higher number than they have.
scratch "$TOOLS" git tag v2.0.0
scratch "$TOOLS" git tag v0-v2.0.0 v1.1.0
expect_tools_refused older-commit-under-a-higher-number \
    "v1.0.1 is built on this commit, but its version 1.0.0 is not allowed after 1.0.0"
# Without the refused one, all of them are allowed after it.
REFUSED="$(scratch "$TOOLS" git rev-parse "v1.0.1^{commit}")"
scratch "$TOOLS" git tag -d v1.0.1 > /dev/null
expect_compared older-commit-that-fits-the-releases-built-on-it 4
scratch "$TOOLS" git tag v1.0.1 "$REFUSED"
scratch "$TOOLS" git tag -d v2.0.0 > /dev/null
# The fix on the other branch does not count against the release on this one either.
# v0-v2.0.0 is on this commit too, but it is no release.
scratch "$TOOLS" git switch -q main
expect_compared release-again-after-a-fix-elsewhere 4
scratch "$TOOLS" git tag -d v0-v2.0.0 > /dev/null
# Tags are sorted by number: v10.0.0 is later than v9.0.0, and v9.5.0 lies between them.
scratch "$TOOLS" git tag v9.0.0
tools_commit "built on the release"
scratch "$TOOLS" git tag v10.0.0
# A list that cannot be read in a later release does not make this one fail.
printf '{' > "$TOOLS/tools.json"
tools_commit "broken list"
scratch "$TOOLS" git tag v11.0.0
scratch "$TOOLS" git switch -q --detach
rm "$TOOLS/tools.json"
mkdir "$TOOLS/tools.json"
touch "$TOOLS/tools.json/file"
tools_commit "a directory in place of the list"
scratch "$TOOLS" git tag v12.0.0
scratch "$TOOLS" git switch -q --detach v9.0.0
expect_compared below-ten 5
for later in v11.0.0 v12.0.0; do
    has_fixed "$CAPTURE_LOG" "$later.json: not valid JSON" || die "check-tools should name the later list that it cannot read, $later; see $CAPTURE_LOG"
done
scratch "$TOOLS" git tag -f v9.5.0 v10.0.0 > /dev/null
scratch "$TOOLS" git tag -f v10.0.0 > /dev/null
expect_compared several-tags-on-one-commit 7
scratch "$TOOLS" git switch -q main
scratch "$TOOLS" git tag -d v9.0.0 v9.5.0 v10.0.0 v11.0.0 v12.0.0 > /dev/null
scratch "$TOOLS" git switch -q --detach v1.1.0
# On a commit with a release tag, a change that is not committed comes after that release.
cp "$SERVER_PY" "$E2E/server-tagged.py"
edit_file "$SERVER_PY" 's/^def echo(text: str)/def echo(text: str, times: int)/'
run snapshot-uncommitted tools_make snapshot-tools
expect_tools_refused uncommitted-change-after-a-release "must be 2.0.0 or higher"
cp "$E2E/server-tagged.py" "$SERVER_PY"
run snapshot-restored tools_make snapshot-tools
[ -z "$(scratch "$TOOLS" git status --porcelain)" ] || die "the restored tool list differs from the committed one"
scratch "$TOOLS" git switch -q main

edit_file "$SERVER_PY" 's/^def echo(/def repeat(/'
snapshot_and_commit tool-removed
run check-tools-removed tools_make check-tools
scratch "$TOOLS" git tag v1.2.0
cp "$E2E/server-first.py" "$SERVER_PY"
snapshot_and_commit tool-returns
# v1.0.1 holds echo 1.0.0 with another content, which would refuse this one by any rule.
# Without that tag, only the rule for releases in the history does.
scratch "$TOOLS" git tag -d v1.0.1 > /dev/null
expect_tools_refused returning-tool-below-its-last-version "must be 1.0.2 or higher"

# A change that was taken back with its version. The release built on it would fail its
# own check if this commit were released too.
scratch "$TOOLS" git switch -q -c taken-back v1.0.0
edit_file "$SERVER_PY" 's/"""Return the text unchanged."""/"""Return it."""/; s/version="1.0.0"/version="1.0.3"/'
snapshot_and_commit tried
cp "$E2E/server-first.py" "$SERVER_PY"
snapshot_and_commit taken-back
scratch "$TOOLS" git tag v3.0.0
run check-tools-taken-back tools_make check-tools
scratch "$TOOLS" git switch -q --detach HEAD~1
scratch "$TOOLS" git tag v1.0.5
expect_compared old-commit-tagged-late 5
MISFIT="v3.0.0 is built on this commit, but its version 1.0.0 is not allowed after 1.0.3"
has_fixed "$CAPTURE_LOG" "$MISFIT" || die "check-tools should name the release that the late tag breaks; see $CAPTURE_LOG"
scratch "$TOOLS" git tag v4.0.0
expect_tools_refused old-commit-under-a-higher-number "$MISFIT"
scratch "$TOOLS" git tag -d v1.0.5 v3.0.0 v4.0.0 > /dev/null
scratch "$TOOLS" git switch -q main

SHALLOW="$E2E/tools-shallow"
mkdir -p "$SHALLOW"
scratch "$SHALLOW" git clone -q --depth 1 "file://$TOOLS" .
capture check-tools-shallow scratch "$SHALLOW" make check-tools "${LOCAL_CONTRACTS[@]}"
[ "$CAPTURE_RC" -ne 0 ] && has_fixed "$CAPTURE_LOG" "git fetch --unshallow --tags" \
    || die "check-tools must refuse a shallow clone, which has no earlier releases; see $CAPTURE_LOG"
note "tool versions fit every release in the history and those of other branches"

# ---------------------------------------------------------------- 4 negatives

step "4. Negative definitions"
for file in "$TEMPLATE"/tests/negative/*.yaml; do
    [ -f "$file" ] || die "no negative samples found in $TEMPLATE/tests/negative"
    name="$(basename "$file" .yaml)"
    schema="$(sed -n 's/^# schema: //p' "$file")"
    expect="$(sed -n 's/^# expect: //p' "$file")"
    [ -n "$schema" ] && [ -n "$expect" ] || die "$name.yaml needs '# schema:' and '# expect:' header lines"
    [ -f "$SCHEMAS_LOCAL/$schema.json" ] || die "$name.yaml names the schema '$schema', which does not exist"
    capture "negative-$name" in_dummy \
        uv run --locked --no-sync check-jsonschema --schemafile "file://$SCHEMAS_LOCAL/$schema.json" "$file"
    [ "$CAPTURE_RC" -ne 0 ] || die "negative sample $name.yaml was accepted by the $schema schema"
    [ "$CAPTURE_RC" -eq 1 ] || die "negative sample $name.yaml made check-jsonschema fail with status $CAPTURE_RC instead of a validation error; see $CAPTURE_LOG"
    has_regex "$CAPTURE_LOG" "$expect" \
        || die "negative sample $name.yaml was rejected, but not for the expected reason '$expect'; see $CAPTURE_LOG"
    note "rejected: $name"
done

# ---------------------------------------------------------------- 5 hostile answers

step "5. Hostile answers"
# shellcheck disable=SC2016 # the command substitution is meant to stay literal
expect_render_rejected quote-and-subshell project_name 'project_name=x"; $(id)'
expect_render_rejected name-newline project_name $'project_name=a\nb'
expect_render_rejected description-newline description $'description=one line\nsecond line'
expect_render_rejected slug-trailing-newline project_slug $'project_slug=ab\n'
expect_render_rejected slug-reserved project_slug 'project_slug=temporalio'
expect_render_rejected slug-stdlib-module project_slug 'project_slug=email'
expect_render_rejected slug-dependency project_slug 'project_slug=nexus-rpc'
expect_render_rejected slug-trailing-hyphen project_slug 'project_slug=ab-'
expect_render_rejected schema-base-http schema_base_url 'schema_base_url=http://evil'
expect_render_rejected repo-url-other-host repo_url 'repo_url=https://evil.example/x'
expect_render_rejected registry-other-host image_registry 'image_registry=docker.io/library'
expect_render_rejected no-artifact include_mcp include_nexus=false include_mcp=false
expect_module_name_contained module-name-newline $'x\nimport os'
expect_module_name_contained module-name-parent-directory '../x'

NOEX="$E2E/noex"
run render-noex uvx "$COPIER" copy --defaults --vcs-ref HEAD "${ANSWERS[@]}" --data include_examples=false "$ROOT" "$NOEX"
[ -f "$NOEX/pyproject.toml" ] || die "the include_examples=false render is empty"
[ ! -e "$NOEX/definitions" ] || die "include_examples=false still rendered definitions/"
capture noex-validate make -C "$NOEX" validate-definitions
[ "$CAPTURE_RC" -eq 0 ] || die "make validate-definitions failed without definitions/; see $CAPTURE_LOG"
has_fixed "$CAPTURE_LOG" "No definitions/ directory; skipping definition validation." \
    || die "make validate-definitions did not print its skip message; see $CAPTURE_LOG"
note "include_examples=false renders no definitions and validation skips"

# ---------------------------------------------------------------- 6 update

step "6. Update path"
TPL="$E2E/tpl-src"
UPD="$E2E/upd"
UPD_NOEX="$E2E/upd-noex"
mkdir -p "$TPL"
scratch "$TPL" git clone -q --no-hardlinks "$ROOT" .
overlay_working_tree "$TPL"
scratch "$TPL" git add -A
scratch "$TPL" git commit -q --allow-empty -m "Template under test"
scratch "$TPL" git tag v-old

render_old() {
    local dest="$1"
    shift
    run "render-$(basename "$dest")" scratch "$WORK" uvx "$COPIER" copy --defaults --vcs-ref v-old \
        "${ANSWERS[@]}" "$@" "git+file://$TPL" "$dest"
    scratch "$dest" git init -q
    scratch "$dest" git add -A
    scratch "$dest" git commit -q -m "Render at v-old"
}
render_old "$UPD"
render_old "$UPD_NOEX" --data include_examples=false
[ -d "$UPD/definitions" ] || die "the update test render has no definitions/"
[ ! -e "$UPD_NOEX/definitions" ] || die "the update test render without examples has definitions/"
old_pytest="$(sed -n 's/.*"pytest==\([^"]*\)".*/\1/p' "$UPD/pyproject.toml")"
[ -n "$old_pytest" ] && [[ "$old_pytest" != *$'\n'* ]] || die "expected one pytest pin in the rendered pyproject.toml, got '$old_pytest'"
old_commit="$(sed -n 's/^_commit: //p' "$UPD/.copier-answers.yml")"

# A toolkit can ship one artifact. These two repositories are rendered at v-old,
# checked on their own and updated with the others below; only the full render gets
# images. Nothing of the artifact that was left out may exist, before or after update.
ONLY_NEXUS="$E2E/upd-only-nexus"
ONLY_MCP="$E2E/upd-only-mcp"
render_old "$ONLY_NEXUS" --data include_mcp=false
render_old "$ONLY_MCP" --data include_nexus=false
MCP_PATHS=("src/$MODULE/mcp" tests/mcp images/mcp definitions/integrations)
NEXUS_PATHS=("src/$MODULE/nexus" tests/nexus images/nexus deploy scripts/record_history.py scripts/e2e-kind.sh)
expect_absent "$ONLY_NEXUS" only-nexus "${MCP_PATHS[@]}"
expect_absent "$ONLY_MCP" only-mcp "${NEXUS_PATHS[@]}"
[ -f "$ONLY_NEXUS/images/nexus/Dockerfile" ] && [ -f "$ONLY_NEXUS/src/$MODULE/nexus/worker.py" ] || die "the Nexus-only render lacks the Nexus worker"
[ -f "$ONLY_MCP/images/mcp/Dockerfile" ] && [ -f "$ONLY_MCP/src/$MODULE/mcp/server.py" ] || die "the MCP-only render lacks the MCP server"
single_artifact_checks() {
    local repo="$1" name kinds="$2"
    shift 2
    name="$(basename "$repo")"
    run "$name-prepare" in_repo "$repo" make "$@" "${LOCAL_CONTRACTS[@]}"
    run "$name-check" in_repo "$repo" make check "${LOCAL_CONTRACTS[@]}"
    has_regex "$CAPTURE_LOG" '[1-9][0-9]* passed' || die "$name: the tests did not report a passing test; see $CAPTURE_LOG"
    expect_definitions_valid "$kinds"
    # An update needs a clean repository.
    scratch "$repo" git add -A
    scratch "$repo" git commit -q -m "Lock and record"
}
single_artifact_checks "$ONLY_NEXUS" 6 lock record-history
single_artifact_checks "$ONLY_MCP" 7 lock snapshot-tools
# Without an MCP server neither the targets nor their help or documentation exist.
if search E '(snapshot|check)-tools' "$ONLY_NEXUS/Makefile" "$ONLY_NEXUS/README.md"; then
    die "the Nexus-only render mentions the targets for the MCP server's tools"
fi
note "the one-artifact renders lack the other side, lock and pass make check"

# Switching an artifact off in a repository that has both: `copier update` with the new
# answer removes what the template owns, the user deletes the rest as the README says,
# and the repository must then lock and pass `make check` like a one-artifact render.
SWITCH="$E2E/upd-switch"
render_old "$SWITCH"
run switch-lock-test in_repo "$SWITCH" make lock record-history snapshot-tools test "${LOCAL_CONTRACTS[@]}"
scratch "$SWITCH" git add -A
scratch "$SWITCH" git commit -q -m "chore: lock and record"
has_fixed "$SWITCH/uv.lock" 'name = "fastmcp"' || die "switch: the full render does not lock fastmcp, so the check below proves nothing"
run update-switch scratch "$SWITCH" uvx "$COPIER" update --defaults --vcs-ref v-old --data include_mcp=false
has_fixed "$SWITCH/.copier-answers.yml" "include_mcp: false" || die "switch: the update did not record include_mcp: false"
expect_absent "$SWITCH" switch-template-owned images/mcp
[ -d "$SWITCH/src/$MODULE/mcp" ] && [ -f "$SWITCH/tests/mcp/test_server.py" ] && [ -f "$SWITCH/definitions/integrations/example.yaml" ] \
    || die "switch: the update removed files the user owns"
# The deletions the README lists: the server, its tests, tools.json, its integration,
# every `integrations` entry that names it and its tools in every agent's tool list. A
# list left without entries becomes `[]`.
rm -r "$SWITCH/src/$MODULE/mcp" "$SWITCH/tests/mcp" "$SWITCH/tools.json" "$SWITCH/definitions/integrations"
edit_file "$SWITCH/definitions/blocks/example.yaml" \
    "s/^integrations:\$/integrations: []/; /^  - $SLUG-mcp\$/d"
edit_file "$SWITCH/definitions/agents/example.yaml" \
    "s/^  tools:\$/  tools: []/; /^    - $SLUG-mcp\\/echo@1\$/d"
expect_absent "$SWITCH" switch "${MCP_PATHS[@]}"
single_artifact_checks "$SWITCH" 6 lock
if has_fixed "$SWITCH/uv.lock" 'name = "fastmcp"'; then
    die "switch: fastmcp is still in uv.lock after the MCP server was switched off"
fi
note "switching the MCP server off in a repository with both: update, documented deletions, lock and make check pass"

# What a user does to the repository after the first render: edits two files, and
# renames one file and deletes another in each of the three user-owned trees.
for repo in "$UPD" "$UPD_NOEX"; do
    printf '\n# user edit\n' >> "$repo/src/$MODULE/mcp/server.py"
    edit_file "$repo/pyproject.toml" "s/^toolkit = \\[\\]\$/$USER_DEP_LINE/"
    mv "$repo/src/$MODULE/nexus/activities.py" "$repo/src/$MODULE/nexus/my_activities.py"
    rm "$repo/src/$MODULE/nexus/service.py"
    mv "$repo/tests/test_smoke.py" "$repo/tests/test_my_smoke.py"
    rm "$repo/tests/mcp/test_server.py"
    if [ -d "$repo/definitions" ]; then
        mv "$repo/definitions/agents/example.yaml" "$repo/definitions/agents/mine.yaml"
        rm "$repo/definitions/blocks/example.yaml"
    fi
    scratch "$repo" git add -A
    scratch "$repo" git commit -q -m "User edits"
done

# The template moves on: one template-owned file, one user-owned file and a pin.
printf '\n# template-marker\n' >> "$TPL/tools/toolkit-template/template/Makefile.jinja"
printf '\n# template-marker\n' >> "$TPL/tools/toolkit-template/template/src/{{ module_name }}/mcp/server.py.jinja"
edit_file "$TPL/tools/toolkit-template/template/pyproject.toml.jinja" 's/"pytest==[^"]*"/"pytest==9.9.9"/'
scratch "$TPL" git add -A
scratch "$TPL" git commit -q -m "Template moves on"
scratch "$TPL" git tag v-new

check_updated() {
    local repo="$1" name path markers_status=0 new_commit
    local -a gone=("src/$MODULE/nexus/activities.py" "src/$MODULE/nexus/service.py" tests/test_smoke.py tests/mcp/test_server.py)
    local -a kept=("src/$MODULE/nexus/my_activities.py" tests/test_my_smoke.py)
    name="$(basename "$repo")"
    if [ -d "$repo/definitions" ]; then
        gone+=(definitions/agents/example.yaml definitions/blocks/example.yaml)
        kept+=(definitions/agents/mine.yaml)
    fi
    run "update-$name" scratch "$repo" uvx "$COPIER" update --defaults --vcs-ref v-new
    has_fixed "$repo/Makefile" "# template-marker" \
        || die "$name: the template-owned Makefile did not receive the template change"
    has_fixed "$repo/src/$MODULE/mcp/server.py" "# user edit" \
        || die "$name: the user-owned server.py lost the user's edit"
    if has_fixed "$repo/src/$MODULE/mcp/server.py" "# template-marker"; then
        die "$name: the user-owned server.py was overwritten by the template"
    fi
    has_fixed "$repo/pyproject.toml" "\"$USER_DEP_NAME==$USER_DEP_VERSION\"" \
        || die "$name: pyproject.toml lost the user's toolkit dependency"
    has_fixed "$repo/pyproject.toml" '"pytest==9.9.9"' \
        || die "$name: pyproject.toml did not receive the new template pin"
    if has_fixed "$repo/pyproject.toml" "\"pytest==$old_pytest\""; then
        die "$name: pyproject.toml still has the old template pin"
    fi
    for path in "${gone[@]}"; do
        [ ! -e "$repo/$path" ] || die "$name: update brought back $path, which the user renamed or deleted"
    done
    for path in "${kept[@]}"; do
        [ -f "$repo/$path" ] || die "$name: update lost $path, which the user created by renaming"
    done
    path="$(find "$repo" \( -name .git -o -name .venv -o -name .cache \) -prune -o -type f \( -name '*.rej' -o -name '*.orig' \) -print)"
    [ -z "$path" ] || die "$name: update left conflict files: $path"
    grep -rIl -e '<<<<<<<' --exclude-dir=.git --exclude-dir=.venv --exclude-dir=.cache -- "$repo" \
        > "$E2E/markers-$name.txt" 2>&1 || markers_status=$?
    case "$markers_status" in
        0) die "$name: update left conflict markers in: $(< "$E2E/markers-$name.txt")" ;;
        1) ;;
        *) die "$name: could not search for conflict markers (status $markers_status)" ;;
    esac
    new_commit="$(sed -n 's/^_commit: //p' "$repo/.copier-answers.yml")"
    [ "$new_commit" != "$old_commit" ] || die "$name: _commit did not change from $old_commit"
    [ "$new_commit" = "v-new" ] || die "$name: _commit is '$new_commit', expected v-new"
    note "$name: template files updated, user files kept, renamed and deleted files stayed gone, _commit $old_commit -> $new_commit"
}
check_updated "$UPD"
check_updated "$UPD_NOEX"
[ -d "$UPD/definitions" ] || die "update removed definitions/ from the repository that has examples"
[ ! -e "$UPD_NOEX/definitions" ] || die "definitions/ came back after update with include_examples=false"
note "excluded examples stay excluded"
for repo in "$ONLY_NEXUS" "$ONLY_MCP"; do
    name="$(basename "$repo")"
    run "update-$name" scratch "$repo" uvx "$COPIER" update --defaults --vcs-ref v-new
    has_fixed "$repo/Makefile" "# template-marker" || die "$name: the template-owned Makefile did not receive the template change"
    [ "$(sed -n 's/^_commit: //p' "$repo/.copier-answers.yml")" = "v-new" ] || die "$name: _commit is not v-new after update"
done
expect_absent "$ONLY_NEXUS" only-nexus "${MCP_PATHS[@]}"
expect_absent "$ONLY_MCP" only-mcp "${NEXUS_PATHS[@]}"
note "updating a one-artifact repository does not bring the other side in"

# ---------------------------------------------------------------- 7 audits

step "7. Audits"
rendered=0
while IFS= read -r -d '' file; do
    [ -f "$DUMMY/$file" ] || continue
    rendered=$((rendered + 1))
    if [ "$file" = ".github/workflows/ci.yml" ]; then
        # Workflow expressions are written ${{ ... }}; nothing else may be left over.
        if has_regex "$DUMMY/$file" '(^|[^$])\{\{|\{%'; then
            die "unrendered template syntax in $file"
        fi
    elif search EI '\{\{|\{%' "$DUMMY/$file"; then
        die "unrendered template syntax in $file"
    fi
    case "$file" in
        *.sh)
            bash -n "$DUMMY/$file" || die "shell syntax error in rendered $file"
            ;;
    esac
done < "$E2E/dummy-files.list"
scripts=$(($(find "$DUMMY/scripts" -type f -name '*.sh' | wc -l)))
[ "$scripts" -ge 3 ] || die "expected at least 3 rendered shell scripts, found $scripts"
note "$rendered files without template syntax left over, $scripts shell scripts parse"

# The two images are built from one Dockerfile: they differ in the leading comment
# and the ENTRYPOINT line only.
strip_dockerfile() { awk '!started && /^#/ { next } { started = 1 } !/^ENTRYPOINT/' "$1"; }
[ -s "$DUMMY/images/nexus/Dockerfile" ] || die "the Nexus Dockerfile is missing or empty"
if ! diff <(strip_dockerfile "$DUMMY/images/nexus/Dockerfile") <(strip_dockerfile "$DUMMY/images/mcp/Dockerfile") > "$E2E/dockerfile.diff"; then
    die "the two Dockerfiles differ in more than the leading comment and ENTRYPOINT: $(head -n 8 "$E2E/dockerfile.diff")"
fi
has_fixed "$DUMMY/images/nexus/Dockerfile" 'ENTRYPOINT ["toolkit-nexus-worker"]' || die "wrong Nexus ENTRYPOINT"
has_fixed "$DUMMY/images/mcp/Dockerfile" 'ENTRYPOINT ["toolkit-mcp-server"]' || die "wrong MCP ENTRYPOINT"
for image in nexus mcp; do
    [ "$(grep -c '^ENTRYPOINT' "$DUMMY/images/$image/Dockerfile" || true)" -eq 1 ] || die "the $image Dockerfile needs exactly one ENTRYPOINT"
done
note "the Dockerfiles differ only in the leading comment and ENTRYPOINT"

WORKFLOW="$DUMMY/.github/workflows/ci.yml"
run actionlint in_dummy actionlint "$WORKFLOW"
if has_regex "$WORKFLOW" 'pull_request_target'; then
    die "the rendered workflow uses pull_request_target"
fi
uses_total=0
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *"uses:"*)
            uses_total=$((uses_total + 1))
            [[ "$line" =~ ^[[:space:]-]*uses:[[:space:]]+[^@[:space:]]+@[0-9a-f]{40}([[:space:]]+#[[:space:]]*v[0-9][^[:space:]]*)?[[:space:]]*$ ]] \
                || die "an action in the rendered workflow is not pinned to a full commit SHA with a version comment: $line"
            ;;
    esac
done < "$WORKFLOW"
[ "$uses_total" -ge 5 ] || die "found only $uses_total 'uses:' lines in the rendered workflow"
checkouts="$(grep -c 'uses: actions/checkout@' "$WORKFLOW" || true)"
no_persist="$(grep -c 'persist-credentials: false' "$WORKFLOW" || true)"
[ "$checkouts" -ge 1 ] && [ "$checkouts" -eq "$no_persist" ] \
    || die "every checkout must set persist-credentials: false ($checkouts checkouts, $no_persist settings)"
has_regex "$WORKFLOW" '^permissions:' || die "the rendered workflow has no top-level permissions block"
note "actionlint is clean, $uses_total actions pinned to a SHA, no pull_request_target"

if [ -f "$DUMMY/deploy/kind/worker.yaml" ]; then
    capture kubeconform kubeconform -strict -summary "$DUMMY/deploy/kind/worker.yaml"
    [ "$CAPTURE_RC" -eq 0 ] || die "kubeconform rejected deploy/kind/worker.yaml; see $CAPTURE_LOG"
    has_regex "$CAPTURE_LOG" 'Valid: [1-9][0-9]*, Invalid: 0, Errors: 0, Skipped: 0' \
        || die "kubeconform did not validate resources in deploy/kind/worker.yaml; see $CAPTURE_LOG"
    note "$(tail -n 1 "$CAPTURE_LOG")"
else
    note "no deploy/kind/worker.yaml in the render; kubeconform skipped"
fi

# The scan lists files with git. Directories of the platform repository are scanned
# with the user's git configuration; only scratch repositories get the isolated one.
# leak_scan LABEL DIR [--downstream] leaves the status in CAPTURE_RC.
leak_scan() {
    local label="$1" dir="$2" physical
    physical="$(cd "$dir" && pwd -P)"
    case "$physical" in
        "$E2E_PHYS"/*) capture "leak-scan-$label" scratch "$dir" bash "$TEMPLATE/scripts/leak-scan.sh" ${3:+"$3"} "$dir" ;;
        *) capture "leak-scan-$label" bash "$TEMPLATE/scripts/leak-scan.sh" ${3:+"$3"} "$dir" ;;
    esac
}
leak_scan_clean() {
    leak_scan "$1" "$2"
    [ "$CAPTURE_RC" -eq 0 ] || { cat "$CAPTURE_LOG" >&2; die "leak-scan found a problem in $1 (status $CAPTURE_RC)"; }
    has_fixed "$CAPTURE_LOG" "no private references" || die "leak-scan printed no result for $1"
    note "$1: $(tail -n 1 "$CAPTURE_LOG")"
}
leak_scan_clean template "$TEMPLATE"
leak_scan_clean render "$DUMMY"
leak_scan_clean schemas "$ROOT/libs/contracts/schemas"

# The scanner must still find what it is for. The references are assembled here so
# that this file does not match itself. One repository holds a reference in a file, in
# a path and in a link target; a second one records a local template source.
LEAK="$E2E/leak"
mkdir -p "$LEAK/a-ha""ck"
printf 'x\n' > "$LEAK/a-ha""ck/f"
printf 'see %s%s\n' "agent-director-" "other" > "$LEAK/content.txt"
ln -s "/Us""ers/someone/x" "$LEAK/link"
scratch "$LEAK" git init -q
scratch "$LEAK" git add -A
leak_scan canary "$LEAK"
[ "$CAPTURE_RC" -eq 1 ] || die "leak-scan should report the planted references (status 1), got $CAPTURE_RC"
for expected in "content.txt:1:" "a-ha""ck/f (path)" "link (symlink target)"; do
    has_fixed "$CAPTURE_LOG" "$expected" || die "leak-scan did not report '$expected'; see $CAPTURE_LOG"
done
rm -rf "$LEAK/a-ha""ck" "$LEAK/content.txt" "$LEAK/link"
printf 'x\n' > "$LEAK/ok.txt"
printf '_commit: v1\n_src_path: git+file:///somewhere/platform\n' > "$LEAK/.copier-answers.yml"
scratch "$LEAK" git add -A
leak_scan canary-downstream "$LEAK" --downstream
[ "$CAPTURE_RC" -eq 1 ] || die "leak-scan --downstream should refuse a git+file:// source (status 1), got $CAPTURE_RC"
has_fixed "$CAPTURE_LOG" "_src_path must be" || die "leak-scan --downstream refused for another reason; see $CAPTURE_LOG"
note "leak-scan reports a reference in contents, a path and a link target, and refuses a local template source"

# ---------------------------------------------------------------- 8 images

if [ "$IMAGES" -eq 1 ]; then
    step "8. Images"
    # The images must contain what the user adds to the `toolkit` group and neither
    # pytest nor pip. The dependency must be new to the lock file, or the check
    # would pass without the group.
    if has_fixed "$DUMMY/uv.lock" "name = \"$USER_DEP_NAME\""; then
        die "$USER_DEP_NAME is already in the rendered uv.lock; pick another dependency for this check"
    fi
    edit_file "$DUMMY/pyproject.toml" "s/^toolkit = \\[\\]\$/$USER_DEP_LINE/"
    run image-lock dummy_make lock
    has_fixed "$DUMMY/uv.lock" "name = \"$USER_DEP_NAME\"" || die "make lock did not lock $USER_DEP_NAME"

    # Files that must never reach an image, planted where the build copies from.
    printf 'PLANTED=1\n' > "$DUMMY/src/$MODULE/.env"
    printf 'planted\n' > "$DUMMY/src/$MODULE/planted.pem"

    # The registry is a container started here and removed by the cleanup. It is
    # queried from inside its own container.
    DOCKER_STARTED=1
    run registry-start docker run -d --rm --name "$REGISTRY_CONTAINER" --network host --tmpfs /var/lib/registry \
        -e "REGISTRY_HTTP_ADDR=127.0.0.1:$REGISTRY_PORT" "$REGISTRY_IMAGE"
    registry_get() {
        local path="$1"
        shift
        docker exec "$REGISTRY_CONTAINER" wget -q -S --spider "$@" "http://127.0.0.1:$REGISTRY_PORT/v2/$path"
    }
    ready=0
    for _ in $(seq 1 30); do
        if registry_get "" > /dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    [ "$ready" -eq 1 ] || die "the registry container did not answer on port $REGISTRY_PORT"

    # make publish alone builds, scans and pushes both images and records the digest of
    # each push; the digests in dist/ must be the ones the registry reports for the
    # tags. A digest file from an earlier publish must be gone afterwards.
    mkdir -p "$DUMMY/dist"
    printf 'sha256:%064d\n' 0 > "$DUMMY/dist/earlier.digest"
    run publish dummy_make publish REGISTRY="$PUBLISH_REGISTRY" VERSION=v0.0.1
    has_fixed "$CAPTURE_LOG" "All images are clean." || die "make publish did not scan the images; see $CAPTURE_LOG"
    [ "$(grep -c '^Scanning ' "$CAPTURE_LOG" || true)" -eq 2 ] || die "make publish should scan each image once; see $CAPTURE_LOG"
    [ ! -e "$DUMMY/dist/earlier.digest" ] || die "make publish kept a digest file from an earlier publish"
    accept='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'
    for kind in nexus mcp; do
        [ -f "$DUMMY/dist/$kind.digest" ] || die "make publish wrote no dist/$kind.digest"
        recorded="$(< "$DUMMY/dist/$kind.digest")"
        capture "registry-$kind" registry_get "toolkit-e2e/$SLUG-$kind/manifests/v0.0.1" --header "Accept: $accept"
        [ "$CAPTURE_RC" -eq 0 ] || die "the registry has no $SLUG-$kind:v0.0.1; see $CAPTURE_LOG"
        served="$(sed -n 's/^ *[Dd]ocker-[Cc]ontent-[Dd]igest: \(sha256:[0-9a-f]*\).*/\1/p' "$CAPTURE_LOG")"
        [ -n "$served" ] && [ "$recorded" = "$served" ] \
            || die "dist/$kind.digest holds '$recorded' but the registry serves '$served' for $kind"
    done
    [ "$(< "$DUMMY/dist/nexus.digest")" != "$(< "$DUMMY/dist/mcp.digest")" ] || die "both images were recorded with one digest"
    note "make publish built, scanned and pushed both images, and dist/*.digest match the registry"

    DOCKER_RUN=(docker run --rm --read-only --cap-drop=ALL --tmpfs "/tmp:uid=65532,gid=65532,size=256m")
    # Prints what it found, so a failure says which package or file was there.
    read -r -d '' IMAGE_CHECK << 'PY' || true
import importlib.util
import pathlib
import sys

packages = [name for name in ('pytest', 'pip') if importlib.util.find_spec(name) is not None]
# Dependencies ship .pem files of their own, so only the toolkit's package is searched.
package = pathlib.Path(importlib.util.find_spec(sys.argv[1]).submodule_search_locations[0])
secrets = [str(path) for pattern in ('.env*', '*.pem') for path in package.rglob(pattern)]
print('packages: ' + ','.join(packages) + ' secrets: ' + ','.join(secrets))
sys.exit(1 if packages or secrets else 0)
PY
    for image in "$NEXUS_IMAGE" "$MCP_IMAGE"; do
        short="$(basename "$image" :v0.0.1)"
        run "inspect-$short" docker inspect --format '{{.Config.User}}' "$image"
        has_regex "$CAPTURE_LOG" '^65532:65532$' || die "$image runs as '$(tail -n 1 "$CAPTURE_LOG")', expected 65532:65532"
        run "import-$short" "${DOCKER_RUN[@]}" --entrypoint python "$image" -c "import $MODULE.mcp.server, $MODULE.nexus.worker, $USER_DEP_MODULE"
        # HOME and TMPDIR are compared as text: tempfile falls back when TMPDIR is unusable.
        capture "scratch-$short" "${DOCKER_RUN[@]}" --entrypoint python "$image" \
            -c 'import os, tempfile; found = os.environ["HOME"], os.environ["TMPDIR"]; assert found == ("/tmp", "/tmp"), found; [tempfile.TemporaryFile(dir=path).close() for path in found]'
        [ "$CAPTURE_RC" -eq 0 ] || die "$image cannot use /tmp as HOME and TMPDIR (exit $CAPTURE_RC): $(tail -n 1 "$CAPTURE_LOG")"
        capture "contents-$short" "${DOCKER_RUN[@]}" --entrypoint python "$image" -c "$IMAGE_CHECK" "$MODULE"
        [ "$CAPTURE_RC" -eq 0 ] || die "$image contains what it must not (exit $CAPTURE_RC): $(tail -n 1 "$CAPTURE_LOG")"
        # The interpreter the venv links to must not carry pip either.
        capture "no-pip-system-$short" "${DOCKER_RUN[@]}" --entrypoint /usr/local/bin/python3 "$image" \
            -c "import importlib.util, sys; sys.exit(1 if importlib.util.find_spec('pip') else 0)"
        [ "$CAPTURE_RC" -eq 0 ] || die "$image has pip in its system interpreter (exit $CAPTURE_RC)"
    done
    note "both images import, run as 65532:65532, use /tmp as HOME and TMPDIR, contain $USER_DEP_NAME, and contain neither pytest, pip nor the planted .env and .pem files"
else
    step "8. Images (skipped: set TOOLKIT_E2E_IMAGES=1)"
fi

# ---------------------------------------------------------------- 9 platform unchanged

step "9. Platform environment and workspaces are unchanged"
uv pip list --python "$ROOT/.venv/bin/python" --format freeze > "$E2E/venv-after.txt"
cmp -s "$E2E/venv-before.txt" "$E2E/venv-after.txt" \
    || die "the platform virtual environment changed: $(diff "$E2E/venv-before.txt" "$E2E/venv-after.txt" | head -n 8)"
note "the platform virtual environment is identical"

# The template directory is a workspace member only when it is named as one, by its
# own path; other paths may contain the same words.
(cd "$ROOT" && uv workspace list --paths) > "$E2E/uv-workspace.txt"
has_fixed "$E2E/uv-workspace.txt" "/libs/contracts" || die "uv workspace list did not list the platform members"
if has_regex "$E2E/uv-workspace.txt" '/tools/toolkit-template/?$'; then
    die "tools/toolkit-template is a uv workspace member"
fi
if has_regex "$ROOT/pnpm-workspace.yaml" '(^|[^[:alnum:]_./-])tools/toolkit-template/?([^[:alnum:]_./-]|$)'; then
    die "tools/toolkit-template is listed in pnpm-workspace.yaml"
fi
manifests="$(find "$TEMPLATE" \( -name pyproject.toml -o -name package.json \) -print)"
[ -z "$manifests" ] || die "the template tree holds a project manifest that workspace discovery would pick up: $manifests"
note "no workspace member and no project manifest in tools/toolkit-template"

step "Done"
printf 'e2e: all steps passed in %ss (images: %s)\n' "$((SECONDS - STARTED))" "$IMAGES"
