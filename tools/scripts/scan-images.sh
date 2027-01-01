#!/usr/bin/env bash
# Container vulnerability and secret scanning helper for scan-image and scan-local.
#
# scan-image can keep evidence of a passing scan. Set both variables:
#   SCAN_EVIDENCE_DIR     missing or empty directory for sbom.spdx.json and scan.json;
#                         a relative path starts at the repository root
#   SCAN_EVIDENCE_COMMIT  full id of the commit the image was built from
# IMAGE_REF must then name a digest. scan-local refuses to run while the directory is set.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"

MISE="${MISE:-mise}"
run() { "$MISE" exec -- "$@"; }

# The gates in scan_image, as the scan evidence states them.
SCAN_POLICY="no fixable HIGH or CRITICAL library finding, no fixable CRITICAL OS finding, no HIGH or CRITICAL secret finding in UTF-8 text files outside base image layers, AWS sample keys excepted; package records without a name or version are not checked"
SECRET_CONFIG="trivy-image-secrets.yaml"
# The database source from Trivy's defaults (trivy.yaml sets none), not the one observed to serve it.
TRIVY_DB_URI="mirror.gcr.io/aquasec/trivy-db:2"

# The lock file of the shared database, or empty when this run does not use that database. The
# workers of scan_local inherit it.
database_lock=""

# Waits for the shared database: LOCK_EX to update it, LOCK_SH to scan with it. Descriptor 9
# holds the lock until it is closed or this shell and its commands have ended. macOS has no flock(1).
lock_database() {
    exec 9>> "$database_lock"
    run uv run --no-project python -c 'import fcntl, sys; fcntl.flock(9, getattr(fcntl, sys.argv[1]))' "$1"
}

# Links .cache/trivy/db to one vulnerability database for all local worktrees. CI keeps its own
# copy, which the workflows save and restore. Only the database is shared: Trivy locks the scan
# cache beside it, so scans in two worktrees would block each other.
link_shared_database() {
    if [[ "${CI:-false}" == "true" ]]; then
        # A local run with CI=true must not use the shared database without its lock.
        [[ ! -L .cache/trivy/db ]] || rm -f .cache/trivy/db
        return 0
    fi
    local shared="${XDG_CACHE_HOME:-$HOME/.cache}/agent-director-platform/trivy"
    mkdir -p "$shared" .cache/trivy
    database_lock="$shared/lock"
    lock_database LOCK_EX
    # An update replaces the db directory. Through the link, that would leave a private copy here.
    run trivy image --config trivy.yaml --cache-dir "$shared" --download-db-only
    [[ .cache/trivy/db -ef "$shared/db" ]] || {
        rm -rf .cache/trivy/db
        ln -s "$shared/db" .cache/trivy/db
    }
    exec 9>&-
}

scan_error() {
    printf 'ERROR: %s\n' "$1" >&2
    exit 1
}

# Refuses settings that could change the findings without the result saying so.
# Arguments: the extra Trivy flags. Sets cache_flags (the only flags `trivy version` takes).
check_scan_settings() {
    local LC_ALL=C name
    # Trivy ignores a missing file and goes back to its defaults, which leave out many paths.
    [[ -f "$SECRET_CONFIG" ]] || scan_error "$SECRET_CONFIG is missing"
    for name in $(compgen -e TRIVY_ || true); do
        case "$name" in
            TRIVY_IMAGE_FLAGS | TRIVY_CACHE_DIR) ;;
            *) scan_error "an image scan does not support the exported variable $name" ;;
        esac
    done
    # Trivy loads these from the working directory without a flag.
    for name in .trivyignore .trivyignore.yaml trivy-secret.yaml; do
        [[ ! -e "$name" && ! -L "$name" ]] || scan_error "an image scan does not support the file $name"
    done
    cache_flags=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --skip-db-update | --skip-java-db-update) ;;
            --cache-dir=?*) cache_flags=("$1") ;;
            --cache-dir)
                [[ $# -gt 1 ]] || scan_error "--cache-dir needs a value"
                cache_flags=("$1" "$2")
                shift
                ;;
            *) scan_error "an image scan does not support the Trivy flag ${1%%=*}" ;;
        esac
        shift
    done
}

# Refuses, before anything is scanned, a request for evidence that cannot be met.
# Argument: the image reference. Sets evidence_dir.
check_evidence_request() {
    local LC_ALL=C image_ref="$1" entries
    local digest_ref='^[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$'
    local commit='^[0-9a-f]{40}$'
    evidence_dir="$SCAN_EVIDENCE_DIR"
    while [[ "$evidence_dir" == */ ]]; do
        evidence_dir="${evidence_dir%/}"
    done
    [[ -n "$evidence_dir" ]] || scan_error "SCAN_EVIDENCE_DIR must name a directory"
    [[ "$image_ref" =~ $digest_ref ]] || scan_error "scan evidence needs IMAGE_REF=<registry>/<name>@sha256:<digest>"
    [[ "${SCAN_EVIDENCE_COMMIT:-}" =~ $commit ]] || scan_error "SCAN_EVIDENCE_COMMIT must be a full commit id"

    if [[ -L "$evidence_dir" || ( -e "$evidence_dir" && ! -d "$evidence_dir" ) ]]; then
        scan_error "SCAN_EVIDENCE_DIR is not a directory: $evidence_dir"
    fi
    mkdir -p -- "$evidence_dir"
    entries="$(ls -A -- "$evidence_dir")"
    [[ -z "$entries" ]] || scan_error "SCAN_EVIDENCE_DIR is not empty: $evidence_dir"
}

# Trivy scans one platform of a multi-platform image, and would pass the others unread.
# BuildKit adds an attestation entry of an unknown platform, which nothing can run.
check_single_platform() {
    local manifest
    # Trivy prefers an image of the local Docker, which holds one platform, to the registry.
    if [[ "$1" != *@sha256:* ]] && run docker image inspect "$1" > /dev/null 2>&1; then
        return 0
    fi
    manifest="$(run crane manifest "$1")"
    run jq -e '
        if has("manifests") then
          [.manifests[] | select(
            (.platform.os == "unknown" and .platform.architecture == "unknown"
             and .annotations["vnd.docker.reference.type"] == "attestation-manifest") | not)]
          | length == 1 and (.[0].mediaType | test("image\\.manifest|distribution\\.manifest\\.v2"))
        else has("config") end' > /dev/null <<< "$manifest" ||
        scan_error "an image scan needs an image with exactly one platform"
}

# Trivy only logs a package list that it cannot read, and reports no finding for it. Any warning
# or error therefore fails the scan, except these advisories, after which Trivy still reads all.
check_scan_log() {
    local tab=$'\t' matched="" trouble="" match_rc=0 filter_rc=0
    LC_ALL=C grep -aq "${tab}DEBUG$tab" "$1" || scan_error "the log of Trivy has an unknown format"
    matched="$(LC_ALL=C grep -aE "$tab(WARN|ERROR)$tab|${tab}DEBUG$tab(\[[^]]*\] )?(Walk error|Analysis error)" "$1")" || match_rc=$?
    [[ "$match_rc" -le 1 ]] || scan_error "failed to inspect Trivy log (grep exit $match_rc)"
    if [[ "$match_rc" -eq 0 ]]; then
        trouble="$(printf '%s\n' "$matched" | LC_ALL=C grep -avE \
            "^[^${tab}]+${tab}WARN${tab}(Using severities from other vendors|\[secret\] The size of the scanned file is too large\.)")" || filter_rc=$?
        [[ "$filter_rc" -le 1 ]] || scan_error "failed to filter Trivy log (grep exit $filter_rc)"
    fi
    [[ -z "$trouble" ]] || {
        printf '%s\n' "$trouble" >&2
        scan_error "Trivy could not read everything in the image, see the lines above"
    }
}

# The evidence directory while write_evidence is at work, otherwise empty.
unfinished_evidence=""
discard_evidence() {
    [[ -n "$unfinished_evidence" ]] || return 0
    trap '' HUP INT TERM # a second signal must not stop the removal
    rm -f -- "$unfinished_evidence"/{.sbom.partial,.scan.partial,sbom.spdx.json,scan.json}
}

# Writes sbom.spdx.json and scan.json, or neither: the EXIT trap of scan_image calls
# discard_evidence. Do not run this in a subshell, which would go on writing after a signal
# has ended the script, or in an if, && or || list, which turns errexit off.
# Arguments: image reference, report, scan start, scan end, then the extra Trivy flags.
write_evidence() {
    local image_ref="$1" report="$2" started="$3" finished="$4" trivy_version
    shift 4
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    unfinished_evidence="$evidence_dir"

    # The SBOM run may update the database, so read the version first.
    trivy_version="$(run trivy version --format json ${cache_flags[@]+"${cache_flags[@]}"})"
    run jq -n --arg image "$image_ref" --arg commit "$SCAN_EVIDENCE_COMMIT" \
        --arg started "$started" --arg finished "$finished" \
        --arg policy "$SCAN_POLICY" --arg db_uri "$TRIVY_DB_URI" \
        --argjson trivy "$trivy_version" --slurpfile report "$report" '
        def count($severity): map(select(.Severity == $severity)) | length;
        def counts: [.[] | (.Vulnerabilities // [])[]] | {high: count("HIGH"), critical: count("CRITICAL")};
        ($report[0] // {}) as $r
        | ($r.Results // []) as $results
        | ($results | map(select(.Class != "os-pkgs")) | counts) as $library
        | ($results | map(select(.Class == "os-pkgs")) | counts) as $os
        | ([$results[] | (.Secrets // [])[]] | length) as $secrets
        | ($trivy.VulnerabilityDB // {}) as $db
        | ($db.UpdatedAt // "") as $updated
        | ($db.Version // "" | tostring) as $db_version
        | ($trivy.Version // "") as $version
        | if $r.ArtifactName != $image then error("the report is not for the scanned image")
          elif $library.high + $library.critical + $os.critical + $secrets > 0
          then error("the report holds a finding that the gates refuse")
          elif [$updated, $db_version, $version] | any(type != "string" or . == "")
          then error("trivy version reports no scanner or database version")
          else {
            invocation: {image: $image, commit: $commit},
            scanner: {
              uri: "https://github.com/aquasecurity/trivy",
              version: $version,
              db: {uri: $db_uri, version: $db_version, lastUpdate: $updated},
              result: {policy: $policy, passed: true, counts: {library: $library, os: $os, secrets: $secrets}}
            },
            metadata: {scanStartedOn: $started, scanFinishedOn: $finished}
          } end' > "$evidence_dir/.scan.partial"

    # --scanners replaces the list in trivy.yaml, which includes misconfiguration checks.
    run trivy image --config trivy.yaml "$@" --cache-backend memory --scanners vuln \
        --format spdx-json --exit-code 0 --output "$evidence_dir/.sbom.partial" "$image_ref"

    mv -f -- "$evidence_dir/.sbom.partial" "$evidence_dir/sbom.spdx.json"
    mv -f -- "$evidence_dir/.scan.partial" "$evidence_dir/scan.json"
    # From here the run succeeds, so a late signal must not make it report failure.
    trap '' HUP INT TERM
    unfinished_evidence=""
}

scan_image() {
    local image_ref="${IMAGE_REF:-${1:-}}"
    [[ -n "$image_ref" ]] || {
        printf 'ERROR: Set IMAGE_REF=<image:tag>\n' >&2
        exit 1
    }

    local extra_flags=()
    if [[ -n "${TRIVY_IMAGE_FLAGS:-}" ]]; then
        read -r -a extra_flags <<< "$TRIVY_IMAGE_FLAGS"
    fi

    check_scan_settings ${extra_flags[@]+"${extra_flags[@]}"}

    local evidence=0 started="" finished=""
    if [[ -n "${SCAN_EVIDENCE_DIR+set}" ]]; then
        evidence=1
        check_evidence_request "$image_ref"
        started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    fi
    check_single_platform "$image_ref"

    # A caller that names its own cache directory brings its own database.
    [[ " ${TRIVY_IMAGE_FLAGS:-}" == *" --cache-dir"* ]] || link_shared_database

    mkdir -p .cache/trivy/reports
    local full_report lib_report os_report secret_rules scan_log scan_status=0
    full_report="$(mktemp .cache/trivy/reports/full.XXXXXXXX)"
    lib_report="$(mktemp .cache/trivy/reports/lib.XXXXXXXX)"
    os_report="$(mktemp .cache/trivy/reports/os.XXXXXXXX)"
    secret_rules="$(mktemp .cache/trivy/reports/secrets.XXXXXXXX)"
    scan_log="$(mktemp .cache/trivy/reports/log.XXXXXXXX)"
    trap "discard_evidence; rm -f '$full_report' '$lib_report' '$os_report' '$secret_rules' '$scan_log'" EXIT
    # Trivy skips a root file of the image that has the name of the rules file, so the name is random.
    cp -- "$SECRET_CONFIG" "$secret_rules"

    if [[ -n "$database_lock" ]]; then
        lock_database LOCK_SH
        # Trivy sets this time last, but with --skip-db-update it accepts a database without it,
        # such as one that a stopped update left half unpacked.
        run jq -e '.DownloadedAt // "0001" | startswith("0001") | not' .cache/trivy/db/metadata.json > /dev/null || {
            printf 'ERROR: the shared vulnerability database is incomplete; run the scan again\n' >&2
            exit 1
        }
    fi
    # The layer cache on disk would reuse a layer that was a base layer, and so not searched for
    # secrets, in another image. Trivy colours its log when stdout is a terminal.
    NO_COLOR=1 run trivy image --config trivy.yaml ${extra_flags[@]+"${extra_flags[@]}"} --debug --cache-backend memory \
        --scanners vuln,secret --secret-config "$secret_rules" --pkg-types os,library \
        --severity HIGH,CRITICAL --exit-code 0 --format json --output "$full_report" "$image_ref" \
        2> "$scan_log" || scan_status=$?
    LC_ALL=C grep -av $'\tDEBUG\t' "$scan_log" >&2 || true
    [[ "$scan_status" -eq 0 ]] || exit "$scan_status"
    check_scan_log "$scan_log"

    run jq 'if .Results then .Results |= map(select(.Class != "os-pkgs")) else . end' "$full_report" > "$lib_report"
    run jq 'if .Results then .Results |= map(select(.Class == "os-pkgs")) else . end' "$full_report" > "$os_report"

    run trivy convert --config trivy.yaml --scanners vuln,secret \
        --format table --severity HIGH,CRITICAL --exit-code 1 "$lib_report"
    run trivy convert --config trivy.yaml --scanners vuln \
        --format table --severity HIGH --exit-code 0 "$os_report"
    run trivy convert --config trivy.yaml --scanners vuln \
        --format table --severity CRITICAL --exit-code 1 "$os_report"

    if [[ "$evidence" -eq 1 ]]; then
        finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        write_evidence "$image_ref" "$full_report" "$started" "$finished" ${extra_flags[@]+"${extra_flags[@]}"}
    fi
}

image_affected() {
    local name="$1" dockerfile="$2" diff_files="$3"
    local component="${dockerfile#images/}"
    component="${component%/Dockerfile}"
    [[ -n "$diff_files" ]] || return 1

    if grep -qE '^(mise\.toml|mise\.lock|trivy\.yaml|trivy-image-secrets\.yaml|trivy-secret\.yaml|\.trivyignore(\.yaml)?|\.dockerignore|tools/scripts/(scan-images\.sh|images\.py))$' <<< "$diff_files"; then
        return 0
    fi
    if grep -qE "^images/$component/" <<< "$diff_files"; then
        return 0
    fi
    case "$name" in
        unified-api)
            grep -qE '^(pyproject\.toml|uv\.lock|apps/core/pyproject\.toml|apps/sandbox-exec/pyproject\.toml|libs/db/pyproject\.toml|apps/core/unified_api/|libs/contracts/)' <<< "$diff_files" && return 0
            ;;
        platform-worker)
            grep -qE '^(pyproject\.toml|uv\.lock|apps/core/pyproject\.toml|apps/sandbox-exec/pyproject\.toml|apps/core/orchestrator/|apps/core/temporal_access/|libs/contracts/|libs/db/pyproject\.toml|libs/db/agent_director_db/)' <<< "$diff_files" && return 0
            ;;
        sandbox)
            grep -qE '^(pyproject\.toml|uv\.lock|apps/core/pyproject\.toml|apps/sandbox-exec/pyproject\.toml|libs/db/pyproject\.toml|apps/sandbox-exec/|libs/contracts/)' <<< "$diff_files" && return 0
            ;;
        db-migrator)
            grep -qE '^(pyproject\.toml|uv\.lock|apps/core/pyproject\.toml|apps/sandbox-exec/pyproject\.toml|libs/db/pyproject\.toml|libs/db/agent_director_db/|libs/contracts/)' <<< "$diff_files" && return 0
            ;;
        frontend)
            grep -qE '^(package\.json|pnpm-workspace\.yaml|pnpm-lock\.yaml|apps/ui/)' <<< "$diff_files" && return 0
            ;;
    esac
    return 1
}

scan_local() {
    if [[ -n "${SCAN_EVIDENCE_DIR+set}" ]]; then
        printf 'ERROR: scan-local writes no scan evidence; unset SCAN_EVIDENCE_DIR\n' >&2
        exit 2
    fi
    check_scan_settings
    local selection="${IMAGE:-${1:-affected}}"
    local diff_files=""
    if [[ "$selection" == "affected" ]]; then
        local base_ref committed_files dirty_files
        base_ref="$(git rev-parse --verify -q upstream/main 2>/dev/null || git rev-parse --verify -q origin/main 2>/dev/null || true)"
        if [[ -n "$base_ref" ]] \
            && committed_files="$(git diff --name-only "$base_ref"...HEAD 2>/dev/null)" \
            && dirty_files="$(git status --porcelain | awk '{print $NF}')"; then
            diff_files="$(printf '%s\n%s\n' "$committed_files" "$dirty_files" | awk 'NF' | sort -u)"
        else
            selection="all"
        fi
    fi

    local targets=()
    local matched=0
    local name dockerfile target component
    while IFS=$'\t' read -r name dockerfile target; do
        [[ -n "$name" ]] || continue
        component="${dockerfile#images/}"
        component="${component%/Dockerfile}"
        if [[ "$selection" == "all" || "$selection" == "$name" || "$selection" == "$component" || "$selection" == "images/$component" ]]; then
            matched=1
            targets+=("$name|$dockerfile|$target")
        elif [[ "$selection" == "affected" ]]; then
            matched=1
            if image_affected "$name" "$dockerfile" "$diff_files"; then
                targets+=("$name|$dockerfile|$target")
            fi
        fi
    done < <(run uv run --no-project tools/scripts/images.py --format tsv)

    [[ "$matched" -eq 1 ]] || {
        printf 'ERROR: Unknown image selection: %s\n' "$selection" >&2
        exit 2
    }
    if [[ "${#targets[@]}" -eq 0 ]]; then
        printf 'No image or runtime dependency files modified; skipping local container scans.\n'
        exit 0
    fi
    link_shared_database
    if [[ ! -f .cache/trivy/db/trivy.db ]]; then
        run trivy image --config trivy.yaml --download-db-only
    fi

    mkdir -p .cache/trivy/local-scans .cache/trivy/workers
    rm -f .cache/trivy/local-scans/*.log .cache/trivy/local-scans/*.status
    local pids=()
    local entry pid
    for entry in "${targets[@]}"; do
        IFS='|' read -r name dockerfile target <<< "$entry"
        (
            set -euo pipefail
            local tag="local-scan/$name:latest"
            local target_args=()
            if [[ -n "$target" ]]; then
                target_args=(--target "$target")
            fi
            local worker_cache=".cache/trivy/workers/$name"
            mkdir -p "$worker_cache"
            ln -sfn "$ROOT/.cache/trivy/db" "$worker_cache/db"
            if [[ -d "$ROOT/.cache/trivy/java-db" ]]; then
                ln -sfn "$ROOT/.cache/trivy/java-db" "$worker_cache/java-db"
            fi
            run docker buildx build -f "$dockerfile" --load ${target_args[@]+"${target_args[@]}"} -t "$tag" .
            IMAGE_REF="$tag" TRIVY_IMAGE_FLAGS="--cache-dir $worker_cache --skip-db-update --skip-java-db-update" scan_image
        ) > ".cache/trivy/local-scans/$name.log" 2>&1 &
        pid="$!"
        pids+=("$pid:$name")
        if [[ "${CI:-false}" == "true" ]]; then
            wait "$pid" || true
        fi
    done

    local failures=0 item
    for item in "${pids[@]}"; do
        pid="${item%%:*}"
        name="${item#*:}"
        if wait "$pid"; then
            printf 'PASS %-28s\n' "$name"
        else
            printf 'FAIL %-28s\n' "$name" >&2
            cat ".cache/trivy/local-scans/$name.log" >&2
            failures=$((failures + 1))
        fi
    done
    [[ "$failures" -eq 0 ]] || exit 1
}

cmd="${1:-}"
shift || true
case "$cmd" in
    scan-image)
        scan_image "$@"
        ;;
    scan-local)
        scan_local "$@"
        ;;
    *)
        printf 'Usage: tools/scripts/scan-images.sh scan-image|scan-local [args...]\n' >&2
        exit 2
        ;;
esac
