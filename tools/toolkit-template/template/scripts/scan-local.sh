#!/usr/bin/env bash
# Scans local container images with Trivy and fails when any has a HIGH or CRITICAL
# vulnerability that has a fix available (or a secret). All images are scanned even
# when an earlier one fails. Usage: scan-local.sh IMAGE [IMAGE...]
#
# A scan also fails when Trivy could not read everything, and it refuses settings that
# could change the findings without the result saying so.
set -euo pipefail

SECRET_CONFIG="trivy-image-secrets.yaml"

scan_error() {
    printf 'scan-local: %s\n' "$1" >&2
    exit 1
}

check_scan_settings() {
    local name directory
    # Trivy ignores a missing file and goes back to its defaults, which leave out many paths.
    [[ -f "$ROOT/$SECRET_CONFIG" ]] || scan_error "$SECRET_CONFIG is missing"
    for name in $(compgen -e TRIVY_ || true); do
        [[ "$name" == TRIVY_CACHE_DIR ]] ||
            scan_error "an image scan does not support the exported variable $name"
    done
    # Trivy loads these from the working directory without a flag.
    for directory in "$PWD" "$ROOT"; do
        for name in .trivyignore trivy-secret.yaml trivy.yaml; do
            [[ ! -e "$directory/$name" && ! -L "$directory/$name" ]] ||
                scan_error "an image scan does not support the file $name"
        done
    done
}

# Trivy only logs a package list that it cannot read, and reports no finding for it. Any warning
# or error therefore fails the scan, except these advisories, after which Trivy still reads all.
check_scan_log() {
    local tab=$'\t' matched="" trouble="" match_rc=0 filter_rc=0
    LC_ALL=C grep -aq "${tab}DEBUG$tab" "$1" || {
        printf 'scan-local: the log of Trivy has an unknown format\n' >&2
        return 1
    }
    matched="$(LC_ALL=C grep -aE "$tab(WARN|ERROR)$tab|${tab}DEBUG$tab(\[[^]]*\] )?(Walk error|Analysis error)" "$1")" || match_rc=$?
    if [[ "$match_rc" -gt 1 ]]; then
        printf 'scan-local: failed to inspect Trivy log (grep exit %d)\n' "$match_rc" >&2
        return 1
    fi
    if [[ "$match_rc" -eq 0 ]]; then
        trouble="$(printf '%s\n' "$matched" | LC_ALL=C grep -avE \
            "^[^${tab}]+${tab}WARN${tab}(Using severities from other vendors|\[secret\] The size of the scanned file is too large\.|Third-party SBOM may lead to inaccurate vulnerability detection|Recommend using Trivy to generate SBOMs)")" || filter_rc=$?
        if [[ "$filter_rc" -gt 1 ]]; then
            printf 'scan-local: failed to filter Trivy log (grep exit %d)\n' "$filter_rc" >&2
            return 1
        fi
    fi
    [[ -z "$trouble" ]] || {
        printf '%s\n' "$trouble" >&2
        printf 'scan-local: Trivy could not read everything in the image, see the lines above\n' >&2
        return 1
    }
}

if [ "$#" -eq 0 ]; then
    printf 'usage: scan-local.sh IMAGE [IMAGE...]\n' >&2
    exit 2
fi

for image in "$@"; do
    if [[ -z "$image" || "$image" == -* ]]; then
        printf 'scan-local: invalid image name: %s\n' "$image" >&2
        exit 2
    fi
done

if ! command -v trivy > /dev/null 2>&1; then
    printf 'scan-local: trivy is not installed. Install it (see https://trivy.dev; on macOS: brew install trivy) and run again.\n' >&2
    exit 2
fi

# With an exported CDPATH, cd could print the directory or go to another one.
ROOT="$(CDPATH="" cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check_scan_settings

secret_rules=""
scan_log=""
trap 'rm -f -- "$secret_rules" "$scan_log"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# macOS replaces only trailing X characters, so the names have no suffix.
secret_rules="$(mktemp "${TMPDIR:-/tmp}/scan-local-secrets.XXXXXXXX")"
scan_log="$(mktemp "${TMPDIR:-/tmp}/scan-local-log.XXXXXXXX")"
# Trivy skips a root file of the image that has the name of the rules file, so the name is random.
cp -- "$ROOT/$SECRET_CONFIG" "$secret_rules"

failures=0
for image in "$@"; do
    printf 'Scanning %s\n' "$image"
    scan_status=0
    # The layer cache on disk would reuse a layer that was a base layer, and so not searched for
    # secrets, in another image. Trivy colours its log when stdout is a terminal.
    NO_COLOR=1 trivy image \
        --image-src docker \
        --debug \
        --cache-backend memory \
        --scanners vuln,secret \
        --secret-config "$secret_rules" \
        --pkg-types os,library \
        --severity HIGH,CRITICAL \
        --ignore-unfixed \
        --exit-code 1 \
        --no-progress \
        -- "$image" 2> "$scan_log" || scan_status=$?
    LC_ALL=C grep -av $'\tDEBUG\t' "$scan_log" >&2 || true
    if [ "$scan_status" -ne 0 ] || ! check_scan_log "$scan_log"; then
        printf 'scan-local: findings or a scan error for %s\n' "$image" >&2
        failures=$((failures + 1))
    fi
done

if [ "$failures" -ne 0 ]; then
    printf 'scan-local: %d image(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'All images are clean.\n'
