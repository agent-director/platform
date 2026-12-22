#!/usr/bin/env bash
# Scans local container images with Trivy and fails when any has a HIGH or CRITICAL
# vulnerability that has a fix available (or a secret). All images are scanned even
# when an earlier one fails. Usage: scan-local.sh IMAGE [IMAGE...]
set -euo pipefail

if [ "$#" -eq 0 ]; then
    printf 'usage: scan-local.sh IMAGE [IMAGE...]\n' >&2
    exit 2
fi

if ! command -v trivy > /dev/null 2>&1; then
    printf 'scan-local: trivy is not installed. Install it (see https://trivy.dev; on macOS: brew install trivy) and run again.\n' >&2
    exit 2
fi

failures=0
for image in "$@"; do
    printf 'Scanning %s\n' "$image"
    if ! trivy image \
        --image-src docker \
        --scanners vuln,secret \
        --pkg-types os,library \
        --severity HIGH,CRITICAL \
        --ignore-unfixed \
        --exit-code 1 \
        --no-progress \
        "$image"; then
        printf 'scan-local: findings or a scan error for %s\n' "$image" >&2
        failures=$((failures + 1))
    fi
done

if [ "$failures" -ne 0 ]; then
    printf 'scan-local: %d image(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'All images are clean.\n'
