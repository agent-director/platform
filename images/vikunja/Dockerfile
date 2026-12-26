# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Vikunja API without the web UI, built from the upstream tag. The result is an unmodified
# AGPL-3.0-or-later build of that tag. The source is at the upstream-source label.
# renovate: datasource=github-tags depName=go-vikunja/vikunja
ARG VIKUNJA_VERSION=v2.9.1
# Commit of that tag. A tag can be moved; the build fails when it no longer points here.
ARG VIKUNJA_COMMIT=69a5f97cf68a876a313444642949f3c3f8d12138
# Newest migration ID and number of migrations in that version. The build fails when they are wrong.
# The platform chart's helper platform.vikunjaMigrations (charts/platform/templates/_helpers.tpl) holds the same two values.
ARG VIKUNJA_MIGRATION_HEAD=20261217124827
ARG VIKUNJA_MIGRATION_COUNT=170

FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS builder
ARG VIKUNJA_VERSION
ARG VIKUNJA_COMMIT
ARG VIKUNJA_MIGRATION_HEAD
ARG VIKUNJA_MIGRATION_COUNT
SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
WORKDIR /build
# The clone ends with ";" and not "&&": a failed clone then stops the build with git's own error.
RUN git clone --depth 1 -b "${VIKUNJA_VERSION}" https://github.com/go-vikunja/vikunja.git . ; \
    commit="$(git rev-parse HEAD)"; \
    if [[ "$commit" != "$VIKUNJA_COMMIT" ]]; then echo "${VIKUNJA_VERSION} is commit $commit; set VIKUNJA_COMMIT=$commit in this Dockerfile" >&2; exit 1; fi
# Go must not download another toolchain: the builder image above decides which Go compiles Vikunja.
ENV GOTOOLCHAIN=local
RUN ids="$(find pkg/migration -maxdepth 1 -name '*.go' -printf '%f\n' | grep -E '^[0-9]{14}\.go$' | cut -c1-14 | sort)"; \
    head="$(tail -n 1 <<< "$ids")"; count="$(wc -l <<< "$ids")"; \
    if [[ "$head" != "$VIKUNJA_MIGRATION_HEAD" || "$count" != "$VIKUNJA_MIGRATION_COUNT" ]]; then \
      echo "set VIKUNJA_MIGRATION_HEAD=$head VIKUNJA_MIGRATION_COUNT=$count in this Dockerfile and in the platform.vikunjaMigrations helper of the platform chart" >&2; exit 1; \
    fi
# go:embed needs at least one file; without index.html no web UI can be served.
# No -trimpath and no VCS stamping: both hide the release version from vulnerability scanners.
# The cache mounts keep more than 1 GB of Go caches out of the layer that CI exports to its build cache.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p frontend/dist && touch frontend/dist/.api-only && \
    CGO_ENABLED=1 GOOS=linux go build -buildvcs=false -tags osusergo,netgo,sqlite_omit_load_extension \
      -ldflags "-s -w -linkmode external -extldflags -static -X code.vikunja.io/api/pkg/version.Version=${VIKUNJA_VERSION}" \
      -o /out/vikunja .

FROM scratch
ARG VIKUNJA_VERSION
LABEL io.agent-director.upstream-version="${VIKUNJA_VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      io.agent-director.upstream-source="https://github.com/go-vikunja/vikunja/tree/${VIKUNJA_VERSION}"
COPY --from=builder /build/LICENSE /licenses/vikunja/LICENSE
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/vikunja /usr/local/bin/vikunja
# Upstream's image sets this to mitigate CVE-2026-98432, a use-after-free in the kernel's IPv4 TCP
# code, by not opening MPTCP listeners. Remove it when upstream does.
ENV GODEBUG=multipathtcp=0
USER 10001:10001
STOPSIGNAL SIGINT
EXPOSE 3456
ENTRYPOINT ["/usr/local/bin/vikunja"]
CMD ["web"]
