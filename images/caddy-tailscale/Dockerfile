FROM caddy:2.11.9-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder

# renovate: datasource=go depName=github.com/tailscale/caddy-tailscale
ARG CADDY_TAILSCALE_VERSION=v0.0.0-20261209051128-6aee672bb174
# renovate: datasource=go depName=github.com/corazawaf/coraza-caddy/v2
ARG CORAZA_CADDY_VERSION=v2.7.0
# renovate: datasource=go depName=github.com/mholt/caddy-ratelimit
ARG CADDY_RATELIMIT_VERSION=v0.1.0
# The release that Caddy selects uses go-jose v3, which has unfixed advisories; this one uses v4.
# The replacement applies only to that release. Remove both arguments and --replace once Caddy
# selects a newer one.
ARG SMALLSTEP_CERTIFICATES_REPLACED=v0.30.2
ARG SMALLSTEP_CERTIFICATES_VERSION=v0.31.0

# The builder image asks xcaddy for a file capability, which makes the binary unexecutable once a pod drops all capabilities.
# hadolint ignore=DL3018
RUN apk add --no-cache mailcap && \
    XCADDY_SETCAP=0 xcaddy build --output /usr/bin/caddy \
    --with "github.com/tailscale/caddy-tailscale@${CADDY_TAILSCALE_VERSION}" \
    --with "github.com/corazawaf/coraza-caddy/v2@${CORAZA_CADDY_VERSION}" \
    --with "github.com/mholt/caddy-ratelimit@${CADDY_RATELIMIT_VERSION}" \
    --replace "github.com/smallstep/certificates@${SMALLSTEP_CERTIFICATES_REPLACED}=github.com/smallstep/certificates@${SMALLSTEP_CERTIFICATES_VERSION}"
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN command -v getcap && caps="$(getcap /usr/bin/caddy)" && test -z "$caps" && /usr/bin/caddy version && /usr/bin/caddy list-modules | grep tailscale && /usr/bin/caddy list-modules | grep "\.waf" && /usr/bin/caddy list-modules | grep rate_limit
# Fails with the matching line when go-jose v3 is in the binary.
RUN info="$(/usr/bin/caddy build-info)" && ! echo "$info" | grep go-jose/go-jose/v3

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /etc/mime.types /etc/mime.types
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
USER 10001:10001
CMD ["/usr/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
