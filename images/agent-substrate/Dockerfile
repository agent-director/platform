# Single source of truth for upstream tracking
# renovate: datasource=github-tags depName=agent-substrate/substrate
ARG AGENT_SUBSTRATE_VERSION=v1.0.1

# Builder stage
FROM docker.io/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS builder

# A global ARG is visible inside a stage only once the stage re-declares it
ARG AGENT_SUBSTRATE_VERSION

WORKDIR /build
# Clone the upstream agent-substrate repository
RUN git clone --depth 1 -b ${AGENT_SUBSTRATE_VERSION} https://github.com/agent-substrate/substrate.git .

# Pin the toolchain to the builder image; AGENT_SUBSTRATE_VERSION and the builder image must be bumped together when upstream's Go toolchain advances
ENV GOTOOLCHAIN=local

# Build the binaries; go mod vendor is required because upstream commits vendor/ and CVE pins would otherwise cause inconsistent vendoring
RUN go get golang.org/x/net@v0.64.0 github.com/go-jose/go-jose/v4@v4.1.6 github.com/openfga/openfga@v1.23.0 && go mod tidy && go mod vendor && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/ateapi ./cmd/ateapi && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/atecontroller ./cmd/atecontroller && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/objectstore-plugin ./cmd/objectstore-plugin

RUN echo "substrate:x:10001:10001::/home/substrate:/sbin/nologin" > /out/passwd && \
    echo "substrate:x:10001:" > /out/group

# ateapi image
FROM scratch AS ateapi
ARG AGENT_SUBSTRATE_VERSION
LABEL io.agent-director.upstream-version="${AGENT_SUBSTRATE_VERSION}"
COPY --from=builder /out/passwd /etc/passwd
COPY --from=builder /out/group /etc/group
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/ateapi /usr/local/bin/ateapi
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ateapi"]

# atecontroller image
FROM scratch AS atecontroller
ARG AGENT_SUBSTRATE_VERSION
LABEL io.agent-director.upstream-version="${AGENT_SUBSTRATE_VERSION}"
COPY --from=builder /out/passwd /etc/passwd
COPY --from=builder /out/group /etc/group
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/atecontroller /usr/local/bin/atecontroller
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/atecontroller"]

# objectstore-plugin image
FROM scratch AS objectstore-plugin
ARG AGENT_SUBSTRATE_VERSION
LABEL io.agent-director.upstream-version="${AGENT_SUBSTRATE_VERSION}"
COPY --from=builder /out/passwd /etc/passwd
COPY --from=builder /out/group /etc/group
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/objectstore-plugin /usr/local/bin/objectstore-plugin
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/objectstore-plugin"]
