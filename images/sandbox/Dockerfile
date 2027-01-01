# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM ghcr.io/astral-sh/uv:0.13.10-trixie-slim@sha256:8b48445a9a356d395bc87d0cc15d6a65e91e67424562f6de9fdcd6205ac3f040 AS builder
# renovate: datasource=python-version depName=python
ARG PYTHON_VERSION=3.14.10
ENV UV_PYTHON_INSTALL_DIR=/opt/python
COPY apps/sandbox-exec/sandbox_exec /opt/agent-director/lib/sandbox_exec
COPY apps/sandbox-exec/pyproject.toml /opt/agent-director/lib/pyproject.toml
COPY --chmod=0755 images/sandbox/sandbox-exec /opt/agent-director/bin/sandbox-exec
RUN uv python install --compile-bytecode "${PYTHON_VERSION}" && \
    ln -s "$(uv python find "${PYTHON_VERSION}")" /opt/agent-director/bin/python3 && \
    /opt/agent-director/bin/python3 -m compileall -q /opt/agent-director/lib && \
    rm -rf /opt/python/*/lib/python*/site-packages/pip* /opt/python/*/lib/python*/site-packages/setuptools* /opt/python/*/bin/pip*

FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
WORKDIR /app
COPY --from=builder /opt/python /opt/python
COPY --from=builder /opt/agent-director /opt/agent-director
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/opt/agent-director/bin/sandbox-exec"]
CMD ["version"]
