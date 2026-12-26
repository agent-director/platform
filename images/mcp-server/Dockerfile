# Placeholder Dockerfile for all microservices
# To be replaced with actual multi-stage builds in the next epic.
FROM ghcr.io/astral-sh/uv:0.13.10-trixie-slim@sha256:8b48445a9a356d395bc87d0cc15d6a65e91e67424562f6de9fdcd6205ac3f040 AS builder
# renovate: datasource=python-version depName=python
ARG PYTHON_VERSION=3.14.10
ENV UV_PYTHON_INSTALL_DIR=/opt/python
WORKDIR /app
RUN uv venv --python "${PYTHON_VERSION}" /app/.venv && \
    rm -rf /opt/python/*/lib/python*/site-packages/pip* /opt/python/*/lib/python*/site-packages/setuptools* /opt/python/*/bin/pip*

FROM gcr.io/distroless/base-debian13@sha256:923cd61432dc06a56a66d41059814c462411d341c2e5aec92f3f281667a6dd69
WORKDIR /app
COPY --from=builder /opt/python /opt/python
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"
USER 65532:65532
LABEL io.agent-director.status="placeholder"

# Keep the container running using native Python (no shell available in distroless)
ENTRYPOINT ["python", "-c", "import time; print('Microservice stub running...', flush=True); time.sleep(3600000)"]
