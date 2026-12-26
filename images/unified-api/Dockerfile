# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM ghcr.io/astral-sh/uv:0.13.10-trixie-slim@sha256:8b48445a9a356d395bc87d0cc15d6a65e91e67424562f6de9fdcd6205ac3f040 AS builder

# renovate: datasource=python-version depName=python
ARG PYTHON_VERSION=3.14.10
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_INSTALL_DIR=/opt/python
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY apps/core/pyproject.toml ./apps/core/pyproject.toml
COPY apps/sandbox-exec/pyproject.toml ./apps/sandbox-exec/pyproject.toml
COPY libs/contracts/pyproject.toml ./libs/contracts/pyproject.toml
COPY libs/db/pyproject.toml ./libs/db/pyproject.toml
RUN uv sync --locked --python "${PYTHON_VERSION}" --package agent-director-core --no-install-workspace --no-dev && \
    rm -rf /opt/python/*/lib/python*/site-packages/pip* /opt/python/*/lib/python*/site-packages/setuptools* /opt/python/*/bin/pip* \
      /app/.venv/lib/python*/site-packages/temporalio/bridge/sdk-core/Cargo.lock
COPY apps/core/unified_api/ ./unified_api/
COPY libs/contracts/contracts/ ./contracts/

FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
WORKDIR /app
COPY --from=builder /opt/python /opt/python
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/unified_api /app/unified_api
COPY --from=builder /app/contracts /app/contracts
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
# Uvicorn consumes UVICORN_PORT; Helm owns the listener port.
ENTRYPOINT ["uvicorn", "unified_api.main:app", "--host", "0.0.0.0"]
