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
RUN uv sync --locked --python "${PYTHON_VERSION}" --package agent-director-db --extra ops --no-install-workspace --no-dev && \
    rm -rf /opt/python/*/lib/python*/site-packages/pip* /opt/python/*/lib/python*/site-packages/setuptools* /opt/python/*/bin/pip*
COPY libs/db/agent_director_db/ ./agent_director_db/
COPY libs/contracts/contracts/ ./contracts/

# Throwaway stage: the download tooling never reaches the runtime image.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS keyring
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gpg && \
    curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /pgdg.asc && \
    gpg --show-keys --with-colons /pgdg.asc | grep -q '^fpr:::::::::B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8:' && \
    gpg --dearmor -o /pgdg.gpg /pgdg.asc

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# PGDG also carries libpq5 19, and its revision string differs from the client's, so each is pinned on its own.
# renovate: datasource=deb depName=postgresql-client-18 versioning=deb
ARG PG_CLIENT_VERSION=18.7-1.pgdg13+5
# renovate: datasource=deb depName=libpq5 versioning=deb
ARG LIBPQ_VERSION=18.7-1.pgdg13+2
# renovate: datasource=deb depName=ca-certificates versioning=deb
ARG CA_CERTIFICATES_VERSION=20250419+deb13u1
COPY --from=keyring /pgdg.gpg /usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg
RUN apt-get update && \
    apt-get install -y --no-install-recommends "ca-certificates=${CA_CERTIFICATES_VERSION}" && \
    printf 'deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main\n' > /etc/apt/sources.list.d/pgdg.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends "postgresql-client-18=${PG_CLIENT_VERSION}" "libpq5=${LIBPQ_VERSION}" && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*
WORKDIR /app
COPY --from=builder /opt/python /opt/python
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/agent_director_db /app/agent_director_db
COPY --from=builder /app/contracts /app/contracts
COPY --chmod=0755 images/db-migrator/director-db /usr/local/bin/director-db
# The packages sit in /app and are not installed, so PYTHONPATH names them. Python runs with -P, which keeps the
# current directory off sys.path: a command run from a bundle directory must not import modules from it.
ENV PATH="/app/.venv/bin:$PATH" PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 HOME=/tmp TMPDIR=/tmp
USER 65532:65532
# Keys, credentials, signers and recipients arrive through env and mounts at run time.
ENTRYPOINT ["python", "-P", "-m", "agent_director_db.cli"]
CMD ["upgrade"]
