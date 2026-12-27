# Nexus worker image. Build from the repository root with `make build-image`.
# Run it with a read-only root filesystem, all capabilities dropped and a writable
# /tmp (an emptyDir or tmpfs that uid 65532 can write, with a size limit). HOME and
# TMPDIR point there and not to /workspace, the shared volume of a task, which may be
# mounted read-only.
FROM python:3.14-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS builder

# The runtime stage uses the same base image, so the venv's interpreter link stays valid.
ENV UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /bin/uv

# Dependencies first, so editing source does not reinstall them. `dev` is left out;
# every other dependency group, including `toolkit`, is installed.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project --no-editable
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.14-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76

# The runtime has no package installer: remove pip, and the wheel that
# `python -m ensurepip` would reinstall it from.
RUN python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.*/ensurepip/_bundled /usr/local/bin/pip*

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv

ENV PATH=/app/.venv/bin:$PATH \
    HOME=/tmp \
    TMPDIR=/tmp \
    PYTHONSAFEPATH=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 65532:65532

ENTRYPOINT ["toolkit-nexus-worker"]
