# syntax=docker/dockerfile:1.7

# -----------------------------------------------------------------------------
# Stage 1: Builder — resolve locked dependencies with uv into an isolated venv
# -----------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Install third-party dependencies first for optimal layer caching
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project

# Install VeriShift package non-editably so runtime image needs no source tree
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# -----------------------------------------------------------------------------
# Stage 2: Hardened non-root runtime for self-hosted CI & air-gapped runners
# -----------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="VeriShift" \
      org.opencontainers.image.description="Self-evolving, pluggable app improvement, security & verification engine" \
      org.opencontainers.image.source="https://github.com/akashdoshi5/VeriShift" \
      org.opencontainers.image.licenses="Apache-2.0"

# Install minimal runtime deps: git (for Drift Gate) and ca-certificates (TLS)
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 verishift \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin verishift \
    && mkdir -p /workspace \
    && chown 10001:10001 /workspace

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp"

# Allow Git Drift Gate to inspect bind-mounted workspaces owned by host CI UIDs
RUN git config --system --add safe.directory '*'

WORKDIR /workspace
USER 10001:10001

ENTRYPOINT ["verishift"]
CMD ["--help"]
