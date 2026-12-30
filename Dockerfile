# syntax=docker/dockerfile:1

# ---- Stage 1: Build wheel/virtualenv ----
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY app ./app
COPY crag ./crag
COPY scanner ./scanner
COPY db ./db

RUN pip install --upgrade pip && \
    pip install .

# ---- Stage 2: Minimal non-root runtime ----
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="FOSS-CHERUB" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.description="Local-first AI security scanner, PR commit-range reviewer, and Textual TUI" \
      org.opencontainers.image.licenses="MIT"

# Git is required for read-only commit-range blob and diff inspection.
RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create non-root user (UID/GID 1000 matches typical host bind-mounts on Linux).
RUN groupadd --gid 1000 cherub && \
    useradd --uid 1000 --gid cherub --create-home --home-dir /home/cherub --shell /bin/sh cherub && \
    mkdir -p /workspace /app/examples/workflows /home/cherub/.config/foss-cherub /home/cherub/.local/share/foss-cherub && \
    chown -R cherub:cherub /home/cherub /workspace

COPY --from=builder /opt/venv /opt/venv
COPY examples/workflows/foss-cherub.yml /app/examples/workflows/foss-cherub.yml

ENV PATH="/opt/venv/bin:$PATH" \
    HOME=/home/cherub \
    XDG_CONFIG_HOME=/home/cherub/.config \
    XDG_DATA_HOME=/home/cherub/.local/share \
    FOSS_CHERUB_AUTHORIZED_ROOTS=/workspace \
    FOSS_CHERUB_WORKFLOW_TEMPLATE=/app/examples/workflows/foss-cherub.yml \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TERM=xterm-256color \
    COLORTERM=truecolor \
    # Allow read-only git inspection on bind-mounted host repos owned by another UID.
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=safe.directory \
    GIT_CONFIG_VALUE_0=/workspace

USER cherub
WORKDIR /workspace

ENTRYPOINT ["foss-cherub"]
CMD ["menu"]
