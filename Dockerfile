# Security Gate: web app + scan engine in one image.
# Build from the repository root:  docker build -t security-gate .
# Run:                             docker run -p 8000:8000 security-gate   ->  http://localhost:8000

# --- 1. build the web UI (React + Vite) -------------------------------------------------------------
FROM node:20-slim AS ui
WORKDIR /ui
COPY scanner/web-ui/package.json scanner/web-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY scanner/web-ui/ ./
# vite.config.js writes to ../src/scanner/web/static
RUN mkdir -p /src/scanner/web && npm run build

# --- 2. the Python app --------------------------------------------------------------------------------
FROM python:3.14-slim AS app
# git: only `git ls-remote` (to find which commit a branch or tag points to); the code itself comes as a tarball
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app
# dependencies first (cached layer), exactly as locked
COPY scanner/pyproject.toml scanner/uv.lock scanner/README.md ./
RUN uv sync --frozen --no-dev --no-install-project
# then the code, with the built UI dropped into the package
COPY scanner/src ./src
COPY --from=ui /src/scanner/web/static ./src/scanner/web/static
RUN uv sync --frozen --no-dev --no-editable && rm -rf /root/.cache

# the built-in demo app (read-only; it is only ever read, never run)
COPY vulncart /app/vulncart

# run as an unprivileged user; scans and the job store live in /data
RUN useradd --system --uid 10001 --home-dir /data --create-home gate \
 && mkdir -p /state && chown gate:gate /state
COPY start.sh /app/start.sh
USER gate
# accounts and scan history live on a persistent volume mounted at /state (Feature 15)
ENV SCANNER_STATE_DIR=/state \
    SCANNER_DATA_DIR=/data/web \
    SCANNER_CACHE_DIR=/data/cache \
    SCANNER_DEMO_DIR=/app/vulncart \
    TRUST_PROXY_HOPS=1 \
    CLIENT_IP_HEADER=x-real-ip \
    PORT=8000
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz',timeout=4)"

# one process: the job store and the two scan workers live inside it
CMD ["sh", "/app/start.sh"]
