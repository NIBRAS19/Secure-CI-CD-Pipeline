# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: Builder — install pinned Python dependencies into isolated venv
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN python -m venv /opt/venv
COPY app/requirements.txt ./requirements.txt
RUN /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: Minimal non-root runtime image (passes Checkov CKV_DOCKER_*)
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

# APP_ENV="production" fails closed on startup unless API_KEY is injected at
# runtime (via AWS Secrets Manager in ECS or `-e API_KEY=...` in Docker).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    APP_ENV="production" \
    HOST="0.0.0.0" \
    PORT="8000" \
    DATABASE_URL="sqlite:////tmp/tasks.db" \
    EXPORT_DIR="/tmp/exports" \
    ENABLE_DOCS="false"

RUN groupadd --gid 10001 --system appgroup \
    && useradd --uid 10001 --gid 10001 --system --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv
COPY --chown=10001:10001 app/__init__.py ./app/__init__.py
COPY --chown=10001:10001 app/main.py ./app/main.py
COPY --chown=10001:10001 app/security.py ./app/security.py
COPY --chown=10001:10001 app/db.py ./app/db.py

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers"]
