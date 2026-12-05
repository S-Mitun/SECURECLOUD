# ==============================================================================
# SecureCloud - Production Multi-Stage Dockerfile
# One container serves the React SPA and the FastAPI API on $PORT.
# Works on Render (free web service), Fly.io, Koyeb, Railway, or plain Docker.
# ==============================================================================

# --- Stage 1: Build frontend assets ---
FROM node:26-alpine AS frontend-builder
WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# --- Stage 2: Python runtime ---
FROM python:3.15-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ENVIRONMENT=production \
    HOST=0.0.0.0 \
    PORT=8000 \
    DATA_DIR=/app/data \
    MPLBACKEND=Agg

WORKDIR /app

# libgomp1 is required by LightGBM at runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 libpq5 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --upgrade pip && pip install -r backend/requirements.txt

# Application code and the trained ML model artefacts
COPY backend/ ./backend/
COPY ml/ ./ml/
COPY scanner/ ./scanner/
COPY demo_test_files/ ./demo_test_files/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

# Run as an unprivileged user; DATA_DIR holds SQLite + local object storage
# (mount a persistent disk here, or use DATABASE_URL + S3_* for durable state).
RUN useradd --create-home --uid 10001 securecloud \
    && mkdir -p /app/data/storage \
    && chown -R securecloud:securecloud /app
USER securecloud

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz', timeout=4)" || exit 1

CMD ["python", "backend/run.py"]
