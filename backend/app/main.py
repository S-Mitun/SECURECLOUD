"""
SecureCloud - FastAPI Application Root
"Secure Storage. Intelligent Protection."
"""

import os
import time
import uuid
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, FileResponse

from backend.app.config import (
    BASE_DIR, ML_DIR, CORS_ORIGINS, APP_VERSION, ENVIRONMENT, IS_PRODUCTION,
    HOSTING_PLATFORM, PUBLIC_BASE_URL, DEMO_INLINE_CODES, SMTP_ENABLED, S3_ENABLED,
)
from backend.app.database import engine, init_db
from backend.app.services.telemetry_service import increment_request_count

from backend.app.api.auth import router as auth_router
from backend.app.api.files import router as files_router
from backend.app.api.shares import router as shares_router
from backend.app.api.confidential import router as confidential_router
from backend.app.api.recycle_bin import router as recycle_bin_router
from backend.app.api.ml import router as ml_router
from backend.app.api.soc import router as soc_router
from backend.app.api.telemetry import router as telemetry_router
from backend.app.api.reports import router as reports_router
from backend.app.api.notifications import router as notifications_router

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("securecloud")

_STARTED_AT = time.time()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    logger.info(
        "SecureCloud %s started (env=%s, platform=%s, demo_inline_codes=%s, smtp=%s)",
        APP_VERSION, ENVIRONMENT, HOSTING_PLATFORM, DEMO_INLINE_CODES, SMTP_ENABLED,
    )
    yield


app = FastAPI(
    title="SecureCloud - Threat Detection & Security Intelligence Engine",
    description="Security-first cloud storage with multi-layer file scanning, explainable ML threat scoring and a SOC console.",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url=None,
)

# ---------------------------------------------------------------------------
# CORS: the SPA is served from the same origin in production, so this only
# matters for local Vite dev and for any extra origins listed in CORS_ORIGINS.
# ---------------------------------------------------------------------------
cors_origins_list = [
    "http://localhost:5173", "http://127.0.0.1:5173",
    "http://localhost:8000", "http://127.0.0.1:8000",
]
if PUBLIC_BASE_URL:
    cors_origins_list.append(PUBLIC_BASE_URL)
if CORS_ORIGINS:
    cors_origins_list.extend(o.strip().rstrip("/") for o in CORS_ORIGINS.split(",") if o.strip())

app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins_list,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Share-Token", "X-Request-ID"],
    expose_headers=["Content-Disposition", "X-Request-ID"],
)

# The SPA loads fonts from Google; everything else is same-origin, except that
# S3-backed media is served via presigned redirects to the bucket's HTTPS origin.
_MEDIA_SOURCES = "'self' data: blob:" + (" https:" if S3_ENABLED else "")
SPA_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    f"img-src {_MEDIA_SOURCES}; "
    f"media-src {_MEDIA_SOURCES}; "
    f"frame-src {_MEDIA_SOURCES}; "
    "connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
)


@app.middleware("http")
async def security_and_telemetry_middleware(request: Request, call_next):
    increment_request_count()
    request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Unhandled error [%s] %s %s", request_id, request.method, request.url.path)
        response = JSONResponse(status_code=500, content={"detail": "Internal server error.", "request_id": request_id})

    response.headers["X-Request-ID"] = request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if IS_PRODUCTION:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("text/html") and not request.url.path.startswith("/docs"):
        response.headers.setdefault("Content-Security-Policy", SPA_CSP)

    elapsed_ms = (time.perf_counter() - started) * 1000
    if request.url.path.startswith("/api/") and (response.status_code >= 500 or elapsed_ms > 2000):
        logger.warning("[%s] %s %s -> %s in %.0fms", request_id, request.method, request.url.path, response.status_code, elapsed_ms)
    return response


for router in (
    auth_router, files_router, shares_router, confidential_router, recycle_bin_router,
    ml_router, soc_router, telemetry_router, reports_router, notifications_router,
):
    app.include_router(router)

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def _health_payload():
    from sqlalchemy import text
    from backend.app.services.storage_service import get_active_storage_info
    from scanner.scanner_service import unified_scanner

    db_status = "AVAILABLE"
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as e:
        db_status = f"DEGRADED ({type(e).__name__})"

    storage_info = get_active_storage_info()
    provider_name = storage_info.get("provider", "")
    healthy = storage_info.get("is_healthy")
    if provider_name.startswith("S3"):
        storage_status = "S3 AVAILABLE" if healthy else "S3 DEGRADED"
    elif provider_name.startswith("Database"):
        storage_status = "DATABASE AVAILABLE" if healthy else "DATABASE DEGRADED"
    else:
        storage_status = "LOCAL FALLBACK"
    durable = storage_status in ("S3 AVAILABLE", "DATABASE AVAILABLE")

    ml_status = "AVAILABLE" if (ML_DIR / "models" / "active_model.joblib").exists() else "UNAVAILABLE"

    clam_avail = unified_scanner.clamav.is_available()
    core_ok = db_status == "AVAILABLE" and ml_status == "AVAILABLE"

    return {
        "status": "ok" if db_status == "AVAILABLE" else "degraded",
        # HEALTHY = database + ML available. ClamAV is optional and reported separately.
        "health": "HEALTHY" if core_ok else "DEGRADED",
        "version": APP_VERSION,
        # Deployed git commit (Render sets RENDER_GIT_COMMIT; GIT_COMMIT for other hosts).
        # CI waits for this to match the pushed SHA before running live smoke tests.
        "commit": (os.getenv("RENDER_GIT_COMMIT") or os.getenv("GIT_COMMIT") or "unknown")[:40],
        "environment": ENVIRONMENT,
        "platform": HOSTING_PLATFORM,
        "uptime_seconds": int(time.time() - _STARTED_AT),
        "database": db_status,
        "database_engine": engine.dialect.name,
        # True only when both records and file bytes survive restarts/redeploys.
        "persistent_data": engine.dialect.name != "sqlite" and durable,
        "storage": storage_status,
        "ml": ml_status,
        "scanner": "Signature scanner active." if clam_avail else "Signature scanner unavailable; static/ML analysis continued.",
        "scanner_status": "AVAILABLE" if clam_avail else "UNAVAILABLE",
        "two_factor_delivery": "email" if SMTP_ENABLED else ("demo-inline" if DEMO_INLINE_CODES else "disabled"),
        "storage_details": {
            "mode": storage_info.get("provider", "local"),
            "is_persistent_cloud": durable,
            "detail": storage_info.get("detail", ""),
        },
    }


@app.get("/health")
@app.get("/api/health")
def health_check():
    """Honest operational status of database, storage, ML engine and malware scanner (no secrets)."""
    payload = _health_payload()
    return JSONResponse(status_code=200 if payload["status"] == "ok" else 503, content=payload)


@app.get("/healthz", include_in_schema=False)
def liveness():
    """Cheap liveness probe for container platforms (no DB round-trip)."""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Single-page app
# ---------------------------------------------------------------------------
frontend_dir = BASE_DIR / "frontend"
dist_dir = frontend_dir / "dist"

if (dist_dir / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(dist_dir / "assets")), name="assets")


def _spa_index():
    index = dist_dir / "index.html"
    if index.exists():
        return FileResponse(str(index), headers={"Cache-Control": "no-cache"})
    return JSONResponse(
        status_code=503,
        content={"detail": "Frontend bundle not built. Run `npm --prefix frontend run build` or use the Vite dev server on :5173."},
    )


@app.get("/", include_in_schema=False)
async def root_index():
    return _spa_index()


@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa_route(full_path: str):
    if full_path.startswith("api/") or full_path in ["metrics", "docs", "openapi.json", "redoc"]:
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    candidate = (dist_dir / full_path).resolve()
    if dist_dir.exists() and candidate.is_file() and dist_dir.resolve() in candidate.parents:
        return FileResponse(str(candidate))
    return _spa_index()
