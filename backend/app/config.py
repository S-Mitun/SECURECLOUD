"""
SecureCloud - Configuration Settings

Every runtime knob is read from the environment so the same image runs locally,
in CI, and on any container host (Render, Fly.io, Koyeb, Railway, Docker).
"""

import os
import secrets
import logging
from pathlib import Path

logger = logging.getLogger("securecloud.config")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_str(name: str, default: str = "") -> str:
    """Empty values count as unset (dashboards often create blank variables)."""
    raw = os.getenv(name)
    return raw.strip() if raw and raw.strip() else default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


APP_VERSION = "3.2.0"

# ---------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------
ENVIRONMENT = _env_str("ENVIRONMENT", "").strip().lower()
HOSTING_PLATFORM = (
    "render" if _env_str("RENDER") else
    "railway" if _env_str("RAILWAY_ENVIRONMENT") else
    "fly" if _env_str("FLY_APP_NAME") else
    "koyeb" if _env_str("KOYEB_APP_NAME") else
    "local"
)
if not ENVIRONMENT:
    ENVIRONMENT = "production" if HOSTING_PLATFORM != "local" else "development"
IS_PRODUCTION = ENVIRONMENT == "production"
IS_TEST = ENVIRONMENT == "test"

# Public URL of this deployment (Render injects RENDER_EXTERNAL_URL automatically)
PUBLIC_BASE_URL = (_env_str("PUBLIC_BASE_URL") or _env_str("RENDER_EXTERNAL_URL") or "").rstrip("/")

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent.parent
ML_DIR = BASE_DIR / "ml"

# DATA_DIR holds the SQLite database (when used) and local object storage.
# Point it at a mounted persistent disk in production if you are not using S3/Postgres.
DATA_DIR = Path(_env_str("DATA_DIR", str(BASE_DIR))).resolve()
STORAGE_DIR = Path(_env_str("STORAGE_DIR", str(DATA_DIR / "storage"))).resolve()

UPLOADS_DIR = STORAGE_DIR / "uploads"
QUARANTINE_DIR = STORAGE_DIR / "quarantine"
CONFIDENTIAL_DIR = STORAGE_DIR / "confidential"
RECYCLE_BIN_DIR = STORAGE_DIR / "recycle_bin"
TEMP_DIR = STORAGE_DIR / "temp"

for _d in [DATA_DIR, STORAGE_DIR, UPLOADS_DIR, QUARANTINE_DIR, CONFIDENTIAL_DIR, RECYCLE_BIN_DIR, TEMP_DIR]:
    os.makedirs(_d, exist_ok=True)

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
DATABASE_URL = _env_str("DATABASE_URL", "").strip() or f"sqlite:///{(DATA_DIR / 'securecloud.db').as_posix()}"
# Normalise Postgres URLs to the psycopg 3 driver explicitly (SQLAlchemy's default
# driver for a bare "postgresql://" differs between releases). Supabase, Neon and
# Render all hand out "postgres://" or "postgresql://" URLs.
for _prefix in ("postgres://", "postgresql://", "postgresql+psycopg2://"):
    if DATABASE_URL.startswith(_prefix):
        DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len(_prefix):]
        break

# ---------------------------------------------------------------------------
# Security & JWT
# ---------------------------------------------------------------------------
def _resolve_jwt_secret() -> str:
    explicit = _env_str("JWT_SECRET", "").strip()
    if explicit:
        return explicit
    # Persist a generated secret next to the data so restarts keep sessions valid.
    secret_file = DATA_DIR / ".jwt_secret"
    try:
        if secret_file.exists():
            value = secret_file.read_text(encoding="utf-8").strip()
            if len(value) >= 32:
                return value
        value = secrets.token_urlsafe(48)
        secret_file.write_text(value, encoding="utf-8")
        if IS_PRODUCTION:
            logger.warning("JWT_SECRET not set; generated one in %s. Set JWT_SECRET explicitly in production.", secret_file)
        return value
    except OSError:
        logger.warning("JWT_SECRET not set and data dir not writable; using an ephemeral secret.")
        return secrets.token_urlsafe(48)


JWT_SECRET = _resolve_jwt_secret()
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = _env_int("ACCESS_TOKEN_EXPIRE_MINUTES", 60 * 12)
FILE_LINK_EXPIRE_MINUTES = _env_int("FILE_LINK_EXPIRE_MINUTES", 15)
SHARE_ACCESS_EXPIRE_MINUTES = _env_int("SHARE_ACCESS_EXPIRE_MINUTES", 60)

# Self-registration of ADMIN / SECURITY_ANALYST accounts through the Admin portal.
# On by default so evaluators can create their own admin account. Optionally
# require an invite code (ADMIN_REGISTRATION_CODE), or turn it off entirely.
ALLOW_ADMIN_SELF_REGISTRATION = _env_bool("ALLOW_ADMIN_SELF_REGISTRATION", True)
ADMIN_REGISTRATION_CODE = _env_str("ADMIN_REGISTRATION_CODE", "")

# One-time codes (2FA + password reset) are emailed when SMTP is configured.
# Without SMTP, DEMO_INLINE_CODES returns the code in the API response so the
# demo still works; it is clearly labelled in the UI. Disable it for real use.
SMTP_HOST = _env_str("SMTP_HOST", "")
SMTP_PORT = _env_int("SMTP_PORT", 587)
SMTP_USERNAME = _env_str("SMTP_USERNAME", "")
SMTP_PASSWORD = _env_str("SMTP_PASSWORD", "")
SMTP_FROM = _env_str("SMTP_FROM", SMTP_USERNAME or "no-reply@securecloud.local")
SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
SMTP_ENABLED = bool(SMTP_HOST)
DEMO_INLINE_CODES = _env_bool("DEMO_INLINE_CODES", not SMTP_ENABLED)

# Demo account seeding
SEED_DEMO_ACCOUNTS = _env_bool("SEED_DEMO_ACCOUNTS", True)
DEMO_ADMIN_EMAIL = _env_str("DEMO_ADMIN_EMAIL", "admin@securecloud.com")
DEMO_ADMIN_PASSWORD = _env_str("DEMO_ADMIN_PASSWORD", "AdminPass123!")
DEMO_USER_EMAIL = _env_str("DEMO_USER_EMAIL", "analyst@securecloud.com")
DEMO_USER_PASSWORD = _env_str("DEMO_USER_PASSWORD", "UserPass123!")

# Storage Quota (10 GB default)
DEFAULT_USER_QUOTA_BYTES = 10 * 1024 * 1024 * 1024
MAX_UPLOAD_SIZE_BYTES = _env_int("MAX_UPLOAD_SIZE_MB", 100) * 1024 * 1024

# Telemetry
PROMETHEUS_METRICS_PATH = "/metrics"
METRICS_TOKEN = _env_str("METRICS_TOKEN", "")

# Supabase Cloud Integration
SUPABASE_URL = _env_str("SUPABASE_URL", "")
SUPABASE_KEY = _env_str("SUPABASE_KEY", _env_str("SUPABASE_ANON_KEY"))
SUPABASE_SERVICE_KEY = _env_str("SUPABASE_SERVICE_ROLE_KEY", "")
SUPABASE_JWT_SECRET = _env_str("SUPABASE_JWT_SECRET", "")
SUPABASE_ENABLED = bool(SUPABASE_URL and (SUPABASE_KEY or SUPABASE_SERVICE_KEY))

# S3-Compatible Object Storage Configuration
S3_ENDPOINT = _env_str("S3_ENDPOINT", "")
S3_ACCESS_KEY = _env_str("S3_ACCESS_KEY", "")
S3_SECRET_KEY = _env_str("S3_SECRET_KEY", "")
S3_BUCKET = _env_str("S3_BUCKET", "")
S3_REGION = _env_str("S3_REGION", "us-east-1")
S3_ENABLED = bool(S3_ACCESS_KEY and S3_SECRET_KEY and S3_BUCKET)

# Where file bytes live: "s3", "database" (bytes stored in Postgres, durable with
# no extra service), or "local" (disk under STORAGE_DIR, lost on ephemeral hosts).
# "auto" picks s3 if configured, else database when DATABASE_URL is Postgres, else local.
_storage_backend = _env_str("STORAGE_BACKEND", "auto").lower()
if _storage_backend not in {"auto", "s3", "database", "local"}:
    _storage_backend = "auto"
if _storage_backend == "auto":
    _storage_backend = "s3" if S3_ENABLED else ("database" if DATABASE_URL.startswith("postgresql") else "local")
STORAGE_BACKEND = _storage_backend

# Real ClamAV Malware Scanning Engine
CLAMAV_HOST = _env_str("CLAMAV_HOST", "127.0.0.1")
CLAMAV_PORT = _env_int("CLAMAV_PORT", 3310)

# Network & CORS Configuration
PORT = _env_int("PORT", 8000)
CORS_ORIGINS = _env_str("CORS_ORIGINS", "")
