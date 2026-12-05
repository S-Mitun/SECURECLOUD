import os
import sqlite3
import logging
from typing import Optional
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from backend.app.config import (
    DATABASE_URL, SEED_DEMO_ACCOUNTS,
    DEMO_ADMIN_EMAIL, DEMO_ADMIN_PASSWORD, DEMO_USER_EMAIL, DEMO_USER_PASSWORD,
)

logger = logging.getLogger("securecloud.database")

IS_SQLITE = DATABASE_URL.startswith("sqlite")

if IS_SQLITE:
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False}, echo=False)
else:
    # Managed Postgres (Supabase / Neon / Render) drops idle connections; pre-ping
    # and recycle keep the small free-tier pools healthy.
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_recycle=280,
        pool_size=int(os.getenv("DB_POOL_SIZE", "5")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "5")),
        echo=False,
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def ensure_schema_migrated():
    """Idempotently adds any missing columns and handles dynamic paths."""
    if not IS_SQLITE:
        return
    db_file = DATABASE_URL.replace("sqlite:///", "")
    if not os.path.exists(db_file):
        return
    try:
        conn = sqlite3.connect(db_file)
        cursor = conn.cursor()

        # Check users table
        cursor.execute("PRAGMA table_info(users)")
        cols = [c[1] for c in cursor.fetchall()]
        if "two_factor_enforced" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN two_factor_enforced BOOLEAN DEFAULT 0")
        if "two_factor_code" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN two_factor_code VARCHAR(16)")
        if "two_factor_expires_at" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN two_factor_expires_at TIMESTAMP")
        if "totp_secret" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN totp_secret VARCHAR(32)")
        if "last_login_ip" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN last_login_ip VARCHAR(45) DEFAULT '127.0.0.1'")

        # Check confidential_files table
        cursor.execute("PRAGMA table_info(confidential_files)")
        c_cols = [c[1] for c in cursor.fetchall()]
        if "failed_attempts" not in c_cols:
            cursor.execute("ALTER TABLE confidential_files ADD COLUMN failed_attempts INTEGER DEFAULT 0")
        if "lockout_stage" not in c_cols:
            cursor.execute("ALTER TABLE confidential_files ADD COLUMN lockout_stage INTEGER DEFAULT 0")
        if "locked_until" not in c_cols:
            cursor.execute("ALTER TABLE confidential_files ADD COLUMN locked_until TIMESTAMP")
        if "is_permanently_locked" not in c_cols:
            cursor.execute("ALTER TABLE confidential_files ADD COLUMN is_permanently_locked BOOLEAN DEFAULT 0")

        # Auto-relocate storage paths across all tables
        try:
            from backend.app.config import STORAGE_DIR, UPLOADS_DIR, CONFIDENTIAL_DIR, QUARANTINE_DIR

            def _find_candidate(raw_path: str) -> Optional[str]:
                if not raw_path:
                    return None
                if os.path.exists(raw_path):
                    return raw_path
                norm = raw_path.replace("\\", "/")
                # Subpart check
                sub = norm.split("/storage/")[-1] if "/storage/" in norm else (norm.split("storage/")[-1] if "storage/" in norm else None)
                if sub:
                    cand = os.path.join(STORAGE_DIR, *sub.strip("/").split("/"))
                    if os.path.exists(cand):
                        return cand
                # Basename check
                bname = os.path.basename(norm)
                if bname:
                    for folder in [UPLOADS_DIR, CONFIDENTIAL_DIR, QUARANTINE_DIR]:
                        cand = os.path.join(folder, bname)
                        if os.path.exists(cand):
                            return cand
                return None

            cursor.execute("SELECT id, storage_path FROM files")
            for fid, sp in cursor.fetchall():
                relocated = _find_candidate(sp)
                if relocated and relocated != sp:
                    cursor.execute("UPDATE files SET storage_path = ? WHERE id = ?", (relocated, fid))
            
            cursor.execute("SELECT id, storage_path FROM file_versions")
            for vid, sp in cursor.fetchall():
                relocated = _find_candidate(sp)
                if relocated and relocated != sp:
                    cursor.execute("UPDATE file_versions SET storage_path = ? WHERE id = ?", (relocated, vid))

            cursor.execute("SELECT id, restore_path FROM recycle_bin")
            for bid, rp in cursor.fetchall():
                relocated = _find_candidate(rp)
                if relocated and relocated != rp:
                    cursor.execute("UPDATE recycle_bin SET restore_path = ? WHERE id = ?", (relocated, bid))

            cursor.execute("SELECT id, quarantine_path FROM quarantine_files")
            for qid, qp in cursor.fetchall():
                relocated = _find_candidate(qp)
                if relocated and relocated != qp:
                    cursor.execute("UPDATE quarantine_files SET quarantine_path = ? WHERE id = ?", (relocated, qid))
        except Exception as p_err:
            logger.warning("Path auto-relocation notice: %s", p_err)

        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning("Database schema migration notice: %s", e)

def get_db():
    """FastAPI database session dependency."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def seed_default_users():
    """Seeds the demo admin and user accounts (controlled by SEED_DEMO_ACCOUNTS)."""
    if not SEED_DEMO_ACCOUNTS:
        return
    try:
        import bcrypt
        from backend.app.models.models import User, IPRule

        def _hash(pw: str) -> str:
            return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")

        db = SessionLocal()
        try:
            if not db.query(User).filter(User.email == DEMO_ADMIN_EMAIL).first():
                db.add(User(
                    username="soc_admin",
                    email=DEMO_ADMIN_EMAIL,
                    hashed_password=_hash(DEMO_ADMIN_PASSWORD),
                    role="ADMIN",
                    is_active=True,
                    quota_bytes=50 * 1024 * 1024 * 1024
                ))
                logger.info("Seeded demo admin: %s", DEMO_ADMIN_EMAIL)

            if not db.query(User).filter(User.email == DEMO_USER_EMAIL).first():
                db.add(User(
                    username="security_analyst",
                    email=DEMO_USER_EMAIL,
                    hashed_password=_hash(DEMO_USER_PASSWORD),
                    role="USER",
                    is_active=True,
                    quota_bytes=10 * 1024 * 1024 * 1024
                ))
                logger.info("Seeded demo user: %s", DEMO_USER_EMAIL)

            if not db.query(IPRule).filter(IPRule.ip_address == "127.0.0.1").first():
                db.add(IPRule(
                    ip_address="127.0.0.1",
                    rule_type="WHITELIST",
                    description="Localhost Loopback Interface",
                    threat_status="CLEAN"
                ))

            db.commit()
        finally:
            db.close()
    except Exception as e:
        logger.warning("User seed notice: %s", e)


_initialized = False


def lock_down_postgres_tables():
    """
    Enables Row Level Security on every application table (Postgres only).

    Hosted Postgres such as Supabase publishes the public schema through a REST
    API; without RLS, anyone holding the project's public API key could read the
    tables. The app connects as the tables' owner, which RLS does not restrict,
    so this only closes the side door. Idempotent.
    """
    if IS_SQLITE:
        return
    from sqlalchemy import text
    try:
        with engine.begin() as conn:
            for table in Base.metadata.sorted_tables:
                conn.execute(text(f'ALTER TABLE "{table.name}" ENABLE ROW LEVEL SECURITY'))
    except Exception as e:
        logger.warning("Could not enable row level security: %s", type(e).__name__)


def init_db():
    """Creates tables, applies lightweight SQLite column migrations, and seeds demo accounts. Idempotent."""
    global _initialized
    if _initialized:
        return
    from backend.app.models import models  # noqa: F401  (register all tables)
    Base.metadata.create_all(bind=engine)
    lock_down_postgres_tables()
    ensure_schema_migrated()
    seed_default_users()
    _initialized = True


init_db()
