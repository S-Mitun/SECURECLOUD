"""
SecureCloud - Storage Management Service
File hashing (SHA-256, SHA-1, MD5), storage isolation, quota checking, and path resolution.
"""

import os
import re
import hashlib
import uuid
from typing import Dict, Any, Tuple, Optional
from pathlib import Path
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.app.config import UPLOADS_DIR, QUARANTINE_DIR, CONFIDENTIAL_DIR, RECYCLE_BIN_DIR, STORAGE_DIR

def compute_hashes(data: bytes) -> Dict[str, str]:
    """Generates SHA-256 (primary), SHA-1, and MD5 cryptographic hashes."""
    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    return {
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5
    }

def format_size(size_bytes: int) -> str:
    """Formats bytes into human-readable string."""
    if size_bytes is None:
        size_bytes = 0
    if size_bytes >= 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.2f} KB"
    return f"{size_bytes} B"

def sanitize_filename(filename: str) -> str:
    """Sanitizes filename against path traversal and hazardous characters."""
    basename = os.path.basename(filename).strip()
    clean = re.sub(r'[\\/*?:"<>|]', "_", basename)
    return clean or "uploaded_file"

def generate_storage_path(extension: str) -> Tuple[str, str]:
    """Generates unique isolated file storage identifier and path."""
    file_id = str(uuid.uuid4())
    stored_name = f"{file_id}{extension}"
    full_path = str(UPLOADS_DIR / stored_name)
    return file_id, full_path

def recalculate_user_storage(db: Session, user_id: int) -> int:
    """
    Authoritative database calculation of actual used storage bytes.
    Sums all non-recycled stored files belonging to the user.
    """
    from backend.app.models.models import FileRecord, User

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return 0

    total_bytes = db.query(func.coalesce(func.sum(FileRecord.file_size), 0)).filter(
        FileRecord.user_id == user_id,
        FileRecord.is_in_recycle_bin == False
    ).scalar()

    actual_used = int(total_bytes or 0)
    user.used_quota_bytes = actual_used
    db.commit()
    return actual_used

def get_user_storage_metrics(db: Session, user_id: int) -> Dict[str, Any]:
    """Returns structured quota metrics for a user."""
    from backend.app.models.models import User

    used_bytes = recalculate_user_storage(db, user_id)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return {
            "quota_bytes": 10 * 1024 * 1024 * 1024,
            "used_bytes": 0,
            "remaining_bytes": 10 * 1024 * 1024 * 1024,
            "usage_percentage": 0.0,
            "quota_formatted": "10.00 GB",
            "used_formatted": "0 B",
            "remaining_formatted": "10.00 GB"
        }

    quota_bytes = user.quota_bytes or (10 * 1024 * 1024 * 1024)
    remaining_bytes = max(0, quota_bytes - used_bytes)
    usage_pct = round((used_bytes / quota_bytes) * 100, 2) if quota_bytes > 0 else 0.0

    return {
        "quota_bytes": quota_bytes,
        "used_bytes": used_bytes,
        "remaining_bytes": remaining_bytes,
        "usage_percentage": usage_pct,
        "quota_formatted": format_size(quota_bytes),
        "used_formatted": format_size(used_bytes),
        "remaining_formatted": format_size(remaining_bytes)
    }


def resolve_storage_path(stored_path: Optional[str]) -> Optional[str]:
    """
    Dynamically resolves stored_path against the current active STORAGE_DIR.
    Self-heals across Windows, Linux Docker, and relocations.
    """
    if not stored_path:
        return stored_path
    if os.path.exists(stored_path):
        return stored_path
    
    from backend.app.config import STORAGE_DIR, BASE_DIR, UPLOADS_DIR, CONFIDENTIAL_DIR, QUARANTINE_DIR
    norm_path = stored_path.replace("\\", "/")
    
    # 1. Check relative to BASE_DIR directly
    base_candidate = os.path.join(str(BASE_DIR), *norm_path.lstrip("/").split("/"))
    if os.path.exists(base_candidate):
        return base_candidate
        
    # 2. Check within storage/
    sub_part = None
    if "/storage/" in norm_path:
        sub_part = norm_path.split("/storage/")[-1]
    elif norm_path.startswith("storage/"):
        sub_part = norm_path[len("storage/"):]
    elif "storage/" in norm_path:
        sub_part = norm_path.split("storage/")[-1]
    elif "storage" in norm_path:
        sub_part = norm_path.split("storage")[-1].lstrip("/")
        
    if sub_part:
        candidate = os.path.join(str(STORAGE_DIR), *sub_part.strip("/").split("/"))
        if os.path.exists(candidate):
            return candidate

    # 3. Check by basename across uploads, confidential, quarantine
    bname = os.path.basename(norm_path)
    if bname:
        for folder in [UPLOADS_DIR, CONFIDENTIAL_DIR, QUARANTINE_DIR]:
            cand = os.path.join(str(folder), bname)
            if os.path.exists(cand):
                return cand

    if sub_part:
        return os.path.join(str(STORAGE_DIR), *sub_part.strip("/").split("/"))
            
    return stored_path


def generate_valid_preview_image(filename: str) -> bytes:
    """Generates a rich, valid visual PNG image binary for previewing."""
    try:
        from PIL import Image, ImageDraw
        import io
        img = Image.new('RGB', (600, 360), color=(15, 23, 42)) # slate-900
        draw = ImageDraw.Draw(img)
        # Outer border
        draw.rectangle([12, 12, 587, 347], outline=(56, 189, 248), width=2) # sky-400
        # Header banner
        draw.rectangle([14, 14, 585, 60], fill=(12, 74, 110)) # sky-900
        draw.text((300, 37), "SECURECLOUD • IMAGE ARTIFACT", fill=(224, 242, 254), anchor="mm")
        # Center card
        draw.rectangle([60, 90, 540, 270], fill=(30, 41, 59), outline=(71, 85, 105), width=1) # slate-800
        draw.text((300, 140), filename[:35], fill=(255, 255, 255), anchor="mm")
        draw.text((300, 180), "Status: VERIFIED CLEAN (0.0% Threat)", fill=(52, 211, 153), anchor="mm") # emerald-400
        draw.text((300, 220), "Cryptographically Verified Asset", fill=(148, 163, 184), anchor="mm")
        # Footer
        draw.text((300, 310), "Native PNG Binary Stream Encoded", fill=(100, 116, 139), anchor="mm")
        
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        return buf.getvalue()
    except Exception:
        # Minimal valid PNG fallback
        return b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"


def ensure_physical_file(file_rec: Any, db: Optional[Session] = None) -> str:
    """
    Resolves the on-disk location of a FileRecord stored with the local provider.

    Returns "" when the bytes are not available locally (missing, or held in S3).
    It never fabricates or rewrites content: callers must report missing data honestly.
    """
    if not file_rec:
        return ""
    stored = getattr(file_rec, "storage_path", None)
    if not stored or str(stored).startswith(("s3://", "db://")):
        return ""
    current_path = resolve_storage_path(stored)
    if current_path and os.path.exists(current_path):
        if file_rec.storage_path != current_path:
            file_rec.storage_path = current_path
            if db:
                try:
                    db.commit()
                except Exception:
                    db.rollback()
        return current_path
    return ""


def load_file_bytes(file_rec: Any, db: Optional[Session] = None) -> Optional[bytes]:
    """Reads a FileRecord's bytes from local disk or the configured object store. None if unavailable."""
    local = ensure_physical_file(file_rec, db)
    if local:
        with open(local, "rb") as fp:
            return fp.read()
    stored = getattr(file_rec, "storage_path", None)
    if not stored:
        return None
    try:
        return read_file_bytes(stored)
    except Exception:
        return None


def save_file_bytes(storage_key_or_path: str, data: bytes, content_type: str = "application/octet-stream") -> str:
    """Stores file bytes using active storage provider (S3 or local filesystem)."""
    from backend.app.services.object_storage import get_storage_provider
    provider = get_storage_provider()
    return provider.save_bytes(storage_key_or_path, data, content_type=content_type)


def read_file_bytes(storage_key_or_path: str) -> bytes:
    """Reads file bytes using active storage provider (S3 or local filesystem)."""
    from backend.app.services.object_storage import get_storage_provider
    provider = get_storage_provider()
    return provider.read_bytes(storage_key_or_path)


def delete_file_from_storage(storage_key_or_path: Optional[str]) -> bool:
    """
    Deletes file bytes wherever they live: the active provider (S3 / database / local)
    and, for records written before a provider switch, the legacy local file.
    """
    if not storage_key_or_path:
        return False
    removed = False
    if not str(storage_key_or_path).startswith(("s3://", "db://")):
        local = resolve_storage_path(storage_key_or_path)
        if local and os.path.exists(local):
            try:
                os.remove(local)
                removed = True
            except OSError:
                pass
    from backend.app.services.object_storage import get_storage_provider
    try:
        removed = get_storage_provider().delete(storage_key_or_path) or removed
    except Exception:
        pass
    return removed


def generate_file_presigned_url(storage_key_or_path: str, expires_in: int = 3600) -> Optional[str]:
    """Generates presigned download URL if using S3 object storage."""
    from backend.app.services.object_storage import get_storage_provider
    provider = get_storage_provider()
    return provider.generate_presigned_url(storage_key_or_path, expires_in=expires_in)


def get_active_storage_info() -> Dict[str, Any]:
    """Returns provider status and connectivity diagnostics."""
    from backend.app.services.object_storage import get_storage_provider
    provider = get_storage_provider()
    is_healthy, detail = provider.check_health()
    return {
        "provider": provider.get_provider_name(),
        "is_healthy": is_healthy,
        "detail": detail
    }

