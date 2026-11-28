"""
SecureCloud - Authentication & Role Authorization Security Engine
Strict server-side role validation, bcrypt hashing, JWT tokens, and TOTP 2FA.
"""

import os
import io
import base64
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

import bcrypt
import jwt
import pyotp
import qrcode
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.app.config import (
    JWT_SECRET, JWT_ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES,
    FILE_LINK_EXPIRE_MINUTES, SHARE_ACCESS_EXPIRE_MINUTES,
    SUPABASE_URL, SUPABASE_KEY, SUPABASE_SERVICE_KEY, SUPABASE_JWT_SECRET
)
from backend.app.database import get_db
from backend.app.models.models import User, UserSession

security_bearer = HTTPBearer(auto_error=False)

def hash_password(password: str) -> str:
    """Hashes a password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False

TOKEN_TYPE_ACCESS = "access"
TOKEN_TYPE_2FA_PENDING = "2fa_pending"
TOKEN_TYPE_FILE_LINK = "file_link"
TOKEN_TYPE_SHARE_ACCESS = "share_access"


def _encode(payload: Dict[str, Any], expires_delta: timedelta) -> str:
    now = datetime.utcnow()
    to_encode = payload.copy()
    to_encode.update({"exp": now + expires_delta, "iat": now})
    return jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)


def encode_scoped_token(payload: Dict[str, Any], expires_delta: timedelta) -> str:
    """Public helper for short-lived, purpose-typed tokens (payload must include `typ`)."""
    if not payload.get("typ"):
        raise ValueError("scoped tokens require a 'typ' claim")
    return _encode(payload, expires_delta)


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Encodes a session access token. Callers should include `sid` (UserSession id)."""
    payload = {"typ": TOKEN_TYPE_ACCESS, **data}
    return _encode(payload, expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))


def create_2fa_pending_token(user_id: int) -> str:
    """Short-lived token proving the password step passed. NOT valid for API access."""
    return _encode({"typ": TOKEN_TYPE_2FA_PENDING, "sub": str(user_id)}, timedelta(minutes=10))


def create_file_link_token(file_id: str, user_id: int, purpose: str) -> str:
    """Narrow-scope token embedded in stream/download URLs (used by <img>, <video>, <a href>)."""
    return _encode(
        {"typ": TOKEN_TYPE_FILE_LINK, "fid": file_id, "uid": user_id, "pur": purpose},
        timedelta(minutes=FILE_LINK_EXPIRE_MINUTES),
    )


def create_share_access_token(share_id: str) -> str:
    """Issued after a share password is verified; required for protected share content."""
    return _encode({"typ": TOKEN_TYPE_SHARE_ACCESS, "shr": share_id}, timedelta(minutes=SHARE_ACCESS_EXPIRE_MINUTES))


def decode_scoped_token(token: str, expected_type: str) -> Optional[Dict[str, Any]]:
    """Decodes a locally-issued token of a specific type. Returns None if invalid/expired/wrong type."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError:
        return None
    if payload.get("typ") != expected_type:
        return None
    return payload


def _decode_supabase_token(token: str) -> Optional[Dict[str, Any]]:
    """Validates a Supabase Auth token, via JWT secret or the Supabase Auth API."""
    if SUPABASE_JWT_SECRET:
        try:
            payload = jwt.decode(token, SUPABASE_JWT_SECRET, algorithms=["HS256"], options={"verify_aud": False})
            payload["_issuer"] = "supabase"
            return payload
        except jwt.InvalidTokenError:
            pass

    if SUPABASE_URL and (SUPABASE_KEY or SUPABASE_SERVICE_KEY):
        try:
            import urllib.request
            import json
            req = urllib.request.Request(
                f"{SUPABASE_URL.rstrip('/')}/auth/v1/user",
                headers={"apikey": SUPABASE_KEY or SUPABASE_SERVICE_KEY, "Authorization": f"Bearer {token}"}
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status == 200:
                    supa_user = json.loads(resp.read().decode("utf-8"))
                    return {
                        "_issuer": "supabase",
                        "sub": supa_user.get("id"),
                        "email": supa_user.get("email"),
                        "user_metadata": supa_user.get("user_metadata", {}),
                        "app_metadata": supa_user.get("app_metadata", {}),
                    }
        except Exception:
            pass
    return None


def decode_token(token: str) -> Dict[str, Any]:
    """
    Decodes and validates an API bearer token:
    1. SecureCloud session access tokens (HS256, JWT_SECRET)
    2. Supabase Auth tokens (SUPABASE_JWT_SECRET or Supabase Auth API), when configured
    """
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        payload["_issuer"] = "local"
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired.")
    except jwt.InvalidTokenError:
        pass

    supa = _decode_supabase_token(token)
    if supa:
        return supa
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authorization token.")

def generate_totp_secret() -> str:
    """Generates a random base32 TOTP secret."""
    return pyotp.random_base32()

def generate_totp_qr_base64(username: str, secret: str) -> Dict[str, str]:
    """Generates otpauth URL and base64 QR code image."""
    totp = pyotp.TOTP(secret)
    otpauth_url = totp.provisioning_uri(name=username, issuer_name="SecureCloud")

    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(otpauth_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_b64 = base64.b64encode(buffered.getvalue()).decode("utf-8")

    return {
        "secret": secret,
        "otpauth_url": otpauth_url,
        "qr_code_base64": f"data:image/png;base64,{qr_b64}"
    }

def verify_totp_code(secret: str, code: str) -> bool:
    """Verifies a 6-digit TOTP code against secret."""
    if not secret or not code:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(code.strip(), valid_window=1)

def get_current_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db)
) -> User:
    """FastAPI dependency to extract and verify the current authenticated user."""
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    payload = decode_token(auth.credentials)
    user = None

    if payload.get("_issuer") == "local":
        # Only full session tokens grant API access (not 2FA-pending / file-link / share tokens)
        if payload.get("typ") != TOKEN_TYPE_ACCESS or payload.get("temp_2fa"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token is not valid for API access.")
        sid = payload.get("sid")
        if not sid:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token is missing a session id. Please log in again.")
        session = db.query(UserSession).filter(UserSession.id == sid).first()
        if not session or session.is_revoked or (session.expires_at and session.expires_at < datetime.utcnow()):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been revoked or expired. Please log in again.")
        user_id = payload.get("sub")
        if user_id and str(user_id).isdigit():
            user = db.query(User).filter(User.id == int(user_id)).first()
        if user and session.user_id != user.id:
            user = None
    else:
        # Supabase-authenticated identity: match by email, auto-provision if needed.
        email = (payload.get("email") or "").strip().lower()
        if email:
            user = db.query(User).filter(User.email == email).first()
        if not user and email:
            raw_username = (payload.get("user_metadata") or {}).get("username") or email.split("@")[0]
            username = raw_username.strip()
            counter = 1
            while db.query(User).filter(User.username == username).first():
                username = f"{raw_username}_{counter}"
                counter += 1

            # SECURITY: only app_metadata is server-controlled in Supabase. user_metadata is
            # writable by the end user and must never grant privileges.
            role_claim = str((payload.get("app_metadata") or {}).get("role") or "USER").upper()
            if role_claim not in ["USER", "ADMIN", "SECURITY_ANALYST"]:
                role_claim = "USER"

            user = User(
                username=username,
                email=email,
                hashed_password="SUPABASE_MANAGED_AUTH",
                role=role_claim,
                is_active=True,
                quota_bytes=10 * 1024 * 1024 * 1024,
                created_at=datetime.utcnow()
            )
            db.add(user)
            db.commit()
            db.refresh(user)

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account not found.")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is suspended. Contact administrator.")

    return user

def get_optional_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db)
) -> Optional[User]:
    """Like get_current_user but returns None instead of raising when no/invalid credentials."""
    if not auth or not auth.credentials:
        return None
    try:
        return get_current_user(auth, db)
    except HTTPException:
        return None


def is_admin_role(user: Optional[User]) -> bool:
    return bool(user and (user.role or "").upper() in ["ADMIN", "SECURITY_ANALYST"])


def get_current_admin(
    current_user: User = Depends(get_current_user)
) -> User:
    """FastAPI dependency ensuring the caller has ADMIN or SECURITY_ANALYST role."""
    if current_user.role.upper() not in ["ADMIN", "SECURITY_ANALYST"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. Administrator privileges required."
        )
    return current_user
