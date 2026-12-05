"""
SecureCloud - Centralized Authentication Router

- Strict USER / ADMIN portal separation with server-side roles
- Session-bound JWTs (logout and admin session revocation take effect immediately)
- Email (or demo-inline) one-time codes and TOTP for two-factor authentication
- Hashed, single-use password reset codes
"""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import Dict, Any, Optional

import pyotp
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.app.config import (
    ALLOW_ADMIN_SELF_REGISTRATION, ADMIN_REGISTRATION_CODE, DEFAULT_USER_QUOTA_BYTES, JWT_SECRET,
)
from backend.app.database import get_db
from backend.app.models.models import User, UserSession, PasswordResetToken
from backend.app.schemas.schemas import (
    UserRegisterRequest, UserLoginRequest, TokenResponse,
    ForgotPasswordRequest, ResetPasswordRequest, ChangePasswordRequest,
)
from backend.app.security.auth_utils import (
    hash_password, verify_password, create_access_token, create_2fa_pending_token,
    decode_scoped_token, encode_scoped_token, get_current_user, security_bearer, decode_token,
    generate_totp_secret, generate_totp_qr_base64, verify_totp_code,
    ACCESS_TOKEN_EXPIRE_MINUTES, TOKEN_TYPE_2FA_PENDING,
)
from backend.app.security.ip_guard import (
    check_ip_access, get_client_ip, check_login_rate_limit,
    check_rate_limit, record_failed_login, clear_failed_logins
)
from backend.app.services.audit_service import AuditService
from backend.app.services.storage_service import get_user_storage_metrics
from backend.app.services.event_service import EventService
from backend.app.services.code_delivery_service import deliver_code

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

ADMIN_ROLES = {"ADMIN", "SECURITY_ANALYST"}
TWO_FACTOR_TTL_MINUTES = 10
RESET_TTL_MINUTES = 15
MAX_CODE_ATTEMPTS = 5


def _hash_code(code: str) -> str:
    """Keyed hash of a one-time code (raw codes are never stored). Truncated to fit legacy 16-char columns."""
    return hmac.new(JWT_SECRET.encode("utf-8"), code.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _generate_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _user_payload(db: Session, user: User) -> Dict[str, Any]:
    metrics = get_user_storage_metrics(db, user.id)
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "is_2fa_enabled": bool(user.is_2fa_enabled),
        "two_factor_enforced": bool(user.two_factor_enforced),
        "has_totp": bool(user.totp_secret),
        "used_quota_formatted": metrics["used_formatted"],
        "quota_formatted": metrics["quota_formatted"],
    }


def _issue_session(db: Session, user: User, client_ip: str, ua: str) -> str:
    session = UserSession(
        user_id=user.id,
        ip_address=client_ip,
        user_agent=ua,
        expires_at=datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        is_revoked=False,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return create_access_token({"sub": str(user.id), "role": user.role, "username": user.username, "sid": session.id})


@router.post("/register", response_model=TokenResponse)
def register_user(req: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    """
    Registers a new account. USER accounts are always open. ADMIN / SECURITY_ANALYST
    accounts require ALLOW_ADMIN_SELF_REGISTRATION and, if ADMIN_REGISTRATION_CODE
    is set, the matching admin_code.
    """
    check_ip_access(request, db)
    check_rate_limit(request, scope="register", max_requests=10, window_seconds=60)
    client_ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "Unknown Browser")[:250]

    requested_role = (req.role or "USER").strip().upper()
    if requested_role in ADMIN_ROLES and not ALLOW_ADMIN_SELF_REGISTRATION:
        EventService.record_event(
            db, "ADMIN_REGISTRATION_BLOCKED", ip_address=client_ip, user_agent=ua,
            result="BLOCKED", severity="HIGH", metadata={"requested_role": requested_role, "email": req.email}
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator accounts cannot be self-registered. Ask an existing administrator to promote your account."
        )
    if requested_role in ADMIN_ROLES and ADMIN_REGISTRATION_CODE:
        supplied = (req.admin_code or "").strip()
        if not hmac.compare_digest(supplied.encode("utf-8"), ADMIN_REGISTRATION_CODE.encode("utf-8")):
            EventService.record_event(
                db, "ADMIN_REGISTRATION_BLOCKED", ip_address=client_ip, user_agent=ua,
                result="BLOCKED", severity="HIGH", metadata={"requested_role": requested_role, "reason": "bad_admin_code"}
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid administrator registration code.")
    assigned_role = requested_role if requested_role in ADMIN_ROLES else "USER"

    email = req.email.strip().lower()
    username = req.username.strip()
    if db.query(User).filter((User.email == email) | (User.username == username)).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username or email is already registered.")

    new_user = User(
        username=username,
        email=email,
        hashed_password=hash_password(req.password),
        role=assigned_role,
        quota_bytes=DEFAULT_USER_QUOTA_BYTES,
        used_quota_bytes=0,
        is_active=True,
        is_2fa_enabled=False,
        two_factor_enforced=False,
        last_login_ip=client_ip,
        created_at=datetime.utcnow()
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    is_privileged = new_user.role in ADMIN_ROLES
    EventService.record_event(
        db, "ADMIN_SELF_REGISTERED" if is_privileged else "REGISTER", user_id=new_user.id,
        ip_address=client_ip, user_agent=ua, result="SUCCESS",
        # Privileged sign-ups are surfaced to the SOC as high-severity events.
        severity="HIGH" if is_privileged else "INFO",
        metadata={"role": new_user.role, "username": new_user.username}
    )
    AuditService.log(
        db, "REGISTER", f"User {new_user.username}", "SUCCESS", f"Registered with role {new_user.role}",
        user_id=new_user.id, username=new_user.username, role=new_user.role, ip_address=client_ip
    )

    token = _issue_session(db, new_user, client_ip, ua)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _user_payload(db, new_user),
        "message": "Account created successfully."
    }


def _resolve_login_user(req: UserLoginRequest, db: Session) -> Optional[User]:
    identifier = req.email.strip()
    return db.query(User).filter((User.email == identifier.lower()) | (User.username == identifier)).first()


@router.post("/login", response_model=TokenResponse)
def login_user(req: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    Password login with portal separation and two-factor authentication.

    When 2FA applies and no `totp_code` is supplied, the response has `requires_2fa=true`
    and a `temp_token`. The client resubmits credentials plus the code (and temp_token).
    """
    check_ip_access(request, db)
    check_login_rate_limit(request, identifier=req.email)
    client_ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "Unknown Browser")[:250]
    identifier = req.email.strip()

    user = _resolve_login_user(req, db)
    if not user or not verify_password(req.password, user.hashed_password):
        record_failed_login(client_ip)
        record_failed_login(identifier.lower())
        EventService.record_event(
            db, "LOGIN_FAILURE", user_id=user.id if user else None, ip_address=client_ip, user_agent=ua,
            result="FAILED", severity="MEDIUM", metadata={"attempted_email": req.email}
        )
        AuditService.log(db, "LOGIN", f"Identifier {req.email}", "FAILED", "Invalid credentials", ip_address=client_ip)
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if not user.is_active:
        EventService.record_event(
            db, "LOGIN_BLOCKED", user_id=user.id, ip_address=client_ip, user_agent=ua,
            result="BLOCKED", severity="HIGH", metadata={"reason": "Account suspended"}
        )
        AuditService.log(db, "LOGIN", f"User {user.username}", "BLOCKED", "Account suspended", user_id=user.id, username=user.username, ip_address=client_ip)
        raise HTTPException(status_code=403, detail="Account is suspended or locked down by SOC Administrator.")

    portal = (req.portal or req.portal_type or "USER").upper()
    is_admin_role = user.role.upper() in ADMIN_ROLES
    if portal == "ADMIN" and not is_admin_role:
        EventService.record_event(
            db, "ADMIN_LOGIN_ATTEMPT", user_id=user.id, ip_address=client_ip, user_agent=ua,
            result="BLOCKED", severity="HIGH", metadata={"reason": "Unauthorized admin portal ingress"}
        )
        AuditService.log(
            db, "ADMIN_LOGIN_ATTEMPT", f"User {user.username}", "BLOCKED",
            "USER attempted authentication through ADMIN portal",
            user_id=user.id, username=user.username, role=user.role, ip_address=client_ip
        )
        raise HTTPException(status_code=403, detail="Access denied. This account does not possess Administrator or Security Analyst privileges.")

    if portal == "USER" and is_admin_role:
        EventService.record_event(
            db, "USER_PORTAL_ADMIN_INGRESS", user_id=user.id, ip_address=client_ip, user_agent=ua,
            result="BLOCKED", severity="HIGH", metadata={"reason": "Admin attempted user portal ingress"}
        )
        AuditService.log(
            db, "USER_PORTAL_ADMIN_INGRESS", f"Admin {user.username}", "BLOCKED",
            "ADMIN attempted authentication through USER portal",
            user_id=user.id, username=user.username, role=user.role, ip_address=client_ip
        )
        raise HTTPException(status_code=403, detail="Access denied. Administrator accounts must authenticate exclusively through the Admin Portal.")

    # ---------------- Two-factor authentication ----------------
    if user.is_2fa_enabled or user.two_factor_enforced:
        if not req.totp_code:
            response: Dict[str, Any] = {
                "access_token": "",
                "token_type": "bearer",
                "user": {"id": user.id, "email": user.email, "username": user.username, "role": user.role,
                         "two_factor_enforced": bool(user.two_factor_enforced)},
                "requires_2fa": True,
                "temp_token": create_2fa_pending_token(user.id),
            }
            if user.totp_secret:
                response["code_delivery"] = "totp"
                response["message"] = "Enter the 6-digit code from your authenticator app."
                return response

            code = _generate_code()
            user.two_factor_code = _hash_code(code)
            user.two_factor_expires_at = datetime.utcnow() + timedelta(minutes=TWO_FACTOR_TTL_MINUTES)
            db.commit()
            channel = deliver_code(user.email, "Sign-in verification", code, TWO_FACTOR_TTL_MINUTES)
            if channel is None:
                raise HTTPException(status_code=503, detail="Two-factor code could not be delivered. Contact an administrator.")
            response["code_delivery"] = channel
            if channel == "demo-inline":
                response["two_factor_code"] = code
                response["message"] = "Demo mode: no email provider is configured, so the verification code is shown on screen."
            else:
                response["message"] = f"A verification code was emailed to {user.email}."
            return response

        entered_code = req.totp_code.strip()
        is_valid_2fa = False
        if user.two_factor_code and user.two_factor_expires_at and user.two_factor_expires_at >= datetime.utcnow():
            if hmac.compare_digest(_hash_code(entered_code), user.two_factor_code):
                is_valid_2fa = True
        if not is_valid_2fa and user.totp_secret and verify_totp_code(user.totp_secret, entered_code):
            is_valid_2fa = True

        if not is_valid_2fa:
            record_failed_login(client_ip)
            record_failed_login(identifier.lower())
            EventService.record_event(
                db, "TWO_FACTOR_FAILURE", user_id=user.id, ip_address=client_ip, user_agent=ua,
                result="FAILED", severity="HIGH", metadata={"reason": "invalid_code"}
            )
            AuditService.log(db, "2FA_AUTH", f"User {user.username}", "FAILED", "Invalid 2FA code", user_id=user.id, ip_address=client_ip)
            raise HTTPException(status_code=401, detail="Invalid Two-Factor Authentication code. Verification failed.")

        user.two_factor_code = None
        user.two_factor_expires_at = None
        db.commit()

    clear_failed_logins(client_ip)
    clear_failed_logins(identifier.lower())
    clear_failed_logins(user.email.strip().lower())

    if user.last_login_ip and user.last_login_ip != client_ip and client_ip not in ["127.0.0.1", "localhost", "testclient"]:
        EventService.record_event(
            db, "NEW_IP", user_id=user.id, ip_address=client_ip, user_agent=ua,
            result="SUCCESS", severity="LOW", metadata={"previous_ip": user.last_login_ip}
        )

    prev_session = db.query(UserSession).filter(UserSession.user_id == user.id).order_by(UserSession.created_at.desc()).first()
    if prev_session and prev_session.user_agent and prev_session.user_agent != ua:
        EventService.record_event(
            db, "NEW_DEVICE", user_id=user.id, ip_address=client_ip, user_agent=ua,
            result="SUCCESS", severity="LOW", metadata={"previous_device": prev_session.user_agent}
        )

    user.last_login_at = datetime.utcnow()
    user.last_login_ip = client_ip
    db.commit()

    access_token = _issue_session(db, user, client_ip, ua)

    EventService.record_event(
        db, "LOGIN_SUCCESS", user_id=user.id, ip_address=client_ip, user_agent=ua,
        result="SUCCESS", severity="INFO", metadata={"portal": portal}
    )
    AuditService.log(
        db, "LOGIN", f"User {user.username}", "SUCCESS", f"Portal: {portal}, IP: {client_ip}",
        user_id=user.id, username=user.username, role=user.role, ip_address=client_ip
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": _user_payload(db, user),
        "message": f"Welcome back, {user.username}!"
    }


@router.get("/me")
def get_profile(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns the current authenticated user profile with live storage quota."""
    metrics = get_user_storage_metrics(db, current_user.id)
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "is_2fa_enabled": bool(current_user.is_2fa_enabled),
        "two_factor_enforced": bool(current_user.two_factor_enforced),
        "has_totp": bool(current_user.totp_secret),
        "quota_bytes": metrics["quota_bytes"],
        "used_quota_bytes": metrics["used_bytes"],
        "remaining_quota_bytes": metrics["remaining_bytes"],
        "usage_percentage": metrics["usage_percentage"],
        "quota_formatted": metrics["quota_formatted"],
        "used_quota_formatted": metrics["used_formatted"],
        "remaining_quota_formatted": metrics["remaining_formatted"],
        "risk_score": current_user.risk_score,
        "created_at": current_user.created_at.strftime("%d %b %Y %H:%M") if current_user.created_at else None
    }


@router.post("/logout")
def logout_user(
    request: Request,
    all_devices: bool = False,
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Revokes the current session (or every session with ?all_devices=true)."""
    client_ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "Unknown Browser")[:250]

    query = db.query(UserSession).filter(UserSession.user_id == current_user.id, UserSession.is_revoked == False)
    if not all_devices and auth:
        sid = decode_token(auth.credentials).get("sid")
        if sid:
            query = query.filter(UserSession.id == sid)
    sessions = query.all()
    for s in sessions:
        s.is_revoked = True
    db.commit()

    EventService.record_event(db, "LOGOUT", user_id=current_user.id, ip_address=client_ip, user_agent=ua, result="SUCCESS", severity="INFO")
    AuditService.log(
        db, "LOGOUT", f"User {current_user.username}", "SUCCESS",
        user_id=current_user.id, username=current_user.username, role=current_user.role, ip_address=client_ip
    )
    return {"status": "SUCCESS", "message": "Successfully logged out.", "sessions_revoked": len(sessions)}


# ---------------------------------------------------------------------------
# Password management
# ---------------------------------------------------------------------------

GENERIC_RESET_MESSAGE = "If an account exists for that email, a password reset code has been issued."


@router.post("/forgot-password")
def forgot_password(req: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    """Issues a single-use reset code. Response is identical whether or not the account exists."""
    check_rate_limit(request, scope="forgot-password", max_requests=5, window_seconds=300)
    client_ip = get_client_ip(request)
    email = req.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()

    response: Dict[str, Any] = {"status": "SUCCESS", "message": GENERIC_RESET_MESSAGE}
    if not user or not user.is_active or user.hashed_password == "SUPABASE_MANAGED_AUTH":
        return response

    # Invalidate older outstanding codes
    for old in db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None)).all():
        old.used_at = datetime.utcnow()

    code = _generate_code()
    db.add(PasswordResetToken(
        user_id=user.id,
        token_hash=_hash_code(code),
        expires_at=datetime.utcnow() + timedelta(minutes=RESET_TTL_MINUTES),
    ))
    db.commit()

    channel = deliver_code(user.email, "Password reset", code, RESET_TTL_MINUTES)
    EventService.record_event(
        db, "PASSWORD_RESET_REQUESTED", user_id=user.id, ip_address=client_ip,
        result="SUCCESS", severity="LOW", metadata={"delivery": channel or "failed"}
    )
    response["code_delivery"] = channel
    if channel == "demo-inline":
        response["reset_token"] = code
        response["message"] = "Demo mode: no email provider is configured, so the reset code is shown on screen."
    return response


@router.post("/reset-password")
def reset_password(req: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)):
    """Consumes a reset code, sets the new password, and revokes all existing sessions."""
    check_rate_limit(request, scope="reset-password", max_requests=10, window_seconds=300)
    client_ip = get_client_ip(request)
    invalid = HTTPException(status_code=400, detail="Invalid or expired reset code.")

    user = db.query(User).filter(User.email == req.email.strip().lower()).first()
    if not user:
        raise invalid

    token = db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
    ).order_by(PasswordResetToken.created_at.desc()).first()
    if not token or token.expires_at < datetime.utcnow() or (token.attempts or 0) >= MAX_CODE_ATTEMPTS:
        raise invalid

    if not hmac.compare_digest(_hash_code(req.reset_token.strip()), token.token_hash):
        token.attempts = (token.attempts or 0) + 1
        db.commit()
        raise invalid

    token.used_at = datetime.utcnow()
    user.hashed_password = hash_password(req.new_password)
    for s in db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.is_revoked == False).all():
        s.is_revoked = True
    db.commit()

    clear_failed_logins(user.email)
    EventService.record_event(db, "PASSWORD_RESET", user_id=user.id, ip_address=client_ip, result="SUCCESS", severity="MEDIUM")
    AuditService.log(db, "PASSWORD_RESET", f"User {user.username}", "SUCCESS", "Password reset via one-time code",
                     user_id=user.id, username=user.username, role=user.role, ip_address=client_ip)
    return {"status": "SUCCESS", "message": "Password has been reset. Please log in with your new password."}


@router.post("/change-password")
def change_password(
    req: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not verify_password(req.current_password, current_user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    current_user.hashed_password = hash_password(req.new_password)
    db.commit()
    AuditService.log(db, "PASSWORD_CHANGE", f"User {current_user.username}", "SUCCESS",
                     user_id=current_user.id, username=current_user.username, role=current_user.role,
                     ip_address=get_client_ip(request))
    return {"status": "SUCCESS", "message": "Password updated."}


# ---------------------------------------------------------------------------
# Authenticator-app (TOTP) enrolment
# ---------------------------------------------------------------------------

@router.post("/2fa/totp/setup")
def setup_totp(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Generates a pending TOTP secret and QR code. Confirm with /2fa/totp/enable."""
    secret = generate_totp_secret()
    data = generate_totp_qr_base64(current_user.email, secret)
    # The secret travels back inside a signed token so nothing is persisted until confirmed.
    data["setup_token"] = encode_scoped_token({"typ": "totp_setup", "sub": str(current_user.id), "sec": secret}, timedelta(minutes=10))
    return data


@router.post("/2fa/totp/enable")
def enable_totp(payload: Dict[str, str], current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    setup = decode_scoped_token(payload.get("setup_token", ""), "totp_setup")
    if not setup or setup.get("sub") != str(current_user.id):
        raise HTTPException(status_code=400, detail="TOTP setup session expired. Start again.")
    if not verify_totp_code(setup["sec"], payload.get("totp_code", "")):
        raise HTTPException(status_code=400, detail="Invalid authenticator code.")
    current_user.totp_secret = setup["sec"]
    current_user.is_2fa_enabled = True
    db.commit()
    AuditService.log(db, "2FA_ENABLE", f"User {current_user.username}", "SUCCESS", "Authenticator app enrolled",
                     user_id=current_user.id, username=current_user.username, role=current_user.role)
    return {"status": "SUCCESS", "message": "Authenticator app enabled for two-factor authentication."}


@router.post("/2fa/disable")
def disable_2fa(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.two_factor_enforced:
        raise HTTPException(status_code=403, detail="Two-factor authentication is enforced on this account by the SOC.")
    current_user.is_2fa_enabled = False
    current_user.totp_secret = None
    db.commit()
    return {"status": "SUCCESS", "message": "Two-factor authentication disabled."}


@router.get("/config")
def auth_public_config():
    """Non-secret auth configuration for the login page."""
    return {
        "admin_self_registration": ALLOW_ADMIN_SELF_REGISTRATION,
        "admin_registration_code_required": bool(ALLOW_ADMIN_SELF_REGISTRATION and ADMIN_REGISTRATION_CODE),
        "password_min_length": 8,
    }


# Keep TOKEN_TYPE_2FA_PENDING importable for callers that validate temp tokens.
__all__ = ["router", "TOKEN_TYPE_2FA_PENDING"]
