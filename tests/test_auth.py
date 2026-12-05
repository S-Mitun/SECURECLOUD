"""Authentication, sessions, 2FA, password reset and role management."""

from datetime import timedelta

import jwt
import pytest

from backend.app.models.models import User, UserSession
from tests.conftest import ADMIN_CREDS, USER_CREDS, login


def test_demo_accounts_can_log_in(client):
    assert login(client, ADMIN_CREDS)
    assert login(client, USER_CREDS)


def test_register_returns_working_session(client, new_user):
    me = client.get("/api/auth/me", headers=new_user.headers)
    assert me.status_code == 200
    assert me.json()["email"] == new_user.email
    assert me.json()["role"] == "USER"


def _register(client, role, **extra):
    import uuid
    name = f"adm_{uuid.uuid4().hex[:8]}"
    return client.post("/api/auth/register", json={
        "username": name, "email": f"{name}@example.com", "password": "Sup3rSecret!", "role": role, **extra,
    })


@pytest.mark.parametrize("role", ["ADMIN", "SECURITY_ANALYST", "admin"])
def test_admin_self_registration_enabled_by_default(client, db, role):
    """Admins can create their own account through the Admin portal."""
    from backend.app.models.models import SecurityEvent
    res = _register(client, role)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["user"]["role"] == role.upper()
    headers = {"Authorization": f"Bearer {body['access_token']}"}
    # The new admin can use admin-only APIs and sign in through the Admin portal
    assert client.get("/api/soc/users", headers=headers).status_code == 200
    login_res = client.post("/api/auth/login", json={"email": body["user"]["email"], "password": "Sup3rSecret!", "portal": "ADMIN"})
    assert login_res.status_code == 200
    # ...and the sign-up is surfaced to the SOC as a high-severity event
    evt = db.query(SecurityEvent).filter(SecurityEvent.user_id == body["user"]["id"]).first()
    assert evt is not None and evt.event_type == "ADMIN_SELF_REGISTERED" and evt.severity == "HIGH"


def test_admin_self_registration_can_be_disabled(client, monkeypatch):
    from backend.app.api import auth as auth_api
    monkeypatch.setattr(auth_api, "ALLOW_ADMIN_SELF_REGISTRATION", False)
    assert _register(client, "ADMIN").status_code == 403
    # Normal users can still register
    assert _register(client, "USER").status_code == 200


def test_admin_registration_code_enforced_when_configured(client, monkeypatch):
    from backend.app.api import auth as auth_api
    monkeypatch.setattr(auth_api, "ADMIN_REGISTRATION_CODE", "invite-1234")
    assert _register(client, "ADMIN").status_code == 403
    assert _register(client, "ADMIN", admin_code="wrong").status_code == 403
    ok = _register(client, "ADMIN", admin_code="invite-1234")
    assert ok.status_code == 200 and ok.json()["user"]["role"] == "ADMIN"
    # The code never restricts normal user sign-up
    assert _register(client, "USER").status_code == 200


def test_unknown_role_falls_back_to_user(client):
    res = _register(client, "ROOT")
    assert res.status_code == 200 and res.json()["user"]["role"] == "USER"


@pytest.mark.parametrize("payload", [
    {"username": "ab", "email": "ok@example.com", "password": "LongEnough1!"},
    {"username": "valid_name", "email": "not-an-email", "password": "LongEnough1!"},
    {"username": "valid_name", "email": "ok@example.com", "password": "short"},
    {"username": "bad name!", "email": "ok@example.com", "password": "LongEnough1!"},
])
def test_register_validation(client, payload):
    assert client.post("/api/auth/register", json=payload).status_code == 422


def test_duplicate_registration_rejected(client, new_user):
    res = client.post("/api/auth/register", json={
        "username": new_user.username, "email": "other@example.com", "password": "Another1Pass!",
    })
    assert res.status_code == 400


def test_wrong_password_rejected(client):
    res = client.post("/api/auth/login", json={**USER_CREDS, "password": "nope-nope"})
    assert res.status_code == 401


def test_portal_separation(client):
    assert client.post("/api/auth/login", json={**USER_CREDS, "portal": "ADMIN"}).status_code == 403
    assert client.post("/api/auth/login", json={**ADMIN_CREDS, "portal": "USER"}).status_code == 403


def test_brute_force_lockout(client, new_user):
    for _ in range(5):
        assert client.post("/api/auth/login", json={**new_user.creds, "password": "wrong-pass"}).status_code == 401
    # Even the right password is refused while locked out
    assert client.post("/api/auth/login", json=new_user.creds).status_code == 429


def test_missing_or_garbage_token(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_logout_revokes_only_current_session(client, new_user):
    second = login(client, new_user.creds)
    assert client.post("/api/auth/logout", headers=new_user.headers).status_code == 200
    assert client.get("/api/auth/me", headers=new_user.headers).status_code == 401
    assert client.get("/api/auth/me", headers=second).status_code == 200


def test_logout_all_devices(client, new_user):
    second = login(client, new_user.creds)
    client.post("/api/auth/logout?all_devices=true", headers=new_user.headers)
    assert client.get("/api/auth/me", headers=second).status_code == 401


def test_token_without_session_is_rejected(client, new_user):
    """Forged-but-signed tokens without a live session id must not grant access."""
    from backend.app.security.auth_utils import create_access_token
    token = create_access_token({"sub": str(new_user.id)})
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_expired_token_rejected(client, new_user):
    from backend.app.security.auth_utils import create_access_token
    token = create_access_token({"sub": str(new_user.id), "sid": "x"}, expires_delta=timedelta(seconds=-5))
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_admin_revoking_session_takes_effect(client, admin_headers, new_user, db):
    sess = db.query(UserSession).filter(UserSession.user_id == new_user.id, UserSession.is_revoked == False).first()
    sess.is_revoked = True
    db.commit()
    assert client.get("/api/auth/me", headers=new_user.headers).status_code == 401


# ---------------------------------------------------------------------------
# Two-factor authentication
# ---------------------------------------------------------------------------

def _enable_email_2fa(db, user_id):
    u = db.query(User).filter(User.id == user_id).first()
    u.two_factor_enforced = True
    db.commit()


def test_two_factor_flow(client, new_user, db):
    _enable_email_2fa(db, new_user.id)

    first = client.post("/api/auth/login", json=new_user.creds)
    assert first.status_code == 200
    body = first.json()
    assert body["requires_2fa"] is True
    assert body["access_token"] == ""
    assert body["code_delivery"] == "demo-inline"
    code = body["two_factor_code"]
    assert code and len(code) == 6

    # The 2FA-pending token is NOT an API credential (previously it was a full bypass)
    temp = {"Authorization": f"Bearer {body['temp_token']}"}
    assert client.get("/api/auth/me", headers=temp).status_code == 401

    # The raw code is never stored
    db.expire_all()
    stored = db.query(User).filter(User.id == new_user.id).first().two_factor_code
    assert stored and stored != code

    wrong = "000000" if code != "000000" else "111111"
    assert client.post("/api/auth/login", json={**new_user.creds, "totp_code": wrong}).status_code == 401

    ok = client.post("/api/auth/login", json={**new_user.creds, "totp_code": code})
    assert ok.status_code == 200 and ok.json()["access_token"]

    # Single use
    assert client.post("/api/auth/login", json={**new_user.creds, "totp_code": code}).status_code == 401


def test_admin_can_enforce_2fa(client, admin_headers, new_user):
    res = client.post("/api/soc/analytics/risk-profiling/enforce-2fa", headers=admin_headers, json={"user_id": new_user.id, "force": True})
    assert res.status_code == 200, res.text
    assert client.post("/api/auth/login", json=new_user.creds).json()["requires_2fa"] is True


def test_totp_enrolment(client, new_user):
    import pyotp
    setup = client.post("/api/auth/2fa/totp/setup", headers=new_user.headers)
    assert setup.status_code == 200
    data = setup.json()
    assert data["qr_code_base64"].startswith("data:image/png;base64,")
    code = pyotp.TOTP(data["secret"]).now()
    enable = client.post("/api/auth/2fa/totp/enable", headers=new_user.headers,
                         json={"setup_token": data["setup_token"], "totp_code": code})
    assert enable.status_code == 200, enable.text

    challenge = client.post("/api/auth/login", json=new_user.creds).json()
    assert challenge["requires_2fa"] and challenge["code_delivery"] == "totp"
    assert "two_factor_code" not in challenge or challenge["two_factor_code"] is None
    ok = client.post("/api/auth/login", json={**new_user.creds, "totp_code": pyotp.TOTP(data["secret"]).now()})
    assert ok.status_code == 200 and ok.json()["access_token"]


# ---------------------------------------------------------------------------
# Password reset / change
# ---------------------------------------------------------------------------

def test_forgot_password_does_not_enumerate_accounts(client):
    res = client.post("/api/auth/forgot-password", json={"email": "nobody-here@example.com"})
    assert res.status_code == 200
    assert "reset_token" not in res.json()


def test_password_reset_flow(client, new_user):
    res = client.post("/api/auth/forgot-password", json={"email": new_user.email})
    assert res.status_code == 200
    code = res.json()["reset_token"]

    bad = client.post("/api/auth/reset-password", json={"email": new_user.email, "reset_token": "999999" if code != "999999" else "000000", "new_password": "BrandNewPass1!"})
    assert bad.status_code == 400

    ok = client.post("/api/auth/reset-password", json={"email": new_user.email, "reset_token": code, "new_password": "BrandNewPass1!"})
    assert ok.status_code == 200, ok.text

    # Existing sessions are revoked, old password no longer works, new one does
    assert client.get("/api/auth/me", headers=new_user.headers).status_code == 401
    assert client.post("/api/auth/login", json=new_user.creds).status_code == 401
    assert client.post("/api/auth/login", json={**new_user.creds, "password": "BrandNewPass1!"}).status_code == 200

    # Codes are single-use
    again = client.post("/api/auth/reset-password", json={"email": new_user.email, "reset_token": code, "new_password": "Another1Pass!"})
    assert again.status_code == 400


def test_reset_code_attempt_limit(client, new_user):
    code = client.post("/api/auth/forgot-password", json={"email": new_user.email}).json()["reset_token"]
    wrong = "123456" if code != "123456" else "654321"
    for _ in range(5):
        client.post("/api/auth/reset-password", json={"email": new_user.email, "reset_token": wrong, "new_password": "Whatever1Pass!"})
    # After too many wrong guesses even the right code is refused
    res = client.post("/api/auth/reset-password", json={"email": new_user.email, "reset_token": code, "new_password": "Whatever1Pass!"})
    assert res.status_code == 400


def test_change_password(client, new_user):
    bad = client.post("/api/auth/change-password", headers=new_user.headers,
                      json={"current_password": "wrong", "new_password": "Changed1Pass!"})
    assert bad.status_code == 400
    ok = client.post("/api/auth/change-password", headers=new_user.headers,
                     json={"current_password": new_user.password, "new_password": "Changed1Pass!"})
    assert ok.status_code == 200
    assert client.post("/api/auth/login", json={**new_user.creds, "password": "Changed1Pass!"}).status_code == 200


# ---------------------------------------------------------------------------
# Role management
# ---------------------------------------------------------------------------

def test_admin_can_promote_user_and_sessions_reset(client, admin_headers, new_user):
    res = client.put(f"/api/soc/users/{new_user.id}/role", headers=admin_headers, json={"role": "SECURITY_ANALYST"})
    assert res.status_code == 200, res.text
    assert client.get("/api/auth/me", headers=new_user.headers).status_code == 401
    analyst = login(client, {**new_user.creds, "portal": "ADMIN"})
    assert client.get("/api/soc/users", headers=analyst).status_code == 200
    # Analysts cannot change roles
    assert client.put(f"/api/soc/users/{new_user.id}/role", headers=analyst, json={"role": "ADMIN"}).status_code == 403


def test_role_update_validation(client, admin_headers, new_user, db):
    assert client.put(f"/api/soc/users/{new_user.id}/role", headers=admin_headers, json={"role": "ROOT"}).status_code == 422
    admin_id = db.query(User).filter(User.email == ADMIN_CREDS["email"]).first().id
    assert client.put(f"/api/soc/users/{admin_id}/role", headers=admin_headers, json={"role": "USER"}).status_code == 400


def test_user_cannot_change_roles(client, new_user, make_user):
    other = make_user()
    assert client.put(f"/api/soc/users/{other.id}/role", headers=new_user.headers, json={"role": "ADMIN"}).status_code == 403


def test_supabase_user_metadata_role_is_not_trusted(client, monkeypatch):
    """user_metadata is user-editable in Supabase; it must never grant ADMIN."""
    from backend.app.security import auth_utils
    secret = "supabase-test-secret-" + "y" * 30
    monkeypatch.setattr(auth_utils, "SUPABASE_JWT_SECRET", secret)
    token = jwt.encode({
        "sub": "6f1d7c1e-0000-0000-0000-000000000001",
        "email": "supa_attacker@example.com",
        "user_metadata": {"role": "ADMIN", "username": "supa_attacker"},
        "app_metadata": {},
    }, secret, algorithm="HS256")
    res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["role"] == "USER"
