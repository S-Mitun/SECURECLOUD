"""
SecureCloud regression suite - shared fixtures.

The suite runs against a throwaway data directory (SQLite + local storage) so it
never touches a developer's securecloud.db or uploaded files. Environment
variables are set before the application is imported.
"""

import os
import sys
import shutil
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_DATA_DIR = tempfile.mkdtemp(prefix="securecloud-tests-")
os.environ.update({
    "ENVIRONMENT": "test",
    "DATA_DIR": _DATA_DIR,
    "JWT_SECRET": "test-secret-" + "x" * 40,
    "DEMO_INLINE_CODES": "true",
    "SEED_DEMO_ACCOUNTS": "true",
    "LOG_LEVEL": "WARNING",
})
# Optional: run the whole suite against a real database / storage backend, e.g.
#   TEST_DATABASE_URL=postgresql://user:pass@localhost:5432/securecloud_test
#   TEST_STORAGE_BACKEND=database
_test_db_url = os.environ.pop("TEST_DATABASE_URL", "")
_test_storage = os.environ.pop("TEST_STORAGE_BACKEND", "")
for var in ("DATABASE_URL", "STORAGE_BACKEND", "STORAGE_DIR", "ALLOW_ADMIN_SELF_REGISTRATION", "ADMIN_REGISTRATION_CODE", "SMTP_HOST", "S3_ACCESS_KEY", "S3_SECRET_KEY", "S3_BUCKET",
            "SUPABASE_URL", "SUPABASE_JWT_SECRET", "SUPABASE_ANON_KEY", "SUPABASE_KEY", "METRICS_TOKEN",
            "RENDER", "RAILWAY_ENVIRONMENT"):
    os.environ.pop(var, None)

if _test_db_url:
    os.environ["DATABASE_URL"] = _test_db_url
if _test_storage:
    os.environ["STORAGE_BACKEND"] = _test_storage

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend.app.main import app  # noqa: E402
from backend.app.database import SessionLocal  # noqa: E402
from backend.app.security import ip_guard  # noqa: E402

ADMIN_CREDS = {"email": "admin@securecloud.com", "password": "AdminPass123!", "portal": "ADMIN"}
USER_CREDS = {"email": "analyst@securecloud.com", "password": "UserPass123!", "portal": "USER"}
DEMO_DIR = ROOT / "demo_test_files"


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_DATA_DIR, ignore_errors=True)


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """Rate-limit state is in-process; isolate tests from each other."""
    ip_guard._failed_login_attempts.clear()
    ip_guard._endpoint_rate_limits.clear()
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def login(client, creds):
    res = client.post("/api/auth/login", json=creds)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["access_token"], body
    return {"Authorization": f"Bearer {body['access_token']}"}


@pytest.fixture
def admin_headers(client):
    return login(client, ADMIN_CREDS)


@pytest.fixture
def user_headers(client):
    return login(client, USER_CREDS)


class NewUser:
    def __init__(self, client):
        suffix = uuid.uuid4().hex[:8]
        self.username = f"user_{suffix}"
        self.email = f"{self.username}@example.com"
        self.password = "Str0ngPass!" + suffix
        res = client.post("/api/auth/register", json={
            "username": self.username, "email": self.email, "password": self.password,
        })
        assert res.status_code == 200, res.text
        body = res.json()
        self.id = body["user"]["id"]
        self.headers = {"Authorization": f"Bearer {body['access_token']}"}

    @property
    def creds(self):
        return {"email": self.email, "password": self.password, "portal": "USER"}


@pytest.fixture
def new_user(client):
    """A freshly registered, isolated USER account."""
    return NewUser(client)


@pytest.fixture
def make_user(client):
    return lambda: NewUser(client)


def upload(client, headers, filename, content: bytes):
    res = client.post("/api/files/upload", headers=headers, files={"file": (filename, content)})
    return res


@pytest.fixture
def clean_file(client, new_user):
    """Uploads a benign text file for `new_user` and returns (user, file_json, bytes)."""
    content = b"Quarterly revenue summary\nRegion,Revenue\nNorth,1200\nSouth,900\n"
    res = upload(client, new_user.headers, "report.txt", content)
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "SUCCESS"
    return new_user, res.json()["file"], content
