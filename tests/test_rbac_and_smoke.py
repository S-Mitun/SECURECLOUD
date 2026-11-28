"""
Route-level regression sweep.

Walks the live FastAPI route table so new endpoints are covered automatically:
- every admin route refuses anonymous callers (401) and normal users (403)
- every user route refuses anonymous callers (401)
- every parameter-free admin GET responds without a server error
"""

import re
import uuid

import pytest
from fastapi.routing import APIRoute

from backend.app.main import app

# Endpoints that authenticate in-handler (signed links / public shares) or are public by design.
PUBLIC_BY_DESIGN = {
    "/api/auth/register", "/api/auth/login", "/api/auth/forgot-password", "/api/auth/reset-password",
    "/api/auth/config", "/api/files/{file_id}/download", "/api/files/{file_id}/stream",
    "/health", "/api/health", "/healthz", "/metrics", "/", "/{full_path:path}",
    "/api/telemetry/grafana-config",
}


def _walk(routes):
    for r in routes:
        if hasattr(r, "original_router"):
            yield from _walk(r.original_router.routes)
        elif isinstance(r, APIRoute):
            yield r


def _dep_names(dependant, acc=None):
    acc = set() if acc is None else acc
    for d in dependant.dependencies:
        acc.add(getattr(d.call, "__name__", ""))
        _dep_names(d, acc)
    return acc


def _classify():
    admin, user = [], []
    for r in _walk(app.routes):
        names = _dep_names(r.dependant)
        for method in sorted(r.methods - {"HEAD", "OPTIONS"}):
            if "get_current_admin" in names:
                admin.append((method, r.path))
            elif "get_current_user" in names:
                user.append((method, r.path))
    return admin, user


ADMIN_ROUTES, USER_ROUTES = _classify()


def _fill(path):
    path = re.sub(r"\{[a-z_]*id\}", lambda m: "1" if m.group(0) in ("{user_id}", "{policy_id}", "{rule_id}", "{incident_id}", "{alert_id}", "{version_id}", "{scan_id}", "{notification_id}", "{item_id}", "{event_id}", "{indicator_id}") else str(uuid.uuid4()), path)
    return re.sub(r"\{[^}]+\}", "x", path)


def test_route_table_is_substantial():
    assert len(ADMIN_ROUTES) > 40 and len(USER_ROUTES) > 30


@pytest.mark.parametrize("method,path", ADMIN_ROUTES, ids=[f"{m} {p}" for m, p in ADMIN_ROUTES])
def test_admin_routes_reject_anonymous_and_users(client, user_headers, method, path):
    url = _fill(path)
    assert client.request(method, url).status_code == 401
    assert client.request(method, url, headers=user_headers).status_code == 403


@pytest.mark.parametrize("method,path", USER_ROUTES, ids=[f"{m} {p}" for m, p in USER_ROUTES])
def test_user_routes_reject_anonymous(client, method, path):
    assert client.request(method, _fill(path)).status_code == 401


def test_every_route_is_classified():
    """Any new unauthenticated route must be added to PUBLIC_BY_DESIGN deliberately."""
    unclassified = []
    for r in _walk(app.routes):
        names = _dep_names(r.dependant)
        if not ({"get_current_admin", "get_current_user"} & names):
            if r.path in PUBLIC_BY_DESIGN or r.path.startswith("/api/shares/public") or r.path.startswith("/api/ml/") or r.path == "/api/shares/{share_id}":
                continue
            unclassified.append(r.path)
    assert unclassified == []


ADMIN_GETS = [p for m, p in ADMIN_ROUTES if m == "GET" and "{" not in p]


@pytest.mark.parametrize("path", ADMIN_GETS)
def test_admin_get_endpoints_do_not_error(client, admin_headers, clean_file, path):
    res = client.get(path, headers=admin_headers)
    assert res.status_code < 500, f"{path} -> {res.status_code}: {res.text[:300]}"


def test_threat_report_exports(client, admin_headers):
    for fmt in ("json", "csv", "pdf"):
        res = client.get(f"/api/reports/threat-report?format={fmt}", headers=admin_headers)
        assert res.status_code == 200, (fmt, res.text[:200])


def test_user_timeline_isolation(client, new_user, make_user):
    other = make_user()
    assert client.get(f"/api/soc/timeline/{new_user.id}", headers=new_user.headers).status_code == 200
    assert client.get(f"/api/soc/timeline/{other.id}", headers=new_user.headers).status_code == 403
