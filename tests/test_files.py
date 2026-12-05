"""File upload, scanning integration, signed links, isolation and lifecycle."""

import os
from urllib.parse import urlparse

from backend.app.models.models import FileRecord, VerifiedCleanArtifact
from tests.conftest import DEMO_DIR, upload


def _signed(client, headers, file_id, purpose):
    res = client.get(f"/api/files/{file_id}/link?purpose={purpose}", headers=headers)
    assert res.status_code == 200, res.text
    u = urlparse(res.json()["url"])
    return f"{u.path}?{u.query}"


def test_clean_upload_is_scanned_and_listed(client, clean_file):
    user, f, _ = clean_file
    assert f["security_status"] == "CLEAN"
    assert f["threat_score"] < 20
    listed = client.get("/api/files/list", headers=user.headers).json()
    items = listed["files"] if isinstance(listed, dict) else listed
    assert any(i["id"] == f["id"] for i in items)


def test_view_returns_exact_text(client, clean_file):
    user, f, content = clean_file
    res = client.get(f"/api/files/{f['id']}/view", headers=user.headers)
    assert res.status_code == 200
    assert res.json()["format"] == "TEXT"
    assert res.json()["content"] == content.decode()


def test_stream_and_download_require_auth(client, clean_file):
    """Regression: /stream used to be completely unauthenticated."""
    _, f, _ = clean_file
    assert client.get(f"/api/files/{f['id']}/stream").status_code == 401
    assert client.get(f"/api/files/{f['id']}/download").status_code == 401
    assert client.get(f"/api/files/{f['id']}/stream?t=forged").status_code == 401


def test_signed_download_returns_original_bytes(client, clean_file):
    user, f, content = clean_file
    res = client.get(_signed(client, user.headers, f["id"], "download"))
    assert res.status_code == 200
    assert res.content == content
    assert res.headers["content-disposition"].startswith("attachment")


def test_signed_stream_is_purpose_and_file_bound(client, clean_file, new_user):
    user, f, _ = clean_file
    stream_url = _signed(client, user.headers, f["id"], "stream")
    assert client.get(stream_url).status_code == 200
    # A stream link cannot be used as a download link
    token = stream_url.split("t=")[1]
    assert client.get(f"/api/files/{f['id']}/download?t={token}").status_code == 401
    # Nor for a different file
    other = upload(client, new_user.headers, "other.txt", b"other file").json()["file"]
    assert client.get(f"/api/files/{other['id']}/stream?t={token}").status_code == 401


def test_bearer_download_still_supported(client, clean_file):
    user, f, content = clean_file
    res = client.get(f"/api/files/{f['id']}/download", headers=user.headers)
    assert res.status_code == 200 and res.content == content


def test_cross_user_isolation(client, clean_file, make_user):
    _, f, _ = clean_file
    intruder = make_user()
    fid = f["id"]
    assert client.get(f"/api/files/{fid}/view", headers=intruder.headers).status_code == 403
    assert client.get(f"/api/files/{fid}/download", headers=intruder.headers).status_code == 403
    assert client.get(f"/api/files/{fid}/link", headers=intruder.headers).status_code == 403
    assert client.put(f"/api/files/{fid}/rename", headers=intruder.headers, json={"new_filename": "pwned.txt"}).status_code == 403
    assert client.delete(f"/api/files/{fid}", headers=intruder.headers).status_code == 403
    assert client.get(f"/api/soc/files/{fid}/scan-history", headers=intruder.headers).status_code == 403
    assert client.get(f"/api/soc/files/{fid}/security-details", headers=intruder.headers).status_code == 403


def test_owner_can_read_security_details(client, clean_file):
    user, f, _ = clean_file
    assert client.get(f"/api/soc/files/{f['id']}/security-details", headers=user.headers).status_code == 200
    assert client.get(f"/api/soc/files/{f['id']}/scan-history", headers=user.headers).status_code == 200


def test_admin_can_access_user_file(client, clean_file, admin_headers):
    _, f, content = clean_file
    res = client.get(f"/api/files/{f['id']}/download", headers=admin_headers)
    assert res.status_code == 200 and res.content == content


def test_empty_upload_rejected(client, new_user):
    assert upload(client, new_user.headers, "empty.txt", b"").status_code == 400


def test_oversize_upload_rejected(client, new_user, monkeypatch):
    from backend.app.api import files as files_api
    monkeypatch.setattr(files_api, "MAX_UPLOAD_SIZE_BYTES", 1024)
    assert upload(client, new_user.headers, "big.bin", b"a" * 2048).status_code == 413


def test_malicious_upload_is_quarantined_and_blocked(client, new_user):
    data = (DEMO_DIR / "suspicious_invoice_receipt.pdf.sh").read_bytes()
    res = upload(client, new_user.headers, "suspicious_invoice_receipt.pdf.sh", data)
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "QUARANTINED"
    assert body["scan"]["threat_score"] >= 70
    fid = body["file"]["id"]
    assert client.get(f"/api/files/{fid}/download", headers=new_user.headers).status_code == 403
    assert client.get(f"/api/files/{fid}/view", headers=new_user.headers).status_code == 403
    assert client.get(f"/api/files/{fid}/link", headers=new_user.headers).status_code == 403


def test_disguised_pe_fixture_detected(client, new_user):
    data = (DEMO_DIR / "safe_high_risk_demo_fixture.pdf").read_bytes()
    body = upload(client, new_user.headers, "invoice.pdf", data).json()
    assert body["status"] == "QUARANTINED"


def test_trust_registry_requires_exact_hash(client, new_user, db, admin_headers):
    """Regression: a file merely *named* like a trusted artifact used to skip scanning."""
    db.add(VerifiedCleanArtifact(
        artifact_id="test-artifact-name-only", sha256="0" * 64, original_filename="payroll_tool.pdf.sh",
        verification_status="VERIFIED_CLEAN", verified_by_username="soc_admin",
    ))
    db.commit()
    data = (DEMO_DIR / "suspicious_invoice_receipt.pdf.sh").read_bytes()
    body = upload(client, new_user.headers, "payroll_tool.pdf.sh", data).json()
    assert body["status"] == "QUARANTINED"


def test_active_content_is_sandboxed(client, new_user):
    html = b"<html><body><script>document.title='pwned'</script></body></html>"
    f = upload(client, new_user.headers, "page.html", html).json()["file"]
    res = client.get(f"/api/files/{f['id']}/stream", headers=new_user.headers)
    assert res.status_code == 200
    assert "sandbox" in res.headers.get("content-security-policy", "")
    assert res.headers["content-type"].startswith("text/plain")
    assert res.headers["x-content-type-options"] == "nosniff"


def test_missing_bytes_are_reported_not_fabricated(client, clean_file, db):
    """Regression: missing files used to be silently replaced with generated placeholder content."""
    user, f, _ = clean_file
    from backend.app.services.storage_service import delete_file_from_storage, load_file_bytes
    rec = db.query(FileRecord).filter(FileRecord.id == f["id"]).first()
    assert delete_file_from_storage(rec.storage_path)
    assert client.get(f"/api/files/{f['id']}/view", headers=user.headers).status_code == 404
    assert client.get(f"/api/files/{f['id']}/download", headers=user.headers).status_code == 404
    db.expire_all()
    assert load_file_bytes(db.query(FileRecord).filter(FileRecord.id == f["id"]).first(), db) is None


def test_rename(client, clean_file):
    user, f, _ = clean_file
    res = client.put(f"/api/files/{f['id']}/rename", headers=user.headers, json={"new_filename": "renamed.txt"})
    assert res.status_code == 200, res.text


def test_versioning_and_restore(client, clean_file):
    user, f, content = clean_file
    v2 = client.post(f"/api/files/{f['id']}/versions", headers=user.headers, files={"file": ("report.txt", b"version two contents")})
    assert v2.status_code == 200, v2.text
    versions = client.get(f"/api/files/{f['id']}/versions", headers=user.headers).json()
    items = versions["versions"] if isinstance(versions, dict) else versions
    assert len(items) >= 2
    first = sorted(items, key=lambda v: v["id"])[0]
    res = client.post(f"/api/files/{f['id']}/versions/{first['id']}/restore", headers=user.headers)
    assert res.status_code == 200, res.text
    assert client.get(f"/api/files/{f['id']}/download", headers=user.headers).content == content


def test_recycle_bin_lifecycle(client, clean_file):
    user, f, _ = clean_file
    assert client.delete(f"/api/files/{f['id']}", headers=user.headers).status_code == 200
    assert client.get(f"/api/files/{f['id']}/download", headers=user.headers).status_code == 400
    bin_items = client.get("/api/recycle-bin/list", headers=user.headers)
    assert bin_items.status_code == 200
    assert client.post(f"/api/recycle-bin/{f['id']}/restore", headers=user.headers).status_code == 200
    assert client.get(f"/api/files/{f['id']}/download", headers=user.headers).status_code == 200
    client.delete(f"/api/files/{f['id']}", headers=user.headers)
    assert client.delete(f"/api/recycle-bin/{f['id']}/permanent", headers=user.headers).status_code == 200


def test_quota_is_reported(client, clean_file):
    user, _, content = clean_file
    me = client.get("/api/auth/me", headers=user.headers).json()
    assert me["used_quota_bytes"] >= len(content)
