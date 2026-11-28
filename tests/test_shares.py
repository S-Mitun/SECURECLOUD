"""Public share links: password enforcement, expiry, revocation, quarantine."""

from datetime import datetime, timedelta

from backend.app.models.models import SharedLink, FileRecord
from tests.conftest import upload


def _share(client, headers, file_id, **kw):
    res = client.post("/api/shares/create", headers=headers, json={"file_id": file_id, **kw})
    assert res.status_code == 200, res.text
    return res.json()["id"]


def test_open_share_round_trip(client, clean_file):
    user, f, content = clean_file
    sid = _share(client, user.headers, f["id"])
    info = client.get(f"/api/shares/public/{sid}")
    assert info.status_code == 200
    assert "file_id" not in info.json()  # internal id is not exposed publicly
    assert client.get(f"/api/shares/public/{sid}/view").json()["content"] == content.decode()
    assert client.get(f"/api/shares/public/{sid}/stream").content == content
    dl = client.get(f"/api/shares/public/{sid}/download")
    assert dl.status_code == 200 and dl.content == content


def test_password_is_enforced_server_side(client, clean_file):
    """Regression: the share password used to be checked only by the frontend."""
    user, f, content = clean_file
    sid = _share(client, user.headers, f["id"], password="s3cret-pass")
    for suffix in ("view", "stream", "download"):
        assert client.get(f"/api/shares/public/{sid}/{suffix}").status_code == 401

    assert client.post(f"/api/shares/public/{sid}/verify", json={"password": "wrong"}).status_code == 401
    ok = client.post(f"/api/shares/public/{sid}/verify", json={"password": "s3cret-pass"})
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    assert token

    assert client.get(f"/api/shares/public/{sid}/stream?t={token}").content == content
    assert client.get(f"/api/shares/public/{sid}/download", headers={"X-Share-Token": token}).content == content
    view = client.get(f"/api/shares/public/{sid}/view?t={token}")
    assert view.status_code == 200


def test_share_token_is_bound_to_its_share(client, clean_file):
    user, f, _ = clean_file
    a = _share(client, user.headers, f["id"], password="pass-one")
    b = _share(client, user.headers, f["id"], password="pass-two")
    token_a = client.post(f"/api/shares/public/{a}/verify", json={"password": "pass-one"}).json()["access_token"]
    assert client.get(f"/api/shares/public/{b}/stream?t={token_a}").status_code == 401


def test_share_password_bruteforce_is_rate_limited(client, clean_file):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"], password="right-pass")
    codes = [client.post(f"/api/shares/public/{sid}/verify", json={"password": f"guess{i}"}).status_code for i in range(12)]
    assert 429 in codes


def test_view_only_blocks_download(client, clean_file):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"], view_only=True)
    assert client.get(f"/api/shares/public/{sid}/download").status_code == 403
    assert client.get(f"/api/shares/public/{sid}/view").status_code == 200


def test_revoked_share_stops_working(client, clean_file):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"])
    assert client.post(f"/api/shares/{sid}/revoke", headers=user.headers).status_code == 200
    assert client.get(f"/api/shares/public/{sid}").status_code == 404
    assert client.get(f"/api/shares/public/{sid}/stream").status_code == 404


def test_expired_share(client, clean_file, db):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"])
    db.query(SharedLink).filter(SharedLink.id == sid).first().expires_at = datetime.utcnow() - timedelta(minutes=1)
    db.commit()
    assert client.get(f"/api/shares/public/{sid}").status_code == 410
    assert client.get(f"/api/shares/public/{sid}/stream").status_code == 410


def test_invalid_expiry_rejected(client, clean_file):
    user, f, _ = clean_file
    res = client.post("/api/shares/create", headers=user.headers, json={"file_id": f["id"], "expires_in_hours": -5})
    assert res.status_code == 422


def test_quarantined_file_cannot_be_shared(client, new_user):
    from tests.conftest import DEMO_DIR
    body = upload(client, new_user.headers, "x.pdf.sh", (DEMO_DIR / "suspicious_invoice_receipt.pdf.sh").read_bytes()).json()
    res = client.post("/api/shares/create", headers=new_user.headers, json={"file_id": body["file"]["id"]})
    assert res.status_code == 400


def test_share_stops_when_file_later_quarantined(client, clean_file, db):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"])
    db.query(FileRecord).filter(FileRecord.id == f["id"]).first().security_status = "QUARANTINED"
    db.commit()
    assert client.get(f"/api/shares/public/{sid}/stream").status_code == 451


def test_cannot_share_someone_elses_file(client, clean_file, make_user):
    _, f, _ = clean_file
    intruder = make_user()
    res = client.post("/api/shares/create", headers=intruder.headers, json={"file_id": f["id"]})
    assert res.status_code == 403


def test_cannot_revoke_someone_elses_share(client, clean_file, make_user):
    user, f, _ = clean_file
    sid = _share(client, user.headers, f["id"])
    intruder = make_user()
    assert client.post(f"/api/shares/{sid}/revoke", headers=intruder.headers).status_code == 403
