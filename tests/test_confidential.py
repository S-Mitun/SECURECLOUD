"""Confidential vault: AES-GCM locking, PIN lockout, sealed saved PINs."""

from backend.app.models.models import ConfidentialFile

PIN = "482913"


def _lock(client, headers, file_id, save=True):
    res = client.post("/api/confidential/lock", headers=headers, json={"file_id": file_id, "pin": PIN, "save_password": save})
    assert res.status_code == 200, res.text


def test_lock_unlock_round_trip(client, clean_file):
    user, f, content = clean_file
    _lock(client, user.headers, f["id"], save=False)

    # Locked file content is not readable through normal endpoints
    view = client.get(f"/api/files/{f['id']}/view", headers=user.headers)
    assert view.json()["format"] == "CONFIDENTIAL_LOCKED"

    dl = client.post("/api/confidential/unlock-download", headers=user.headers, json={"file_id": f["id"], "pin": PIN})
    assert dl.status_code == 200
    assert dl.content == content


def test_saved_pin_is_sealed_at_rest(client, clean_file, db):
    user, f, _ = clean_file
    _lock(client, user.headers, f["id"], save=True)
    row = db.query(ConfidentialFile).filter(ConfidentialFile.file_id == f["id"]).first()
    assert row.saved_pin and row.saved_pin != PIN and row.saved_pin.startswith("sealed:v1:")

    saved = client.get("/api/confidential/saved-passwords", headers=user.headers).json()
    items = saved if isinstance(saved, list) else saved.get("passwords") or saved.get("items") or []
    assert any(i.get("saved_pin") == PIN for i in items)


def test_unlock_download_enforces_lockout(client, clean_file):
    """Regression: /unlock-download used to allow unlimited PIN guesses."""
    user, f, _ = clean_file
    _lock(client, user.headers, f["id"], save=False)
    codes = [
        client.post("/api/confidential/unlock-download", headers=user.headers, json={"file_id": f["id"], "pin": "000000"}).status_code
        for _ in range(3)
    ]
    assert codes[-1] == 423
    # Even the correct PIN is refused during the lockout window
    ok = client.post("/api/confidential/unlock-download", headers=user.headers, json={"file_id": f["id"], "pin": PIN})
    assert ok.status_code == 423


def test_other_users_cannot_unlock(client, clean_file, make_user):
    user, f, _ = clean_file
    _lock(client, user.headers, f["id"], save=False)
    intruder = make_user()
    res = client.post("/api/confidential/unlock-download", headers=intruder.headers, json={"file_id": f["id"], "pin": PIN})
    assert res.status_code == 404


def test_confidential_files_cannot_be_shared(client, clean_file):
    user, f, _ = clean_file
    _lock(client, user.headers, f["id"], save=False)
    assert client.post("/api/shares/create", headers=user.headers, json={"file_id": f["id"]}).status_code == 400
