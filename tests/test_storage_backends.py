"""
Durable storage: the database backend keeps file bytes in Postgres/SQLite so data
survives restarts on hosts without persistent disks (e.g. Render free).
"""

import pytest

from backend.app.models.models import FileRecord, StoredObject
from backend.app.services import object_storage
from backend.app.services.object_storage import DatabaseStorageProvider, LocalStorageProvider, set_storage_provider
from tests.conftest import upload


@pytest.fixture
def db_storage():
    previous = object_storage.get_storage_provider()
    provider = DatabaseStorageProvider()
    set_storage_provider(provider)
    yield provider
    set_storage_provider(previous)


def test_provider_round_trip(db_storage, db):
    ref = db_storage.save_bytes("uploads/1/abc/report.txt", b"hello durable world", "text/plain")
    assert ref == "db://uploads/1/abc/report.txt"
    assert db_storage.exists(ref)
    assert db_storage.read_bytes(ref) == b"hello durable world"
    row = db.get(StoredObject, "uploads/1/abc/report.txt")
    assert row.size_bytes == 19 and row.content_type == "text/plain"
    # Overwrite keeps a single row
    db_storage.save_bytes(ref, b"v2", "text/plain")
    assert db_storage.read_bytes(ref) == b"v2"
    assert db_storage.delete(ref)
    assert not db_storage.exists(ref)
    with pytest.raises(FileNotFoundError):
        db_storage.read_bytes(ref)


def test_provider_reads_legacy_local_files(db_storage):
    """Records written by the local provider before switching keep working."""
    legacy_path = LocalStorageProvider().save_bytes("uploads/legacy/old.txt", b"from before the switch")
    assert db_storage.read_bytes(legacy_path) == b"from before the switch"
    assert db_storage.delete(legacy_path)
    assert not db_storage.exists(legacy_path)


def test_health_reports_database_storage(db_storage):
    ok, detail = db_storage.check_health()
    assert ok and "objects" in detail
    assert db_storage.get_provider_name().startswith("Database")


def test_full_file_lifecycle_on_database_storage(client, new_user, db_storage, db):
    content = b"Durable quarterly numbers\n" * 40
    f = upload(client, new_user.headers, "durable.txt", content).json()["file"]
    rec = db.query(FileRecord).filter(FileRecord.id == f["id"]).first()
    assert rec.storage_path.startswith("db://")

    # view, signed download and stream all read from the database
    assert client.get(f"/api/files/{f['id']}/view", headers=new_user.headers).json()["content"] == content.decode()
    link = client.get(f"/api/files/{f['id']}/link?purpose=download", headers=new_user.headers).json()["url"]
    assert client.get(link).content == content
    assert client.get(f"/api/files/{f['id']}/stream", headers=new_user.headers).content == content

    # a new version is stored durably too, and rollback restores the original bytes
    client.post(f"/api/files/{f['id']}/versions", headers=new_user.headers, files={"file": ("durable.txt", b"version two")})
    assert client.get(f"/api/files/{f['id']}/download", headers=new_user.headers).content == b"version two"
    versions = client.get(f"/api/files/{f['id']}/versions", headers=new_user.headers).json()
    items = versions["versions"] if isinstance(versions, dict) else versions
    first = sorted(items, key=lambda v: v["id"])[0]
    client.post(f"/api/files/{f['id']}/versions/{first['id']}/restore", headers=new_user.headers)
    assert client.get(f"/api/files/{f['id']}/download", headers=new_user.headers).content == content

    # confidential vault: the encrypted blob is a database object, and unlock returns the original
    assert client.post("/api/confidential/lock", headers=new_user.headers,
                       json={"file_id": f["id"], "pin": "271828", "save_password": False}).status_code == 200
    db.expire_all()
    vault_ref = db.query(FileRecord).filter(FileRecord.id == f["id"]).first().storage_path
    assert vault_ref.startswith("db://confidential/")
    assert db_storage.read_bytes(vault_ref) != content  # encrypted at rest
    dl = client.post("/api/confidential/unlock-download", headers=new_user.headers, json={"file_id": f["id"], "pin": "271828"})
    assert dl.status_code == 200 and dl.content == content


def test_quarantined_upload_is_stored_durably(client, new_user, db_storage, db):
    from tests.conftest import DEMO_DIR
    body = upload(client, new_user.headers, "x.pdf.sh", (DEMO_DIR / "suspicious_invoice_receipt.pdf.sh").read_bytes()).json()
    assert body["status"] == "QUARANTINED"
    rec = db.query(FileRecord).filter(FileRecord.id == body["file"]["id"]).first()
    assert rec.storage_path.startswith("db://quarantine/")


def test_permanent_delete_removes_database_bytes(client, new_user, db_storage, db):
    f = upload(client, new_user.headers, "gone.txt", b"delete me for good").json()["file"]
    ref = db.query(FileRecord).filter(FileRecord.id == f["id"]).first().storage_path
    assert db_storage.exists(ref)
    client.delete(f"/api/files/{f['id']}", headers=new_user.headers)
    assert client.delete(f"/api/recycle-bin/{f['id']}/permanent", headers=new_user.headers).status_code == 200
    assert not db_storage.exists(ref)
