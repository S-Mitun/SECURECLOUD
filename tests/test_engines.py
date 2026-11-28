"""Unit tests for the scanner, ML predictor and vault cryptography."""

import os

import pytest

from tests.conftest import DEMO_DIR


@pytest.fixture(scope="module")
def scanner():
    from scanner.scanner_service import UnifiedScannerService
    return UnifiedScannerService()


def test_clean_document_scores_low(scanner):
    r = scanner.scan((DEMO_DIR / "clean_quarterly_report.txt").read_bytes(), "clean_quarterly_report.txt")
    assert r["security_status"] == "CLEAN"
    assert r["threat_score"] < 20
    assert r["is_quarantined"] is False


@pytest.mark.parametrize("fixture,name", [
    ("suspicious_invoice_receipt.pdf.sh", "suspicious_invoice_receipt.pdf.sh"),
    ("safe_high_risk_demo_fixture.pdf", "invoice.pdf"),
])
def test_threat_fixtures_are_quarantined(scanner, fixture, name):
    r = scanner.scan((DEMO_DIR / fixture).read_bytes(), name)
    assert r["security_status"] == "MALICIOUS"
    assert r["is_quarantined"] is True
    assert r["threat_score"] >= 70
    assert r["explanations"] or r.get("reasons")


def test_scan_result_is_explainable(scanner):
    r = scanner.scan((DEMO_DIR / "suspicious_invoice_receipt.pdf.sh").read_bytes(), "suspicious_invoice_receipt.pdf.sh")
    for key in ("detection_layers", "heuristic_rules", "ml_probabilities", "model_version", "final_verdict"):
        assert key in r


def test_clamav_unavailable_is_reported_honestly(scanner):
    r = scanner.scan(b"plain text", "a.txt")
    clam = r.get("clamav") or {}
    if not scanner.clamav.is_available():
        assert str(clam.get("status", "")).upper() in {"UNAVAILABLE", "OFFLINE", "SKIPPED", "ERROR", ""}


def test_random_bytes_do_not_crash(scanner):
    r = scanner.scan(os.urandom(8192), "blob.bin")
    assert 0 <= r["threat_score"] <= 100


def test_pin_encryption_round_trip():
    from backend.app.security.pin_crypto import hash_pin, verify_pin_hash, encrypt_file_data, decrypt_file_data
    salt, pin_hash = hash_pin("123456")
    assert verify_pin_hash("123456", pin_hash)
    assert not verify_pin_hash("654321", pin_hash)
    blob = encrypt_file_data(b"secret bytes", "123456", salt)
    assert blob != b"secret bytes"
    assert decrypt_file_data(blob, "123456", salt) == b"secret bytes"
    with pytest.raises(Exception):
        decrypt_file_data(blob, "000000", salt)


def test_seal_unseal():
    from backend.app.security.pin_crypto import seal_secret, unseal_secret
    sealed = seal_secret("998877")
    assert sealed.startswith("sealed:v1:") and "998877" not in sealed
    assert unseal_secret(sealed) == "998877"
    assert unseal_secret("123456") == "123456"  # legacy plaintext rows still readable
    assert unseal_secret("sealed:v1:garbage") is None


def test_content_disposition_is_header_safe():
    from backend.app.services.content_delivery import content_disposition
    value = content_disposition("attachment", 'evil"\r\nX-Injected: 1.txt')
    assert "\r" not in value and "\n" not in value
    assert value.startswith('attachment; filename="')


def test_every_backend_module_compiles():
    """Unimported modules escape the other tests; make sure none of them is broken."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    broken = []
    for package in ("backend", "ml", "scanner", "scripts"):
        for path in (root / package).rglob("*.py"):
            try:
                compile(path.read_text(encoding="utf-8"), str(path), "exec")
            except SyntaxError as exc:
                broken.append(f"{path.relative_to(root)}:{exc.lineno} {exc.msg}")
    assert broken == []
