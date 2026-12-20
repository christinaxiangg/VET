from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from vet.intake.hashing import hash_file
from vet.trust.authenticode import FileSignatureInfo
from vet.trust.models import CHECKLIST_FIELDS, Lockfile, ToolChecklist, ToolPin
from vet.trust.verifier import TrustManager

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)
SUBJECT = "CN=Acme, O=Acme Corporation, C=US"


def full_checklist() -> ToolChecklist:
    return ToolChecklist(**{field: f"checked: {field}" for field in CHECKLIST_FIELDS})


def make_pin(path: Path, **overrides) -> ToolPin:
    defaults = {
        "name": "acme-scanner",
        "kind": "scanner",
        "pinned_version": "1.2.3",
        "sha256": hash_file(path).sha256,
        "path": str(path),
        "publisher": "Acme Corporation",
        "signer_subject": SUBJECT,
        "signer_thumbprint": "ABCDEF012345",
        "signature_type": "Authenticode",
        "approved_at": "2026-12-19T00:00:00Z",
        "approved_by": "tester",
        "checklist": full_checklist(),
        "evidence": ("hand verified",),
    }
    defaults.update(overrides)
    return ToolPin(**defaults)


def make_info(**overrides) -> FileSignatureInfo:
    defaults = {
        "status": "Valid",
        "signature_type": "Authenticode",
        "signer_subject": SUBJECT,
        "signer_thumbprint": "ABCDEF012345",
        "signer_issuer": "CN=Acme Root CA",
        "company": "Acme Corporation",
        "product_version": "1.2.3",
        "file_version": "1.2.3 (build 7)",
    }
    defaults.update(overrides)
    return FileSignatureInfo(**defaults)


def manager_for(tmp_path, pin: ToolPin | None, inspector=None) -> TrustManager:
    tools = {pin.name: pin} if pin is not None else {}
    lockfile = Lockfile(version=1, tools=tools, path=tmp_path / "tools.lock")
    return TrustManager(
        lockfile,
        inspector=inspector or (lambda path, timeout=30.0: make_info()),
        timeout=5,
    )


def scanner_file(tmp_path) -> Path:
    path = tmp_path / "scanner.exe"
    path.write_bytes(b"MZ fake scanner bytes")
    return path


def check_by_name(result, name: str):
    return next(check for check in result.checks if check.name == name)


def test_fully_verified_tool_is_trusted(tmp_path):
    path = scanner_file(tmp_path)
    result = manager_for(tmp_path, make_pin(path)).verify("acme-scanner", now=NOW)
    assert result.trusted is True
    assert result.status == "trusted"
    assert result.pinned_version == "1.2.3"
    assert result.observed_version == "1.2.3"
    assert result.observed_sha256 == hash_file(path).sha256
    assert len(result.checks) == 9
    assert all(check.passed for check in result.checks)
    assert result.verified_at == NOW


def test_unpinned_tool_is_pending_and_cannot_pass(tmp_path):
    manager = manager_for(tmp_path, None)
    result = manager.verify("unknown-tool", now=NOW)
    assert result.trusted is False
    assert result.status == "pending"
    assert result.checks == ()
    assert "not pinned" in result.reasons[0]


def test_empty_expected_signature_type_fails_closed(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path, signature_type="")
    result = manager_for(tmp_path, pin).verify("acme-scanner", now=NOW)
    assert result.trusted is False
    assert check_by_name(result, "signature").passed is False


def test_hash_mismatch_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    path.write_bytes(b"MZ tampered scanner bytes")
    result = manager_for(tmp_path, pin).verify("acme-scanner", now=NOW)
    assert result.trusted is False
    assert result.status == "hash_mismatch"
    assert check_by_name(result, "sha256").passed is False
    assert "SHA-256 mismatch" in check_by_name(result, "sha256").detail


def test_missing_file_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    path.unlink()
    result = manager_for(tmp_path, pin).verify("acme-scanner", now=NOW)
    assert result.trusted is False
    assert result.status == "file_missing"
    assert result.observed_sha256 is None


def test_version_mismatch_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    manager = manager_for(
        tmp_path, pin, inspector=lambda p, timeout=30.0: make_info(product_version="9.9.9")
    )
    result = manager.verify("acme-scanner", now=NOW)
    assert result.status == "version_mismatch"
    assert result.observed_version == "9.9.9"


def test_unsigned_file_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    unsigned = make_info(
        status="NotSigned",
        signature_type="",
        signer_subject="",
        signer_thumbprint="",
        company="",
    )
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: unsigned).verify(
        "acme-scanner", now=NOW
    )
    assert result.trusted is False
    assert result.status == "signature_invalid"
    assert check_by_name(result, "signature").passed is False


def test_wrong_signer_subject_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    info = make_info(signer_subject="CN=Evil, O=Evil Corp, C=US")
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: info).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "signer_mismatch"
    assert "subject expected" in check_by_name(result, "signer").detail


def test_wrong_signer_thumbprint_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    info = make_info(signer_thumbprint="DEADBEEF")
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: info).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "signer_mismatch"
    assert "thumbprint expected" in check_by_name(result, "signer").detail


def test_publisher_mismatch_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    info = make_info(company="Evil Corp")
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: info).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "signer_mismatch"
    assert check_by_name(result, "publisher").passed is False


def test_inspection_error_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    info = FileSignatureInfo(status="Error", error="PowerShell unavailable")
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: info).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "inspection_failed"
    assert check_by_name(result, "inspection").passed is False


def test_inspector_exception_is_contained(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)

    def broken_inspector(p, timeout=30.0):
        raise RuntimeError("boom")

    result = manager_for(tmp_path, pin, inspector=broken_inspector).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "inspection_failed"
    assert "boom" in check_by_name(result, "inspection").detail


def test_missing_approval_makes_pin_pending(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path, approved_at=None, approved_by=None)
    result = manager_for(tmp_path, pin).verify("acme-scanner", now=NOW)
    assert result.trusted is False
    assert result.status == "pending"
    assert check_by_name(result, "approval").passed is False


def test_incomplete_checklist_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path, checklist=ToolChecklist(official_source="https://acme.test"))
    result = manager_for(tmp_path, pin).verify("acme-scanner", now=NOW)
    assert result.trusted is False
    assert result.status == "checklist_incomplete"
    detail = check_by_name(result, "checklist").detail
    assert "maintainers" in detail
    assert "network_behaviour" in detail


def test_verify_all_returns_every_pin_sorted(tmp_path):
    path = scanner_file(tmp_path)
    second = make_pin(path, name="z-tool")
    first = make_pin(path, name="a-tool")
    lockfile = Lockfile(
        version=1, tools={"z-tool": second, "a-tool": first}, path=tmp_path / "tools.lock"
    )
    manager = TrustManager(lockfile, inspector=lambda p, timeout=30.0: make_info(), timeout=5)
    results = manager.verify_all(now=NOW)
    assert [result.tool for result in results] == ["a-tool", "z-tool"]
    assert all(result.verified_at == NOW for result in results)


def test_signature_type_mismatch_is_untrusted(tmp_path):
    path = scanner_file(tmp_path)
    pin = make_pin(path)
    info = make_info(signature_type="Catalog")
    result = manager_for(tmp_path, pin, inspector=lambda p, timeout=30.0: info).verify(
        "acme-scanner", now=NOW
    )
    assert result.status == "signature_invalid"
    assert "Signature type mismatch" in check_by_name(result, "signature").detail
