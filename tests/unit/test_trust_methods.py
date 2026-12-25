from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from vet.core.errors import LockfileError
from vet.intake.hashing import hash_file
from vet.trust.authenticode import FileSignatureInfo
from vet.trust.lockfile import load_lockfile
from vet.trust.models import (
    CHECKLIST_FIELDS,
    CHECKLIST_INCOMPLETE,
    FILE_MISSING,
    HASH_MISMATCH,
    INSPECTION_FAILED,
    PENDING,
    SIGNATURE_INVALID,
    SIGNER_MISMATCH,
    TRUSTED,
    Lockfile,
    ToolChecklist,
    ToolPin,
    ToolVerification,
)
from vet.trust.signatures import DetachedSignatureResult
from vet.trust.verifier import TrustManager

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)
SUBJECT = "CN=Acme, O=Acme Corporation, C=US"
VALID_SHA = "a" * 64

LOCK_BASE = f"""
version = 1

[[tool]]
name = "tool-a"
kind = "scanner"
pinned_version = "1.2.3"
sha256 = "{VALID_SHA}"
path = 'C:/Tools/tool.exe'
approved_at = "2026-12-19T00:00:00Z"
approved_by = "tester"
evidence = ["reviewed by hand"]

[tool.checklist]
official_source = "https://acme.test/tool"
maintainers = "Acme Corporation"
active_maintenance = "yes"
security_policy = "https://acme.test/security"
known_vulnerabilities = "none known"
permissions_required = "standard user"
network_behaviour = "no unexpected connections"
"""

AUTH_FIELDS = """
publisher = "Acme Corporation"
signer_subject = "CN=Acme, O=Acme Corporation, C=US"
signer_thumbprint = "ABCDEF012345"
"""


def write_lock(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "tools.lock"
    path.write_text(text, encoding="utf-8")
    return path


def with_method(method: str, fields: str = "") -> str:
    return LOCK_BASE.replace(
        'evidence = ["reviewed by hand"]',
        f'evidence = ["reviewed by hand"]\nverification_method = "{method}"{fields}',
    )


def full_checklist() -> ToolChecklist:
    return ToolChecklist(**{field: f"checked: {field}" for field in CHECKLIST_FIELDS})


def scanner_file(tmp_path: Path) -> Path:
    path = tmp_path / "scanner.exe"
    path.write_bytes(b"MZ fake scanner bytes")
    return path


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


def sha_pin(path: Path, **overrides) -> ToolPin:
    defaults = {
        "name": "hash-tool",
        "kind": "scanner",
        "pinned_version": "1.2.3",
        "sha256": hash_file(path).sha256,
        "path": str(path),
        "approved_at": "2026-12-19T00:00:00Z",
        "approved_by": "tester",
        "checklist": full_checklist(),
        "evidence": ("reviewed by hand",),
        "verification_method": "sha256-pin",
    }
    defaults.update(overrides)
    return ToolPin(**defaults)


def detached_pin(
    path: Path,
    method: str = "gpg",
    *,
    detached_signature: str = "sigs/release.sig",
    **overrides,
) -> ToolPin:
    defaults = {
        "name": f"{method}-tool",
        "kind": "scanner",
        "pinned_version": "1.2.3",
        "sha256": hash_file(path).sha256,
        "path": str(path),
        "approved_at": "2026-12-19T00:00:00Z",
        "approved_by": "tester",
        "checklist": full_checklist(),
        "evidence": ("reviewed by hand",),
        "verification_method": method,
        "signing_identity": "FINGERPRINT0123456789",
        "signing_issuer": "https://issuer.example.test",
        "detached_signature": detached_signature,
    }
    defaults.update(overrides)
    return ToolPin(**defaults)


def manager_for(
    tmp_path: Path,
    pin: ToolPin | None,
    *,
    inspector=None,
    signature_verifier=None,
    timeout: float = 5.0,
) -> TrustManager:
    lockfile = Lockfile(
        version=1,
        tools={pin.name: pin} if pin is not None else {},
        path=tmp_path / "tools.lock",
    )

    def unexpected_inspector(*args, **kwargs):
        raise AssertionError("inspector must not be called for this verification method")

    return TrustManager(
        lockfile,
        inspector=inspector or unexpected_inspector,
        timeout=timeout,
        signature_verifier=signature_verifier,
    )


def check_by_name(result: ToolVerification, name: str):
    return next(check for check in result.checks if check.name == name)


def write_signature(tmp_path: Path, relative: str = "sigs/release.sig") -> Path:
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"detached signature bytes")
    return path


def valid_result(method: str = "gpg", **overrides) -> DetachedSignatureResult:
    defaults = {
        "method": method,
        "status": "valid",
        "valid": True,
        "identity": "FINGERPRINT0123456789",
        "issuer": "https://issuer.example.test",
        "detail": f"{method} signature verified",
    }
    defaults.update(overrides)
    return DetachedSignatureResult(**defaults)


# ----------------------------------------------------------- lockfile methods
def with_auth_fields(base: str = LOCK_BASE) -> str:
    return base.replace("\n[tool.checklist]", f"\n{AUTH_FIELDS}\n\n[tool.checklist]")


def test_authenticode_is_the_default_method_and_signature_type(tmp_path):
    lockfile = load_lockfile(write_lock(tmp_path, with_auth_fields()))
    pin = lockfile.tools["tool-a"]
    assert pin.verification_method == "authenticode"
    assert pin.signature_type == "Authenticode"
    assert pin.signing_identity == ""
    assert pin.signing_issuer == ""
    assert pin.detached_signature == ""


def test_explicit_verification_method_is_normalized_to_lowercase(tmp_path):
    lockfile = load_lockfile(
        write_lock(tmp_path, with_method("AUTHENTICODE", AUTH_FIELDS))
    )
    assert lockfile.tools["tool-a"].verification_method == "authenticode"


def test_sha256_pin_loads_without_signer_fields_and_defaults_signature_type(tmp_path):
    lockfile = load_lockfile(write_lock(tmp_path, with_method("sha256-pin")))
    pin = lockfile.tools["tool-a"]
    assert pin.verification_method == "sha256-pin"
    assert pin.signature_type == "sha256-pin"
    assert pin.publisher == ""
    assert pin.signer_subject == ""
    assert pin.signer_thumbprint == ""
    assert pin.evidence == ("reviewed by hand",)
    assert pin.approved_at == "2026-12-19T00:00:00Z"


def test_sha256_pin_default_is_weaker_but_still_pins_bytes(tmp_path):
    lockfile = load_lockfile(write_lock(tmp_path, with_method("sha256-pin")))
    pin = lockfile.tools["tool-a"]
    assert pin.verification_method == "sha256-pin"
    # The lockfile does not fabricate signer identity for a hash-only pin.
    assert pin.signing_identity == ""


@pytest.mark.parametrize(
    ("method", "expected_type", "extra"),
    [
        ("gpg", "GPG", '\nsigning_identity = "FP"\ndetached_signature = "sig.asc"'),
        ("minisign", "minisign", '\nsigning_identity = "KEY"\ndetached_signature = "sig.minisig"'),
        (
            "cosign",
            "cosign",
            '\nsigning_identity = "user@example.test"\nsigning_issuer = '
            '"https://issuer.example.test"\ndetached_signature = "sig.cosign"',
        ),
    ],
)
def test_detached_method_loads_and_defaults_signature_type(tmp_path, method, expected_type, extra):
    lockfile = load_lockfile(write_lock(tmp_path, with_method(method, extra)))
    pin = lockfile.tools["tool-a"]
    assert pin.verification_method == method
    assert pin.signature_type == expected_type
    assert pin.detached_signature


@pytest.mark.parametrize("method", ["gpg", "minisign", "cosign"])
def test_detached_method_requires_signing_identity(tmp_path, method):
    extra = '\ndetached_signature = "sig.asc"'
    if method == "cosign":
        extra += '\nsigning_issuer = "https://issuer.example.test"'
    with pytest.raises(LockfileError, match="signing_identity"):
        load_lockfile(write_lock(tmp_path, with_method(method, extra)))


@pytest.mark.parametrize("method", ["gpg", "minisign", "cosign"])
def test_detached_method_requires_detached_signature(tmp_path, method):
    extra = '\nsigning_identity = "FP"'
    if method == "cosign":
        extra += '\nsigning_issuer = "https://issuer.example.test"'
    with pytest.raises(LockfileError, match="detached_signature"):
        load_lockfile(write_lock(tmp_path, with_method(method, extra)))


@pytest.mark.parametrize("method", ["gpg", "minisign", "cosign"])
def test_detached_method_requires_identity_before_signature_error(tmp_path, method):
    # Both fields missing: identity is checked first and must be reported.
    with pytest.raises(LockfileError, match="signing_identity"):
        load_lockfile(write_lock(tmp_path, with_method(method)))


def test_cosign_requires_signing_issuer(tmp_path):
    extra = '\nsigning_identity = "user@example.test"\ndetached_signature = "sig.cosign"'
    with pytest.raises(LockfileError, match="signing_issuer"):
        load_lockfile(write_lock(tmp_path, with_method("cosign", extra)))


def test_explicit_signature_type_override_is_preserved(tmp_path):
    text = with_method(
        "gpg",
        '\nsigning_identity = "FP"\ndetached_signature = "sig.asc"\nsignature_type = "OpenPGP"',
    )
    lockfile = load_lockfile(write_lock(tmp_path, text))
    assert lockfile.tools["tool-a"].signature_type == "OpenPGP"


@pytest.mark.parametrize(
    "bad_method",
    [
        'verification_method = "unknown-method"',
        'verification_method = ""',
        'verification_method = "   "',
        "verification_method = 123",
    ],
)
def test_invalid_or_blank_verification_method_is_rejected(tmp_path, bad_method):
    text = LOCK_BASE.replace(
        'evidence = ["reviewed by hand"]',
        f'evidence = ["reviewed by hand"]\n{bad_method}',
    )
    with pytest.raises(LockfileError, match="verification_method"):
        load_lockfile(write_lock(tmp_path, text))


@pytest.mark.parametrize(
    ("method_line", "extra"),
    [
        ('verification_method = "authenticode"', AUTH_FIELDS),
        ('verification_method = "sha256-pin"', ""),
        (
            'verification_method = "gpg"',
            '\nsigning_identity = "FP"\ndetached_signature = "sig.asc"',
        ),
    ],
)
def test_explicit_blank_signature_type_is_rejected_for_every_method(
    tmp_path, method_line, extra
):
    text = LOCK_BASE.replace(
        'evidence = ["reviewed by hand"]',
        f'evidence = ["reviewed by hand"]\n{method_line}{extra}\nsignature_type = "   "',
    )
    with pytest.raises(LockfileError, match="signature_type"):
        load_lockfile(write_lock(tmp_path, text))


# ------------------------------------------------------------- sha256-pin
def test_sha256_pin_trusted_with_expected_checks(tmp_path):
    path = scanner_file(tmp_path)
    pin = sha_pin(path)
    result = manager_for(tmp_path, pin).verify("hash-tool", now=NOW)
    assert result.trusted is True
    assert result.status == TRUSTED
    assert result.verification_method == "sha256-pin"
    assert [check.name for check in result.checks] == [
        "file",
        "sha256",
        "method",
        "checklist",
        "approval",
    ]
    assert all(check.passed for check in result.checks)
    method = check_by_name(result, "method")
    assert "WEAK" in method.detail
    assert "content-hash-only" in method.detail
    assert result.observed_sha256 == hash_file(path).sha256
    assert result.observed_version is None
    assert result.verified_at == NOW


def test_sha256_pin_never_calls_the_authenticode_inspector(tmp_path):
    path = scanner_file(tmp_path)

    def explode(*args, **kwargs):
        raise AssertionError("inspector must not be called")

    result = manager_for(tmp_path, sha_pin(path), inspector=explode).verify(
        "hash-tool", now=NOW
    )
    assert result.trusted is True


def test_sha256_pin_tampering_is_hash_mismatch(tmp_path):
    path = scanner_file(tmp_path)
    pin = sha_pin(path)
    path.write_bytes(b"MZ tampered bytes")
    result = manager_for(tmp_path, pin).verify("hash-tool", now=NOW)
    assert result.trusted is False
    assert result.status == HASH_MISMATCH
    assert [check.name for check in result.checks if not check.passed] == ["sha256"]
    assert check_by_name(result, "method").passed is True
    assert "SHA-256 mismatch" in check_by_name(result, "sha256").detail


def test_sha256_pin_missing_file_is_file_missing(tmp_path):
    path = scanner_file(tmp_path)
    pin = sha_pin(path)
    path.unlink()
    result = manager_for(tmp_path, pin).verify("hash-tool", now=NOW)
    assert result.trusted is False
    assert result.status == FILE_MISSING
    assert result.observed_sha256 is None
    assert check_by_name(result, "sha256").passed is False


def test_sha256_pin_checklist_and_approval_still_required(tmp_path):
    path = scanner_file(tmp_path)
    incomplete = sha_pin(
        path, checklist=ToolChecklist(official_source="https://acme.test")
    )
    result = manager_for(tmp_path, incomplete).verify("hash-tool", now=NOW)
    assert result.trusted is False
    assert result.status == CHECKLIST_INCOMPLETE
    assert "maintainers" in check_by_name(result, "checklist").detail

    unapproved = sha_pin(path, approved_at=None, approved_by=None)
    result = manager_for(tmp_path, unapproved).verify("hash-tool", now=NOW)
    assert result.trusted is False
    assert result.status == PENDING
    assert check_by_name(result, "approval").passed is False


def test_sha256_pin_priority_prefers_integrity_over_paperwork(tmp_path):
    path = scanner_file(tmp_path)
    pin = sha_pin(
        path, approved_at=None, checklist=ToolChecklist(official_source="x")
    )
    path.write_bytes(b"tampered")
    result = manager_for(tmp_path, pin).verify("hash-tool", now=NOW)
    assert result.status == HASH_MISMATCH


# -------------------------------------------------------- detached methods
@pytest.mark.parametrize("method", ["gpg", "minisign", "cosign"])
def test_detached_valid_result_is_trusted_and_passes_expected_arguments(tmp_path, method):
    path = scanner_file(tmp_path)
    signature = write_signature(tmp_path)
    pin = detached_pin(path, method)
    calls: list[dict] = []

    def verifier(
        called_method,
        artifact_path,
        signature_path,
        *,
        identity,
        issuer="",
        timeout=30.0,
    ):
        calls.append(
            {
                "method": called_method,
                "artifact": Path(artifact_path),
                "signature": Path(signature_path),
                "identity": identity,
                "issuer": issuer,
                "timeout": timeout,
            }
        )
        return valid_result(called_method)

    result = manager_for(tmp_path, pin, signature_verifier=verifier).verify(
        pin.name, now=NOW
    )
    assert result.trusted is True
    assert result.status == TRUSTED
    assert result.verification_method == method
    assert [check.name for check in result.checks] == [
        "file",
        "sha256",
        "signature",
        "checklist",
        "approval",
    ]
    assert all(check.passed for check in result.checks)
    assert result.observed_version is None
    assert len(calls) == 1
    assert calls[0]["method"] == method
    assert calls[0]["artifact"] == path
    assert calls[0]["signature"] == signature
    assert calls[0]["identity"] == pin.signing_identity
    assert calls[0]["issuer"] == pin.signing_issuer
    assert calls[0]["timeout"] == 5.0


@pytest.mark.parametrize(
    ("status", "valid", "expected_status", "passed"),
    [
        ("invalid", False, SIGNATURE_INVALID, False),
        ("identity_mismatch", False, SIGNER_MISMATCH, False),
        ("unavailable", False, INSPECTION_FAILED, False),
        ("some-unknown-status", False, INSPECTION_FAILED, False),
        ("valid", False, INSPECTION_FAILED, False),
    ],
)
def test_detached_non_valid_results_map_to_trust_failures(
    tmp_path, status, valid, expected_status, passed
):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "gpg")

    def verifier(*args, **kwargs):
        return DetachedSignatureResult(
            method="gpg", status=status, valid=valid, detail=f"detail for {status}"
        )

    result = manager_for(tmp_path, pin, signature_verifier=verifier).verify(
        pin.name, now=NOW
    )
    assert result.trusted is False
    assert result.status == expected_status
    signature_check = check_by_name(result, "signature")
    assert signature_check.passed is passed
    assert "detail for " in signature_check.detail
    assert result.verification_method == "gpg"


def test_detached_verifier_exception_and_wrong_result_type_fail_closed(tmp_path):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "minisign")

    def broken(*args, **kwargs):
        raise RuntimeError("verifier exploded")

    result = manager_for(tmp_path, pin, signature_verifier=broken).verify(
        pin.name, now=NOW
    )
    assert result.trusted is False
    assert result.status == INSPECTION_FAILED
    assert "Signature verifier raised RuntimeError: verifier exploded" in check_by_name(
        result, "signature"
    ).detail

    result = manager_for(
        tmp_path, pin, signature_verifier=lambda *args, **kwargs: "not-a-result"
    ).verify(pin.name, now=NOW)
    assert result.trusted is False
    assert result.status == INSPECTION_FAILED
    assert "unexpected result type" in check_by_name(result, "signature").detail


def test_detached_missing_file_skips_verifier_and_is_file_missing(tmp_path):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "gpg")
    calls: list = []
    path.unlink()
    result = manager_for(
        tmp_path, pin, signature_verifier=lambda *a, **k: calls.append(1)
    ).verify(pin.name, now=NOW)
    assert result.trusted is False
    assert result.status == FILE_MISSING
    assert calls == []
    assert check_by_name(result, "signature").passed is False
    assert "not available" in check_by_name(result, "signature").detail


def test_detached_tampered_artifact_is_hash_mismatch(tmp_path):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "gpg")
    path.write_bytes(b"tampered after pinning")
    result = manager_for(
        tmp_path, pin, signature_verifier=lambda *a, **k: valid_result("gpg")
    ).verify(pin.name, now=NOW)
    assert result.trusted is False
    assert result.status == HASH_MISMATCH
    assert check_by_name(result, "signature").passed is True
    assert result.observed_sha256 == hash_file(path).sha256


def test_detached_signature_path_expands_environment_and_user(tmp_path, monkeypatch):
    path = scanner_file(tmp_path)
    env_dir = tmp_path / "env-sigs"
    env_dir.mkdir()
    env_sig = env_dir / "release.sig"
    env_sig.write_bytes(b"sig")
    home = tmp_path / "home"
    home.mkdir()
    home_sig = home / "personal.sig"
    home_sig.write_bytes(b"sig")
    monkeypatch.setenv("VET_TEST_SIG_DIR", str(env_dir))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))

    seen: list[Path] = []

    def verifier(method, target, signature_path, **kwargs):
        seen.append(Path(signature_path))
        return valid_result(method)

    for raw in ("$VET_TEST_SIG_DIR/release.sig", "~/personal.sig"):
        pin = detached_pin(path, "gpg", detached_signature=raw)
        result = manager_for(tmp_path, pin, signature_verifier=verifier).verify(
            pin.name, now=NOW
        )
        assert result.trusted is True
    assert seen == [env_sig, home_sig]


def test_detached_verifier_is_resolved_at_call_time(tmp_path, monkeypatch):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "cosign")
    calls: list[dict] = []

    def patched(method, artifact_path, signature_path, **kwargs):
        calls.append(
            {
                "method": method,
                "artifact": Path(artifact_path),
                "signature": Path(signature_path),
                **kwargs,
            }
        )
        return valid_result(method)

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", patched)
    result = manager_for(tmp_path, pin).verify(pin.name, now=NOW)
    assert result.trusted is True
    assert result.verification_method == "cosign"
    assert len(calls) == 1
    assert calls[0]["method"] == "cosign"
    assert calls[0]["artifact"] == path
    assert calls[0]["signature"] == tmp_path / "sigs" / "release.sig"
    assert calls[0]["identity"] == pin.signing_identity
    assert calls[0]["issuer"] == pin.signing_issuer
    assert calls[0]["timeout"] == 5.0


def test_call_time_detached_verifier_exception_fails_closed(tmp_path, monkeypatch):
    path = scanner_file(tmp_path)
    write_signature(tmp_path)
    pin = detached_pin(path, "gpg")

    def broken(*args, **kwargs):
        raise RuntimeError("patched verifier exploded")

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", broken)
    result = manager_for(tmp_path, pin).verify(pin.name, now=NOW)
    assert result.trusted is False
    assert result.status == INSPECTION_FAILED
    assert "patched verifier exploded" in check_by_name(result, "signature").detail


@pytest.mark.parametrize("method", ["unknown", ""])
def test_unknown_verification_method_fails_closed(tmp_path, method):
    path = scanner_file(tmp_path)
    pin = ToolPin(
        name="mystery-tool",
        kind="scanner",
        pinned_version="1.2.3",
        sha256=hash_file(path).sha256,
        path=str(path),
        verification_method=method,
        approved_at="2026-12-19T00:00:00Z",
        checklist=full_checklist(),
        evidence=("reviewed",),
    )
    result = manager_for(tmp_path, pin).verify("mystery-tool", now=NOW)
    assert result.trusted is False
    assert result.status == INSPECTION_FAILED
    assert result.verification_method == method
    assert [check.name for check in result.checks] == ["method"]
    assert result.checks[0].passed is False
    assert "Unknown verification_method" in result.checks[0].detail
    assert result.observed_version is None
    assert result.path is None


def test_unpinned_tool_verification_has_default_method(tmp_path):
    result = manager_for(tmp_path, None).verify("missing-tool", now=NOW)
    assert result.trusted is False
    assert result.status == PENDING
    assert result.verification_method == "authenticode"


# ------------------------------------------------------------------ re-pin
def auth_lock_text(sha256: str, path: Path, *, approved: bool = True) -> str:
    approval = (
        'approved_at = "2026-12-19T00:00:00Z"\napproved_by = "tester"'
        if approved
        else ""
    )
    return f"""
version = 1

[[tool]]
name = "acme-scanner"
kind = "scanner"
pinned_version = "1.2.3"
sha256 = "{sha256}"
path = '{path}'
publisher = "Acme Corporation"
signer_subject = "{SUBJECT}"
signer_thumbprint = "ABCDEF012345"
{approval}
evidence = ["pinned by hand"]

[tool.checklist]
official_source = "https://acme.test/scanner"
maintainers = "Acme Corporation"
active_maintenance = "yes"
security_policy = "https://acme.test/security"
known_vulnerabilities = "none known"
permissions_required = "standard user"
network_behaviour = "no unexpected network access"
"""


def auth_manager(lockfile_path: Path) -> TrustManager:
    return TrustManager(
        load_lockfile(lockfile_path),
        inspector=lambda path, timeout=30.0: make_info(),
        timeout=5.0,
    )


def test_repin_flow_detects_tampering_then_accepts_new_pin(tmp_path):
    scanner = scanner_file(tmp_path)
    lock_path = tmp_path / "tools.lock"
    lock_path.write_text(
        auth_lock_text(hash_file(scanner).sha256, scanner), encoding="utf-8"
    )
    manager = auth_manager(lock_path)
    first = manager.verify("acme-scanner", now=NOW)
    assert first.trusted is True
    assert first.status == TRUSTED
    assert len(first.checks) == 9

    # The scanner updates itself or is replaced: the old pin must reject it.
    scanner.write_bytes(b"MZ updated scanner bytes")
    current_hash = hash_file(scanner).sha256
    stale = manager.verify("acme-scanner", now=NOW)
    assert stale.trusted is False
    assert stale.status == HASH_MISMATCH
    assert stale.observed_sha256 == current_hash
    assert stale.expected_sha256 != current_hash

    # Human review re-pins the exact new bytes in tools.lock.
    lock_path.write_text(auth_lock_text(current_hash, scanner), encoding="utf-8")
    repinned = auth_manager(lock_path).verify("acme-scanner", now=NOW)
    assert repinned.trusted is True
    assert repinned.expected_sha256 == current_hash
    assert repinned.observed_sha256 == current_hash

    # Re-pinning without a fresh human approval stays pending, never trusted.
    lock_path.write_text(
        auth_lock_text(current_hash, scanner, approved=False), encoding="utf-8"
    )
    pending = auth_manager(lock_path).verify("acme-scanner", now=NOW)
    assert pending.trusted is False
    assert pending.status == PENDING
    assert check_by_name(pending, "sha256").passed is True
    assert check_by_name(pending, "approval").passed is False

    # A pin whose path no longer exists fails closed as file_missing.
    lock_path.write_text(
        auth_lock_text(current_hash, tmp_path / "moved" / "scanner.exe"),
        encoding="utf-8",
    )
    moved = auth_manager(lock_path).verify("acme-scanner", now=NOW)
    assert moved.trusted is False
    assert moved.status == FILE_MISSING
    assert "Pinned file not found" in check_by_name(moved, "file").detail
