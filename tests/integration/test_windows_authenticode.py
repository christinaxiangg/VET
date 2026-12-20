from __future__ import annotations

import os
import sys
from functools import partial
from pathlib import Path

import pytest

from helpers import REPO_ROOT
from vet.intake.hashing import hash_file
from vet.trust.authenticode import inspect_pe_windows
from vet.trust.lockfile import load_lockfile
from vet.trust.models import CHECKLIST_FIELDS, Lockfile, ToolChecklist, ToolPin
from vet.trust.verifier import TrustManager

pytestmark = [
    pytest.mark.windows,
    pytest.mark.skipif(sys.platform != "win32", reason="Authenticode inspection requires Windows"),
]


def system_binary(name: str) -> Path:
    return Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / name


def test_inspect_signed_system_binary_reports_valid_authenticode():
    binary = system_binary("cmd.exe")
    if not binary.is_file():
        pytest.skip("cmd.exe is not available")
    info = inspect_pe_windows(binary, timeout=60)
    assert info.status == "Valid", info
    # Windows system binaries may be signed through a catalog rather than an
    # embedded Authenticode signature; both are verified by Windows.
    assert info.signature_type in {"Authenticode", "Catalog"}
    assert "Microsoft" in info.signer_subject
    assert "Microsoft" in info.signer_issuer
    assert len(info.signer_thumbprint) == 40
    assert info.company == "Microsoft Corporation"
    assert info.product_version
    assert info.file_size == binary.stat().st_size
    assert info.timestamper_subject


def test_inspect_unsigned_file_is_not_valid_and_trust_fails_closed(tmp_path):
    unsigned = tmp_path / "unsigned.exe"
    unsigned.write_bytes(b"MZ" + b"\x00" * 128)
    info = inspect_pe_windows(unsigned, timeout=60)
    assert info.status != "Valid"

    checklist = ToolChecklist(**{field: "checked" for field in CHECKLIST_FIELDS})
    pin = ToolPin(
        name="unsigned-tool",
        kind="scanner",
        pinned_version="1.0.0",
        sha256=hash_file(unsigned).sha256,
        path=str(unsigned),
        publisher="Microsoft Corporation",
        signer_subject="CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
        signer_thumbprint="0" * 40,
        approved_at="2026-12-19T00:00:00Z",
        approved_by="tester",
        checklist=checklist,
        evidence=("test fixture",),
    )
    lockfile = Lockfile(version=1, tools={pin.name: pin}, path=tmp_path / "tools.lock")
    manager = TrustManager(lockfile, inspector=inspect_pe_windows, timeout=60)
    result = manager.verify(pin.name)
    assert result.trusted is False
    assert result.status == "signature_invalid"
    checks = {check.name: check for check in result.checks}
    assert checks["signature"].passed is False
    assert checks["approval"].passed is True


def test_inspect_missing_file_reports_error(tmp_path):
    info = inspect_pe_windows(tmp_path / "missing.exe", timeout=30)
    assert info.status == "Error"
    assert "not found" in info.error.lower()


def test_inspect_non_windows_binary_is_handled(tmp_path):
    text = tmp_path / "notes.txt"
    text.write_text("not a PE file\n", encoding="utf-8")
    info = inspect_pe_windows(text, timeout=60)
    # A text file has no Authenticode signature; PowerShell must report that
    # cleanly instead of crashing.
    assert info.status not in ("", "Error")


def test_live_defender_pin_is_trusted_when_installed():
    lockfile = load_lockfile(REPO_ROOT / "tools.lock")
    pin = lockfile.tools["microsoft-defender-mpcmdrun"]
    target = Path(os.path.expandvars(pin.path))
    if not target.is_file():
        pytest.skip("The pinned Microsoft Defender platform is not installed on this machine")
    manager = TrustManager(
        lockfile,
        inspector=partial(inspect_pe_windows, powershell="powershell.exe"),
        timeout=60,
    )
    result = manager.verify(pin.name)
    assert result.trusted is True, result.reasons
    assert result.status == "trusted"
    assert len(result.checks) == 9
    assert all(check.passed for check in result.checks)
    assert result.observed_sha256 == pin.sha256
    assert result.observed_version == pin.pinned_version
