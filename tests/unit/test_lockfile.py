from __future__ import annotations

from pathlib import Path

import pytest

from vet.core.errors import LockfileError
from vet.trust.lockfile import load_lockfile

VALID_SHA = "a" * 64

BASE = f"""
version = 1

[[tool]]
name = "tool-a"
kind = "scanner"
pinned_version = "1.2.3"
sha256 = "{VALID_SHA}"
path = 'C:/Tools/tool.exe'
publisher = "Acme Corporation"
signer_subject = "CN=Acme, O=Acme Corporation, C=US"
signer_thumbprint = "ABCDEF012345"
approved_at = "2026-12-19T00:00:00Z"
approved_by = "tester"
evidence = ["checked by hand"]

[tool.checklist]
official_source = "https://acme.test/tool"
maintainers = "Acme Corporation"
active_maintenance = "yes"
security_policy = "https://acme.test/security"
known_vulnerabilities = "none known"
permissions_required = "standard user"
network_behaviour = "no unexpected connections"
"""


def write_lock(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "tools.lock"
    path.write_text(text, encoding="utf-8")
    return path


def test_repo_lockfile_is_valid_and_pins_defender(repo_root):
    lockfile = load_lockfile(repo_root / "tools.lock")
    assert lockfile.version == 1
    pin = lockfile.tools["microsoft-defender-mpcmdrun"]
    assert pin.kind == "scanner"
    assert pin.pinned_version
    assert len(pin.sha256) == 64
    assert pin.sha256 == pin.sha256.lower()
    assert pin.publisher == "Microsoft Corporation"
    assert "Microsoft" in pin.signer_subject
    assert pin.signer_thumbprint == pin.signer_thumbprint.upper()
    assert pin.approved_at is not None
    assert pin.checklist.missing_fields() == ()
    assert pin.evidence


def test_valid_entry_parses(tmp_path):
    lockfile = load_lockfile(write_lock(tmp_path, BASE))
    pin = lockfile.tools["tool-a"]
    assert pin.name == "tool-a"
    assert pin.sha256 == VALID_SHA
    assert pin.signature_type == "Authenticode"
    assert pin.evidence == ("checked by hand",)
    assert pin.checklist.official_source == "https://acme.test/tool"


def test_sha256_is_normalized_to_lowercase(tmp_path):
    text = BASE.replace(VALID_SHA, VALID_SHA.upper())
    lockfile = load_lockfile(write_lock(tmp_path, text))
    assert lockfile.tools["tool-a"].sha256 == VALID_SHA


def test_thumbprint_is_normalized(tmp_path):
    text = BASE.replace('"ABCDEF012345"', '"ab cd ef 01 23 45"')
    lockfile = load_lockfile(write_lock(tmp_path, text))
    assert lockfile.tools["tool-a"].signer_thumbprint == "ABCDEF012345"


def test_missing_file(tmp_path):
    with pytest.raises(LockfileError, match="not found"):
        load_lockfile(tmp_path / "missing.lock")


def test_invalid_toml(tmp_path):
    with pytest.raises(LockfileError, match="Invalid TOML"):
        load_lockfile(write_lock(tmp_path, "version = ["))


@pytest.mark.parametrize("version", ["2", '"1"', "0"])
def test_wrong_version(tmp_path, version):
    text = BASE.replace("version = 1", f"version = {version}")
    with pytest.raises(LockfileError, match="version"):
        load_lockfile(write_lock(tmp_path, text))


@pytest.mark.parametrize(
    "missing_line",
    [
        'name = "tool-a"',
        'kind = "scanner"',
        'pinned_version = "1.2.3"',
        f'sha256 = "{VALID_SHA}"',
        "path = 'C:/Tools/tool.exe'",
        'publisher = "Acme Corporation"',
        'signer_subject = "CN=Acme, O=Acme Corporation, C=US"',
        'signer_thumbprint = "ABCDEF012345"',
    ],
)
def test_missing_required_field(tmp_path, missing_line):
    text = BASE.replace(missing_line + "\n", "")
    with pytest.raises(LockfileError):
        load_lockfile(write_lock(tmp_path, text))


def test_invalid_sha256(tmp_path):
    text = BASE.replace(VALID_SHA, "not-a-hash")
    with pytest.raises(LockfileError, match="SHA-256"):
        load_lockfile(write_lock(tmp_path, text))


def test_duplicate_tool_names(tmp_path):
    text = BASE + BASE.split("version = 1", 1)[1]
    with pytest.raises(LockfileError, match="duplicate"):
        load_lockfile(write_lock(tmp_path, text))


def test_unknown_tool_key(tmp_path):
    text = BASE.replace('kind = "scanner"', 'kind = "scanner"\ntypo_key = "x"')
    with pytest.raises(LockfileError, match="unknown key"):
        load_lockfile(write_lock(tmp_path, text))


def test_unknown_top_level_key(tmp_path):
    text = BASE.replace("version = 1", 'version = 1\nunknown = "x"')
    with pytest.raises(LockfileError, match="unknown top-level"):
        load_lockfile(write_lock(tmp_path, text))


def test_unknown_checklist_key(tmp_path):
    text = BASE.replace(
        'network_behaviour = "no unexpected connections"',
        'network_behaviour = "no unexpected connections"\nextra = "x"',
    )
    with pytest.raises(LockfileError, match="checklist"):
        load_lockfile(write_lock(tmp_path, text))


def test_evidence_must_be_list_of_strings(tmp_path):
    text = BASE.replace('evidence = ["checked by hand"]', "evidence = [1, 2]")
    with pytest.raises(LockfileError, match="evidence"):
        load_lockfile(write_lock(tmp_path, text))


def test_tools_must_be_array(tmp_path):
    text = 'version = 1\n[tool]\nname = "x"\n'
    with pytest.raises(LockfileError, match="array of tables"):
        load_lockfile(write_lock(tmp_path, text))


def test_missing_approval_is_allowed_but_pending(tmp_path):
    text = BASE.replace('approved_at = "2026-12-19T00:00:00Z"\n', "")
    lockfile = load_lockfile(write_lock(tmp_path, text))
    assert lockfile.tools["tool-a"].approved_at is None


def test_invalid_approval_date_is_rejected(tmp_path):
    text = BASE.replace('approved_at = "2026-12-19T00:00:00Z"', 'approved_at = "not-a-date"')
    with pytest.raises(LockfileError, match="approved_at"):
        load_lockfile(write_lock(tmp_path, text))


def test_empty_signature_type_is_rejected(tmp_path):
    text = BASE.replace(
        'approved_by = "tester"', 'approved_by = "tester"\nsignature_type = "   "'
    )
    with pytest.raises(LockfileError, match="signature_type"):
        load_lockfile(write_lock(tmp_path, text))


@pytest.mark.parametrize(
    "replacement",
    [
        "",
        'evidence = []\n',
        'evidence = ["   "]\n',
    ],
)
def test_missing_or_blank_evidence_is_rejected(tmp_path, replacement):
    text = BASE.replace('evidence = ["checked by hand"]\n', replacement)
    with pytest.raises(LockfileError, match="evidence"):
        load_lockfile(write_lock(tmp_path, text))


def test_invalid_utf8_lockfile_is_rejected(tmp_path):
    path = tmp_path / "tools.lock"
    path.write_bytes(b"version = 1\n\xff\xfe")
    with pytest.raises(LockfileError, match="UTF-8"):
        load_lockfile(path)
