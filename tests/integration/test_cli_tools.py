from __future__ import annotations

import json
from pathlib import Path

from helpers import write_config
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.errors import StorageError
from vet.intake.hashing import hash_file
from vet.storage.db import Database
from vet.trust.authenticode import FileSignatureInfo

CHECKLIST = {
    "official_source": "https://acme.test/scanner",
    "maintainers": "Acme Corporation",
    "active_maintenance": "yes, releases monthly",
    "security_policy": "https://acme.test/security",
    "known_vulnerabilities": "none known at pin time",
    "permissions_required": "standard user",
    "network_behaviour": "no network access",
}

SUBJECT = "CN=Acme, O=Acme Corporation, C=US"
THUMBPRINT = "ABCDEF012345"


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def make_scanner(tmp_path: Path) -> Path:
    path = tmp_path / "scanner.exe"
    path.write_bytes(b"MZ fake scanner build 1")
    return path


def lockfile_text(
    path: Path,
    sha256: str,
    *,
    pinned_version: str = "1.2.3",
    approved: bool = True,
    checklist_overrides: dict[str, str | None] | None = None,
) -> str:
    checklist = dict(CHECKLIST)
    for key, value in (checklist_overrides or {}).items():
        if value is None:
            checklist.pop(key, None)
        else:
            checklist[key] = value
    lines = [
        "version = 1",
        "",
        "[[tool]]",
        'name = "acme-scanner"',
        'kind = "scanner"',
        f"pinned_version = {json.dumps(pinned_version)}",
        f"sha256 = {json.dumps(sha256)}",
        f"path = {json.dumps(str(path))}",
        'publisher = "Acme Corporation"',
        f"signer_subject = {json.dumps(SUBJECT)}",
        f"signer_thumbprint = {json.dumps(THUMBPRINT)}",
        'signature_type = "Authenticode"',
    ]
    if approved:
        lines += ['approved_at = "2026-12-19T00:00:00Z"', 'approved_by = "tester"']
    lines += ['evidence = ["verified by hand on 2026-12-19"]', "", "[tool.checklist]"]
    lines += [f"{key} = {json.dumps(value)}" for key, value in checklist.items()]
    return "\n".join(lines) + "\n"


def fake_inspector(
    path,
    *,
    timeout: float = 30.0,
    powershell: str = "powershell.exe",
) -> FileSignatureInfo:
    return FileSignatureInfo(
        status="Valid",
        signature_type="Authenticode",
        signer_subject=SUBJECT,
        signer_thumbprint=THUMBPRINT,
        signer_issuer="CN=Acme Root CA",
        company="Acme Corporation",
        product_version="1.2.3",
        file_version="1.2.3 (build 1)",
    )


def setup_tool(tmp_path: Path, monkeypatch, **lock_kwargs):
    scanner = make_scanner(tmp_path)
    lock_path = tmp_path / "tools.lock"
    lock_path.write_text(
        lockfile_text(scanner, hash_file(scanner).sha256, **lock_kwargs), encoding="utf-8"
    )
    config = write_config(tmp_path, {"tools": {"lockfile": str(lock_path)}})
    monkeypatch.setattr("vet.cli.cmd_tools.inspect_pe_windows", fake_inspector)
    return scanner, lock_path, config


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def test_tools_list_and_verify_trusted_tool(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)

    listed = invoke(runner, config, "tools", "list", "--json")
    assert listed.exit_code == 0, listed.output
    data = json.loads(listed.stdout)
    result = data["acme-scanner"]
    assert result["trusted"] is True
    assert result["status"] == "trusted"
    assert result["pinned_version"] == "1.2.3"
    assert result["observed_version"] == "1.2.3"
    assert result["observed_sha256"] == result["expected_sha256"]
    assert len(result["checks"]) == 9
    assert all(check["passed"] for check in result["checks"])
    assert {check["name"] for check in result["checks"]} == {
        "file",
        "sha256",
        "inspection",
        "signature",
        "version",
        "signer",
        "publisher",
        "checklist",
        "approval",
    }

    verified = invoke(runner, config, "tools", "verify")
    assert verified.exit_code == 0, verified.output
    assert "acme-scanner: trusted" in verified.output
    assert "All requested tools are trusted." in verified.output
    assert "NOT trusted" not in verified.output
    for check_name in ("file", "sha256", "signature", "signer", "publisher", "checklist", "approval"):
        assert check_name in verified.output

    recorded = db_for(config).latest_tool_verification("acme-scanner")
    assert recorded is not None
    assert recorded.trusted is True
    assert recorded.status == "trusted"


def test_tools_list_terminal_shows_pin_and_status(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)
    result = invoke(runner, config, "tools", "list")
    assert result.exit_code == 0, result.output
    assert "acme-scanner" in result.output
    assert "1.2.3" in result.output
    assert "trusted" in result.output
    assert "2026-12-19" in result.output
    assert "vet tools verify" in result.output


def test_tools_verify_single_tool_json(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert isinstance(data, list) and len(data) == 1
    assert data[0]["tool"] == "acme-scanner"
    assert data[0]["trusted"] is True


def test_tools_verify_unknown_tool_exits_one_and_is_pending(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)
    result = invoke(runner, config, "tools", "verify", "not-pinned", "--json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data[0]["tool"] == "not-pinned"
    assert data[0]["status"] == "pending"
    assert data[0]["trusted"] is False
    assert data[0]["checks"] == []
    assert "not pinned" in data[0]["reasons"][0]

    terminal = invoke(runner, config, "tools", "verify", "not-pinned")
    assert terminal.exit_code == 1
    assert "pending (NOT trusted)" in terminal.output
    assert "Verification failed for: not-pinned" in terminal.output


def test_tools_verify_detects_tampered_file_and_keeps_audit_trail(runner, tmp_path, monkeypatch):
    scanner, _, config = setup_tool(tmp_path, monkeypatch)
    assert invoke(runner, config, "tools", "verify", "--json").exit_code == 0

    scanner.write_bytes(b"MZ tampered scanner build 1")
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)[0]
    assert data["trusted"] is False
    assert data["status"] == "hash_mismatch"
    sha_check = next(check for check in data["checks"] if check["name"] == "sha256")
    assert sha_check["passed"] is False
    assert "SHA-256 mismatch" in sha_check["detail"]

    terminal = invoke(runner, config, "tools", "verify", "acme-scanner")
    assert terminal.exit_code == 1
    assert "hash_mismatch (NOT trusted)" in terminal.output
    assert "Why it is not trusted" in terminal.output

    history = db_for(config).list_tool_verifications("acme-scanner")
    assert [item.status for item in history] == ["hash_mismatch", "hash_mismatch", "trusted"]


def test_tools_verify_detects_version_mismatch(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch, pinned_version="1.2.3")
    monkeypatch.setattr(
        "vet.cli.cmd_tools.inspect_pe_windows",
        lambda path, *, timeout=30.0, powershell="powershell.exe": FileSignatureInfo(
            status="Valid",
            signature_type="Authenticode",
            signer_subject=SUBJECT,
            signer_thumbprint=THUMBPRINT,
            company="Acme Corporation",
            product_version="9.9.9",
        ),
    )
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)[0]
    assert data["status"] == "version_mismatch"
    assert data["observed_version"] == "9.9.9"
    assert data["trusted"] is False


def test_tools_verify_detects_wrong_signer(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "vet.cli.cmd_tools.inspect_pe_windows",
        lambda path, *, timeout=30.0, powershell="powershell.exe": FileSignatureInfo(
            status="Valid",
            signature_type="Authenticode",
            signer_subject="CN=Evil, O=Evil Corp, C=US",
            signer_thumbprint="DEADBEEF",
            company="Evil Corp",
            product_version="1.2.3",
        ),
    )
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)[0]
    assert data["status"] == "signer_mismatch"
    checks = {check["name"]: check for check in data["checks"]}
    assert checks["signer"]["passed"] is False
    assert checks["publisher"]["passed"] is False


def test_tools_verify_incomplete_checklist(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(
        tmp_path, monkeypatch, checklist_overrides={"network_behaviour": None, "maintainers": None}
    )
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)[0]
    assert data["status"] == "checklist_incomplete"
    checks = {check["name"]: check for check in data["checks"]}
    assert checks["checklist"]["passed"] is False
    assert "maintainers" in checks["checklist"]["detail"]
    assert "network_behaviour" in checks["checklist"]["detail"]


def test_tools_verify_missing_approval_is_pending(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch, approved=False)
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)[0]
    assert data["status"] == "pending"
    assert data["trusted"] is False
    checks = {check["name"]: check for check in data["checks"]}
    assert checks["approval"]["passed"] is False
    assert all(check["passed"] for name, check in checks.items() if name != "approval")


def test_tools_verify_missing_file(runner, tmp_path, monkeypatch):
    scanner, _, config = setup_tool(tmp_path, monkeypatch)
    scanner.unlink()
    result = invoke(runner, config, "tools", "verify", "acme-scanner", "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)[0]
    assert data["status"] == "file_missing"
    assert data["trusted"] is False
    assert data["observed_sha256"] is None


def test_tools_list_warns_about_untrusted_tools(runner, tmp_path, monkeypatch):
    scanner, _, config = setup_tool(tmp_path, monkeypatch)
    scanner.write_bytes(b"tampered")
    result = invoke(runner, config, "tools", "list")
    assert result.exit_code == 0, result.output
    assert "Not trusted: acme-scanner" in result.output
    assert "hash_mismatch" in result.output


def test_tools_with_empty_lockfile(runner, tmp_path, monkeypatch):
    lock_path = tmp_path / "tools.lock"
    lock_path.write_text("version = 1\n", encoding="utf-8")
    config = write_config(tmp_path, {"tools": {"lockfile": str(lock_path)}})
    listed = invoke(runner, config, "tools", "list")
    assert listed.exit_code == 0, listed.output
    assert "No tools are pinned" in listed.output
    verified = invoke(runner, config, "tools", "verify", "--json")
    assert verified.exit_code == 0
    assert json.loads(verified.stdout) == []


def test_tools_missing_lockfile_is_an_operational_error(runner, tmp_path):
    config = write_config(tmp_path, {"tools": {"lockfile": str(tmp_path / "missing.lock")}})
    result = invoke(runner, config, "tools", "list")
    assert result.exit_code == 3, result.output
    assert "not found" in result.output.lower()


def test_tools_invalid_lockfile_is_an_operational_error(runner, tmp_path):
    lock_path = tmp_path / "tools.lock"
    lock_path.write_text("version = [", encoding="utf-8")
    config = write_config(tmp_path, {"tools": {"lockfile": str(lock_path)}})
    result = invoke(runner, config, "tools", "verify")
    assert result.exit_code == 3, result.output
    assert "Invalid TOML" in result.output


def test_tools_verify_storage_failure_is_an_operational_error(runner, tmp_path, monkeypatch):
    _, _, config = setup_tool(tmp_path, monkeypatch)

    class BrokenDatabase:
        def __init__(self, path):
            raise StorageError("database is locked")

    monkeypatch.setattr("vet.cli.context.Database", BrokenDatabase)
    result = invoke(runner, config, "tools", "verify", "acme-scanner")
    assert result.exit_code == 3, result.output
    assert result.stdout == ""
    assert "database is locked" in result.stderr
