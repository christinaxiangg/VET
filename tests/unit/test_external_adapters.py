"""Fake-worker tests for the shared external-scanner adapter framework.

Every adapter is exercised without a real scanner: clean, detected, timeout,
crash, malformed output, missing tool and untrusted tool.  The real pinned
engines are covered separately in tests/integration/test_real_engines.py.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vet.scanners import external
from vet.scanners.external import (
    ADAPTERS,
    CommandResult,
    parse_clamav_output,
    parse_clamav_version,
    parse_defender_output,
    parse_guarddog_output,
    parse_yara_output,
    parse_yara_version,
)


def make_request(tmp_path: Path, adapter: str, **options) -> dict:
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"sample bytes for adapter tests\n")
    tool = tmp_path / "tool.exe"
    tool.write_bytes(b"fake tool")
    return {
        "protocol": 1,
        "adapter": adapter,
        "artifact": {"path": str(artifact), "name": artifact.name, "sha256": "a" * 64},
        "tool": str(tool),
        "options": options,
        "timeout_seconds": 60,
    }


def findings_of(response: dict) -> list[dict]:
    assert response["ok"] is True, response
    return response["findings"]


# ------------------------------------------------------------------ parsers
@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [
        (0, "Scan starting...\nScan finished.\nScanning C:\\x found no threats.\n", "", "clean"),
        (2, "Threat : EICAR_Test_File\nfound 1 threat\n", "", "detected"),
        (2, "found 2 threats\nThreat : A\nThreat : B\n", "", "detected"),
        (2, "something went wrong", "", "unknown"),
        (0, "unexpected localized text", "", "unknown"),
        (1, "", "error", "unknown"),
        (None, "", "", "unknown"),
        (0, "found no threats", "Threat : X\n", "clean"),
    ],
)
def test_parse_defender_output(returncode, stdout, stderr, expected):
    classification, threats = parse_defender_output(returncode, stdout, stderr)
    assert classification == expected
    if expected == "detected":
        assert threats


def test_parse_defender_output_extracts_threat_names():
    classification, threats = parse_defender_output(
        2, "Threat : Trojan:Win32/Test!MTB\nThreat : EICAR_Test_File\nfound 2 threats\n"
    )
    assert classification == "detected"
    assert threats == ["Trojan:Win32/Test!MTB", "EICAR_Test_File"]


def test_parse_clamav_version():
    assert parse_clamav_version("ClamAV 1.5.5/28222/Sat Dec 26 01:27:06 2026\n") == (
        "1.5.5",
        "28222",
    )
    assert parse_clamav_version("ClamAV 1.5.5/28222") == ("1.5.5", "28222")
    assert parse_clamav_version("not clamav") == (None, None)


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [
        (0, "/tmp/a.bin: OK\n", "", "clean"),
        (1, "/tmp/a.bin: Eicar-Test-Signature FOUND\n", "", "detected"),
        (0, "/tmp/a.bin: Win.Test.EICAR_HDB-1 FOUND\n", "", "detected"),
        (1, "", "", "unknown"),
        (2, "", "ERROR: Can't open file", "limit"),
        (0, "/tmp/a.bin: OK\n", "WARNING: size limit exceeded", "limit"),
        (2, "", "LibClamAV Error: something", "error"),
        (75, "", "", "error"),
    ],
)
def test_parse_clamav_output(returncode, stdout, stderr, expected):
    classification, detections = parse_clamav_output(returncode, stdout, stderr)
    assert classification == expected
    if expected == "detected":
        assert detections


def test_parse_yara_version():
    assert parse_yara_version("4.6.0\n") == "4.6.0"
    assert parse_yara_version("4.6") == "4.6"
    assert parse_yara_version("4.6.0-rc1") == "4.6.0-rc1"
    assert parse_yara_version("yara 4.6.0-rc1") is None
    assert parse_yara_version("not yara") is None
    assert parse_yara_version("") is None


def test_parse_yara_output_with_metadata_and_plain_lines():
    stdout = (
        'TestRule [author="vet", severity="high", description="Test rule"] C:\\tmp\\a.bin\n'
        "PlainRule C:\\tmp\\a.bin\n"
    )
    matches, bad = parse_yara_output(stdout)
    assert bad == []
    assert matches[0]["rule"] == "TestRule"
    assert matches[0]["meta"]["severity"] == "high"
    assert matches[0]["meta"]["description"] == "Test rule"
    assert matches[1] == {"rule": "PlainRule", "meta": {}, "target": "C:\\tmp\\a.bin"}


def test_parse_yara_output_reports_bad_lines():
    matches, bad = parse_yara_output("Rule [unterminated\n\n")
    assert matches == []
    assert bad == ["Rule [unterminated"]


def test_parse_guarddog_output():
    issues, error = parse_guarddog_output('[{"id": "rule", "severity": "high"}]')
    assert error == ""
    assert issues == [{"id": "rule", "severity": "high"}]

    issues, error = parse_guarddog_output('{"results": [{"id": "r"}]}')
    assert error == ""
    assert issues == [{"id": "r"}]

    assert parse_guarddog_output("") == ([], "")
    assert parse_guarddog_output("not json")[0] == []
    assert "malformed" in parse_guarddog_output("not json")[1]
    assert parse_guarddog_output('{"not": "a list"}')[0] == []
    assert "not a list" in parse_guarddog_output('{"not": "a list"}')[1]
    assert parse_guarddog_output("[1]")[0] == []


# ------------------------------------------------------------------ Defender
def test_defender_clean_uses_non_remediating_flags_and_reports_versions(tmp_path, monkeypatch):
    request = make_request(tmp_path, "defender")
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout):
        calls.append(argv)
        return CommandResult(
            returncode=0,
            stdout="Scan starting...\nScan finished.\nScanning sample found no threats.\n",
            stderr="",
        )

    monkeypatch.setattr(external, "run_command", fake_run)
    monkeypatch.setattr(
        external,
        "defender_status",
        lambda timeout: (
            {"signature": "1.467.80.0", "engine": "1.1.26110.10", "product": "4.18.26110.10"},
            "",
        ),
    )

    response = ADAPTERS["defender"](request)
    assert response["ok"] is True
    assert response["tool_version"] == "4.18.26110.10"
    assert response["signature_db_version"] == "1.467.80.0"
    assert response["exit_code"] == 0
    finding = findings_of(response)[0]
    assert finding["check"] == "defender"
    assert finding["severity"] == "info"
    assert finding["status"] == "complete"
    assert finding["details"]["non_remediating"] is True
    assert finding["details"]["realtime_protection_modified"] is False
    assert finding["details"]["antivirus_signature_version"] == "1.467.80.0"
    argv = calls[0]
    assert argv[1:5] == ["-Scan", "-ScanType", "3", "-File"]
    assert argv[5] == request["artifact"]["path"]
    assert argv[6] == "-DisableRemediation"


def test_defender_detection_is_critical_complete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "defender")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            returncode=2,
            stdout="Threat : EICAR_Test_File\nfound 1 threat\n",
            stderr="",
        ),
    )
    monkeypatch.setattr(
        external,
        "defender_status",
        lambda timeout: (
            {"signature": "1.467.80.0", "engine": "1.1.26110.10", "product": "4.18.26110.10"},
            "",
        ),
    )
    finding = findings_of(ADAPTERS["defender"](request))[0]
    assert finding["severity"] == "critical"
    assert finding["status"] == "complete"
    assert "EICAR_Test_File" in finding["evidence"]
    assert finding["details"]["threats"] == ["EICAR_Test_File"]


def test_defender_clean_without_signature_metadata_is_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "defender")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            returncode=0, stdout="found no threats\n", stderr=""
        ),
    )
    monkeypatch.setattr(
        external, "defender_status", lambda timeout: (None, "Get-MpComputerStatus failed.")
    )
    finding = findings_of(ADAPTERS["defender"](request))[0]
    assert finding["status"] == "incomplete"
    assert finding["severity"] == "low"
    assert "signature metadata was unavailable" in finding["title"]


def test_defender_timeout_is_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "defender")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            returncode=None, stdout="", stderr="", timed_out=True, error="Command timed out."
        ),
    )
    monkeypatch.setattr(external, "defender_status", lambda timeout: (None, "no status"))
    response = ADAPTERS["defender"](request)
    finding = findings_of(response)[0]
    assert finding["status"] == "incomplete"
    assert finding["details"]["timed_out"] is True
    assert response["exit_code"] is None


def test_defender_crash_and_malformed_output_are_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "defender")
    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            returncode=None, stdout="", stderr="", error="Executable was not found."
        ),
    )
    monkeypatch.setattr(external, "defender_status", lambda timeout: (None, "no status"))
    crashed = findings_of(ADAPTERS["defender"](request))[0]
    assert crashed["status"] == "incomplete"
    assert "could not run" in crashed["title"]

    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            returncode=7, stdout="localized unknown output", stderr=""
        ),
    )
    malformed = findings_of(ADAPTERS["defender"](request))[0]
    assert malformed["status"] == "incomplete"
    assert "unrecognized result" in malformed["title"]


def test_defender_missing_tool_path_is_a_worker_failure(tmp_path):
    request = make_request(tmp_path, "defender")
    request["tool"] = str(tmp_path / "missing.exe")
    response = ADAPTERS["defender"](request)
    assert response["ok"] is False
    assert "ValueError" in response["error"]
    assert "Verified tool path is not a file" in response["error"]


# -------------------------------------------------------------------- ClamAV
def _clamav_run(version_result: CommandResult, scan_result: CommandResult):
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout):
        calls.append(argv)
        if "--version" in argv:
            return version_result
        return scan_result

    return fake_run, calls


def test_clamav_clean_captures_version_and_limits(tmp_path, monkeypatch):
    request = make_request(tmp_path, "clamav", max_file_size_mb=10, max_scan_size_mb=20)
    fake_run, calls = _clamav_run(
        CommandResult(0, "ClamAV 1.5.5/28222/Sat Dec 26 01:27:06 2026\n", ""),
        CommandResult(0, f"{request['artifact']['path']}: OK\n", ""),
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    response = ADAPTERS["clamav"](request)
    assert response["tool_version"] == "1.5.5"
    assert response["signature_db_version"] == "28222"
    finding = findings_of(response)[0]
    assert finding["status"] == "complete"
    assert finding["severity"] == "info"
    assert finding["details"]["max_file_size_mb"] == 10
    assert finding["details"]["max_scan_size_mb"] == 20
    scan_argv = calls[1]
    assert "--max-filesize=10M" in scan_argv
    assert "--max-scansize=20M" in scan_argv
    assert "--no-summary" in scan_argv
    assert "--stdout" in scan_argv


def test_clamav_detection_is_critical_complete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "clamav")
    fake_run, _ = _clamav_run(
        CommandResult(0, "ClamAV 1.5.5/28222\n", ""),
        CommandResult(1, f"{request['artifact']['path']}: Eicar-Test-Signature FOUND\n", ""),
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    finding = findings_of(ADAPTERS["clamav"](request))[0]
    assert finding["severity"] == "critical"
    assert finding["status"] == "complete"
    assert finding["details"]["detections"] == ["Eicar-Test-Signature"]


def test_clamav_size_limit_is_incomplete_not_clean(tmp_path, monkeypatch):
    request = make_request(tmp_path, "clamav")
    fake_run, _ = _clamav_run(
        CommandResult(0, "ClamAV 1.5.5/28222\n", ""),
        CommandResult(0, "", "WARNING: max file size exceeded\n"),
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    finding = findings_of(ADAPTERS["clamav"](request))[0]
    assert finding["status"] == "incomplete"
    assert "limits" in finding["title"]
    assert finding["details"]["limit_or_error"] is True


def test_clamav_version_failure_is_incomplete_without_scanning(tmp_path, monkeypatch):
    request = make_request(tmp_path, "clamav")
    fake_run, calls = _clamav_run(
        CommandResult(1, "", "broken install"), CommandResult(0, "should not run", "")
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    finding = findings_of(ADAPTERS["clamav"](request))[0]
    assert finding["status"] == "incomplete"
    assert "version and signature database could not be verified" in finding["title"]
    assert len(calls) == 1


def test_clamav_timeout_crash_and_malformed_are_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "clamav")
    version_ok = CommandResult(0, "ClamAV 1.5.5/28222\n", "")

    fake_run, _ = _clamav_run(
        version_ok,
        CommandResult(None, "", "", timed_out=True, error="Command timed out after 43s."),
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    timed_out = findings_of(ADAPTERS["clamav"](request))[0]
    assert timed_out["status"] == "incomplete"
    assert timed_out["details"]["timed_out"] is True

    fake_run, _ = _clamav_run(
        version_ok,
        CommandResult(None, "", "", error="Could not run command: OSError"),
    )
    monkeypatch.setattr(external, "run_command", fake_run)
    crashed = findings_of(ADAPTERS["clamav"](request))[0]
    assert crashed["status"] == "incomplete"
    assert "could not run" in crashed["title"]

    fake_run, _ = _clamav_run(version_ok, CommandResult(2, "", "LibClamAV Error: corrupt db"))
    monkeypatch.setattr(external, "run_command", fake_run)
    malformed = findings_of(ADAPTERS["clamav"](request))[0]
    assert malformed["status"] == "incomplete"
    assert "unrecognized result" in malformed["title"]


def test_clamav_missing_tool_path_is_a_worker_failure(tmp_path):
    request = make_request(tmp_path, "clamav")
    request["tool"] = str(tmp_path / "missing-clamscan.exe")
    response = ADAPTERS["clamav"](request)
    assert response["ok"] is False
    assert "Verified tool path is not a file" in response["error"]


# ---------------------------------------------------------------------- YARA
def _rule_file(tmp_path: Path, text: str = "rule TestRule { condition: true }\n") -> dict:
    path = tmp_path / "test.yar"
    path.write_text(text, encoding="utf-8")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def test_yara_clean_match_and_metadata_severity(tmp_path, monkeypatch):
    request = make_request(tmp_path, "yara", rules=[_rule_file(tmp_path)])
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout):
        if argv[1:] == ["--version"]:
            return CommandResult(0, "4.6.0\n", "")
        calls.append(argv)
        return CommandResult(0, "", "")

    monkeypatch.setattr(external, "run_command", fake_run)
    response = ADAPTERS["yara"](request)
    assert response["tool_version"] == "4.6.0"
    clean = findings_of(response)[0]
    assert clean["status"] == "complete"
    assert clean["severity"] == "info"
    assert "matched no rules" in clean["title"]
    assert calls[0][1:4] == ["-w", "-m", "--no-follow-symlinks"]

    stdout = (
        'TestRule [severity="high", description="Suspicious thing"] '
        f"{request['artifact']['path']}\n"
        'WeakRule [severity="low"] '
        f"{request['artifact']['path']}\n"
        f"PlainRule {request['artifact']['path']}\n"
    )

    def matching_run(argv, *, timeout):
        if argv[1:] == ["--version"]:
            return CommandResult(0, "4.6.0\n", "")
        return CommandResult(0, stdout, "")

    monkeypatch.setattr(external, "run_command", matching_run)
    response = ADAPTERS["yara"](request)
    assert response["tool_version"] == "4.6.0"
    findings = findings_of(response)
    assert [f["severity"] for f in findings] == ["high", "low", "low"]
    assert findings[0]["title"] == "YARA rule matched: TestRule"
    assert findings[0]["details"]["weak_signal"] is False
    assert findings[1]["details"]["weak_signal"] is True
    assert findings[2]["details"]["rule_metadata"] == {}


def test_yara_rule_hash_mismatch_is_incomplete_without_running(tmp_path, monkeypatch):
    rule = _rule_file(tmp_path)
    rule["sha256"] = "0" * 64
    request = make_request(tmp_path, "yara", rules=[rule])
    called = []
    monkeypatch.setattr(
        external, "run_command", lambda argv, *, timeout: called.append(argv) or CommandResult(0, "", "")
    )
    finding = findings_of(ADAPTERS["yara"](request))[0]
    assert finding["status"] == "incomplete"
    assert "hash mismatch" in finding["title"]
    assert called == []


def test_yara_missing_or_empty_rules_are_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "yara", rules=[])
    finding = findings_of(ADAPTERS["yara"](request))[0]
    assert finding["status"] == "incomplete"
    assert "No pinned YARA rules" in finding["title"]

    missing = {"path": str(tmp_path / "nope.yar"), "sha256": "a" * 64}
    request = make_request(tmp_path, "yara", rules=[missing])
    finding = findings_of(ADAPTERS["yara"](request))[0]
    assert finding["status"] == "incomplete"
    assert "missing or invalid" in finding["title"]


def test_yara_timeout_crash_error_and_malformed_output_are_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "yara", rules=[_rule_file(tmp_path)])

    def scan_with(scan_result: CommandResult):
        def fake_run(argv, *, timeout):
            if argv[1:] == ["--version"]:
                return CommandResult(0, "4.6.0\n", "")
            return scan_result

        return fake_run

    monkeypatch.setattr(
        external,
        "run_command",
        scan_with(
            CommandResult(
                None, "", "", timed_out=True, error="Command timed out."
            )
        ),
    )
    response = ADAPTERS["yara"](request)
    assert response["tool_version"] == "4.6.0"
    timed_out = findings_of(response)[0]
    assert timed_out["status"] == "incomplete"
    assert timed_out["details"]["timed_out"] is True

    monkeypatch.setattr(
        external,
        "run_command",
        scan_with(CommandResult(None, "", "", error="Executable was not found.")),
    )
    crashed = findings_of(ADAPTERS["yara"](request))[0]
    assert crashed["status"] == "incomplete"
    assert "could not run" in crashed["title"]

    monkeypatch.setattr(
        external,
        "run_command",
        scan_with(CommandResult(2, "", "syntax error in rules")),
    )
    errored = findings_of(ADAPTERS["yara"](request))[0]
    assert errored["status"] == "incomplete"
    assert "returned an error" in errored["title"]

    monkeypatch.setattr(
        external,
        "run_command",
        scan_with(CommandResult(0, "Rule [unterminated\n", "")),
    )
    malformed = findings_of(ADAPTERS["yara"](request))[0]
    assert malformed["status"] == "incomplete"
    assert "could not be parsed" in malformed["title"]


def test_yara_version_failure_is_incomplete_without_scanning(tmp_path, monkeypatch):
    request = make_request(tmp_path, "yara", rules=[_rule_file(tmp_path)])
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout):
        calls.append(argv)
        return CommandResult(0, "not a yara version\n", "")

    monkeypatch.setattr(external, "run_command", fake_run)
    finding = findings_of(ADAPTERS["yara"](request))[0]
    assert finding["status"] == "incomplete"
    assert finding["title"] == "YARA version could not be verified"
    assert "not a yara version" in finding["evidence"]
    assert calls == [[request["tool"], "--version"]]


def test_yara_match_limit_adds_incomplete_finding(tmp_path, monkeypatch):
    request = make_request(tmp_path, "yara", rules=[_rule_file(tmp_path)])
    target = request["artifact"]["path"]
    stdout = "".join(f"Rule{i} {target}\n" for i in range(55))

    def fake_run(argv, *, timeout):
        if argv[1:] == ["--version"]:
            return CommandResult(0, "4.6.0\n", "")
        return CommandResult(0, stdout, "")

    monkeypatch.setattr(external, "run_command", fake_run)
    findings = findings_of(ADAPTERS["yara"](request))
    assert len(findings) == 51
    assert findings[-1]["status"] == "incomplete"
    assert "report limit" in findings[-1]["title"]


# ------------------------------------------------------------------ GuardDog
def test_guarddog_not_applicable_without_package_subject(tmp_path, monkeypatch):
    request = make_request(tmp_path, "guarddog", ecosystem="")
    called = []
    monkeypatch.setattr(
        external, "run_command", lambda argv, *, timeout: called.append(argv) or CommandResult(0, "", "")
    )
    finding = findings_of(ADAPTERS["guarddog"](request))[0]
    assert finding["status"] == "complete"
    assert finding["severity"] == "info"
    assert finding["details"]["applicable"] is False
    assert called == []


def test_guarddog_unsupported_ecosystem_is_incomplete(tmp_path):
    request = make_request(tmp_path, "guarddog", ecosystem="rubygems")
    finding = findings_of(ADAPTERS["guarddog"](request))[0]
    assert finding["status"] == "incomplete"
    assert "PyPI or npm" in finding["title"]


def test_guarddog_clean_and_findings_mapping(tmp_path, monkeypatch):
    request = make_request(tmp_path, "guarddog", ecosystem="pypi")
    calls: list[list[str]] = []

    def fake_run(argv, *, timeout):
        calls.append(argv)
        return CommandResult(0, "[]", "")

    monkeypatch.setattr(external, "run_command", fake_run)
    clean = findings_of(ADAPTERS["guarddog"](request))[0]
    assert clean["status"] == "complete"
    assert clean["severity"] == "info"
    assert calls[0][1:] == ["pypi", "scan", request["artifact"]["path"], "--output-format", "json"]

    issues = [
        {"id": "network", "severity": "high", "description": "network call", "file": "a.py", "line": 3},
        {"id": "obfuscation", "severity": "weird", "message": "unknown severity"},
    ]
    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(0, json.dumps(issues), ""),
    )
    findings = findings_of(ADAPTERS["guarddog"](request))
    assert [f["severity"] for f in findings] == ["high", "medium"]
    assert findings[0]["title"] == "guarddog: network"
    assert "a.py:3" in findings[0]["evidence"]
    assert "not executed" in findings[0]["evidence"]


def test_guarddog_timeout_crash_error_and_malformed_are_incomplete(tmp_path, monkeypatch):
    request = make_request(tmp_path, "guarddog", ecosystem="npm")

    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(
            None, "", "", timed_out=True, error="Command timed out."
        ),
    )
    timed_out = findings_of(ADAPTERS["guarddog"](request))[0]
    assert timed_out["status"] == "incomplete"
    assert timed_out["details"]["timed_out"] is True

    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(None, "", "", error="Executable was not found."),
    )
    crashed = findings_of(ADAPTERS["guarddog"](request))[0]
    assert crashed["status"] == "incomplete"
    assert "could not run" in crashed["title"]

    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(1, "", "traceback"),
    )
    errored = findings_of(ADAPTERS["guarddog"](request))[0]
    assert errored["status"] == "incomplete"
    assert "returned an error" in errored["title"]

    monkeypatch.setattr(
        external,
        "run_command",
        lambda argv, *, timeout: CommandResult(0, "not json", ""),
    )
    malformed = findings_of(ADAPTERS["guarddog"](request))[0]
    assert malformed["status"] == "incomplete"
    assert "could not be parsed" in malformed["title"]


def test_guarddog_missing_tool_path_is_a_worker_failure(tmp_path):
    request = make_request(tmp_path, "guarddog", ecosystem="pypi")
    request["tool"] = str(tmp_path / "missing-guarddog.exe")
    response = ADAPTERS["guarddog"](request)
    assert response["ok"] is False
    assert "Verified tool path is not a file" in response["error"]


def test_artifact_missing_from_request_is_a_worker_failure(tmp_path):
    request = make_request(tmp_path, "defender")
    request["artifact"]["path"] = str(tmp_path / "missing.bin")
    response = ADAPTERS["defender"](request)
    assert response["ok"] is False
    assert "not a readable file" in response["error"]
