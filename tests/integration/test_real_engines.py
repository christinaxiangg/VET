"""Windows integration tests against the real pinned local scanning engines.

These tests drive the same shared workflow (``scan_local``) as the CLI and the
GUI through real ``vet.scanners.worker`` subprocesses and the tools pinned in
``tools.lock``.  They never fake a detection or fabricate approval:

* a test is skipped only when the pinned executable is not installed, or when
  its pin is not trusted (for example ClamAV/YARA waiting for human approval);
* EICAR is generated at runtime inside a temporary ZIP so no EICAR file is
  committed to the repository and nothing is extracted onto disk;
* the known-clean fixture is a copy of a signed Windows system binary.

The default (non-Windows) unit suite keeps the fake-worker coverage for every
adapter; see ``tests/unit/test_external_adapters.py``.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import zipfile
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import pytest

from helpers import REPO_ROOT, write_config
from vet.core.config import Config, load_config
from vet.core.models import CheckStatus, Finding, PluginRun, Report, Severity, Verdict
from vet.core.workflow import scan_local
from vet.intake.hashing import hash_file
from vet.storage.db import Database
from vet.trust.lockfile import load_lockfile
from vet.trust.verifier import TrustManager

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Real local scanner engines (Defender, ClamAV, YARA) are Windows integration tests",
)

# The standard EICAR antivirus test string, generated at runtime only.
EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
DEFAULT_YARA_MANIFEST = REPO_ROOT / "rules" / "yara" / "manifest.yaml"
_ENGINE_TOOLS = {
    "defender": "microsoft-defender-mpcmdrun",
    "clamav": "clamav-clamscan",
    "yara": "yara-yara64",
}


@cache
def _pin_state(tool_name: str) -> tuple[bool, str, tuple[str, ...], str, bool]:
    """Verify a pin from the repository lockfile without fabricating approval."""
    lockfile = load_lockfile(REPO_ROOT / "tools.lock")
    manager = TrustManager(lockfile, timeout=60)
    result = manager.verify(tool_name)
    pin = lockfile.tools.get(tool_name)
    path = ""
    exists = False
    if pin is not None:
        path = str(Path(os.path.expandvars(os.path.expanduser(pin.path))))
        exists = Path(path).is_file()
    return result.trusted, result.status, tuple(result.reasons), path, exists


def _require_trusted(engine: str) -> None:
    tool = _ENGINE_TOOLS[engine]
    trusted, status, reasons, path, exists = _pin_state(tool)
    if not exists:
        pytest.skip(
            f"{tool} is not installed at the pinned path ({path or 'not pinned'}); "
            "real-engine test skipped."
        )
    if not trusted:
        pytest.skip(
            f"{tool} pin is {status} and not trusted ({'; '.join(reasons)}); "
            "real-engine test skipped until a human approves the pin."
        )


def _trusted_installed_engines() -> list[str]:
    engines: list[str] = []
    for engine, tool in _ENGINE_TOOLS.items():
        trusted, _status, _reasons, _path, exists = _pin_state(tool)
        if exists and trusted:
            engines.append(engine)
    return engines


def _clamav_database() -> Path | None:
    _trusted, _status, _reasons, path, exists = _pin_state("clamav-clamscan")
    if not exists:
        return None
    candidate = Path(path).parent / "database"
    if candidate.is_dir() and any(candidate.glob("*.cvd")):
        return candidate
    return None


def _config(
    tmp_path: Path,
    *,
    yara_manifest: Path | None = None,
    clamav_database: Path | None = None,
    lockfile: Path | None = None,
) -> Config:
    overrides: dict[str, object] = {
        "yara": {
            "rules_manifest": (yara_manifest or DEFAULT_YARA_MANIFEST).as_posix(),
            "max_rule_age_days": 365,
        }
    }
    if clamav_database is not None:
        overrides["clamav"] = {"database_dir": clamav_database.as_posix()}
    if lockfile is not None:
        overrides["tools"] = {"lockfile": lockfile.as_posix()}
    return load_config(write_config(tmp_path, overrides))  # type: ignore[arg-type]


def _scan(config: Config, target: Path, plugins: list[str]) -> Report:
    return scan_local(
        config,
        Database(config.storage.db_path),
        target,
        plugin_names=plugins,
    )


def _eicar_zip(tmp_path: Path, *, compression: int = zipfile.ZIP_DEFLATED) -> Path:
    path = tmp_path / "eicar.zip"
    with zipfile.ZipFile(path, "w", compression) as archive:
        archive.writestr("eicar.com", EICAR_BYTES)
    return path


def _finding(report: Report, check: str) -> Finding:
    matches = [finding for finding in report.findings if finding.check == check]
    assert len(matches) == 1, [(f.check, f.title, f.status) for f in report.findings]
    return matches[0]


def _run(report: Report, name: str) -> PluginRun:
    matches = [run for run in report.plugins if run.name == name]
    assert len(matches) == 1, [run.name for run in report.plugins]
    return matches[0]


# ------------------------------------------------------------ 3A local engines
def test_real_defender_detects_eicar_in_runtime_zip(tmp_path):
    _require_trusted("defender")
    target = _eicar_zip(tmp_path)
    before = hash_file(target).sha256

    report = _scan(_config(tmp_path), target, ["defender"])

    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    finding = _finding(report, "defender")
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.CRITICAL
    assert "eicar" in finding.evidence.lower()
    assert "DisableRemediation" in finding.evidence
    run = _run(report, "defender")
    assert run.tool == "microsoft-defender-mpcmdrun"
    assert run.tool_verified is True
    assert run.exit_code == 2
    assert run.timed_out is False
    assert run.tool_version
    assert run.signature_db_version
    assert run.signature_db_version.lower() not in {"unknown", "unavailable"}
    assert run.worker_version
    # The non-remediating scan must not delete or alter the artifact.
    assert target.is_file()
    assert hash_file(target).sha256 == before


def test_real_clamav_detects_eicar_in_runtime_zip(tmp_path):
    _require_trusted("clamav")
    database = _clamav_database()
    if database is None:
        pytest.skip(
            "ClamAV signature database is not installed beside the pinned clamscan.exe; "
            "real-engine test skipped."
        )
    target = _eicar_zip(tmp_path)
    before = hash_file(target).sha256

    report = _scan(_config(tmp_path, clamav_database=database), target, ["clamav"])

    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    finding = _finding(report, "clamav")
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.CRITICAL
    assert "eicar" in finding.evidence.lower()
    assert finding.details["detections"]
    assert finding.details["max_file_size_mb"] == 64
    assert finding.details["max_scan_size_mb"] == 128
    assert finding.details["database_configured"] is True
    run = _run(report, "clamav")
    assert run.tool == "clamav-clamscan"
    assert run.tool_verified is True
    assert run.exit_code == 1
    assert run.timed_out is False
    assert run.tool_version
    assert run.signature_db_version
    assert run.signature_db_version.lower() not in {"unknown", "unavailable"}
    assert run.worker_version
    # ClamAV only reads the artifact; the archive must still exist unchanged.
    assert target.is_file()
    assert hash_file(target).sha256 == before


def test_real_yara_completes_clean_with_the_pinned_signature_base_ruleset(tmp_path):
    _require_trusted("yara")
    target = tmp_path / "harmless.txt"
    target.write_text("vet real YARA engine smoke test\n", encoding="utf-8")

    report = _scan(_config(tmp_path), target, ["yara"])

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    finding = _finding(report, "yara")
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert finding.title == "YARA ruleset matched no rules"
    assert len(finding.details["rules"]) == 10
    assert "crime_malware_generic.yar" in finding.details["rules"]
    assert "suspicious_powershell.yar" in finding.details["rules"]
    run = _run(report, "yara")
    assert run.tool == "yara-yara64"
    assert run.tool_verified is True
    assert run.exit_code == 0
    assert run.timed_out is False
    assert run.tool_version == "4.6.0"
    assert run.worker_version


def test_real_yara_detects_marker_with_a_manifest_verified_test_rule(tmp_path):
    _require_trusted("yara")
    # A harmless marker and a test-only rule prove the real yara64 worker path
    # and severity mapping without putting an EICAR file on disk.
    marker = "VET-YARA-REAL-ENGINE-TEST-MARKER-7f3a"
    rules_dir = tmp_path / "yara_rules"
    rules_dir.mkdir()
    rule_path = rules_dir / "vet_test.yar"
    rule_path.write_text(
        "\n".join(
            [
                "rule VetTestMarker",
                "{",
                "    meta:",
                '        description = "Test-only marker for the real YARA worker path"',
                '        severity = "critical"',
                "    strings:",
                f'        $marker = "{marker}"',
                "    condition:",
                "        $marker",
                "}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    digest = hashlib.sha256(rule_path.read_bytes()).hexdigest()
    manifest = tmp_path / "yara_manifest.yaml"
    manifest.write_text(
        "\n".join(
            [
                'source: "https://github.com/Neo23x0/signature-base"',
                'commit: "1e703c529e2cad86c564aed3b973f7b5ffcdcc32"',
                'license: "Detection Rule License (DRL) 1.1"',
                f'retrieved_at: "{datetime.now(UTC).date().isoformat()}"',
                "files:",
                '  - path: "yara_rules/vet_test.yar"',
                f'    sha256: "{digest}"',
                '    source: "https://github.com/Neo23x0/signature-base/blob/1e703c529e2cad86c564aed3b973f7b5ffcdcc32/yara/vet_test.yar"',
                '    license: "DRL-1.1"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    target = tmp_path / "marker.txt"
    target.write_text(f"prefix {marker} suffix\n", encoding="utf-8")

    report = _scan(_config(tmp_path, yara_manifest=manifest), target, ["yara"])

    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    finding = _finding(report, "yara")
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.CRITICAL
    assert finding.title == "YARA rule matched: VetTestMarker"
    assert finding.details["rule"] == "VetTestMarker"
    assert finding.details["rule_metadata"]["severity"] == "critical"
    assert finding.details["rules"] == ["vet_test.yar"]
    run = _run(report, "yara")
    assert run.tool == "yara-yara64"
    assert run.tool_verified is True
    assert run.exit_code == 0
    assert run.tool_version == "4.6.0"


# ------------------------------------------------------ exit gate and failures
def test_real_engines_score_known_clean_windows_binary_clean(tmp_path):
    whoami = (
        Path(os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows")
        / "System32"
        / "whoami.exe"
    )
    if not whoami.is_file():
        pytest.skip("The known-clean Windows fixture System32\\whoami.exe is not available")
    engines = _trusted_installed_engines()
    database = _clamav_database()
    if "clamav" in engines and database is None:
        engines.remove("clamav")
    if not engines:
        pytest.skip(
            "No trusted local engine with its data files is installed on this machine; "
            "real-engine known-clean fixture test skipped."
        )
    fixture = tmp_path / "known-clean-whoami.exe"
    shutil.copyfile(whoami, fixture)

    report = _scan(
        _config(tmp_path, clamav_database=database),
        fixture,
        engines,
    )

    assert report.verdict is Verdict.PASS, [
        (finding.check, finding.status.value, finding.title, finding.severity.value)
        for finding in report.findings
    ]
    assert report.complete is True
    assert {finding.check for finding in report.findings} == set(engines)
    for finding in report.findings:
        assert finding.status is CheckStatus.COMPLETE
    for engine in engines:
        run = _run(report, engine)
        assert run.tool_verified is True, (engine, run)
        assert run.timed_out is False
        assert run.exit_code in (0,)


def test_eicar_is_caught_by_at_least_two_trusted_local_engines(tmp_path):
    engines = _trusted_installed_engines()
    database = _clamav_database()
    unavailable_notes: list[str] = []
    if "clamav" in engines and database is None:
        engines.remove("clamav")
        unavailable_notes.append("clamav=signature database missing")
    for engine, tool in _ENGINE_TOOLS.items():
        if engine in engines:
            continue
        trusted, status, reasons, _path, exists = _pin_state(tool)
        if not exists:
            unavailable_notes.append(f"{engine}=not installed")
        elif not trusted:
            unavailable_notes.append(f"{engine}={status}: {'; '.join(reasons)}")
    if len(engines) < 2:
        pytest.skip(
            "Phase 3 exit gate is blocked on this machine: only "
            f"{len(engines)} trusted usable local engine(s) "
            f"({', '.join(engines) or 'none'}). "
            f"Unavailable: {'; '.join(unavailable_notes) or 'none'}. "
            "At least two installed pins must be trusted by a human before the "
            "two-engine EICAR gate can run."
        )

    target = _eicar_zip(tmp_path)
    before = hash_file(target).sha256
    report = _scan(_config(tmp_path, clamav_database=database), target, engines)

    caught: list[str] = []
    for finding in report.findings:
        text = f"{finding.title} {finding.evidence}".lower()
        if (
            finding.check in engines
            and finding.status is CheckStatus.COMPLETE
            and finding.severity in {Severity.HIGH, Severity.CRITICAL}
            and "eicar" in text
        ):
            caught.append(finding.check)
    assert len(set(caught)) >= 2, (
        f"Expected at least two trusted engines to catch EICAR; caught by {caught}. "
        f"Findings: {[(f.check, f.status.value, f.title) for f in report.findings]}"
    )
    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    for engine in caught:
        assert _run(report, engine).tool_verified is True
    # Nothing was remediated, extracted or executed.
    assert target.is_file()
    assert hash_file(target).sha256 == before


def test_unavailable_scanner_produces_review_incomplete_without_running_a_worker(
    tmp_path, sample_file
):
    lockfile = tmp_path / "empty.lock"
    lockfile.write_text("version = 1\n", encoding="utf-8")
    config = _config(tmp_path, lockfile=lockfile)

    report = scan_local(
        config,
        Database(config.storage.db_path),
        sample_file,
        plugin_names=["clamav"],
    )

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = _finding(report, "clamav")
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.title == "Skipped: required tool 'clamav-clamscan' is not trusted"
    assert "not pinned" in finding.evidence.lower()
    run = _run(report, "clamav")
    assert run.tool == "clamav-clamscan"
    assert run.tool_verified is False
    assert run.exit_code is None
    assert run.worker_version is None
    assert run.sandbox_mode is None


def test_pending_pin_produces_review_incomplete_with_explicit_reason(tmp_path, sample_file):
    pending: list[tuple[str, str, str, tuple[str, ...]]] = []
    for engine, tool in _ENGINE_TOOLS.items():
        trusted, status, reasons, _path, exists = _pin_state(tool)
        if exists and not trusted:
            pending.append((engine, tool, status, reasons))
    if not pending:
        pytest.skip(
            "Every installed local engine pin is trusted on this machine; the pending-pin "
            "path is covered by the default-suite trust and CLI tests."
        )
    engine, tool, status, reasons = pending[0]
    config = _config(tmp_path, clamav_database=_clamav_database())

    report = scan_local(
        config,
        Database(config.storage.db_path),
        sample_file,
        plugin_names=[engine],
    )

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = _finding(report, engine)
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.title == f"Skipped: required tool '{tool}' is not trusted"
    assert finding.evidence == "; ".join(reasons)
    assert status == "pending"
    assert "approval" in finding.evidence.lower()
    assert "pending" in finding.evidence.lower()
    run = _run(report, engine)
    assert run.tool == tool
    assert run.tool_verified is False
    assert run.exit_code is None
    assert run.worker_version is None
