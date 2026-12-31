"""Shared external-scanner adapter framework for the worker boundary.

The framework standardizes command execution, timeout handling, exit-code
interpretation, output parsing, finding normalization and tool/signature
metadata reporting.  It is imported by :mod:`vet.scanners.worker` (inside the
child process) and by the offline adapter tests.  Nothing here decides a
verdict or touches storage: adapters return normalized findings and the core
risk engine evaluates them.

Security rules:
  * The tool path arrives from the core only after tools.lock verification.
  * Every subprocess is started with a fixed argv (no shell), a timeout and
    bounded captured output.
  * Unknown output is INCOMPLETE, never clean.
  * No adapter changes scanner settings or downloads samples.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vet.core.config import ArchiveConfig
from vet.core.models import CheckStatus, Finding, Severity
from vet.intake.archive import extract_archive
from vet.intake.quarantine import remove_tree
from vet.scanners.lockfiles import lockfile_kind

MAX_CAPTURE_BYTES = 128 * 1024
_OUTPUT_PREVIEW = 600
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAX_REPORT_FINDINGS = 100
_BINARY_KINDS = frozenset({"pe-exe", "pe-dll", "pe", "mz", "elf", "macho"})
_SOURCE_SUBJECTS = frozenset({"package", "repo"})
_VERSION_TOKEN_RE = re.compile(
    r"(?<![0-9A-Za-z])[vV]?(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?)"
)
_SBOM_SUFFIXES = (".spdx.json", ".cdx.json", ".spdx", ".cdx")


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str = ""


@dataclass(frozen=True)
class AdapterResult:
    findings: tuple[Finding, ...]
    tool_version: str | None = None
    signature_db_version: str | None = None
    exit_code: int | None = None

    def to_response(self, *, protocol: int, worker_version: str, duration_ms: int) -> dict[str, Any]:
        return {
            "protocol": protocol,
            "ok": True,
            "findings": [finding.to_dict() for finding in self.findings],
            "tool_version": self.tool_version,
            "signature_db_version": self.signature_db_version,
            "exit_code": self.exit_code,
            "duration_ms": duration_ms,
            "worker_version": worker_version,
        }


def failure_response(message: str, *, error_type: str = "AdapterError") -> dict[str, Any]:
    return {"ok": False, "error": f"{error_type}: {message}"}


def preview(text: str, limit: int = _OUTPUT_PREVIEW) -> str:
    cleaned = (text or "").replace("\r\n", "\n").strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "..."
    return cleaned or "no output"


def bounded_text(data: bytes | str | None, limit: int = MAX_CAPTURE_BYTES) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        raw = data[:limit]
        return raw.decode("utf-8", errors="replace")
    return data[:limit]


def run_command(argv: list[str], *, timeout: float) -> CommandResult:
    """Run one fixed argv command with a timeout and bounded captures."""
    if timeout <= 0:
        timeout = 30.0
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            returncode=None,
            stdout=bounded_text(exc.stdout),
            stderr=bounded_text(exc.stderr),
            timed_out=True,
            error=f"Command timed out after {timeout:g}s.",
        )
    except FileNotFoundError:
        return CommandResult(
            returncode=None, stdout="", stderr="", error="Executable was not found."
        )
    except OSError as exc:
        return CommandResult(
            returncode=None,
            stdout="",
            stderr="",
            error=f"Could not run command: {type(exc).__name__}: {exc}",
        )
    return CommandResult(
        returncode=completed.returncode,
        stdout=bounded_text(completed.stdout),
        stderr=bounded_text(completed.stderr),
    )


def normalize_finding(
    check: str,
    *,
    severity: Severity,
    status: CheckStatus,
    title: str,
    evidence: str = "",
    details: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        check=check,
        severity=severity,
        status=status,
        title=title,
        evidence=evidence,
        details=details or {},
    )


def clean_finding(check: str, title: str, evidence: str, *, details: dict[str, Any] | None = None) -> Finding:
    return normalize_finding(
        check,
        severity=Severity.INFO,
        status=CheckStatus.COMPLETE,
        title=title,
        evidence=evidence,
        details=details,
    )


def detection_finding(
    check: str,
    title: str,
    evidence: str,
    *,
    severity: Severity = Severity.CRITICAL,
    details: dict[str, Any] | None = None,
) -> Finding:
    return normalize_finding(
        check,
        severity=severity,
        status=CheckStatus.COMPLETE,
        title=title,
        evidence=evidence,
        details=details,
    )


def incomplete_finding(check: str, title: str, evidence: str, *, details: dict[str, Any] | None = None) -> Finding:
    return normalize_finding(
        check,
        severity=Severity.LOW,
        status=CheckStatus.INCOMPLETE,
        title=title,
        evidence=evidence,
        details=details,
    )


# ------------------------------------------------------------------ request helpers
def _artifact(request: dict[str, Any]) -> tuple[dict[str, Any], Path]:
    raw = request.get("artifact")
    if not isinstance(raw, dict):
        raise ValueError("Worker request is missing the artifact object.")
    path_text = str(raw.get("path") or "").strip()
    if not path_text:
        raise ValueError("Worker request artifact has no path.")
    path = Path(path_text)
    if not path.is_file():
        raise ValueError(f"Artifact path is not a readable file: {path}")
    return raw, path


def _verified_tool(request: dict[str, Any]) -> Path:
    raw = str(request.get("tool") or "").strip()
    if not raw:
        raise ValueError("Worker request did not include a verified tool path.")
    path = Path(raw)
    if not path.is_file():
        raise ValueError(f"Verified tool path is not a file: {path}")
    return path


def _options(request: dict[str, Any]) -> dict[str, Any]:
    raw = request.get("options")
    return raw if isinstance(raw, dict) else {}


def _timeout(request: dict[str, Any], default: float = 120.0) -> float:
    raw = request.get("timeout_seconds")
    try:
        value = float(raw) if raw is not None else default
    except (TypeError, ValueError):
        value = default
    # Leave a small margin so the adapter can report the timeout as a normal
    # INCOMPLETE worker response before the parent kills the worker process.
    return max(1.0, value - 2.0)


def _run_time(request: dict[str, Any], default: float = 120.0) -> float:
    return max(1.0, _timeout(request, default) - 5.0)


def _executable_failure(check: str, result: CommandResult, *, title: str) -> AdapterResult:
    evidence = result.error or preview(result.stderr) or preview(result.stdout)
    return AdapterResult(
        findings=(
            incomplete_finding(
                check,
                title,
                evidence,
                details={"timed_out": result.timed_out, "returncode": result.returncode},
            ),
        ),
        exit_code=result.returncode,
    )


# ------------------------------------------------------------------------- Defender
_DEFENDER_THREAT_RE = re.compile(r"^\s*Threat\s*:\s*(.+?)\s*$", re.MULTILINE)
_DEFENDER_FOUND_RE = re.compile(r"found\s+(\d+)\s+threats?", re.IGNORECASE)
_DEFENDER_CLEAN_RE = re.compile(r"found\s+no\s+threats?", re.IGNORECASE)

_DEFENDER_STATUS_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$s = Get-MpComputerStatus
[ordered]@{
  AntivirusSignatureVersion = [string]$s.AntivirusSignatureVersion
  AMEngineVersion = [string]$s.AMEngineVersion
  AMProductVersion = [string]$s.AMProductVersion
} | ConvertTo-Json -Compress
"""


def parse_defender_output(returncode: int | None, stdout: str, stderr: str = "") -> tuple[str, list[str]]:
    """Classify Defender output as ``clean``, ``detected`` or ``unknown``."""
    text = f"{stdout}\n{stderr}"
    threats = [item.strip() for item in _DEFENDER_THREAT_RE.findall(text) if item.strip()]
    found = _DEFENDER_FOUND_RE.search(text)
    if returncode == 2:
        if threats or (found and int(found.group(1)) > 0):
            return "detected", threats
        return "unknown", []
    if returncode == 0:
        if _DEFENDER_CLEAN_RE.search(text):
            return "clean", []
        return "unknown", []
    return "unknown", []


def _powershell_path() -> str:
    located = shutil.which("powershell.exe")
    if located:
        return located
    system_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    return str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def defender_status(timeout: float) -> tuple[dict[str, str] | None, str]:
    """Read Defender signature/engine versions without changing any setting."""
    encoded = base64.b64encode(_DEFENDER_STATUS_PS.encode("utf-16-le")).decode("ascii")
    result = run_command(
        [
            _powershell_path(),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encoded,
        ],
        timeout=timeout,
    )
    if result.timed_out or result.error:
        return None, result.error or "Get-MpComputerStatus timed out."
    if result.returncode != 0:
        return None, f"Get-MpComputerStatus exited with code {result.returncode}."
    text = result.stdout.strip()
    try:
        payload = json.loads(text) if text else None
    except ValueError:
        return None, "Get-MpComputerStatus returned unreadable output."
    if not isinstance(payload, dict):
        return None, "Get-MpComputerStatus returned no status object."
    status = {
        "signature": str(payload.get("AntivirusSignatureVersion") or "").strip(),
        "engine": str(payload.get("AMEngineVersion") or "").strip(),
        "product": str(payload.get("AMProductVersion") or "").strip(),
    }
    if not status["signature"]:
        return None, "Get-MpComputerStatus did not report a signature version."
    return status, ""


def _defender(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "defender"
    try:
        _, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    options = _options(request)
    overall_timeout = _timeout(request, float(options.get("timeout_seconds", 180.0)))
    # Reserve time for the Get-MpComputerStatus call that follows the scan so
    # the adapter can still return a structured INCOMPLETE result before the
    # parent worker timeout kills the process.
    timeout = max(1.0, overall_timeout - 32.0)
    try:
        result = run_command(
            [
                str(tool),
                "-Scan",
                "-ScanType",
                "3",
                "-File",
                str(artifact_path),
                "-DisableRemediation",
            ],
            timeout=timeout,
        )
    except Exception as exc:  # pragma: no cover - defensive
        return failure_response(f"{type(exc).__name__}: {exc}")

    status, status_error = defender_status(max(5.0, min(30.0, timeout / 3)))
    tool_version = status["product"] if status else None
    signature_version = status["signature"] if status else None
    classification, threats = parse_defender_output(
        result.returncode, result.stdout, result.stderr
    )
    status_details = {
        "am_engine_version": status["engine"] if status else None,
        "am_product_version": status["product"] if status else None,
        "antivirus_signature_version": status["signature"] if status else None,
        "realtime_protection_modified": False,
        "non_remediating": True,
    }
    if result.timed_out:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "Microsoft Defender scan timed out",
                    result.error or f"Scan exceeded the {timeout:g}s limit; result is incomplete.",
                    details={"timed_out": True, **status_details},
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=None,
        )
    elif result.error:
        adapter_result = _executable_failure(
            check,
            result,
            title="Microsoft Defender scan could not run",
        )
        adapter_result = AdapterResult(
            findings=adapter_result.findings,
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    elif classification == "detected":
        names = "; ".join(threats) if threats else "unnamed threat"
        adapter_result = AdapterResult(
            findings=(
                detection_finding(
                    check,
                    f"Microsoft Defender detected {len(threats) or 1} threat(s)",
                    (
                        f"MpCmdRun on-demand scan exit code {result.returncode}; "
                        f"threats: {names}. The scan used -DisableRemediation and did not "
                        "change Defender settings or real-time protection."
                    ),
                    details={
                        "threats": threats,
                        "raw_exit_code": result.returncode,
                        **status_details,
                    },
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    elif classification == "clean":
        if status is None:
            adapter_result = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "Microsoft Defender scan finished but signature metadata was unavailable",
                        (
                            "The scan reported no threats, but vet could not read the Defender "
                            f"signature version: {status_error} A clean result without scanner "
                            "metadata is treated as incomplete."
                        ),
                        details=status_details,
                    ),
                ),
                tool_version=None,
                signature_db_version=None,
                exit_code=result.returncode,
            )
        else:
            adapter_result = AdapterResult(
                findings=(
                    clean_finding(
                        check,
                        "Microsoft Defender scan found no threats",
                        (
                            "MpCmdRun on-demand scan completed with exit code 0 and the "
                            "expected clean output. Defender settings and real-time protection "
                            "were not changed."
                        ),
                        details={"raw_exit_code": result.returncode, **status_details},
                    ),
                ),
                tool_version=tool_version,
                signature_db_version=signature_version,
                exit_code=result.returncode,
            )
    else:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "Microsoft Defender returned an unrecognized result",
                    (
                        f"Exit code {result.returncode} did not match the validated clean or "
                        f"detection output for the pinned build. Output: {preview(result.stdout)} "
                        f"Error: {preview(result.stderr)}. Treated as incomplete (fail closed)."
                    ),
                    details={"raw_exit_code": result.returncode, **status_details},
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    return adapter_result.to_response(
        protocol=protocol,
        worker_version=worker_version,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


# -------------------------------------------------------------------------- ClamAV
_CLAMAV_VERSION_RE = re.compile(r"ClamAV\s+([^\s/]+)(?:/(\d+))?", re.IGNORECASE)
# ``[^:]`` keeps a Windows drive-letter colon inside the scanned path from
# being mistaken for the ``<path>: <signature> FOUND`` separator.
_CLAMAV_FOUND_RE = re.compile(r":\s*([^:]+?)\s+FOUND\s*$")
_CLAMAV_LIMIT_MARKERS = (
    "too big",
    "exceeds maximum",
    "exceeded maximum",
    "max file size",
    "max scan size",
    "size limit",
    "can't open file",
    "cannot open file",
    "permission denied",
    "invalid argument",
)


def parse_clamav_version(text: str) -> tuple[str | None, str | None]:
    match = _CLAMAV_VERSION_RE.search(text or "")
    if not match:
        return None, None
    return match.group(1), match.group(2)


def parse_clamav_output(returncode: int | None, stdout: str, stderr: str = "") -> tuple[str, list[str]]:
    """Classify ClamAV output as clean, detected, limit/error or unknown."""
    text = f"{stdout}\n{stderr}"
    lower = text.lower()
    if any(marker in lower for marker in _CLAMAV_LIMIT_MARKERS):
        return "limit", []
    detections: list[str] = []
    clean_lines = 0
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        found = _CLAMAV_FOUND_RE.search(line)
        if found:
            detections.append(found.group(1).strip())
        elif line.endswith(": OK"):
            clean_lines += 1
    if returncode == 1 and detections:
        return "detected", detections
    if returncode == 0 and detections:
        return "detected", detections
    if returncode == 0 and clean_lines:
        return "clean", []
    if returncode == 1 and not detections:
        return "unknown", []
    if returncode in (0, 1):
        return "unknown", []
    return "error", []


def _clamav_database(tool: Path, options: dict[str, Any]) -> Path | None:
    raw = str(options.get("database_dir") or "").strip()
    candidates: list[Path] = []
    if raw:
        candidates.append(Path(raw))
    candidates.extend([tool.parent / "database", tool.parent.parent / "database"])
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def _clamav(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "clamav"
    try:
        _, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    options = _options(request)
    database = _clamav_database(tool, options)
    db_args = [f"--database={database}"] if database is not None else []
    version_result = run_command([str(tool), *db_args, "--version"], timeout=15.0)
    tool_version, signature_version = parse_clamav_version(
        f"{version_result.stdout}\n{version_result.stderr}"
    )
    if version_result.timed_out or version_result.error or version_result.returncode != 0 or not tool_version:
        detail = (
            version_result.error
            or preview(version_result.stdout)
            or preview(version_result.stderr)
            or "clamscan --version did not print a recognized version"
        )
        result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "ClamAV version and signature database could not be verified",
                    detail,
                    details={"timed_out": version_result.timed_out},
                ),
            ),
            exit_code=version_result.returncode,
        )
        return result.to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    max_file = int(options.get("max_file_size_mb", 64))
    max_scan = int(options.get("max_scan_size_mb", 128))
    scan_argv = [
        str(tool),
        *db_args,
        "--no-summary",
        "--stdout",
        f"--max-filesize={max_file}M",
        f"--max-scansize={max_scan}M",
        str(artifact_path),
    ]
    overall_timeout = _timeout(request, 180.0)
    result = run_command(scan_argv, timeout=max(1.0, overall_timeout - 17.0))
    classification, detections = parse_clamav_output(
        result.returncode, result.stdout, result.stderr
    )
    raw_output = "\n".join(
        part for part in (preview(result.stdout), preview(result.stderr)) if part and part != "no output"
    )
    base_details = {
        "max_file_size_mb": max_file,
        "max_scan_size_mb": max_scan,
        "database_configured": database is not None,
        "signature_database_version": signature_version,
    }
    if result.timed_out:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "ClamAV scan timed out",
                    result.error or "clamscan exceeded its time limit; result is incomplete.",
                    details={"timed_out": True, **base_details},
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=None,
        )
    elif result.error:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "ClamAV scan could not run",
                    result.error,
                    details=base_details,
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    elif classification == "detected":
        adapter_result = AdapterResult(
            findings=(
                detection_finding(
                    check,
                    f"ClamAV detected {len(detections)} threat signature(s)",
                    f"clamscan exit code {result.returncode}; signatures: {'; '.join(detections)}",
                    details={"detections": detections, **base_details},
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    elif classification == "clean":
        adapter_result = AdapterResult(
            findings=(
                clean_finding(
                    check,
                    "ClamAV scan found no threats",
                    (
                        "clamscan completed with exit code 0 and reported OK within the "
                        f"configured {max_file} MB file and {max_scan} MB scan limits."
                    ),
                    details=base_details,
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    elif classification == "limit":
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "ClamAV could not scan the artifact within configured limits",
                    (
                        "clamscan reported a size limit or unreadable file warning, so a clean "
                        f"result cannot be assumed. Output: {raw_output or 'no output'}"
                    ),
                    details={"limit_or_error": True, **base_details},
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    else:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"ClamAV scan failed or returned an unrecognized result (exit {result.returncode})",
                    f"Output: {raw_output or 'no output'}",
                    details=base_details,
                ),
            ),
            tool_version=tool_version,
            signature_db_version=signature_version,
            exit_code=result.returncode,
        )
    return adapter_result.to_response(
        protocol=protocol,
        worker_version=worker_version,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


# ---------------------------------------------------------------------------- YARA
_YARA_META_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|[^,\]]+)')
_YARA_KNOWN_SEVERITIES = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _parse_yara_meta(raw: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for key, value in _YARA_META_RE.findall(raw or ""):
        text = value.strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            text = text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        meta[key] = text
    return meta


_YARA_VERSION_RE = re.compile(r"^\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?$")


def parse_yara_version(output: str) -> str | None:
    """Return the version printed by ``yara --version``, or None if unrecognized."""
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if _YARA_VERSION_RE.match(line):
            return line
    return None


def parse_yara_output(stdout: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse ``yara -m`` output into rule matches; return (matches, bad_lines)."""
    matches: list[dict[str, Any]] = []
    bad: list[str] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        bracket_start = line.find(" [")
        if bracket_start > 0:
            rule = line[:bracket_start].strip()
            close = line.rfind("]")
            if close <= bracket_start:
                bad.append(line)
                continue
            meta_text = line[bracket_start + 2 : close]
            target = line[close + 1 :].strip()
            if not rule or not target:
                bad.append(line)
                continue
            matches.append({"rule": rule, "meta": _parse_yara_meta(meta_text), "target": target})
            continue
        match = re.match(r"^(\S+)\s+(.+)$", line)
        if not match:
            bad.append(line)
            continue
        matches.append({"rule": match.group(1), "meta": {}, "target": match.group(2).strip()})
    return matches, bad


def _verify_rule_files(raw_rules: Any, check: str) -> tuple[list[dict[str, str]], Finding | None]:
    if not isinstance(raw_rules, list) or not raw_rules:
        return [], incomplete_finding(
            check,
            "No pinned YARA rules were supplied",
            "The YARA adapter needs at least one verified rule file.",
        )
    verified: list[dict[str, str]] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            return [], incomplete_finding(
                check,
                "YARA rule manifest entry is malformed",
                "Each YARA rule entry must include a path and SHA-256 digest.",
            )
        path = Path(str(item.get("path") or ""))
        expected = str(item.get("sha256") or "").lower()
        if not path.is_file() or len(expected) != 64:
            return [], incomplete_finding(
                check,
                "Pinned YARA rule file is missing or invalid",
                f"Rule file {path} is missing or has no valid pinned SHA-256.",
            )
        observed = hashlib.sha256(path.read_bytes()).hexdigest().lower()
        if observed != expected:
            return [], incomplete_finding(
                check,
                "Pinned YARA rule file hash mismatch",
                (
                    f"Rule file {path.name} changed: expected {expected}, observed {observed}. "
                    "The ruleset is treated as incomplete."
                ),
                details={"rule": path.name, "expected_sha256": expected, "observed_sha256": observed},
            )
        verified.append({"path": str(path), "sha256": expected})
    return verified, None


def _yara(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "yara"
    try:
        _, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    options = _options(request)
    rules, rule_problem = _verify_rule_files(options.get("rules"), check)
    if rule_problem is not None:
        return AdapterResult(findings=(rule_problem,)).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    overall_timeout = _timeout(request, 120.0)
    version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
    version_result = run_command([str(tool), "--version"], timeout=version_timeout)
    tool_version = parse_yara_version(f"{version_result.stdout}\n{version_result.stderr}")
    if (
        version_result.timed_out
        or version_result.error
        or version_result.returncode != 0
        or tool_version is None
    ):
        if version_result.timed_out:
            detail = version_result.error or "yara64 --version timed out."
        elif version_result.error:
            detail = version_result.error
        elif version_result.returncode != 0:
            detail = (
                f"yara64 --version exited {version_result.returncode}: "
                f"{preview(version_result.stderr or version_result.stdout)}"
            )
        else:
            detail = f"Unrecognized yara64 --version output: {preview(version_result.stdout)}"
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "YARA version could not be verified",
                    detail,
                    details={"timed_out": version_result.timed_out},
                ),
            ),
            exit_code=version_result.returncode,
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    argv = [
        str(tool),
        "-w",
        "-m",
        "--no-follow-symlinks",
        *[entry["path"] for entry in rules],
        str(artifact_path),
    ]
    result = run_command(
        argv, timeout=max(1.0, overall_timeout - version_timeout - 1.0)
    )
    base_details = {"rules": [Path(entry["path"]).name for entry in rules]}
    if result.timed_out:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "YARA scan timed out",
                    result.error or "yara exceeded its time limit; result is incomplete.",
                    details={"timed_out": True, **base_details},
                ),
            ),
            exit_code=None,
        )
    elif result.error:
        adapter_result = AdapterResult(
            findings=(incomplete_finding(check, "YARA scan could not run", result.error, details=base_details),),
            exit_code=result.returncode,
        )
    elif result.returncode != 0:
        adapter_result = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"YARA returned an error (exit {result.returncode})",
                    (
                        "yara returned a non-zero exit status. Non-matching scans return 0; "
                        f"an error is incomplete. Output: {preview(result.stdout)} Error: "
                        f"{preview(result.stderr)}"
                    ),
                    details=base_details,
                ),
            ),
            exit_code=result.returncode,
        )
    else:
        matches, bad_lines = parse_yara_output(result.stdout)
        if bad_lines:
            adapter_result = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "YARA output could not be parsed",
                        f"Unrecognized yara output line: {preview(bad_lines[0])}",
                        details=base_details,
                    ),
                ),
                exit_code=result.returncode,
            )
        elif not matches:
            adapter_result = AdapterResult(
                findings=(
                    clean_finding(
                        check,
                        "YARA ruleset matched no rules",
                        f"Scanned with {len(rules)} pinned rule file(s); no rule matched.",
                        details=base_details,
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            findings: list[Finding] = []
            for match in matches[:50]:
                meta = match["meta"]
                raw_severity = str(meta.get("severity") or "").strip().lower()
                severity = _YARA_KNOWN_SEVERITIES.get(raw_severity, Severity.LOW)
                description = meta.get("description") or meta.get("desc") or ""
                findings.append(
                    detection_finding(
                        check,
                        f"YARA rule matched: {match['rule']}",
                        (
                            f"Rule {match['rule']} matched the artifact"
                            + (f" ({description})" if description else "")
                            + f". Rule severity metadata: {raw_severity or 'not set (weak REVIEW default)'}."
                        ),
                        severity=severity,
                        details={
                            "rule": match["rule"],
                            "rule_metadata": meta,
                            "target": match["target"],
                            "weak_signal": raw_severity not in {"high", "critical"},
                        },
                    )
                )
            if len(matches) > 50:
                findings.append(
                    incomplete_finding(
                        check,
                        "YARA produced more matches than the report limit",
                        f"{len(matches)} rules matched; only the first 50 are listed.",
                    )
                )
            adapter_result = AdapterResult(findings=tuple(findings), exit_code=result.returncode)
    return AdapterResult(
        findings=adapter_result.findings,
        tool_version=tool_version,
        signature_db_version=adapter_result.signature_db_version,
        exit_code=adapter_result.exit_code,
    ).to_response(
        protocol=protocol,
        worker_version=worker_version,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


# ------------------------------------------------------------------------ GuardDog
_GUARDDOG_SEVERITIES = {
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "info": Severity.INFO,
}


def parse_guarddog_output(stdout: str) -> tuple[list[dict[str, Any]], str]:
    text = (stdout or "").strip()
    if not text:
        return [], ""
    try:
        payload = json.loads(text)
    except ValueError as exc:
        return [], f"guarddog returned malformed JSON: {exc}"
    if isinstance(payload, dict):
        for key in ("results", "issues", "findings", "problems"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break
    if not isinstance(payload, list):
        return [], "guarddog JSON was not a list of findings."
    issues: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            return [], "guarddog finding was not a JSON object."
        issues.append(item)
    return issues, ""


def _guarddog(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "guarddog"
    try:
        _, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    options = _options(request)
    ecosystem = str(options.get("ecosystem") or "").strip().lower()
    if not ecosystem:
        work = clean_finding(
            check,
            "guarddog is not applicable to this artifact",
            (
                "guarddog only analyzes PyPI and npm package sources. This artifact has no "
                "package subject, so no package code was analyzed (not applicable, not a "
                "clean package result)."
            ),
            details={"applicable": False},
        )
        return AdapterResult(findings=(work,)).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    if ecosystem not in {"pypi", "npm"}:
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "guarddog requires a PyPI or npm package artifact",
                    f"Unsupported ecosystem {ecosystem!r}; guarddog was not run.",
                ),
            )
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    result = run_command(
        [str(tool), ecosystem, "scan", str(artifact_path), "--output-format", "json"],
        timeout=_run_time(request, 180.0),
    )  # no shell; fixed argv
    if result.timed_out:
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "guarddog scan timed out",
                    result.error or "guarddog exceeded its time limit; result is incomplete.",
                    details={"timed_out": True},
                ),
            )
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    if result.error:
        return AdapterResult(
            findings=(incomplete_finding(check, "guarddog scan could not run", result.error),),
            exit_code=result.returncode,
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    if result.returncode != 0:
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"guarddog returned an error (exit {result.returncode})",
                    f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                ),
            ),
            exit_code=result.returncode,
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    issues, parse_error = parse_guarddog_output(result.stdout)
    if parse_error:
        return AdapterResult(
            findings=(incomplete_finding(check, "guarddog output could not be parsed", parse_error),),
            exit_code=result.returncode,
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    if not issues:
        return AdapterResult(
            findings=(
                clean_finding(
                    check,
                    "guarddog reported no source-code risks",
                    f"guarddog {ecosystem} scan completed with no findings.",
                    details={"ecosystem": ecosystem, "rule_count": 0},
                ),
            ),
            exit_code=result.returncode,
        ).to_response(
            protocol=protocol,
            worker_version=worker_version,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    findings: list[Finding] = []
    for issue in issues[:100]:
        rule = str(issue.get("id") or issue.get("rule") or issue.get("name") or "unknown-rule")
        raw_severity = str(issue.get("severity") or "medium").strip().lower()
        severity = _GUARDDOG_SEVERITIES.get(raw_severity, Severity.MEDIUM)
        description = str(issue.get("description") or issue.get("message") or "")
        location = str(issue.get("file") or issue.get("path") or "")
        line = issue.get("line")
        where = f"{location}:{line}" if location and line else location
        findings.append(
            detection_finding(
                check,
                f"guarddog: {rule}",
                (
                    f"{description or 'guarddog reported a package risk'}"
                    + (f" (at {where})" if where else "")
                    + ". Static source analysis only; package code was not executed."
                ),
                severity=severity,
                details={
                    "rule": rule,
                    "severity": raw_severity,
                    "file": location,
                    "line": line,
                    "ecosystem": ecosystem,
                },
            )
        )
    if len(issues) > 100:
        findings.append(
            incomplete_finding(
                check,
                "guarddog produced more findings than the report limit",
                f"{len(issues)} findings reported; only the first 100 are listed.",
            )
        )
    return AdapterResult(findings=tuple(findings), exit_code=result.returncode).to_response(
        protocol=protocol,
        worker_version=worker_version,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


# ---------------------------------------------------------- Phase 4 helpers
def _artifact_kind(raw: dict[str, Any]) -> str:
    file_type = raw.get("file_type")
    if isinstance(file_type, dict):
        kind = str(file_type.get("kind") or "").strip().lower()
        if kind:
            return kind
    return str(raw.get("kind") or "").strip().lower()


def _subject_kind(raw: dict[str, Any]) -> str:
    return str(raw.get("subject_kind") or "file").strip().lower()


def _is_source_subject(raw: dict[str, Any]) -> bool:
    return _subject_kind(raw) in _SOURCE_SUBJECTS


def _is_binary_candidate(raw: dict[str, Any]) -> bool:
    # Only recognized executable/container binary formats are sent to capa or
    # FLOSS. Everything else gets an explicit neutral not-applicable result.
    return _artifact_kind(raw) in _BINARY_KINDS


def _extra_tool(request: dict[str, Any], name: str) -> Path:
    tools = request.get("tools")
    if not isinstance(tools, dict):
        raise ValueError("Worker request did not include verified extra tool paths.")
    raw = str(tools.get(name) or "").strip()
    if not raw:
        raise ValueError(f"Worker request did not include a verified '{name}' extra tool path.")
    path = Path(raw)
    if not path.is_file():
        raise ValueError(f"Verified extra tool path is not a file: {path}")
    return path


def _archive_config(options: dict[str, Any]) -> ArchiveConfig:
    raw = options.get("archive")
    source = raw if isinstance(raw, dict) else {}
    defaults = ArchiveConfig()

    def bounded_int(key: str, default: int, minimum: int) -> int:
        value = source.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            return default
        return value

    ratio = source.get("max_compression_ratio", defaults.max_compression_ratio)
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or ratio < 1.0:
        ratio = defaults.max_compression_ratio
    return ArchiveConfig(
        max_depth=bounded_int("max_depth", defaults.max_depth, 0),
        max_entries=bounded_int("max_entries", defaults.max_entries, 1),
        max_entry_size_mb=bounded_int(
            "max_entry_size_mb", defaults.max_entry_size_mb, 1
        ),
        max_total_size_mb=bounded_int(
            "max_total_size_mb", defaults.max_total_size_mb, 1
        ),
        max_compression_ratio=float(ratio),
    )


def _extract_source_tree(
    artifact_path: Path,
    options: dict[str, Any],
    check: str,
    label: str,
) -> tuple[Path | None, Path | None, Finding | None]:
    """Safely extract a package/repo archive into a temporary source tree."""
    temp_root = Path(tempfile.mkdtemp(prefix="vet-source-"))
    tree = temp_root / "tree"
    try:
        entries = extract_archive(artifact_path, tree, _archive_config(options))
    except Exception as exc:
        remove_tree(temp_root)
        return (
            None,
            None,
            incomplete_finding(
                check,
                f"{label} source archive could not be safely unpacked",
                f"{type(exc).__name__}: {exc}",
                details={"extraction_failed": True},
            ),
        )
    if not entries:
        remove_tree(temp_root)
        return (
            None,
            None,
            incomplete_finding(
                check,
                f"{label} source archive contains no files to analyze",
                "The archive was valid but contained no regular files; no clean result is assumed.",
                details={"extraction_failed": True, "empty_archive": True},
            ),
        )
    return tree, temp_root, None


def parse_tool_version(output: str) -> str | None:
    """Extract a dotted tool version token from version command output."""
    for raw_line in (output or "").splitlines():
        match = _VERSION_TOKEN_RE.search(raw_line.strip())
        if match:
            return match.group(1)
    return None


def _probe_version(
    check: str,
    tool: Path,
    args: list[str],
    *,
    timeout: float,
    label: str,
) -> tuple[str | None, Finding | None]:
    result = run_command([str(tool), *args], timeout=timeout)
    tool_version = parse_tool_version(f"{result.stdout}\n{result.stderr}")
    if (
        result.timed_out
        or result.error
        or result.returncode != 0
        or tool_version is None
    ):
        if result.timed_out:
            detail = result.error or f"{label} version probe timed out."
        elif result.error:
            detail = result.error
        elif result.returncode != 0:
            detail = (
                f"{label} version command exited {result.returncode}: "
                f"{preview(result.stderr or result.stdout)}"
            )
        else:
            detail = f"Unrecognized {label} version output: {preview(result.stdout)}"
        return None, incomplete_finding(
            check,
            f"{label} version could not be verified",
            detail,
            details={"timed_out": result.timed_out, "returncode": result.returncode},
        )
    return tool_version, None


def _parse_json_stdout(stdout: str, label: str) -> tuple[Any | None, str]:
    text = (stdout or "").strip()
    if not text:
        return None, f"{label} returned no JSON output."
    try:
        return json.loads(text), ""
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"{label} returned malformed JSON: {exc}"


def _severity_label(raw: Any) -> Severity | None:
    value = str(raw or "").strip().lower()
    if value in {"critical", "crit"}:
        return Severity.CRITICAL
    if value in {"high", "error"}:
        return Severity.HIGH
    if value in {"medium", "moderate", "warning", "warn"}:
        return Severity.MEDIUM
    if value in {"low", "negligible"}:
        return Severity.LOW
    if value in {"info", "informational", "none", "unknown"}:
        return Severity.INFO if value in {"info", "informational"} else None
    return None


def _severity_from_cvss(score: Any) -> Severity | None:
    if isinstance(score, bool):
        return None
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    if value >= 9.0:
        return Severity.CRITICAL
    if value >= 7.0:
        return Severity.HIGH
    if value >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _max_severity(current: Severity | None, candidate: Severity | None) -> Severity | None:
    if candidate is None:
        return current
    if current is None or candidate.rank > current.rank:
        return candidate
    return current


def _add_limit_finding(
    findings: list[Finding],
    total: int,
    check: str,
    label: str,
) -> None:
    if total > MAX_REPORT_FINDINGS:
        findings.append(
            incomplete_finding(
                check,
                f"{label} produced more findings than the report limit",
                f"{total} findings reported; only the first {MAX_REPORT_FINDINGS} are listed.",
            )
        )


def _snippet(value: str, limit: int = 160) -> str:
    cleaned = " ".join(str(value or "").split())
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def _not_applicable(
    check: str,
    title: str,
    evidence: str,
    *,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return AdapterResult(
        findings=(
            clean_finding(
                check,
                title,
                evidence,
                details={"applicable": False, **(details or {})},
            ),
        )
    ).to_response(protocol=1, worker_version="1.0.0", duration_ms=0)


def _adapter_response(
    result: AdapterResult,
    *,
    protocol: int,
    worker_version: str,
    started: float,
    tool_version: str | None = None,
) -> dict[str, Any]:
    return AdapterResult(
        findings=result.findings,
        tool_version=tool_version if tool_version is not None else result.tool_version,
        signature_db_version=result.signature_db_version,
        exit_code=result.exit_code,
    ).to_response(
        protocol=protocol,
        worker_version=worker_version,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


# -------------------------------------------------------------------------- capa
_CAPA_CAPABILITY_KEYWORDS = (
    "persist",
    "credential",
    "keylog",
    "password",
    "network",
    "socket",
    "http",
    "inject",
    "ransom",
    "encrypt",
    "anti-analysis",
    "evasion",
    "shell",
)


def _capa(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "capa"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_binary_candidate(raw):
        return _not_applicable(
            check,
            "capa is not applicable to this file type",
            (
                "capa analyzes binary capabilities. The artifact is a recognized non-binary "
                "file type, so capa was not run (not applicable, not a clean binary result)."
            ),
        )
    overall_timeout = _timeout(request, 180.0)
    version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
    tool_version, version_problem = _probe_version(
        check,
        tool,
        ["--version"],
        timeout=version_timeout,
        label="capa",
    )
    if version_problem is not None:
        return _adapter_response(
            AdapterResult(findings=(version_problem,)),
            protocol=protocol,
            worker_version=worker_version,
            started=started,
        )
    result = run_command(
        [str(tool), "-j", str(artifact_path)],
        timeout=max(1.0, overall_timeout - version_timeout - 1.0),
    )
    if result.timed_out:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "capa scan timed out",
                    result.error or "capa exceeded its time limit; result is incomplete.",
                    details={"timed_out": True},
                ),
            )
        )
    elif result.error:
        response = AdapterResult(
            findings=(incomplete_finding(check, "capa scan could not run", result.error),),
            exit_code=result.returncode,
        )
    elif result.returncode != 0:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"capa returned an error (exit {result.returncode})",
                    f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                ),
            ),
            exit_code=result.returncode,
        )
    else:
        payload, parse_error = _parse_json_stdout(result.stdout, "capa")
        if parse_error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "capa output could not be parsed", parse_error),),
                exit_code=result.returncode,
            )
        elif not isinstance(payload, dict):
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "capa output could not be parsed",
                        "capa JSON output was not an object.",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            source = payload
            if not isinstance(source.get("rules"), dict) and isinstance(payload.get("data"), dict):
                source = payload["data"]
            rules = source.get("rules")
            if not isinstance(rules, dict):
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "capa output could not be parsed",
                            "capa JSON output did not contain a rules object.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            elif not rules:
                response = AdapterResult(
                    findings=(
                        clean_finding(
                            check,
                            "capa matched no capabilities",
                            "capa completed and reported no rule matches.",
                            details={"rule_count": 0},
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                findings: list[Finding] = []
                malformed = ""
                items = list(rules.items())
                for rule_name, rule_data in items[:MAX_REPORT_FINDINGS]:
                    if not isinstance(rule_name, str) or not isinstance(rule_data, dict):
                        malformed = "capa rule entry was not a JSON object."
                        break
                    meta = rule_data.get("meta")
                    if meta is None:
                        meta = {}
                    if not isinstance(meta, dict):
                        malformed = "capa rule metadata was not a JSON object."
                        break
                    namespace = str(meta.get("namespace") or meta.get("scope") or "")
                    raw_severity = str(meta.get("severity") or "").strip().lower()
                    mapped = _severity_label(raw_severity)
                    if mapped is None:
                        haystack = f"{rule_name} {namespace}".lower()
                        suspicious = any(
                            keyword in haystack for keyword in _CAPA_CAPABILITY_KEYWORDS
                        )
                        severity = Severity.MEDIUM if suspicious else Severity.LOW
                    else:
                        # Capability matches are heuristic evidence, not a verdict.
                        # Cap metadata severity at MEDIUM so one capability match
                        # is REVIEW, never an automatic REJECT.
                        severity = (
                            Severity.MEDIUM if mapped.rank > Severity.MEDIUM.rank else mapped
                        )
                    description = str(meta.get("description") or "")
                    attacks = meta.get("attack") or meta.get("att&ck") or []
                    if isinstance(attacks, str):
                        attack_list = [attacks]
                    elif isinstance(attacks, list):
                        attack_list = [str(item) for item in attacks[:20]]
                    else:
                        attack_list = []
                    findings.append(
                        detection_finding(
                            check,
                            f"capa capability: {_snippet(rule_name, 120)}",
                            (
                                f"capa matched rule {rule_name}"
                                + (f" ({_snippet(description, 160)})" if description else "")
                                + (
                                    f". Namespace: {namespace}."
                                    if namespace
                                    else "."
                                )
                                + " Capability observations are heuristic evidence, not an automatic "
                                "malware verdict."
                            ),
                            severity=severity,
                            details={
                                "rule": rule_name,
                                "namespace": namespace,
                                "severity_metadata": raw_severity or None,
                                "severity_capped": mapped is not None
                                and mapped.rank > Severity.MEDIUM.rank,
                                "attack": attack_list,
                                "weak_signal": True,
                                "capability_heuristic": True,
                            },
                        )
                    )
                if malformed:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "capa output could not be parsed",
                                malformed,
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    _add_limit_finding(findings, len(items), check, "capa")
                    response = AdapterResult(findings=tuple(findings), exit_code=result.returncode)
    return _adapter_response(
        response,
        protocol=protocol,
        worker_version=worker_version,
        started=started,
        tool_version=tool_version,
    )


# ------------------------------------------------------------------------- FLOSS
_FLOSS_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity], ...] = (
    (
        "powershell",
        re.compile(r"(?i)\b(powershell|pwsh)(\.exe)?\b"),
        Severity.MEDIUM,
    ),
    (
        "shell_command",
        re.compile(r"(?i)(cmd(\.exe)?\s+/c\b|/bin/(sh|bash)\b|bash\s+-c\b)"),
        Severity.MEDIUM,
    ),
    (
        "download_pipe",
        re.compile(
            r"(?i)\b(curl|wget)\b[^\n]{0,120}\|\s*(sudo\s+)?(sh|bash|pwsh|powershell)\b"
        ),
        Severity.MEDIUM,
    ),
    (
        "persistence",
        re.compile(
            r"(?i)(currentversion\\run|schtasks|register-scheduledtask|crontab\s+-|"
            r"systemctl\s+enable)"
        ),
        Severity.MEDIUM,
    ),
    (
        "credentials",
        re.compile(r"(?i)(password|passwd|credential|api[_-]?key|secret|login)"),
        Severity.MEDIUM,
    ),
    (
        "url",
        re.compile(r"(?i)https?://[^\s\"']+"),
        Severity.LOW,
    ),
    (
        "base64",
        re.compile(r"(?i)(frombase64string|base64\s+(-d|--decode)|[A-Za-z0-9+/]{60,}={0,2})"),
        Severity.LOW,
    ),
)


def _floss_strings(payload: dict[str, Any]) -> tuple[dict[str, list[str]], str]:
    groups = payload.get("strings")
    if not isinstance(groups, dict):
        return {}, "FLOSS JSON output did not contain a strings object."
    extracted: dict[str, list[str]] = {}
    for group_name, items in groups.items():
        if not isinstance(group_name, str) or not isinstance(items, list):
            return {}, f"FLOSS strings group {group_name!r} was not a list."
        values: list[str] = []
        for item in items:
            if isinstance(item, str):
                values.append(item)
            elif isinstance(item, dict):
                value = item.get("string", item.get("value"))
                if not isinstance(value, str):
                    return {}, f"FLOSS string entry in {group_name!r} was malformed."
                values.append(value)
            else:
                return {}, f"FLOSS string entry in {group_name!r} was malformed."
        extracted[group_name] = values
    return extracted, ""


def _floss(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "floss"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_binary_candidate(raw):
        return _not_applicable(
            check,
            "FLOSS is not applicable to this file type",
            (
                "FLOSS extracts strings from binary artifacts. The artifact is a recognized "
                "non-binary file type, so FLOSS was not run (not applicable, not clean)."
            ),
        )
    overall_timeout = _timeout(request, 180.0)
    version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
    tool_version, version_problem = _probe_version(
        check, tool, ["--version"], timeout=version_timeout, label="FLOSS"
    )
    if version_problem is not None:
        return _adapter_response(
            AdapterResult(findings=(version_problem,)),
            protocol=protocol,
            worker_version=worker_version,
            started=started,
        )
    result = run_command(
        [str(tool), "-j", str(artifact_path)],
        timeout=max(1.0, overall_timeout - version_timeout - 1.0),
    )
    if result.timed_out:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "FLOSS scan timed out",
                    result.error or "FLOSS exceeded its time limit; result is incomplete.",
                    details={"timed_out": True},
                ),
            )
        )
    elif result.error:
        response = AdapterResult(
            findings=(incomplete_finding(check, "FLOSS scan could not run", result.error),),
            exit_code=result.returncode,
        )
    elif result.returncode != 0:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"FLOSS returned an error (exit {result.returncode})",
                    f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                ),
            ),
            exit_code=result.returncode,
        )
    else:
        payload, parse_error = _parse_json_stdout(result.stdout, "FLOSS")
        if parse_error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "FLOSS output could not be parsed", parse_error),),
                exit_code=result.returncode,
            )
        elif not isinstance(payload, dict):
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "FLOSS output could not be parsed",
                        "FLOSS JSON output was not an object.",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            groups, group_error = _floss_strings(payload)
            if group_error:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(check, "FLOSS output could not be parsed", group_error),
                    ),
                    exit_code=result.returncode,
                )
            else:
                total_strings = sum(len(values) for values in groups.values())
                if total_strings == 0:
                    response = AdapterResult(
                        findings=(
                            clean_finding(
                                check,
                                "FLOSS extracted no strings",
                                "FLOSS completed but extracted no strings from the artifact.",
                                details={"string_count": 0},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    findings = []
                    matched_total = 0
                    for group_name, values in groups.items():
                        for value in values:
                            category = ""
                            severity = Severity.LOW
                            for name, pattern, candidate_severity in _FLOSS_PATTERNS:
                                if pattern.search(value):
                                    category = name
                                    severity = candidate_severity
                                    break
                            if not category:
                                continue
                            matched_total += 1
                            if len(findings) >= MAX_REPORT_FINDINGS:
                                continue
                            snippet = _snippet(value, 160)
                            findings.append(
                                detection_finding(
                                    check,
                                    f"FLOSS suspicious string: {category}",
                                    (
                                        f"FLOSS {group_name} string matched heuristic "
                                        f"'{category}': {snippet}"
                                    ),
                                    severity=severity,
                                    details={
                                        "category": category,
                                        "group": group_name,
                                        "snippet": snippet,
                                        "weak_signal": True,
                                        "heuristic": True,
                                    },
                                )
                            )
                    if not findings:
                        response = AdapterResult(
                            findings=(
                                clean_finding(
                                    check,
                                    "FLOSS extracted no suspicious strings",
                                    (
                                        f"FLOSS extracted {total_strings} string(s); none matched "
                                        "the heuristic suspicious-string patterns."
                                    ),
                                    details={
                                        "string_count": total_strings,
                                        "groups": {key: len(value) for key, value in groups.items()},
                                    },
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        _add_limit_finding(findings, matched_total, check, "FLOSS")
                        response = AdapterResult(
                            findings=tuple(findings), exit_code=result.returncode
                        )
    return _adapter_response(
        response,
        protocol=protocol,
        worker_version=worker_version,
        started=started,
        tool_version=tool_version,
    )


# --------------------------------------------------------------------------- DIE
def _die_entries(raw_detects: Any) -> tuple[list[dict[str, Any]], str]:
    if raw_detects is None:
        return [], ""
    entries: list[dict[str, Any]] = []
    if isinstance(raw_detects, list):
        for item in raw_detects:
            if not isinstance(item, dict):
                return [], "DIE detection entry was not a JSON object."
            entries.append(item)
        return entries, ""
    if isinstance(raw_detects, dict):
        for key, value in raw_detects.items():
            if isinstance(value, list):
                for item in value:
                    if not isinstance(item, dict):
                        return [], "DIE detection entry was not a JSON object."
                    entry = dict(item)
                    entry.setdefault("type", key)
                    entries.append(entry)
            elif isinstance(value, dict):
                entry = dict(value)
                entry.setdefault("type", key)
                entries.append(entry)
            else:
                return [], "DIE detections mapping value was not a list or object."
        return entries, ""
    return [], "DIE 'detects' was not a list or object."


def _die(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "die"
    try:
        _, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    overall_timeout = _timeout(request, 120.0)
    version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
    tool_version, version_problem = _probe_version(
        check, tool, ["--version"], timeout=version_timeout, label="Detect It Easy"
    )
    if version_problem is not None:
        return _adapter_response(
            AdapterResult(findings=(version_problem,)),
            protocol=protocol,
            worker_version=worker_version,
            started=started,
        )
    result = run_command(
        [str(tool), "-j", str(artifact_path)],
        timeout=max(1.0, overall_timeout - version_timeout - 1.0),
    )
    if result.timed_out:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "Detect It Easy scan timed out",
                    result.error or "DIE exceeded its time limit; result is incomplete.",
                    details={"timed_out": True},
                ),
            )
        )
    elif result.error:
        response = AdapterResult(
            findings=(incomplete_finding(check, "Detect It Easy scan could not run", result.error),),
            exit_code=result.returncode,
        )
    elif result.returncode != 0:
        response = AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"Detect It Easy returned an error (exit {result.returncode})",
                    f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                ),
            ),
            exit_code=result.returncode,
        )
    else:
        payload, parse_error = _parse_json_stdout(result.stdout, "Detect It Easy")
        if parse_error:
            response = AdapterResult(
                findings=(
                    incomplete_finding(check, "Detect It Easy output could not be parsed", parse_error),
                ),
                exit_code=result.returncode,
            )
        elif not isinstance(payload, dict):
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "Detect It Easy output could not be parsed",
                        "DIE JSON output was not an object.",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            source = payload
            if isinstance(payload.get("detectiteasy"), dict):
                source = payload["detectiteasy"]
            if "filetype" not in source and "detects" not in source:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Detect It Easy output could not be parsed",
                            "DIE JSON output had neither 'filetype' nor 'detects'.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                filetype = str(source.get("filetype") or "").strip()
                entries, entries_error = _die_entries(source.get("detects"))
                if entries_error:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check, "Detect It Easy output could not be parsed", entries_error
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    findings = []
                    malformed = ""
                    if filetype:
                        findings.append(
                            normalize_finding(
                                check,
                                severity=Severity.INFO,
                                status=CheckStatus.COMPLETE,
                                title=f"Detect It Easy file format: {filetype}",
                                evidence=f"DIE identified the artifact format as {filetype}.",
                                details={"filetype": filetype, "evidence_only": True},
                            )
                        )
                    suspicious_kinds = (
                        "packer",
                        "protector",
                        "crypter",
                        "obfuscator",
                        "anti-debug",
                    )
                    for entry in entries[:MAX_REPORT_FINDINGS]:
                        kind = str(entry.get("type") or "").strip()
                        name = str(
                            entry.get("string") or entry.get("name") or entry.get("value") or ""
                        ).strip()
                        version = str(entry.get("version") or "").strip()
                        options_text = str(entry.get("options") or "").strip()
                        if not kind and not name:
                            malformed = "DIE detection entry had no type or name."
                            break
                        lowered = f"{kind} {name}".lower()
                        suspicious = any(word in lowered for word in suspicious_kinds)
                        severity = Severity.MEDIUM if suspicious else Severity.INFO
                        label = " ".join(part for part in (kind, name) if part) or "detection"
                        findings.append(
                            detection_finding(
                                check,
                                f"Detect It Easy {label}",
                                (
                                    f"DIE reported {kind or 'detection'} {name or ''}"
                                    + (f" version {version}" if version else "")
                                    + (f" options {options_text}" if options_text else "")
                                    + ". Heuristic format/packer evidence only; not a verdict."
                                ),
                                severity=severity,
                                details={
                                    "type": kind,
                                    "name": name,
                                    "version": version,
                                    "options": options_text,
                                    "weak_signal": suspicious,
                                    "heuristic": suspicious,
                                },
                            )
                        )
                    if malformed:
                        response = AdapterResult(
                            findings=(
                                incomplete_finding(
                                    check, "Detect It Easy output could not be parsed", malformed
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    elif not findings:
                        response = AdapterResult(
                            findings=(
                                clean_finding(
                                    check,
                                    "Detect It Easy reported no format or detections",
                                    "DIE completed without reporting a file type or detection.",
                                    details={"applicable": True, "evidence_only": True},
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        if len(entries) > MAX_REPORT_FINDINGS:
                            findings.append(
                                incomplete_finding(
                                    check,
                                    "Detect It Easy produced more detections than the report limit",
                                    (
                                        f"{len(entries)} detections reported; only the first "
                                        f"{MAX_REPORT_FINDINGS} are listed."
                                    ),
                                )
                            )
                        response = AdapterResult(
                            findings=tuple(findings), exit_code=result.returncode
                        )
    return _adapter_response(
        response,
        protocol=protocol,
        worker_version=worker_version,
        started=started,
        tool_version=tool_version,
    )


# ----------------------------------------------------------------------- Semgrep
def _verify_semgrep_rule_files(
    raw_rules: Any, check: str
) -> tuple[list[dict[str, str]], Finding | None]:
    if not isinstance(raw_rules, list) or not raw_rules:
        return [], incomplete_finding(
            check,
            "No pinned Semgrep rules were supplied",
            "The Semgrep adapter needs at least one verified rule file.",
        )
    verified: list[dict[str, str]] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            return [], incomplete_finding(
                check,
                "Semgrep rule manifest entry is malformed",
                "Each Semgrep rule entry must include a path and SHA-256 digest.",
            )
        path = Path(str(item.get("path") or ""))
        expected = str(item.get("sha256") or "").lower()
        if not path.is_file() or len(expected) != 64:
            return [], incomplete_finding(
                check,
                "Pinned Semgrep rule file is missing or invalid",
                f"Rule file {path} is missing or has no valid pinned SHA-256.",
            )
        observed = hashlib.sha256(path.read_bytes()).hexdigest().lower()
        if observed != expected:
            return [], incomplete_finding(
                check,
                "Pinned Semgrep rule file hash mismatch",
                (
                    f"Rule file {path.name} changed: expected {expected}, observed {observed}. "
                    "The ruleset is treated as incomplete."
                ),
                details={
                    "rule": path.name,
                    "expected_sha256": expected,
                    "observed_sha256": observed,
                },
            )
        verified.append({"path": str(path), "sha256": expected})
    return verified, None


def _semgrep(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "semgrep"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_source_subject(raw):
        return _not_applicable(
            check,
            "Semgrep is not applicable to this artifact",
            (
                "Semgrep source scanning only runs on package or repository source trees, "
                "never on arbitrary files or binaries."
            ),
        )
    options = _options(request)
    verified, rule_problem = _verify_semgrep_rule_files(options.get("rules"), check)
    if rule_problem is not None:
        return _adapter_response(
            AdapterResult(findings=(rule_problem,)),
            protocol=protocol,
            worker_version=worker_version,
            started=started,
        )
    rules_dir: Path | None = None
    temp_root: Path | None = None
    try:
        rules_dir = Path(tempfile.mkdtemp(prefix="vet-semgrep-rules-"))
        copied: list[str] = []
        for index, entry in enumerate(verified):
            source = Path(entry["path"])
            target = rules_dir / f"{index}-{source.name}"
            shutil.copyfile(source, target)
            if hashlib.sha256(target.read_bytes()).hexdigest().lower() != entry["sha256"]:
                return _adapter_response(
                    AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Pinned Semgrep rule file hash mismatch",
                                f"Copied rule {source.name} did not match its pinned SHA-256.",
                            ),
                        )
                    ),
                    protocol=protocol,
                    worker_version=worker_version,
                    started=started,
                )
            copied.append(str(target))
        tree, temp_root, extraction_problem = _extract_source_tree(
            artifact_path, options, check, "Semgrep"
        )
        if extraction_problem is not None or tree is None:
            return _adapter_response(
                AdapterResult(findings=(extraction_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        overall_timeout = _timeout(request, 300.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["--version"], timeout=version_timeout, label="Semgrep"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        argv = [str(tool), "scan", "--json", "--metrics=off", "--disable-version-check"]
        argv.append("--no-git-ignore")
        for rule_path in copied:
            argv.extend(["--config", rule_path])
        argv.append(str(tree))
        result = run_command(
            argv, timeout=max(1.0, overall_timeout - version_timeout - 1.0)
        )
        if result.timed_out:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "Semgrep scan timed out",
                        result.error or "Semgrep exceeded its time limit; result is incomplete.",
                        details={"timed_out": True},
                    ),
                )
            )
        elif result.error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "Semgrep scan could not run", result.error),),
                exit_code=result.returncode,
            )
        elif result.returncode != 0:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        f"Semgrep returned an error (exit {result.returncode})",
                        f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            payload, parse_error = _parse_json_stdout(result.stdout, "Semgrep")
            if parse_error:
                response = AdapterResult(
                    findings=(incomplete_finding(check, "Semgrep output could not be parsed", parse_error),),
                    exit_code=result.returncode,
                )
            elif not isinstance(payload, dict):
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Semgrep output could not be parsed",
                            "Semgrep JSON output was not an object.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                results_raw = payload.get("results")
                errors_raw = payload.get("errors")
                if not isinstance(results_raw, list) or not isinstance(errors_raw, list):
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Semgrep output could not be parsed",
                                "Semgrep JSON output was missing 'results' or 'errors' lists.",
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif errors_raw:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Semgrep reported scan errors",
                                (
                                    f"{len(errors_raw)} error(s): "
                                    f"{preview(json.dumps(errors_raw[:3], ensure_ascii=False))}"
                                ),
                                details={"error_count": len(errors_raw)},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif not results_raw:
                    response = AdapterResult(
                        findings=(
                            clean_finding(
                                check,
                                "Semgrep reported no rule matches",
                                (
                                    f"Semgrep scanned the source tree with {len(copied)} pinned "
                                    "rule file(s) and reported no matches."
                                ),
                                details={"rule_file_count": len(copied), "result_count": 0},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    findings = []
                    malformed = ""
                    for item in results_raw[:MAX_REPORT_FINDINGS]:
                        if not isinstance(item, dict):
                            malformed = "Semgrep result entry was not a JSON object."
                            break
                        check_id = str(item.get("check_id") or item.get("id") or "").strip()
                        if not check_id:
                            malformed = "Semgrep result entry had no rule id."
                            break
                        extra = item.get("extra")
                        if extra is None:
                            extra = {}
                        if not isinstance(extra, dict):
                            malformed = "Semgrep result extra metadata was not an object."
                            break
                        metadata = extra.get("metadata")
                        if metadata is None:
                            metadata = {}
                        if not isinstance(metadata, dict):
                            malformed = "Semgrep result extra.metadata was not an object."
                            break
                        start_info = item.get("start")
                        line = start_info.get("line") if isinstance(start_info, dict) else None
                        raw_severity = str(
                            metadata.get("severity") or extra.get("severity") or ""
                        ).strip()
                        severity = _severity_label(raw_severity)
                        weak = severity is None or raw_severity.lower() in {"info", "unknown"}
                        if severity is None:
                            severity = Severity.MEDIUM
                        file_path = str(item.get("path") or "")
                        message = str(
                            extra.get("message") or item.get("message") or "Semgrep match"
                        )
                        findings.append(
                            detection_finding(
                                check,
                                f"Semgrep: {check_id}",
                                (
                                    f"{_snippet(message, 200)}"
                                    + (f" ({file_path}:{line})" if file_path else "")
                                    + ". Static source analysis only; source code was not executed."
                                ),
                                severity=severity,
                                details={
                                    "rule_id": str(metadata.get("id") or check_id),
                                    "check_id": check_id,
                                    "path": file_path,
                                    "line": line,
                                    "severity_raw": raw_severity or None,
                                    "category": metadata.get("category"),
                                    "weak_signal": weak,
                                },
                            )
                        )
                    if malformed:
                        response = AdapterResult(
                            findings=(
                                incomplete_finding(
                                    check, "Semgrep output could not be parsed", malformed
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        _add_limit_finding(findings, len(results_raw), check, "Semgrep")
                        response = AdapterResult(
                            findings=tuple(findings), exit_code=result.returncode
                        )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)
        if rules_dir is not None:
            remove_tree(rules_dir)


# ------------------------------------------------------------------------ Bandit
def _bandit(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "bandit"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_source_subject(raw):
        return _not_applicable(
            check,
            "Bandit is not applicable to this artifact",
            (
                "Bandit Python source scanning only runs on package or repository source "
                "trees, never on arbitrary files or binaries."
            ),
        )
    options = _options(request)
    temp_root: Path | None = None
    try:
        tree, temp_root, extraction_problem = _extract_source_tree(
            artifact_path, options, check, "Bandit"
        )
        if extraction_problem is not None or tree is None:
            return _adapter_response(
                AdapterResult(findings=(extraction_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        overall_timeout = _timeout(request, 180.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["--version"], timeout=version_timeout, label="Bandit"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        result = run_command(
            [str(tool), "-q", "-r", str(tree), "-f", "json"],
            timeout=max(1.0, overall_timeout - version_timeout - 1.0),
        )
        if result.timed_out:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "Bandit scan timed out",
                        result.error or "Bandit exceeded its time limit; result is incomplete.",
                        details={"timed_out": True},
                    ),
                )
            )
        elif result.error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "Bandit scan could not run", result.error),),
                exit_code=result.returncode,
            )
        elif result.returncode not in (0, 1):
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        f"Bandit returned an error (exit {result.returncode})",
                        f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            payload, parse_error = _parse_json_stdout(result.stdout, "Bandit")
            if parse_error:
                response = AdapterResult(
                    findings=(incomplete_finding(check, "Bandit output could not be parsed", parse_error),),
                    exit_code=result.returncode,
                )
            elif not isinstance(payload, dict):
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Bandit output could not be parsed",
                            "Bandit JSON output was not an object.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                results_raw = payload.get("results")
                errors_raw = payload.get("errors", [])
                if not isinstance(results_raw, list) or not isinstance(errors_raw, list):
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Bandit output could not be parsed",
                                "Bandit JSON output was missing 'results' or 'errors' lists.",
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif errors_raw:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Bandit reported scan errors",
                                (
                                    f"{len(errors_raw)} error(s): "
                                    f"{preview(json.dumps(errors_raw[:3], ensure_ascii=False))}"
                                ),
                                details={"error_count": len(errors_raw)},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif result.returncode != 0 and not results_raw:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Bandit exited with a failure code without findings",
                                f"Bandit exited with code {result.returncode} and no results.",
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif not results_raw:
                    response = AdapterResult(
                        findings=(
                            clean_finding(
                                check,
                                "Bandit reported no Python source issues",
                                "Bandit completed and reported no findings.",
                                details={"result_count": 0},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    findings = []
                    malformed = ""
                    for item in results_raw[:MAX_REPORT_FINDINGS]:
                        if not isinstance(item, dict):
                            malformed = "Bandit result entry was not a JSON object."
                            break
                        test_id = str(item.get("test_id") or item.get("test_name") or "").strip()
                        if not test_id:
                            malformed = "Bandit result entry had no test id."
                            break
                        raw_severity = str(item.get("issue_severity") or "").strip()
                        severity = _severity_label(raw_severity)
                        weak = severity is None
                        if severity is None:
                            severity = Severity.MEDIUM
                        test_name = str(item.get("test_name") or "")
                        message = str(item.get("issue_text") or item.get("message") or "")
                        filename = str(item.get("filename") or "")
                        line = item.get("line_number")
                        findings.append(
                            detection_finding(
                                check,
                                f"Bandit {test_id}: {test_name or 'issue'}",
                                (
                                    f"{_snippet(message, 200)}"
                                    + (f" ({filename}:{line})" if filename else "")
                                    + ". Static Python source analysis only; code was not executed."
                                ),
                                severity=severity,
                                details={
                                    "test_id": test_id,
                                    "test_name": test_name,
                                    "file": filename,
                                    "line": line,
                                    "severity_raw": raw_severity or None,
                                    "confidence": item.get("issue_confidence"),
                                    "weak_signal": weak,
                                },
                            )
                        )
                    if malformed:
                        response = AdapterResult(
                            findings=(
                                incomplete_finding(
                                    check, "Bandit output could not be parsed", malformed
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        _add_limit_finding(findings, len(results_raw), check, "Bandit")
                        response = AdapterResult(
                            findings=tuple(findings), exit_code=result.returncode
                        )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)


# ---------------------------------------------------------------------- Gitleaks
def _gitleaks(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "gitleaks"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_source_subject(raw):
        return _not_applicable(
            check,
            "gitleaks is not applicable to this artifact",
            (
                "gitleaks secret scanning only runs on package or repository source trees, "
                "never on arbitrary files or binaries."
            ),
        )
    options = _options(request)
    temp_root: Path | None = None
    try:
        tree, temp_root, extraction_problem = _extract_source_tree(
            artifact_path, options, check, "gitleaks"
        )
        if extraction_problem is not None or tree is None:
            return _adapter_response(
                AdapterResult(findings=(extraction_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        overall_timeout = _timeout(request, 120.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["version"], timeout=version_timeout, label="gitleaks"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        report_path = temp_root / "gitleaks-report.json"
        result = run_command(
            [
                str(tool),
                "detect",
                "--no-git",
                "--source",
                str(tree),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--redact",
                "--exit-code",
                "0",
            ],
            timeout=max(1.0, overall_timeout - version_timeout - 1.0),
        )
        if result.timed_out:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "gitleaks scan timed out",
                        result.error or "gitleaks exceeded its time limit; result is incomplete.",
                        details={"timed_out": True},
                    ),
                )
            )
        elif result.error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "gitleaks scan could not run", result.error),),
                exit_code=result.returncode,
            )
        elif result.returncode != 0:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        f"gitleaks returned an error (exit {result.returncode})",
                        f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                    ),
                ),
                exit_code=result.returncode,
            )
        elif not report_path.is_file():
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "gitleaks report was not produced",
                        "gitleaks exited successfully but no JSON report file was written.",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            report_bytes = report_path.read_bytes()
            if len(report_bytes) > 4 * 1024 * 1024:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "gitleaks report exceeded the safe size limit",
                            "The JSON report was larger than 4 MiB and was not parsed.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                try:
                    payload = json.loads(report_bytes.decode("utf-8", errors="strict"))
                except (UnicodeError, ValueError) as exc:
                    payload = None
                    parse_error = f"gitleaks returned malformed JSON: {exc}"
                else:
                    parse_error = ""
                if parse_error or not isinstance(payload, list):
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "gitleaks output could not be parsed",
                                parse_error or "gitleaks JSON report was not a list.",
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif not payload:
                    response = AdapterResult(
                        findings=(
                            clean_finding(
                                check,
                                "gitleaks reported no secrets",
                                "gitleaks completed and reported no secret findings.",
                                details={"finding_count": 0},
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                else:
                    findings = []
                    malformed = ""
                    for item in payload[:MAX_REPORT_FINDINGS]:
                        if not isinstance(item, dict):
                            malformed = "gitleaks report entry was not a JSON object."
                            break
                        rule_id = str(item.get("RuleID") or item.get("rule_id") or "").strip()
                        if not rule_id:
                            malformed = "gitleaks report entry had no rule id."
                            break
                        file_value = str(
                            item.get("File") or item.get("file") or item.get("path") or ""
                        )
                        line = item.get("StartLine")
                        if line is None:
                            line = item.get("line")
                        tags = item.get("Tags") or item.get("tags") or []
                        if not isinstance(tags, list):
                            tags = [str(tags)]
                        # Never copy Secret, Match, Line or other potentially sensitive fields.
                        findings.append(
                            detection_finding(
                                check,
                                f"gitleaks: {rule_id}",
                                (
                                    f"Potential secret detected in {file_value}"
                                    + (f":{line}" if line is not None else "")
                                    + f" by rule {rule_id}. Matched value was redacted and is not "
                                    "stored in this report."
                                ),
                                severity=Severity.MEDIUM,
                                details={
                                    "rule_id": rule_id,
                                    "file": file_value,
                                    "line": line,
                                    "tags": [str(tag) for tag in tags[:20]],
                                    "redacted": True,
                                    "weak_signal": True,
                                },
                            )
                        )
                    if malformed:
                        response = AdapterResult(
                            findings=(
                                incomplete_finding(
                                    check, "gitleaks output could not be parsed", malformed
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        _add_limit_finding(findings, len(payload), check, "gitleaks")
                        response = AdapterResult(
                            findings=tuple(findings), exit_code=result.returncode
                        )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)


# ------------------------------------------------------------------ dependency IO
def _sbom_kind(artifact_path: Path, raw: dict[str, Any]) -> str | None:
    name = str(raw.get("name") or artifact_path.name or "").strip().lower()
    if name.endswith(".spdx.json") or name.endswith(".spdx"):
        return "spdx"
    if name.endswith(".cdx.json") or name.endswith(".cdx"):
        return "cyclonedx"
    try:
        with artifact_path.open("rb") as handle:
            prefix = handle.read(65536)
    except OSError:
        return None
    text = prefix.decode("utf-8", errors="ignore")
    if re.search(r'"spdxVersion"\s*:', text):
        return "spdx"
    if re.search(r'"bomFormat"\s*:\s*"CycloneDX"', text):
        return "cyclonedx"
    return None


def _validate_sbom_payload(payload: Any) -> tuple[str, int] | None:
    if not isinstance(payload, dict):
        return None
    spdx_version = payload.get("spdxVersion")
    if isinstance(spdx_version, str) and spdx_version.startswith("SPDX-"):
        packages = payload.get("packages")
        if not isinstance(packages, list) or any(
            not isinstance(item, dict) for item in packages
        ):
            return None
        return spdx_version, len(packages)
    bom_format = payload.get("bomFormat")
    if isinstance(bom_format, str) and bom_format == "CycloneDX":
        components = payload.get("components", [])
        if not isinstance(components, list) or any(
            not isinstance(item, dict) for item in components
        ):
            return None
        return f"CycloneDX-{payload.get('specVersion') or 'unknown'}", len(components)
    return None


def _read_sbom_summary(path: Path) -> tuple[str | None, int, str]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, 0, f"SBOM file could not be read: {exc}"
    if len(data) > 16 * 1024 * 1024:
        return None, 0, "SBOM file exceeds the 16 MiB validation limit."
    try:
        payload = json.loads(data.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError) as exc:
        return None, 0, f"SBOM JSON could not be parsed: {exc}"
    validated = _validate_sbom_payload(payload)
    if validated is None:
        return None, 0, "SBOM JSON did not match SPDX or CycloneDX schema expectations."
    return validated[0], validated[1], ""


def _runs_on_source_or_dependency(raw: dict[str, Any], artifact_path: Path) -> tuple[str | None, str]:
    """Return ('recursive'|'lockfile'|'sbom', detail) or (None, reason)."""
    if _is_source_subject(raw):
        return "recursive", ""
    sbom_kind = _sbom_kind(artifact_path, raw)
    if sbom_kind is not None:
        return "sbom", sbom_kind
    name = str(raw.get("name") or artifact_path.name or "")
    if lockfile_kind(name) is not None:
        return "lockfile", name
    return None, ""


# -------------------------------------------------------------------- OSV-Scanner
def _osv_severity(vulnerability: dict[str, Any]) -> tuple[Severity, bool]:
    explicit: Severity | None = None
    for key in ("database_specific", "ecosystem_specific"):
        section = vulnerability.get(key)
        if isinstance(section, dict):
            explicit = _max_severity(explicit, _severity_label(section.get("severity")))
    top_severity = vulnerability.get("severity")
    if isinstance(top_severity, str):
        explicit = _max_severity(explicit, _severity_label(top_severity))
    severity_entries = top_severity if isinstance(top_severity, list) else []
    scored: Severity | None = None
    for entry in severity_entries:
        if isinstance(entry, str):
            explicit = _max_severity(explicit, _severity_label(entry))
            continue
        if not isinstance(entry, dict):
            continue
        explicit = _max_severity(explicit, _severity_label(entry.get("severity")))
        score = entry.get("score")
        if isinstance(score, str):
            explicit = _max_severity(explicit, _severity_label(score))
        scored = _max_severity(scored, _severity_from_cvss(score))
    cvss_section = vulnerability.get("cvss")
    if isinstance(cvss_section, dict):
        explicit = _max_severity(explicit, _severity_label(cvss_section.get("severity")))
        scored = _max_severity(scored, _severity_from_cvss(cvss_section.get("score")))
    result = _max_severity(explicit, scored)
    if result is None:
        return Severity.MEDIUM, True
    return result, False


def _osv_scanner(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "osv_scanner"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    mode, detail = _runs_on_source_or_dependency(raw, artifact_path)
    if mode is None:
        return _not_applicable(
            check,
            "osv-scanner is not applicable to this artifact",
            (
                "osv-scanner analyzes package/repository source trees, recognized lockfiles "
                "and SPDX/CycloneDX SBOMs; this artifact is none of those."
            ),
        )
    options = _options(request)
    temp_root: Path | None = None
    try:
        target_path: Path
        scan_args: list[str]
        if mode == "recursive":
            tree, temp_root, extraction_problem = _extract_source_tree(
                artifact_path, options, check, "osv-scanner"
            )
            if extraction_problem is not None or tree is None:
                return _adapter_response(
                    AdapterResult(findings=(extraction_problem,)),
                    protocol=protocol,
                    worker_version=worker_version,
                    started=started,
                )
            scan_args = [
                "scan",
                "source",
                "--recursive",
                "--format=json",
                "--verbosity=error",
                str(tree),
            ]
        elif mode == "lockfile":
            target_path = artifact_path
            scan_args = [
                "scan",
                "source",
                "-L",
                str(target_path),
                "--format=json",
                "--verbosity=error",
            ]
        else:
            temp_root = Path(tempfile.mkdtemp(prefix="vet-osv-sbom-"))
            suffix = "sbom.spdx.json" if detail == "spdx" else "sbom.cdx.json"
            target_path = temp_root / suffix
            shutil.copyfile(artifact_path, target_path)
            scan_args = [
                "scan",
                "source",
                "-L",
                str(target_path),
                "--format=json",
                "--verbosity=error",
            ]
        overall_timeout = _timeout(request, 180.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["--version"], timeout=version_timeout, label="osv-scanner"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        result = run_command(
            [str(tool), *scan_args],
            timeout=max(1.0, overall_timeout - version_timeout - 1.0),
        )
        if result.timed_out:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "osv-scanner scan timed out",
                        (
                            result.error
                            or "osv-scanner exceeded its time limit; result is incomplete."
                        ),
                        details={"timed_out": True},
                    ),
                )
            )
        elif result.error:
            response = AdapterResult(
                findings=(
                    incomplete_finding(check, "osv-scanner scan could not run", result.error),
                ),
                exit_code=result.returncode,
            )
        elif result.returncode not in (0, 1):
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        f"osv-scanner returned an error (exit {result.returncode})",
                        f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            payload, parse_error = _parse_json_stdout(result.stdout, "osv-scanner")
            if parse_error:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check, "osv-scanner output could not be parsed", parse_error
                        ),
                    ),
                    exit_code=result.returncode,
                )
            elif not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "osv-scanner output could not be parsed",
                            "osv-scanner JSON output did not contain a results list.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                findings = []
                malformed = ""
                total = 0
                for result_item in payload["results"]:
                    if not isinstance(result_item, dict):
                        malformed = "osv-scanner result entry was not a JSON object."
                        break
                    packages = result_item.get("packages", [])
                    if not isinstance(packages, list):
                        malformed = "osv-scanner result packages field was not a list."
                        break
                    for package_entry in packages:
                        if not isinstance(package_entry, dict):
                            malformed = "osv-scanner package entry was not a JSON object."
                            break
                        package = package_entry.get("package")
                        if package is None:
                            package = {}
                        if not isinstance(package, dict):
                            malformed = "osv-scanner package identity was not an object."
                            break
                        vulnerabilities = package_entry.get("vulnerabilities", [])
                        if not isinstance(vulnerabilities, list):
                            malformed = "osv-scanner vulnerabilities field was not a list."
                            break
                        pkg_name = str(package.get("name") or "unknown")
                        pkg_version = str(package.get("version") or "unknown")
                        ecosystem = str(package.get("ecosystem") or "")
                        for vuln in vulnerabilities:
                            if not isinstance(vuln, dict):
                                malformed = "osv-scanner vulnerability entry was not an object."
                                break
                            vuln_id = str(vuln.get("id") or "").strip()
                            if not vuln_id:
                                malformed = "osv-scanner vulnerability entry had no id."
                                break
                            total += 1
                            if len(findings) >= MAX_REPORT_FINDINGS:
                                continue
                            severity, weak = _osv_severity(vuln)
                            aliases = vuln.get("aliases") or []
                            if not isinstance(aliases, list):
                                aliases = [str(aliases)]
                            summary = str(vuln.get("summary") or vuln.get("details") or "")
                            findings.append(
                                detection_finding(
                                    check,
                                    f"osv-scanner vulnerability: {vuln_id}",
                                    (
                                        f"{pkg_name} {pkg_version}"
                                        + (f" ({ecosystem})" if ecosystem else "")
                                        + f" is affected by {vuln_id}"
                                        + (f": {_snippet(summary, 200)}" if summary else ".")
                                    ),
                                    severity=severity,
                                    details={
                                        "id": vuln_id,
                                        "aliases": [str(alias) for alias in aliases[:20]],
                                        "package": pkg_name,
                                        "version": pkg_version,
                                        "ecosystem": ecosystem,
                                        "weak_signal": weak,
                                    },
                                )
                            )
                        if malformed:
                            break
                    if malformed:
                        break
                if malformed:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check, "osv-scanner output could not be parsed", malformed
                            ),
                        ),
                        exit_code=result.returncode,
                    )
                elif total == 0:
                    if result.returncode == 1:
                        response = AdapterResult(
                            findings=(
                                incomplete_finding(
                                    check,
                                    "osv-scanner exited with code 1 without vulnerabilities",
                                    "A non-zero success-style exit without findings is treated as incomplete.",
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                    else:
                        response = AdapterResult(
                            findings=(
                                clean_finding(
                                    check,
                                    "osv-scanner found no known vulnerabilities",
                                    "osv-scanner completed and reported no vulnerabilities.",
                                    details={"mode": mode, "vulnerability_count": 0},
                                ),
                            ),
                            exit_code=result.returncode,
                        )
                else:
                    _add_limit_finding(findings, total, check, "osv-scanner")
                    response = AdapterResult(
                        findings=tuple(findings), exit_code=result.returncode
                    )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)


# ------------------------------------------------------------------------- Syft
def _syft(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "syft"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    if not _is_source_subject(raw):
        return _not_applicable(
            check,
            "Syft is not applicable to this artifact",
            (
                "Syft generates an SBOM for package or repository source trees; this artifact "
                "is not a package or repository subject."
            ),
        )
    options = _options(request)
    temp_root: Path | None = None
    try:
        tree, temp_root, extraction_problem = _extract_source_tree(
            artifact_path, options, check, "Syft"
        )
        if extraction_problem is not None or tree is None:
            return _adapter_response(
                AdapterResult(findings=(extraction_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        overall_timeout = _timeout(request, 180.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 4.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["version"], timeout=version_timeout, label="Syft"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        result = run_command(
            [str(tool), str(tree), "-o", "spdx-json"],
            timeout=max(1.0, overall_timeout - version_timeout - 1.0),
        )
        if result.timed_out:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        "Syft SBOM generation timed out",
                        result.error or "Syft exceeded its time limit; result is incomplete.",
                        details={"timed_out": True},
                    ),
                )
            )
        elif result.error:
            response = AdapterResult(
                findings=(incomplete_finding(check, "Syft SBOM generation could not run", result.error),),
                exit_code=result.returncode,
            )
        elif result.returncode != 0:
            response = AdapterResult(
                findings=(
                    incomplete_finding(
                        check,
                        f"Syft returned an error (exit {result.returncode})",
                        f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                    ),
                ),
                exit_code=result.returncode,
            )
        else:
            payload, parse_error = _parse_json_stdout(result.stdout, "Syft")
            validated = _validate_sbom_payload(payload)
            if parse_error or validated is None:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Syft output could not be parsed",
                            parse_error
                            or "Syft output was not a valid SPDX JSON document.",
                        ),
                    ),
                    exit_code=result.returncode,
                )
            else:
                spdx_version, package_count = validated
                response = AdapterResult(
                    findings=(
                        clean_finding(
                            check,
                            f"Syft generated SPDX SBOM ({package_count} package(s))",
                            (
                                f"Syft produced {spdx_version} SBOM evidence with "
                                f"{package_count} package(s). SBOM generation is evidence only, "
                                "not a verdict."
                            ),
                            details={
                                "spdx_version": spdx_version,
                                "package_count": package_count,
                                "evidence_only": True,
                            },
                        ),
                    ),
                    exit_code=result.returncode,
                )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)


# ------------------------------------------------------------------------ Grype
def _grype_severity(vulnerability: dict[str, Any]) -> tuple[Severity, bool]:
    raw = vulnerability.get("severity")
    explicit = _severity_label(raw)
    scored: Severity | None = None
    cvss = vulnerability.get("cvss")
    if isinstance(cvss, list):
        for entry in cvss:
            if not isinstance(entry, dict):
                continue
            metrics = entry.get("metrics")
            if isinstance(metrics, dict):
                scored = _max_severity(
                    scored,
                    _severity_from_cvss(metrics.get("baseScore") or metrics.get("base_score")),
                )
            scored = _max_severity(
                scored,
                _severity_from_cvss(entry.get("baseScore") or entry.get("base_score")),
            )
    elif isinstance(cvss, dict):
        metrics = cvss.get("metrics")
        if isinstance(metrics, dict):
            scored = _max_severity(
                scored, _severity_from_cvss(metrics.get("baseScore") or metrics.get("base_score"))
            )
        scored = _max_severity(scored, _severity_from_cvss(cvss.get("score")))
    if explicit is not None:
        return _max_severity(explicit, scored) or explicit, False
    if scored is not None:
        return scored, False
    return Severity.MEDIUM, True


def _grype(request: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    protocol = int(request.get("protocol", 1))
    worker_version = "1.0.0"
    check = "grype"
    try:
        raw, artifact_path = _artifact(request)
        tool = _verified_tool(request)
        syft_tool = _extra_tool(request, "syft")
    except ValueError as exc:
        return failure_response(str(exc), error_type="ValueError")
    mode, detail = _runs_on_source_or_dependency(raw, artifact_path)
    if mode is None:
        return _not_applicable(
            check,
            "Grype is not applicable to this artifact",
            (
                "Grype analyzes package/repository source trees or SPDX/CycloneDX SBOMs; "
                "this artifact is neither."
            ),
        )
    options = _options(request)
    temp_root: Path | None = None
    try:
        sbom_path: Path
        sbom_source: str
        if mode == "recursive":
            tree, temp_root, extraction_problem = _extract_source_tree(
                artifact_path, options, check, "Grype"
            )
            if extraction_problem is not None or tree is None:
                return _adapter_response(
                    AdapterResult(findings=(extraction_problem,)),
                    protocol=protocol,
                    worker_version=worker_version,
                    started=started,
                )
            sbom_source = "syft"
        elif mode == "sbom":
            sbom_path = artifact_path
            sbom_source = "artifact_sbom"
        else:
            return _not_applicable(
                check,
                "Grype is not applicable to this lockfile alone",
                (
                    "Grype scans package/repository SBOMs. Supply a package/repository "
                    "artifact or an SPDX/CycloneDX SBOM."
                ),
            )
        overall_timeout = _timeout(request, 240.0)
        version_timeout = min(15.0, max(1.0, overall_timeout / 6.0))
        tool_version, version_problem = _probe_version(
            check, tool, ["version"], timeout=version_timeout, label="Grype"
        )
        if version_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(version_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
            )
        _, syft_problem = _probe_version(
            check, syft_tool, ["version"], timeout=version_timeout, label="Syft"
        )
        if syft_problem is not None:
            return _adapter_response(
                AdapterResult(findings=(syft_problem,)),
                protocol=protocol,
                worker_version=worker_version,
                started=started,
                tool_version=tool_version,
            )
        if sbom_source == "syft":
            assert temp_root is not None
            syft_result = run_command(
                [str(syft_tool), str(tree), "-o", "spdx-json"],
                timeout=max(1.0, overall_timeout * 0.4),
            )
            if syft_result.timed_out:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Syft SBOM generation timed out",
                            syft_result.error
                            or "Syft exceeded its time limit; result is incomplete.",
                            details={"timed_out": True, "stage": "syft"},
                        ),
                    )
                )
            elif syft_result.error:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Syft SBOM generation could not run",
                            syft_result.error,
                            details={"stage": "syft"},
                        ),
                    ),
                    exit_code=syft_result.returncode,
                )
            elif syft_result.returncode != 0:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            f"Syft returned an error (exit {syft_result.returncode})",
                            f"Output: {preview(syft_result.stdout)} Error: {preview(syft_result.stderr)}",
                            details={"stage": "syft"},
                        ),
                    ),
                    exit_code=syft_result.returncode,
                )
            else:
                syft_payload, parse_error = _parse_json_stdout(syft_result.stdout, "Syft")
                if parse_error or _validate_sbom_payload(syft_payload) is None:
                    response = AdapterResult(
                        findings=(
                            incomplete_finding(
                                check,
                                "Syft output could not be parsed",
                                parse_error
                                or "Syft output was not a valid SPDX JSON document.",
                                details={"stage": "syft"},
                            ),
                        ),
                        exit_code=syft_result.returncode,
                    )
                else:
                    sbom_path = temp_root / "sbom.spdx.json"
                    sbom_path.write_text(syft_result.stdout, encoding="utf-8")
                    response = _grype_scan(
                        check,
                        tool,
                        sbom_path,
                        remaining_timeout=max(1.0, overall_timeout - version_timeout * 2 - 1.0),
                        sbom_source=sbom_source,
                    )
        else:
            _, _, validation_error = _read_sbom_summary(sbom_path)
            if validation_error:
                response = AdapterResult(
                    findings=(
                        incomplete_finding(
                            check,
                            "Grype input SBOM could not be validated",
                            validation_error,
                            details={"stage": "sbom_validation"},
                        ),
                    )
                )
            else:
                response = _grype_scan(
                    check,
                    tool,
                    sbom_path,
                    remaining_timeout=max(1.0, overall_timeout - version_timeout * 2 - 1.0),
                    sbom_source=sbom_source,
                )
        return _adapter_response(
            response,
            protocol=protocol,
            worker_version=worker_version,
            started=started,
            tool_version=tool_version,
        )
    finally:
        if temp_root is not None:
            remove_tree(temp_root)


def _grype_scan(
    check: str,
    tool: Path,
    sbom_path: Path,
    *,
    remaining_timeout: float,
    sbom_source: str,
) -> AdapterResult:
    result = run_command(
        [str(tool), f"sbom:{sbom_path}", "-o", "json"],
        timeout=remaining_timeout,
    )
    if result.timed_out:
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "Grype scan timed out",
                    result.error or "Grype exceeded its time limit; result is incomplete.",
                    details={"timed_out": True, "stage": "grype"},
                ),
            ),
            exit_code=None,
        )
    if result.error:
        return AdapterResult(
            findings=(incomplete_finding(check, "Grype scan could not run", result.error),),
            exit_code=result.returncode,
        )
    if result.returncode != 0:
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    f"Grype returned an error (exit {result.returncode})",
                    f"Output: {preview(result.stdout)} Error: {preview(result.stderr)}",
                ),
            ),
            exit_code=result.returncode,
        )
    payload, parse_error = _parse_json_stdout(result.stdout, "Grype")
    if parse_error or not isinstance(payload, dict) or not isinstance(payload.get("matches"), list):
        return AdapterResult(
            findings=(
                incomplete_finding(
                    check,
                    "Grype output could not be parsed",
                    parse_error or "Grype JSON output did not contain a matches list.",
                ),
            ),
            exit_code=result.returncode,
        )
    matches = payload["matches"]
    if not matches:
        return AdapterResult(
            findings=(
                clean_finding(
                    check,
                    "Grype found no known vulnerabilities",
                    f"Grype scanned the {sbom_source} SBOM and reported no vulnerabilities.",
                    details={"match_count": 0, "sbom_source": sbom_source},
                ),
            ),
            exit_code=result.returncode,
        )
    findings: list[Finding] = []
    malformed = ""
    for item in matches[:MAX_REPORT_FINDINGS]:
        if not isinstance(item, dict):
            malformed = "Grype match entry was not a JSON object."
            break
        vulnerability = item.get("vulnerability")
        if not isinstance(vulnerability, dict):
            malformed = "Grype match entry had no vulnerability object."
            break
        vuln_id = str(vulnerability.get("id") or "").strip()
        if not vuln_id:
            malformed = "Grype vulnerability entry had no id."
            break
        artifact = item.get("artifact")
        if not isinstance(artifact, dict):
            artifact = {}
        pkg_name = str(artifact.get("name") or "unknown")
        pkg_version = str(artifact.get("version") or "unknown")
        pkg_type = str(artifact.get("type") or "")
        severity, weak = _grype_severity(vulnerability)
        description = str(vulnerability.get("description") or "")
        findings.append(
            detection_finding(
                check,
                f"Grype vulnerability: {vuln_id}",
                (
                    f"{pkg_name} {pkg_version}"
                    + (f" ({pkg_type})" if pkg_type else "")
                    + f" is affected by {vuln_id}"
                    + (f": {_snippet(description, 200)}" if description else ".")
                ),
                severity=severity,
                details={
                    "id": vuln_id,
                    "package": pkg_name,
                    "version": pkg_version,
                    "type": pkg_type,
                    "severity_raw": vulnerability.get("severity"),
                    "weak_signal": weak,
                    "sbom_source": sbom_source,
                },
            )
        )
    if malformed:
        return AdapterResult(
            findings=(incomplete_finding(check, "Grype output could not be parsed", malformed),),
            exit_code=result.returncode,
        )
    _add_limit_finding(findings, len(matches), check, "Grype")
    return AdapterResult(findings=tuple(findings), exit_code=result.returncode)


ADAPTERS = {
    "defender": _defender,
    "clamav": _clamav,
    "yara": _yara,
    "guarddog": _guarddog,
    "capa": _capa,
    "floss": _floss,
    "die": _die,
    "semgrep": _semgrep,
    "bandit": _bandit,
    "gitleaks": _gitleaks,
    "osv_scanner": _osv_scanner,
    "syft": _syft,
    "grype": _grype,
}
