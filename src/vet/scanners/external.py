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
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vet.core.models import CheckStatus, Finding, Severity

MAX_CAPTURE_BYTES = 128 * 1024
_OUTPUT_PREVIEW = 600
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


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


ADAPTERS = {
    "defender": _defender,
    "clamav": _clamav,
    "yara": _yara,
    "guarddog": _guarddog,
}
