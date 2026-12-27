"""External scanner worker: out-of-process execution boundary for external tools.

External tools must never be called directly from the pipeline process.  The
core starts ``python -m vet.scanners.worker`` as a child process with:

  * a JSON request on stdin (protocol 1),
  * a fresh temporary working directory as cwd,
  * an allowlisted environment (never ``VET_*`` variables, API keys, database
    paths or user profile paths beyond the tool location),
  * bounded stdout/stderr and a hard timeout,
  * whole-process-tree termination (Windows Job Object with a taskkill
    fallback; a new POSIX session killed with SIGKILL on timeout).

Protocol (one JSON request, one JSON response)::

    request  {"protocol": 1, "adapter": "selftest", "artifact": {...},
              "tool": "..." | null, "options": {...}, "timeout_seconds": 30}
    response {"protocol": 1, "ok": true, "findings": [...],
              "tool_version": "...", "signature_db_version": "...",
              "exit_code": 0, "duration_ms": 5, "worker_version": "1.0.0"}

A crash, timeout, non-zero exit, oversized output, malformed JSON, a failed
``ok`` flag, or an empty findings list all become an INCOMPLETE outcome in the
pipeline: the worker never decides verdicts and never writes SQLite.

This is process isolation under the same user account, not an OS sandbox.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vet.core.models import Finding
from vet.scanners.external import ADAPTERS as EXTERNAL_ADAPTERS

PROTOCOL_VERSION = 1
WORKER_VERSION = "1.0.0"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_OUTPUT_BYTES = 256 * 1024

# The only environment variables a worker may inherit. VET_* variables, API
# keys, database paths, proxy credentials and user profile paths are excluded.
ALLOWED_ENV_KEYS = (
    "SYSTEMROOT",
    "WINDIR",
    "PATH",
    "PATHEXT",
    "TEMP",
    "TMP",
    "COMSPEC",
    "OS",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "LANG",
    "LC_ALL",
    # Windows locations needed by pinned scanners and by PowerShell. These
    # reveal installation roots, not user profile paths or secrets.
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "SYSTEMDRIVE",
)

README_TEMPDIR_KEYS = ("TEMP", "TMP", "TMPDIR")


class WorkerError(RuntimeError):
    """Internal error raised by the worker entry point."""


# --------------------------------------------------------------------- parent
@dataclass(frozen=True)
class WorkerOutcome:
    """Validated result of one worker process execution."""

    ok: bool
    findings: tuple[Finding, ...] = ()
    error: str = ""
    tool_version: str | None = None
    signature_db_version: str | None = None
    exit_code: int | None = None
    duration_ms: int = 0
    timed_out: bool = False
    worker_version: str | None = None
    cancelled: bool = False


def worker_environment(cwd: Path) -> dict[str, str]:
    """Build the allowlisted environment handed to a worker process."""
    env: dict[str, str] = {}
    for key in ALLOWED_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    for key in README_TEMPDIR_KEYS:
        env[key] = str(cwd)
    return env


def _preview(data: bytes, limit: int = 500) -> str:
    text = data.decode("utf-8", errors="replace").strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


def _parse_response(stdout: bytes, adapter: str, returncode: int | None) -> WorkerOutcome:
    """Validate a worker's stdout and turn it into a bounded outcome."""
    text = stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return WorkerOutcome(
            ok=False,
            error=f"Worker exited without a response (exit code {returncode}).",
            exit_code=returncode,
        )
    try:
        response = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        return WorkerOutcome(
            ok=False,
            error=f"Worker returned malformed JSON: {exc}",
            exit_code=returncode,
        )
    if not isinstance(response, dict):
        return WorkerOutcome(
            ok=False,
            error="Worker response must be a JSON object.",
            exit_code=returncode,
        )
    if response.get("protocol") != PROTOCOL_VERSION:
        return WorkerOutcome(
            ok=False,
            error=f"Worker used unsupported protocol {response.get('protocol')!r}.",
            exit_code=returncode,
        )
    if response.get("ok") is not True:
        detail = str(response.get("error") or "worker reported failure")
        return WorkerOutcome(
            ok=False,
            error=f"Worker reported failure: {detail}",
            exit_code=returncode,
            timed_out=bool(response.get("timed_out", False)),
        )
    raw_findings = response.get("findings")
    if not isinstance(raw_findings, list) or not raw_findings:
        return WorkerOutcome(
            ok=False,
            error="Worker returned no findings; an empty result is treated as incomplete.",
            exit_code=returncode,
        )

    findings: list[Finding] = []
    for index, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            return WorkerOutcome(
                ok=False,
                error=f"Worker finding #{index + 1} is not a JSON object.",
                exit_code=returncode,
            )
        details = item.get("details")
        if details is None:
            details = {}
        if not isinstance(details, dict):
            return WorkerOutcome(
                ok=False,
                error=f"Worker finding #{index + 1} has non-object details.",
                exit_code=returncode,
            )
        try:
            finding = Finding(
                check=adapter,  # forced by the core; a worker cannot claim another check
                severity=item["severity"],
                status=item["status"],
                title=str(item["title"]),
                evidence=str(item.get("evidence", "")),
                details=details,
            )
        except (KeyError, TypeError, ValueError) as exc:
            return WorkerOutcome(
                ok=False,
                error=f"Worker finding #{index + 1} is malformed: {type(exc).__name__}: {exc}",
                exit_code=returncode,
            )
        findings.append(finding)

    def optional_str(key: str) -> str | None:
        value = response.get(key)
        return str(value) if isinstance(value, str) and value.strip() else None

    raw_exit = response.get("exit_code")
    exit_code = raw_exit if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else returncode
    raw_duration = response.get("duration_ms")
    duration_ms = (
        max(0, raw_duration)
        if isinstance(raw_duration, int) and not isinstance(raw_duration, bool)
        else 0
    )
    return WorkerOutcome(
        ok=True,
        findings=tuple(findings),
        tool_version=optional_str("tool_version"),
        signature_db_version=optional_str("signature_db_version"),
        exit_code=exit_code,
        duration_ms=duration_ms,
        timed_out=False,
        worker_version=optional_str("worker_version"),
    )


class _WindowsJob:
    """Thin wrapper around a Windows Job Object (kill-on-close)."""

    def __init__(self, kernel32: Any, handle: Any) -> None:
        self._kernel32 = kernel32
        self._handle = handle

    def terminate(self) -> None:
        with contextlib.suppress(Exception):
            self._kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._kernel32.CloseHandle(self._handle)


def _assign_windows_job(proc: subprocess.Popen[bytes]) -> _WindowsJob | None:
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                (name, ctypes.c_ulonglong)
                for name in (
                    "ReadOperationCount",
                    "WriteOperationCount",
                    "OtherOperationCount",
                    "ReadTransferCount",
                    "WriteTransferCount",
                    "OtherTransferCount",
                )
            ]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _EXTENDED_LIMIT()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: closing the handle kills the tree.
        info.BasicLimitInformation.LimitFlags = 0x2000
        if not kernel32.SetInformationJobObject(
            job, 9, ctypes.byref(info), ctypes.sizeof(info)
        ):
            kernel32.CloseHandle(job)
            return None
        process_handle = wintypes.HANDLE(int(proc._handle))  # type: ignore[attr-defined]
        if not kernel32.AssignProcessToJobObject(job, process_handle):
            kernel32.CloseHandle(job)
            return None
        return _WindowsJob(kernel32, job)
    except Exception:
        return None


def _terminate_process_tree(proc: subprocess.Popen[bytes], job: _WindowsJob | None) -> None:
    """Terminate a worker and every child process it may have started."""
    if os.name == "nt":
        if job is not None:
            job.terminate()
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=10,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.kill()
    else:
        with contextlib.suppress(Exception):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.kill()


def _remove_temp_dir(path: Path) -> None:
    def _on_error(func: Callable[..., Any], target: str, _exc: Any) -> None:
        with contextlib.suppress(OSError):
            os.chmod(target, 0o700)
            func(target)

    with contextlib.suppress(OSError):
        shutil.rmtree(path, onerror=_on_error)


def execute_worker(
    request: dict[str, Any],
    *,
    command: list[str] | None = None,
    timeout_seconds: float | None = None,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    cancel_event: threading.Event | None = None,
) -> WorkerOutcome:
    """Run one worker request in a bounded subprocess and validate its output.

    When ``cancel_event`` becomes set while the worker is running, the worker
    process tree is terminated and the outcome is a cancellation failure (which
    callers record as INCOMPLETE, never clean).
    """
    if cancel_event is not None and cancel_event.is_set():
        return WorkerOutcome(ok=False, error="Scan cancelled before the worker started.", cancelled=True)
    adapter = str(request.get("adapter") or "").strip()
    if not adapter:
        return WorkerOutcome(ok=False, error="Worker request has no adapter name.")
    payload = dict(request)
    payload["protocol"] = PROTOCOL_VERSION
    raw_timeout = timeout_seconds if timeout_seconds is not None else request.get("timeout_seconds")
    try:
        timeout = float(raw_timeout if raw_timeout is not None else DEFAULT_TIMEOUT_SECONDS)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT_SECONDS
    if timeout <= 0:
        timeout = DEFAULT_TIMEOUT_SECONDS

    argv = list(command) if command else [sys.executable, "-m", "vet.scanners.worker"]
    temp_dir = Path(tempfile.mkdtemp(prefix="vet-worker-"))
    env = worker_environment(temp_dir)
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    lock = threading.Lock()
    totals = [0]
    overflow = threading.Event()
    proc: subprocess.Popen[bytes] | None = None
    job: _WindowsJob | None = None
    threads: list[threading.Thread] = []
    timed_out = False
    overflowed = False
    cancelled = False

    def pump(pipe: Any, chunks: list[bytes]) -> None:
        try:
            while True:
                read = getattr(pipe, "read1", None)
                chunk = read(65536) if read is not None else pipe.read(65536)
                if not chunk:
                    break
                with lock:
                    totals[0] += len(chunk)
                    exceeded = totals[0] > max_output_bytes
                    if not exceeded:
                        chunks.append(chunk)
                if exceeded:
                    overflow.set()
                    break
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(Exception):
                pipe.close()

    try:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": str(temp_dir),
            "env": env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **kwargs)  # noqa: S603 - fixed argv, no shell
        job = _assign_windows_job(proc)
        threads = [
            threading.Thread(target=pump, args=(proc.stdout, stdout_chunks), daemon=True),
            threading.Thread(target=pump, args=(proc.stderr, stderr_chunks), daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            # type: ignore[union-attr] - stdin is a pipe because PIPE was requested
            proc.stdin.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

        deadline = time.monotonic() + timeout
        while True:
            # Check the output cap first: a flooding worker can exit on its own
            # (broken pipe) before the next poll, and that must still be
            # reported as an output-limit violation, never parsed as output.
            if overflow.is_set():
                overflowed = True
                break
            if proc.poll() is not None:
                break
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.01)
        if overflowed or timed_out or cancelled:
            _terminate_process_tree(proc, job)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=2)
        if not overflowed and not timed_out and overflow.is_set():
            # The pump thread can trip the cap while draining bytes buffered
            # just before the worker exited; re-check after joining it.
            overflowed = True
            _terminate_process_tree(proc, job)

        stdout = b"".join(stdout_chunks)
        stderr = b"".join(stderr_chunks)
        returncode = proc.returncode

        if cancelled:
            return WorkerOutcome(
                ok=False,
                error="Scan cancelled; the worker process tree was terminated.",
                exit_code=returncode,
                cancelled=True,
            )
        if timed_out:
            return WorkerOutcome(
                ok=False,
                error=(
                    f"Worker timed out after {timeout:g}s and its process tree was terminated."
                ),
                exit_code=returncode,
                timed_out=True,
            )
        if overflowed:
            return WorkerOutcome(
                ok=False,
                error=(
                    f"Worker output exceeded the {max_output_bytes} byte limit and its "
                    "process tree was terminated."
                ),
                exit_code=returncode,
            )
        if returncode != 0:
            detail = _preview(stderr) or _preview(stdout) or "no output"
            return WorkerOutcome(
                ok=False,
                error=f"Worker exited with code {returncode}: {detail}",
                exit_code=returncode,
            )
        return _parse_response(stdout, adapter, returncode)
    except FileNotFoundError as exc:
        return WorkerOutcome(ok=False, error=f"Could not start worker process: {exc}")
    except OSError as exc:
        return WorkerOutcome(ok=False, error=f"Could not run worker process: {exc}")
    finally:
        if proc is not None:
            if proc.poll() is None:
                _terminate_process_tree(proc, job)
                with contextlib.suppress(Exception):
                    proc.wait(timeout=5)
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                with contextlib.suppress(Exception):
                    if pipe is not None:
                        pipe.close()
        if job is not None:
            job.close()
        _remove_temp_dir(temp_dir)


# --------------------------------------------------------------------- worker
def _write_response(response: dict[str, Any]) -> None:
    with contextlib.suppress(Exception):
        sys.stdout.write(json.dumps(response, ensure_ascii=False))
        sys.stdout.flush()


def _selftest(request: dict[str, Any]) -> dict[str, Any] | None:
    """Deterministic adapter used by worker-boundary tests.

    ``options.simulate`` can request timeout, crash, malformed output, an empty
    finding list, or oversized output.  The normal result reports the
    worker's environment and cwd as evidence so tests can prove the boundary.
    """
    started = time.monotonic()
    raw_options = request.get("options")
    options = raw_options if isinstance(raw_options, dict) else {}
    simulate = str(options.get("simulate") or "").strip().lower()

    if simulate == "timeout":
        time.sleep(3600)
    if simulate == "crash":
        os._exit(7)
    if simulate == "malformed":
        with contextlib.suppress(Exception):
            sys.stdout.write("{this is not valid json")
            sys.stdout.flush()
        os._exit(0)
    if simulate == "empty":
        return {
            "protocol": PROTOCOL_VERSION,
            "ok": True,
            "findings": [],
            "worker_version": WORKER_VERSION,
        }
    if simulate == "flood":
        block = "x" * 65536
        with contextlib.suppress(Exception):
            for _ in range(64):
                sys.stdout.write(block)
                sys.stdout.flush()
        os._exit(0)

    artifact = request.get("artifact")
    artifact_sha = ""
    if isinstance(artifact, dict):
        artifact_sha = str(artifact.get("sha256") or "")
    details: dict[str, Any] = {
        "adapter": str(request.get("adapter") or ""),
        "artifact": artifact if isinstance(artifact, dict) else {},
        "options": options,
        "tool": request.get("tool"),
        "cwd": os.getcwd(),
        "env": {key: value for key, value in sorted(os.environ.items())},
        "env_keys": sorted(os.environ),
    }
    return {
        "protocol": PROTOCOL_VERSION,
        "ok": True,
        "findings": [
            {
                "check": "selftest",
                "severity": "info",
                "status": "complete",
                "title": "External selftest adapter completed",
                "evidence": f"adapter=selftest artifact_sha256={artifact_sha}",
                "details": details,
            }
        ],
        "tool_version": "selftest-1.0",
        "signature_db_version": "selftest-signatures-1",
        "exit_code": 0,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "worker_version": WORKER_VERSION,
    }


ADAPTERS: dict[str, Callable[[dict[str, Any]], dict[str, Any] | None]] = {
    "selftest": _selftest,
    **EXTERNAL_ADAPTERS,
}


def main() -> int:
    """Entry point for ``python -m vet.scanners.worker``."""
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with contextlib.suppress(Exception):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    try:
        raw = sys.stdin.read()
        request = json.loads(raw)
    except (ValueError, OSError) as exc:
        _write_response(
            {
                "protocol": PROTOCOL_VERSION,
                "ok": False,
                "error": f"Invalid worker request: {type(exc).__name__}: {exc}",
            }
        )
        return 0
    if not isinstance(request, dict) or request.get("protocol") != PROTOCOL_VERSION:
        _write_response(
            {
                "protocol": PROTOCOL_VERSION,
                "ok": False,
                "error": "Unsupported or missing worker protocol version.",
            }
        )
        return 0
    adapter = str(request.get("adapter") or "").strip()
    handler = ADAPTERS.get(adapter)
    if handler is None:
        _write_response(
            {
                "protocol": PROTOCOL_VERSION,
                "ok": False,
                "error": f"Unknown worker adapter '{adapter}'.",
            }
        )
        return 0
    try:
        response = handler(request)
    except Exception as exc:
        _write_response(
            {
                "protocol": PROTOCOL_VERSION,
                "ok": False,
                "error": f"Worker adapter failed: {type(exc).__name__}: {exc}",
            }
        )
        return 1
    if response is not None:
        _write_response(response)
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess
    sys.exit(main())
