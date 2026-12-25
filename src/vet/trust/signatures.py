"""Detached signature verification for gpg, minisign and cosign.

The verifier executable is invoked as a subprocess with explicit arguments and
a timeout. It never executes the artifact under inspection. Trust is anchored
in the expected signing identity (fingerprint, public key or certificate
identity + OIDC issuer), not in a keyserver lookup.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DETACHED_METHODS = ("gpg", "minisign", "cosign")
SIGNATURE_METHODS = ("authenticode", *DETACHED_METHODS)

_DEFAULT_EXECUTABLES = {
    "gpg": "gpg",
    "minisign": "minisign",
    "cosign": "cosign",
}

Runner = Callable[..., Any]


@dataclass(frozen=True)
class DetachedSignatureResult:
    """Outcome of checking a detached signature against an expected identity."""

    method: str
    status: str  # valid | invalid | identity_mismatch | unavailable
    valid: bool
    identity: str = ""
    issuer: str = ""
    detail: str = ""


def _normalize(value: str) -> str:
    return "".join(value.split()).upper()


def _default_run(command: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _unavailable(method: str, detail: str) -> DetachedSignatureResult:
    return DetachedSignatureResult(method=method, status="unavailable", valid=False, detail=detail)


def _parse_gpg_identity(stdout: str) -> str | None:
    for line in stdout.splitlines():
        marker = "[GNUPG:] VALIDSIG "
        if marker in line:
            after = line.split(marker, 1)[1].strip()
            parts = after.split()
            if parts:
                return parts[0]
    return None


def verify_detached_signature(
    method: str,
    artifact_path: str | Path,
    signature_path: str | Path,
    *,
    identity: str,
    issuer: str = "",
    timeout: float = 30.0,
    runner: Runner | None = None,
    executable: str | None = None,
) -> DetachedSignatureResult:
    """Verify a detached signature against ``identity``.

    ``gpg`` expects a full fingerprint in ``identity`` and parses
    ``--status-fd 1`` output for VALIDSIG. ``minisign`` expects the base64
    public key in ``identity``. ``cosign`` expects a certificate identity plus
    the OIDC issuer in ``issuer``.
    """
    normalized_method = method.strip().casefold()
    if normalized_method not in DETACHED_METHODS:
        return _unavailable(method, f"Unsupported signature method '{method}'.")
    if not identity.strip():
        return _unavailable(normalized_method, "No expected signing identity was supplied.")
    if normalized_method == "cosign" and not issuer.strip():
        return _unavailable(normalized_method, "Cosign verification requires an OIDC issuer.")

    artifact = Path(artifact_path)
    signature = Path(signature_path)
    if not artifact.is_file():
        return _unavailable(normalized_method, f"Artifact not found: {artifact}")
    if not signature.is_file():
        return _unavailable(normalized_method, f"Signature file not found: {signature}")

    exe = executable or _DEFAULT_EXECUTABLES[normalized_method]
    if normalized_method == "gpg":
        command = [
            exe,
            "--batch",
            "--no-tty",
            "--status-fd",
            "1",
            "--verify",
            str(signature),
            str(artifact),
        ]
    elif normalized_method == "minisign":
        command = [exe, "-V", "-m", str(artifact), "-x", str(signature), "-P", identity.strip()]
    else:
        command = [
            exe,
            "verify-blob",
            "--signature",
            str(signature),
            "--certificate-identity",
            identity.strip(),
            "--certificate-oidc-issuer",
            issuer.strip(),
            str(artifact),
        ]

    run = runner or _default_run
    try:
        completed = run(command, timeout=timeout)
    except FileNotFoundError:
        return _unavailable(normalized_method, f"Verifier executable not found: {exe}")
    except subprocess.TimeoutExpired:
        return _unavailable(
            normalized_method, f"Signature verification timed out after {timeout:g}s."
        )
    except OSError as exc:
        return _unavailable(normalized_method, f"Could not start signature verifier: {exc}")

    stdout = getattr(completed, "stdout", "") or ""
    stderr = getattr(completed, "stderr", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    returncode = int(getattr(completed, "returncode", 1))

    if normalized_method == "gpg":
        observed = _parse_gpg_identity(stdout)
        if returncode != 0 or observed is None:
            detail = (stderr or stdout or f"exit code {returncode}").strip()[:500]
            return DetachedSignatureResult(
                method=normalized_method,
                status="invalid",
                valid=False,
                identity=observed or "",
                detail=f"GPG signature verification failed: {detail}",
            )
        if _normalize(observed) != _normalize(identity):
            return DetachedSignatureResult(
                method=normalized_method,
                status="identity_mismatch",
                valid=False,
                identity=observed,
                detail=(
                    f"GPG signature is valid but was made by {observed}, "
                    f"not the expected identity {identity}."
                ),
            )
        return DetachedSignatureResult(
            method=normalized_method,
            status="valid",
            valid=True,
            identity=observed,
            detail=f"GPG signature valid; signer fingerprint {observed}.",
        )

    if returncode == 0:
        return DetachedSignatureResult(
            method=normalized_method,
            status="valid",
            valid=True,
            identity=identity.strip(),
            issuer=issuer.strip(),
            detail=f"{normalized_method} signature verified for the expected identity.",
        )
    detail = (stderr or stdout or f"exit code {returncode}").strip()[:500]
    return DetachedSignatureResult(
        method=normalized_method,
        status="invalid",
        valid=False,
        identity=identity.strip(),
        issuer=issuer.strip(),
        detail=f"{normalized_method} signature verification failed: {detail}",
    )
