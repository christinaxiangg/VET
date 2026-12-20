"""Windows Authenticode and version-resource inspection.

Uses Windows PowerShell's Get-AuthenticodeSignature, which checks the
signature against the local certificate chain and reports whether the file
was modified after signing. On non-Windows platforms the inspection reports
status "Unsupported", and trust verification fails closed.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

INSPECTION_UNSUPPORTED = "Unsupported"
INSPECTION_ERROR = "Error"

_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$p = $env:VET_INSPECT_PATH
$item = Get-Item -LiteralPath $p
$sig = Get-AuthenticodeSignature -LiteralPath $p
$cert = $sig.SignerCertificate
$ts = $sig.TimeStamperCertificate
$vi = $item.VersionInfo
$subject = ''
$thumb = ''
$issuer = ''
$tsSubject = ''
if ($cert) {
  $subject = [string]$cert.Subject
  $thumb = [string]$cert.Thumbprint
  $issuer = [string]$cert.Issuer
}
if ($ts) { $tsSubject = [string]$ts.Subject }
$isOs = $false
if ($sig.PSObject.Properties['IsOSBinary']) { $isOs = [bool]$sig.IsOSBinary }
$out = [ordered]@{
  status = [string]$sig.Status
  status_message = [string]$sig.StatusMessage
  signature_type = [string]$sig.SignatureType
  signer_subject = $subject
  signer_thumbprint = $thumb
  signer_issuer = $issuer
  timestamper_subject = $tsSubject
  is_os_binary = $isOs
  company = [string]$vi.CompanyName
  description = [string]$vi.FileDescription
  product_version = [string]$vi.ProductVersion
  file_version = [string]$vi.FileVersion
  file_size = [long]$item.Length
}
$out | ConvertTo-Json -Compress
"""


@dataclass(frozen=True)
class FileSignatureInfo:
    """What Windows reports about a PE file's signature and version metadata."""

    status: str
    status_message: str = ""
    signature_type: str = ""
    signer_subject: str = ""
    signer_thumbprint: str = ""
    signer_issuer: str = ""
    timestamper_subject: str = ""
    is_os_binary: bool | None = None
    company: str = ""
    description: str = ""
    product_version: str = ""
    file_version: str = ""
    file_size: int | None = None
    error: str = ""


def _error(message: str) -> FileSignatureInfo:
    return FileSignatureInfo(status=INSPECTION_ERROR, error=message)


def inspect_pe_windows(
    path: str | Path,
    *,
    timeout: float = 30.0,
    powershell: str = "powershell.exe",
) -> FileSignatureInfo:
    """Inspect a PE file's Authenticode signature and version resources."""
    if sys.platform != "win32":
        return FileSignatureInfo(
            status=INSPECTION_UNSUPPORTED,
            error="Authenticode inspection is only available on Windows.",
        )

    target = Path(path)
    if not target.is_file():
        return _error(f"File not found: {target}")

    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    env = dict(os.environ)
    env["VET_INSPECT_PATH"] = str(target)
    try:
        completed = subprocess.run(
            [
                powershell,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ],
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except FileNotFoundError:
        return _error(f"PowerShell executable not found: {powershell}")
    except subprocess.TimeoutExpired:
        return _error(f"Signature inspection timed out after {timeout:g}s.")
    except OSError as exc:
        return _error(f"Could not start PowerShell: {exc}")

    stdout = completed.stdout.decode("utf-8-sig", errors="replace").strip()
    stderr = completed.stderr.decode("utf-8-sig", errors="replace").strip()
    if completed.returncode != 0 or not stdout:
        detail = stderr or stdout or f"exit code {completed.returncode}"
        return _error(f"PowerShell inspection failed: {detail[:500]}")
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return _error(f"Could not parse PowerShell output: {exc}")
    if not isinstance(data, dict):
        return _error("PowerShell returned unexpected output.")

    def text(key: str) -> str:
        value = data.get(key)
        return "" if value is None else str(value).strip()

    file_size = data.get("file_size")
    return FileSignatureInfo(
        status=text("status") or INSPECTION_ERROR,
        status_message=text("status_message"),
        signature_type=text("signature_type"),
        signer_subject=text("signer_subject"),
        signer_thumbprint=text("signer_thumbprint").replace(" ", "").upper(),
        signer_issuer=text("signer_issuer"),
        timestamper_subject=text("timestamper_subject"),
        is_os_binary=bool(data.get("is_os_binary")) if "is_os_binary" in data else None,
        company=text("company"),
        description=text("description"),
        product_version=text("product_version"),
        file_version=text("file_version"),
        file_size=int(file_size) if isinstance(file_size, (int, float)) else None,
    )
