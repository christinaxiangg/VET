"""Owner-only permission hardening for local state directories and files.

Windows: inherited ACEs are removed with ``icacls`` and only the current user
is granted access (``(OI)(CI)F`` for directories so children inherit the
single entry, ``F`` for files). The resulting ACL is re-read and must contain
no inherited ``(I)`` entries.

POSIX: directories are ``0700`` and files are ``0600``.

Hardening failures raise :class:`PermissionHardeningError`; callers translate
them to their own user-facing error and fail closed rather than continuing
with weaker permissions.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

from vet.core.errors import VetError

_ICACLS_TIMEOUT_SECONDS = 30


class PermissionHardeningError(VetError):
    """A directory or file could not be restricted to the current user."""


def icacls_executable() -> str:
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    candidate = Path(system_root) / "System32" / "icacls.exe"
    return str(candidate) if candidate.is_file() else "icacls"


def _windows_principal() -> str:
    user = os.environ.get("USERNAME", "").strip()
    domain = os.environ.get("USERDOMAIN", "").strip()
    if not user:
        raise PermissionHardeningError("Cannot restrict permissions: USERNAME is not set.")
    return f"{domain}\\{user}" if domain else user


def _harden_windows(path: Path, *, directory: bool) -> None:
    principal = _windows_principal()
    grant = f"{principal}:(OI)(CI)F" if directory else f"{principal}:F"
    icacls = icacls_executable()
    try:
        result = subprocess.run(
            [icacls, str(path), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            timeout=_ICACLS_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise PermissionHardeningError(
                f"Failed to restrict permissions on {path} "
                f"(icacls exit {result.returncode}): {detail}"
            )
        listing = subprocess.run(
            [icacls, str(path)],
            capture_output=True,
            text=True,
            timeout=_ICACLS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PermissionHardeningError(
            f"Failed to restrict permissions on {path}: {exc}"
        ) from exc
    if listing.returncode != 0:
        detail = (listing.stderr or listing.stdout or "").strip()
        raise PermissionHardeningError(
            f"Failed to verify permissions on {path} "
            f"(icacls exit {listing.returncode}): {detail}"
        )
    if "(I)" in listing.stdout:
        raise PermissionHardeningError(
            f"Permissions on {path} still contain inherited entries after hardening."
        )


def _harden_posix(path: Path, *, directory: bool) -> None:
    mode = 0o700 if directory else 0o600
    try:
        os.chmod(path, mode)
    except OSError as exc:
        raise PermissionHardeningError(
            f"Failed to restrict permissions on {path}: {exc}"
        ) from exc
    try:
        observed = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise PermissionHardeningError(
            f"Failed to verify permissions on {path}: {exc}"
        ) from exc
    if observed & 0o077:
        raise PermissionHardeningError(
            f"Permissions on {path} are still group/world accessible "
            f"({observed:o}) after hardening."
        )


def harden_directory(path: str | Path) -> None:
    """Restrict a directory so only the current user can access it."""
    target = Path(path)
    if os.name == "nt":
        _harden_windows(target, directory=True)
    else:
        _harden_posix(target, directory=True)


def harden_file(path: str | Path) -> None:
    """Restrict a regular file so only the current user can access it."""
    target = Path(path)
    if os.name == "nt":
        _harden_windows(target, directory=False)
    else:
        _harden_posix(target, directory=False)
