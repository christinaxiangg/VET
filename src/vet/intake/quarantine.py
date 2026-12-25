"""Quarantine: a user-only directory holding downloaded files read-only.

Layout::

    <root>/files/<sha256>        the artifact (read-only, no execute bit)
    <root>/meta/<sha256>.json    provenance sidecar written at download time
    <root>/.incoming/            partial downloads, removed after commit
    <root>/.extracted/<sha256>/<nonce>/  safe archive extraction (read-only files)

Permissions:
  * Windows: inherited ACEs are removed with icacls and only the current user
    is granted full control of the root; children inherit that single ACE.
  * POSIX: directories are chmod 700; files are stored 0444.

Nothing in quarantine is ever executed by vet.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from vet.core.errors import QuarantineError
from vet.core.models import SourceInfo, to_iso, utc_now
from vet.intake.hashing import Hashes


def _icacls_executable() -> str:
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    candidate = Path(system_root) / "System32" / "icacls.exe"
    return str(candidate) if candidate.is_file() else "icacls"


def harden_directory(path: Path) -> None:
    """Restrict a directory so only the current user can access it."""
    path = Path(path)
    if os.name == "nt":
        user = os.environ.get("USERNAME", "").strip()
        domain = os.environ.get("USERDOMAIN", "").strip()
        if not user:
            raise QuarantineError("Cannot restrict quarantine permissions: USERNAME is not set.")
        principal = f"{domain}\\{user}" if domain else user
        icacls = _icacls_executable()
        try:
            result = subprocess.run(
                [icacls, str(path), "/inheritance:r", "/grant:r", f"{principal}:(OI)(CI)F"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "").strip()
                raise QuarantineError(
                    f"Failed to restrict permissions on {path} (icacls exit {result.returncode}): {detail}"
                )
            listing = subprocess.run(
                [icacls, str(path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise QuarantineError(f"Failed to restrict permissions on {path}: {exc}") from exc
        if listing.returncode != 0:
            detail = (listing.stderr or listing.stdout or "").strip()
            raise QuarantineError(
                f"Failed to verify permissions on {path} (icacls exit "
                f"{listing.returncode}): {detail}"
            )
        if "(I)" in listing.stdout:
            raise QuarantineError(
                f"Permissions on {path} still contain inherited entries after hardening."
            )
    else:
        try:
            os.chmod(path, 0o700)
        except OSError as exc:
            raise QuarantineError(f"Failed to restrict permissions on {path}: {exc}") from exc


def remove_tree(path: str | Path) -> None:
    """Best-effort removal of a tree that may contain read-only files."""
    target = Path(path)
    if target.is_symlink() or target.is_file():
        with contextlib.suppress(OSError):
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        with contextlib.suppress(OSError):
            target.unlink()
        return
    if not target.exists():
        return

    def _on_error(func: Any, failed_path: str, _exc: Any) -> None:
        with contextlib.suppress(OSError):
            os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
        with contextlib.suppress(OSError):
            func(failed_path)

    with contextlib.suppress(OSError):
        shutil.rmtree(target, onerror=_on_error)


@dataclass(frozen=True)
class QuarantineEntry:
    sha256: str
    sha1: str
    md5: str
    size_bytes: int
    name: str
    source: SourceInfo
    quarantined_at: datetime
    file_path: Path

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "size_bytes": self.size_bytes,
            "name": self.name,
            "source": self.source.to_dict(),
            "quarantined_at": to_iso(self.quarantined_at),
            "quarantine_path": str(self.file_path),
        }


class Quarantine:
    """Hash-addressed, read-only storage for downloaded artifacts."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    @property
    def files_dir(self) -> Path:
        return self.root / "files"

    @property
    def meta_dir(self) -> Path:
        return self.root / "meta"

    @property
    def incoming_dir(self) -> Path:
        return self.root / ".incoming"

    @property
    def extracted_dir(self) -> Path:
        return self.root / ".extracted"

    def new_extraction_dir(self, parent_sha256: str) -> Path:
        """Create a fresh extraction directory for one archive scan."""
        self.ensure()
        parent = self.extracted_dir / parent_sha256
        try:
            parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(parent, 0o700)
            candidate = parent / uuid.uuid4().hex
            candidate.mkdir(mode=0o700)
            if os.name != "nt":
                os.chmod(candidate, 0o700)
        except OSError as exc:
            raise QuarantineError(
                f"Cannot create archive extraction directory under {parent}: {exc}"
            ) from exc
        return candidate

    def ensure(self) -> None:
        """Create the quarantine tree and restrict it to the current user."""
        try:
            self.root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise QuarantineError(f"Cannot create quarantine directory {self.root}: {exc}") from exc
        # Harden the root first so every child directory inherits the restricted ACL.
        harden_directory(self.root)
        for directory in (self.files_dir, self.meta_dir, self.incoming_dir):
            try:
                directory.mkdir(exist_ok=True)
            except OSError as exc:
                raise QuarantineError(f"Cannot create {directory}: {exc}") from exc
            if os.name != "nt":
                os.chmod(directory, 0o700)

    def new_incoming_path(self) -> Path:
        """Return a fresh temporary path for a download in progress."""
        self.ensure()
        return self.incoming_dir / f"{uuid.uuid4().hex}.part"

    def commit(
        self,
        incoming: Path,
        *,
        hashes: Hashes,
        size_bytes: int,
        name: str,
        source: SourceInfo,
        now: datetime | None = None,
    ) -> tuple[Path, bool]:
        """Move a finished download into place.

        Returns (quarantine_path, already_present). If a file with the same
        SHA-256 is already quarantined, the existing file and metadata are
        kept and the incoming file is discarded.
        """
        self.ensure()
        destination = self.files_dir / hashes.sha256
        meta_path = self.meta_dir / f"{hashes.sha256}.json"
        already_present = destination.exists()
        if already_present:
            if not meta_path.is_file():
                # A previous commit moved the file into place but failed before
                # writing its sidecar. Repair the orphan so provenance exists.
                try:
                    os.chmod(destination, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
                    self._write_metadata(
                        QuarantineEntry(
                            sha256=hashes.sha256,
                            sha1=hashes.sha1,
                            md5=hashes.md5,
                            size_bytes=size_bytes,
                            name=name,
                            source=source,
                            quarantined_at=now or utc_now(),
                            file_path=destination,
                        )
                    )
                except OSError as exc:
                    raise QuarantineError(
                        f"Failed to repair quarantine metadata for {hashes.sha256}: {exc}"
                    ) from exc
            incoming.unlink(missing_ok=True)
            return destination, True

        timestamp = now or utc_now()
        try:
            os.replace(incoming, destination)
            os.chmod(destination, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            entry = QuarantineEntry(
                sha256=hashes.sha256,
                sha1=hashes.sha1,
                md5=hashes.md5,
                size_bytes=size_bytes,
                name=name,
                source=source,
                quarantined_at=timestamp,
                file_path=destination,
            )
            self._write_metadata(entry)
        except OSError as exc:
            # Roll the file back so we never leave an artifact without a sidecar.
            # Clear the read-only bit first: Windows refuses to unlink it otherwise.
            with contextlib.suppress(OSError):
                os.chmod(destination, stat.S_IWRITE | stat.S_IREAD)
            with contextlib.suppress(OSError):
                destination.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                (self.meta_dir / f"{hashes.sha256}.json.tmp").unlink(missing_ok=True)
            raise QuarantineError(f"Failed to store artifact in quarantine: {exc}") from exc
        return destination, False

    def _write_metadata(self, entry: QuarantineEntry) -> None:
        self.meta_dir.mkdir(exist_ok=True)
        meta_path = self.meta_dir / f"{entry.sha256}.json"
        temp_path = meta_path.with_suffix(".json.tmp")
        payload = entry.to_dict()
        payload.pop("quarantine_path", None)
        temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temp_path, meta_path)

    def read_entry(self, sha256: str) -> QuarantineEntry | None:
        """Read the provenance sidecar for a quarantined hash, if present."""
        meta_path = self.meta_dir / f"{sha256}.json"
        if not meta_path.is_file():
            return None
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            return QuarantineEntry(
                sha256=str(data["sha256"]),
                sha1=str(data["sha1"]),
                md5=str(data["md5"]),
                size_bytes=int(data["size_bytes"]),
                name=str(data["name"]),
                source=SourceInfo.from_dict(data.get("source") or {}),
                quarantined_at=datetime.fromisoformat(str(data["quarantined_at"]).replace("Z", "+00:00")),
                file_path=self.files_dir / str(data["sha256"]),
            )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise QuarantineError(f"Corrupt quarantine metadata {meta_path}: {exc}") from exc

    def list_entries(self) -> list[QuarantineEntry]:
        """List all quarantined entries, newest first."""
        if not self.meta_dir.is_dir():
            return []
        entries = []
        for meta_path in sorted(self.meta_dir.glob("*.json")):
            entry = self.read_entry(meta_path.stem)
            if entry is not None:
                entries.append(entry)
        entries.sort(key=lambda item: item.quarantined_at, reverse=True)
        return entries
