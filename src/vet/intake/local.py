"""Build an Artifact for a local file without copying or executing it."""

from __future__ import annotations

from pathlib import Path

from vet.core.errors import IntakeError
from vet.core.models import Artifact, SourceInfo
from vet.intake.filetype import detect_file_type
from vet.intake.hashing import hash_file


def build_local_artifact(path: str | Path) -> Artifact:
    """Hash, classify and describe a local file. The file is opened read-only."""
    candidate = Path(path).expanduser()
    if not candidate.exists():
        raise IntakeError(f"File not found: {candidate}")
    if not candidate.is_file():
        raise IntakeError(f"Not a regular file: {candidate}")
    resolved = candidate.resolve()
    try:
        stat_result = resolved.stat()
        hashes = hash_file(resolved)
        file_type = detect_file_type(resolved, resolved.name)
    except OSError as exc:
        raise IntakeError(f"Cannot read {resolved}: {exc}") from exc
    return Artifact(
        path=str(resolved),
        name=resolved.name,
        size_bytes=stat_result.st_size,
        sha256=hashes.sha256,
        sha1=hashes.sha1,
        md5=hashes.md5,
        file_type=file_type,
        source=SourceInfo(local_path=str(resolved)),
        quarantined=False,
    )
