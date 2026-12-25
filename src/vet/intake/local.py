"""Build an Artifact for a local file without copying or executing it.

A scan reads the file in place by default. ``snapshot_to_quarantine`` is the
explicit stronger mode: it streams the local file into quarantine, verifying
that the bytes copied still match the artifact's recorded SHA-256 and size.
"""

from __future__ import annotations

import contextlib
import hmac
from dataclasses import replace
from pathlib import Path

from vet.core.errors import IntakeError
from vet.core.models import Artifact, SourceInfo
from vet.intake.filetype import detect_file_type
from vet.intake.hashing import Hasher, hash_file
from vet.intake.quarantine import Quarantine

_CHUNK_SIZE = 1024 * 1024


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


def snapshot_to_quarantine(artifact: Artifact, quarantine: Quarantine) -> Artifact:
    """Copy a local file into immutable quarantine storage and return a new Artifact.

    The copy is streamed into a temporary incoming file while hashing and
    counting; if the hash or size differs from the artifact that was hashed,
    the snapshot is aborted as incomplete rather than scanning a different
    file. The original local path is retained in provenance.
    """
    original = Path(artifact.path)
    incoming = quarantine.new_incoming_path()
    hasher = Hasher()
    size_bytes = 0
    try:
        try:
            with original.open("rb") as source, incoming.open("xb") as destination:
                while True:
                    chunk = source.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    destination.write(chunk)
                    size_bytes += len(chunk)
        except OSError as exc:
            raise IntakeError(
                f"Could not create a quarantine snapshot of {original}: {exc}"
            ) from exc

        hashes = hasher.hexdigests()
        if size_bytes != artifact.size_bytes or not hmac.compare_digest(
            hashes.sha256, artifact.sha256
        ):
            raise IntakeError(
                "File changed while preparing a quarantine snapshot: "
                f"expected {artifact.size_bytes} bytes / sha256 {artifact.sha256}, "
                f"copied {size_bytes} bytes / sha256 {hashes.sha256}."
            )

        source_info = SourceInfo(local_path=artifact.source.local_path or str(original))
        destination_path, _already_present = quarantine.commit(
            incoming,
            hashes=hashes,
            size_bytes=size_bytes,
            name=artifact.name,
            source=source_info,
        )
    except Exception:
        with contextlib.suppress(OSError):
            if incoming.exists():
                incoming.unlink()
        raise

    return replace(
        artifact,
        path=str(destination_path),
        size_bytes=size_bytes,
        quarantined=True,
        source=source_info,
    )
