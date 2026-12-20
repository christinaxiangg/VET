"""SHA-256, SHA-1 and MD5 hashing.

SHA-256 is the identity of an artifact. SHA-1 and MD5 are computed only
because some reputation services index by them; they are never used for
trust decisions.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

_CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class Hashes:
    sha256: str
    sha1: str
    md5: str

    def to_dict(self) -> dict[str, str]:
        return {"sha256": self.sha256, "sha1": self.sha1, "md5": self.md5}


class Hasher:
    """Incremental hasher, used while streaming a download to disk."""

    def __init__(self) -> None:
        self._sha256 = hashlib.sha256()
        self._sha1 = hashlib.sha1()
        self._md5 = hashlib.md5()

    def update(self, data: bytes) -> None:
        self._sha256.update(data)
        self._sha1.update(data)
        self._md5.update(data)

    def hexdigests(self) -> Hashes:
        return Hashes(
            sha256=self._sha256.hexdigest(),
            sha1=self._sha1.hexdigest(),
            md5=self._md5.hexdigest(),
        )


def hash_file(path: str | Path, chunk_size: int = _CHUNK_SIZE) -> Hashes:
    """Hash a file by reading it; the file is never modified or executed."""
    hasher = Hasher()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigests()


def hash_bytes(data: bytes) -> Hashes:
    hasher = Hasher()
    hasher.update(data)
    return hasher.hexdigests()
