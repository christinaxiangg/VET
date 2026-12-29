"""Safe ZIP and tar archive unpacking for scanning.

Extraction never uses ``ZipFile.extractall`` or ``TarFile.extractall``. Every
member name is validated and each regular file is streamed into a fresh
extraction directory with exclusive creation, counting declared and actual
bytes and enforcing configured limits.

Errors fail closed:
  * :class:`ArchiveUnsafeError` / :class:`ArchiveLimitError` -> the caller maps
    them to a HIGH COMPLETE REJECT finding (traversal, absolute paths, drive
    letters/ADS, backslashes, symlinks, hard links, special files, duplicate
    names, size/entry/compression-ratio limits).
  * :class:`ArchiveUnsupportedError` -> the caller maps it to a LOW INCOMPLETE
    finding (7z/rar, encrypted or corrupt archives, non-tar gzip/bzip2/xz,
    unsupported compression).

Partial extraction trees are removed on every failure.
"""

from __future__ import annotations

import contextlib
import logging
import os
import stat
import tarfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from vet.core.config import ArchiveConfig
from vet.core.errors import VetError
from vet.core.models import FileTypeInfo
from vet.intake.quarantine import remove_tree

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 1024 * 1024

_ARCHIVE_KINDS = frozenset({"zip", "7z", "rar", "gzip", "bzip2", "xz"})
_ARCHIVE_EXTENSIONS = frozenset(
    {
        ".zip",
        ".jar",
        ".war",
        ".whl",
        ".apk",
        ".nupkg",
        ".vsix",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".tbz",
        ".tbz2",
        ".xz",
        ".txz",
        ".7z",
        ".rar",
    }
)


def looks_like_archive(
    path: str | Path, file_type: FileTypeInfo | None = None
) -> bool:
    """Return True when the artifact should be treated as an archive candidate.

    This includes recognized archive formats and corrupt archives whose
    extension or magic bytes claim to be an archive, so extraction fails
    closed as incomplete instead of silently reporting "not an archive".
    """
    target = Path(path)
    if file_type is not None:
        if file_type.kind in _ARCHIVE_KINDS:
            return True
        extension = (file_type.extension or "").lower()
    else:
        extension = target.suffix.lower()
    if extension in _ARCHIVE_EXTENSIONS:
        return True
    try:
        if zipfile.is_zipfile(target):
            return True
        return tarfile.is_tarfile(target)
    except OSError:
        return False


class ArchiveError(VetError):
    """Base class for archive unpacking failures."""


class ArchiveUnsafeError(ArchiveError):
    """Archive content is unsafe to extract (traversal, links, special files, duplicates)."""


class ArchiveLimitError(ArchiveError):
    """Archive content exceeds configured entry/size/compression-ratio limits."""


class ArchiveUnsupportedError(ArchiveError):
    """Archive format is unsupported, encrypted or corrupt."""


@dataclass(frozen=True)
class ExtractedEntry:
    """One safely extracted regular file."""

    relative_path: str
    name: str
    path: Path
    size_bytes: int
    container_path: str


def _normalize_member_name(raw_name: str, *, is_dir_hint: bool) -> tuple[list[str], bool]:
    """Validate a member name and return its safe path parts and directory flag."""
    if not isinstance(raw_name, str) or not raw_name:
        raise ArchiveUnsafeError("Archive contains an entry with an empty name.")
    if "\x00" in raw_name:
        raise ArchiveUnsafeError(f"Archive member name contains a NUL byte: {raw_name!r}")
    if "\\" in raw_name:
        raise ArchiveUnsafeError(f"Archive member uses a backslash: {raw_name!r}")
    if ":" in raw_name:
        raise ArchiveUnsafeError(
            f"Archive member contains a drive letter or alternate data stream colon: {raw_name!r}"
        )
    if raw_name.startswith("/"):
        raise ArchiveUnsafeError(f"Archive member uses an absolute path: {raw_name!r}")

    is_dir = raw_name.endswith("/") or is_dir_hint
    trimmed = raw_name.rstrip("/")
    parts: list[str] = []
    for part in trimmed.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ArchiveUnsafeError(f"Archive member traverses upward with '..': {raw_name!r}")
        parts.append(part)
    if not parts:
        if is_dir:
            return [], True
        raise ArchiveUnsafeError(f"Archive member resolves to an empty path: {raw_name!r}")
    return parts, is_dir


def _format_size(value: int, *, plural: bool) -> str:
    """Format a byte limit for diagnostics, adding MiB for large values."""
    unit = "bytes" if plural else "byte"
    text = f"{value:,} {unit}"
    if value >= 1024 * 1024:
        text += f" ({value / (1024 * 1024):.1f} MiB)"
    return text


def _config_hint(config: object, key: str) -> str:
    """Name the config knob that controls a limit when it is available."""
    value = getattr(config, key, None)
    return "" if value is None else f" (archive.{key}={value})"


def _check_declared_size(
    declared_size: int,
    total_declared: int,
    config: ArchiveConfig,
    archive_size: int,
    label: str,
) -> int:
    if declared_size < 0:
        raise ArchiveLimitError(f"Archive member {label!r} declares a negative size.")
    if declared_size > config.max_entry_bytes:
        logger.debug(
            "archive per-entry limit exceeded member=%r declared_size=%d "
            "limit_bytes=%d exceeds=%s",
            label,
            declared_size,
            config.max_entry_bytes,
            declared_size > config.max_entry_bytes,
        )
        limit = _format_size(config.max_entry_bytes, plural=False)
        hint = _config_hint(config, "max_entry_size_mb")
        raise ArchiveLimitError(
            f"Archive member {label!r} declares {_format_size(declared_size, plural=True)}, "
            f"exceeding the {limit} per-entry limit{hint}."
        )
    new_total = total_declared + declared_size
    if new_total > config.max_total_bytes:
        logger.debug(
            "archive total size limit exceeded member=%r declared_total=%d "
            "limit_bytes=%d exceeds=%s",
            label,
            new_total,
            config.max_total_bytes,
            new_total > config.max_total_bytes,
        )
        limit = _format_size(config.max_total_bytes, plural=False)
        hint = _config_hint(config, "max_total_size_mb")
        raise ArchiveLimitError(
            f"Archive declares more than the {limit} total size limit "
            f"at member {label!r}{hint}."
        )
    denominator = max(archive_size, 1)
    ratio_hint = _config_hint(config, "max_compression_ratio")
    if declared_size > config.max_compression_ratio * denominator:
        raise ArchiveLimitError(
            f"Archive member {label!r} declares a compression ratio above "
            f"{config.max_compression_ratio:g} relative to the archive size{ratio_hint}."
        )
    if new_total > config.max_compression_ratio * denominator:
        raise ArchiveLimitError(
            f"Archive total declared size exceeds the {config.max_compression_ratio:g} "
            f"compression ratio limit relative to the archive size{ratio_hint}."
        )
    return new_total


def _check_ratio(total_actual: int, config: ArchiveConfig, archive_size: int, label: str) -> None:
    if total_actual > config.max_compression_ratio * max(archive_size, 1):
        hint = _config_hint(config, "max_compression_ratio")
        raise ArchiveLimitError(
            f"Archive member {label!r} expands beyond the {config.max_compression_ratio:g} "
            f"compression ratio limit relative to the archive size{hint}."
        )


def _prepare_file_target(dest_dir: Path, parts: list[str]) -> Path:
    current = dest_dir
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink():
            raise ArchiveUnsafeError(f"Archive member path traverses a symbolic link: {'/'.join(parts)!r}")
        if current.exists():
            if not current.is_dir():
                raise ArchiveUnsafeError(
                    f"Archive member path conflicts with an existing file: {'/'.join(parts)!r}"
                )
        else:
            try:
                current.mkdir(mode=0o700)
            except FileExistsError as exc:
                raise ArchiveUnsafeError(
                    f"Archive member path conflicts with an existing entry: {'/'.join(parts)!r}"
                ) from exc
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(current, 0o700)
    target = current / parts[-1]
    if target.is_symlink() or target.exists():
        raise ArchiveUnsafeError(
            f"Archive member collides with an existing file: {'/'.join(parts)!r}"
        )
    return target


def _extract_member(
    dest_dir: Path,
    parts: list[str],
    *,
    source_factory: Callable[[], IO[bytes]],
    declared_size: int,
    config: ArchiveConfig,
    archive_size: int,
    total_declared: int,
    total_actual: int,
    label: str,
) -> tuple[ExtractedEntry, int, int]:
    relative = "/".join(parts)
    new_declared = _check_declared_size(
        declared_size, total_declared, config, archive_size, label
    )
    target = _prepare_file_target(dest_dir, parts)
    actual = 0
    try:
        with target.open("xb") as out, source_factory() as source:
            while True:
                chunk = source.read(_CHUNK_SIZE)
                if not chunk:
                    break
                actual += len(chunk)
                if actual > config.max_entry_bytes:
                    limit = _format_size(config.max_entry_bytes, plural=False)
                    hint = _config_hint(config, "max_entry_size_mb")
                    raise ArchiveLimitError(
                        f"Archive member {label!r} expands beyond the "
                        f"{limit} per-entry limit{hint}."
                    )
                new_total = total_actual + actual
                if new_total > config.max_total_bytes:
                    limit = _format_size(config.max_total_bytes, plural=False)
                    hint = _config_hint(config, "max_total_size_mb")
                    raise ArchiveLimitError(
                        f"Archive expands beyond the {limit} total size limit{hint}."
                    )
                _check_ratio(actual, config, archive_size, label)
                _check_ratio(new_total, config, archive_size, label)
                out.write(chunk)
    except FileExistsError as exc:
        raise ArchiveUnsafeError(
            f"Archive member collides with an existing file: {relative!r}"
        ) from exc
    except ArchiveError:
        raise
    except Exception as exc:
        raise ArchiveUnsupportedError(
            f"Could not read archive member {label!r}: {type(exc).__name__}: {exc}"
        ) from exc
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(target, 0o444)
    entry = ExtractedEntry(
        relative_path=relative,
        name=parts[-1],
        path=target,
        size_bytes=actual,
        container_path=relative,
    )
    return entry, new_declared, total_actual + actual


def _zip_is_dir(info: zipfile.ZipInfo, file_type: int) -> bool:
    if file_type == stat.S_IFDIR:
        return True
    if file_type == stat.S_IFREG:
        return False
    # MS-DOS directory attribute bit.
    if info.external_attr & 0x10:
        return True
    if file_type == 0:
        return info.is_dir()
    return False


def _extract_zip(
    archive: Path, dest_dir: Path, config: ArchiveConfig, archive_size: int
) -> list[ExtractedEntry]:
    entries: list[ExtractedEntry] = []
    seen: set[str] = set()
    count = 0
    total_declared = 0
    total_actual = 0
    try:
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                count += 1
                if count > config.max_entries:
                    raise ArchiveLimitError(
                        f"Archive has more than the {config.max_entries} entry limit."
                    )
                label = info.filename
                if info.flag_bits & 0x1:
                    raise ArchiveUnsupportedError(
                        f"Encrypted ZIP member is not supported: {label!r}"
                    )
                mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(mode) if mode else 0
                if file_type == stat.S_IFLNK:
                    raise ArchiveUnsafeError(
                        f"Archive contains a symbolic link: {label!r}"
                    )
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ArchiveUnsafeError(
                        f"Archive contains a special file: {label!r}"
                    )
                is_dir_hint = _zip_is_dir(info, file_type)
                parts, is_dir = _normalize_member_name(label, is_dir_hint=is_dir_hint)
                key = "/".join(parts).casefold()
                if key:
                    if key in seen:
                        raise ArchiveUnsafeError(
                            f"Archive contains a duplicate member name: {'/'.join(parts)!r}"
                        )
                    seen.add(key)
                if is_dir or info.is_dir():
                    continue
                entry, total_declared, total_actual = _extract_member(
                    dest_dir,
                    parts,
                    source_factory=lambda item=info: bundle.open(item, "r"),
                    declared_size=info.file_size,
                    config=config,
                    archive_size=archive_size,
                    total_declared=total_declared,
                    total_actual=total_actual,
                    label=label,
                )
                entries.append(entry)
    except zipfile.BadZipFile as exc:
        raise ArchiveUnsupportedError(f"Corrupt or unreadable ZIP archive: {exc}") from exc
    except (zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, OSError) as exc:
        raise ArchiveUnsupportedError(f"Unsupported or corrupt ZIP archive: {exc}") from exc
    return entries


def _extract_tar_members(
    bundle: tarfile.TarFile,
    dest_dir: Path,
    config: ArchiveConfig,
    archive_size: int,
) -> list[ExtractedEntry]:
    entries: list[ExtractedEntry] = []
    seen: set[str] = set()
    count = 0
    total_declared = 0
    total_actual = 0
    for member in bundle:
        count += 1
        if count > config.max_entries:
            raise ArchiveLimitError(
                f"Archive has more than the {config.max_entries} entry limit."
            )
        label = member.name
        if member.issym():
            raise ArchiveUnsafeError(f"Archive contains a symbolic link: {label!r}")
        if member.islnk():
            raise ArchiveUnsafeError(f"Archive contains a hard link: {label!r}")
        if not (member.isreg() or member.isdir()):
            raise ArchiveUnsafeError(f"Archive contains a special file: {label!r}")
        parts, is_dir = _normalize_member_name(label, is_dir_hint=member.isdir())
        key = "/".join(parts).casefold()
        if key:
            if key in seen:
                raise ArchiveUnsafeError(
                    f"Archive contains a duplicate member name: {'/'.join(parts)!r}"
                )
            seen.add(key)
        if is_dir or member.isdir():
            continue

        def _source(item: tarfile.TarInfo = member) -> IO[bytes]:
            stream = bundle.extractfile(item)
            if stream is None:
                raise ArchiveUnsupportedError(
                    f"Could not read archive member {item.name!r}"
                )
            return stream

        entry, total_declared, total_actual = _extract_member(
            dest_dir,
            parts,
            source_factory=_source,
            declared_size=member.size,
            config=config,
            archive_size=archive_size,
            total_declared=total_declared,
            total_actual=total_actual,
            label=label,
        )
        entries.append(entry)
    return entries


def _extract_tar(
    archive: Path, dest_dir: Path, config: ArchiveConfig, archive_size: int
) -> list[ExtractedEntry]:
    try:
        with tarfile.open(archive, mode="r:*") as bundle:
            try:
                return _extract_tar_members(bundle, dest_dir, config, archive_size)
            except ArchiveError:
                raise
            except Exception as exc:  # noqa: BLE001 - tar decompression errors vary by format
                raise ArchiveUnsupportedError(
                    f"Corrupt or unreadable archive {archive.name}: "
                    f"{type(exc).__name__}: {exc}"
                ) from exc
    except ArchiveError:
        raise
    except Exception as exc:  # noqa: BLE001 - any open failure means unsupported/corrupt
        raise ArchiveUnsupportedError(
            f"Unsupported, encrypted or corrupt archive {archive.name}: {exc}"
        ) from exc


def extract_archive(
    archive_path: str | Path,
    dest_dir: str | Path,
    config: ArchiveConfig | None = None,
) -> list[ExtractedEntry]:
    """Safely extract a ZIP or tar archive into ``dest_dir``.

    ``dest_dir`` should be a fresh directory. It is created if missing and the
    whole tree is removed if extraction fails.
    """
    archive = Path(archive_path)
    destination = Path(dest_dir)
    limits = config or ArchiveConfig()
    if not archive.is_file():
        raise ArchiveUnsupportedError(f"Archive not found: {archive}")
    try:
        archive_size = archive.stat().st_size
    except OSError as exc:
        raise ArchiveUnsupportedError(f"Cannot stat archive {archive}: {exc}") from exc

    try:
        destination.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(destination, 0o700)
        if zipfile.is_zipfile(archive):
            return _extract_zip(archive, destination, limits, archive_size)
        return _extract_tar(archive, destination, limits, archive_size)
    except ArchiveError:
        remove_tree(destination)
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed on any extraction failure
        remove_tree(destination)
        raise ArchiveUnsupportedError(
            f"Archive could not be unpacked safely: {type(exc).__name__}: {exc}"
        ) from exc
