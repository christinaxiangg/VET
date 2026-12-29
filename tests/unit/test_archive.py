from __future__ import annotations

import gzip
import io
import logging
import lzma
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import pytest

from vet.core.config import ArchiveConfig
from vet.intake.archive import (
    ArchiveLimitError,
    ArchiveUnsafeError,
    ArchiveUnsupportedError,
    _extract_member,
    _normalize_member_name,
    extract_archive,
    looks_like_archive,
)


def zip_bytes(
    entries: list[tuple[str, bytes]], *, compression: int = zipfile.ZIP_STORED
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as bundle:
        for name, data in entries:
            bundle.writestr(name, data)
    return buffer.getvalue()


def tar_bytes(items: list[tuple], *, mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as bundle:
        for item in items:
            kind = item[0]
            name = item[1]
            info = tarfile.TarInfo(name)
            info.mode = 0o644
            info.mtime = 1_700_000_000
            if kind == "file":
                data = item[2]
                info.size = len(data)
                bundle.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                bundle.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = item[2]
                bundle.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = item[2]
                bundle.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                bundle.addfile(info)
            elif kind == "char":
                info.type = tarfile.CHRTYPE
                info.devmajor = 1
                info.devminor = 3
                bundle.addfile(info)
            else:  # pragma: no cover - test helper misuse
                raise AssertionError(f"unknown tar item kind {kind!r}")
    return buffer.getvalue()


def write_archive(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def extract_to(tmp_path: Path, name: str, data: bytes, config=None):
    archive = write_archive(tmp_path, name, data)
    dest = tmp_path / "out"
    entries = extract_archive(archive, dest, config)
    return entries, dest


def zip_with_external_attr(name: str, data: bytes, external_attr: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        info = zipfile.ZipInfo(name)
        info.external_attr = external_attr
        bundle.writestr(info, data)
    return buffer.getvalue()


# ------------------------------------------------------------- safe extraction
def test_extract_zip_nested_files_are_written_with_metadata(tmp_path):
    data = zip_bytes(
        [
            ("dir/", b""),
            ("dir/a.txt", b"alpha"),
            ("./top.txt", b"top"),
            ("nested//deep/b.bin", b"\x00\x01\x02"),
        ],
        compression=zipfile.ZIP_DEFLATED,
    )
    entries, dest = extract_to(tmp_path, "bundle.zip", data)
    assert dest.is_dir()
    assert [(e.relative_path, e.name, e.size_bytes, e.container_path) for e in entries] == [
        ("dir/a.txt", "a.txt", 5, "dir/a.txt"),
        ("top.txt", "top.txt", 3, "top.txt"),
        ("nested/deep/b.bin", "b.bin", 3, "nested/deep/b.bin"),
    ]
    assert (dest / "dir" / "a.txt").read_bytes() == b"alpha"
    assert (dest / "top.txt").read_bytes() == b"top"
    assert (dest / "nested" / "deep" / "b.bin").read_bytes() == b"\x00\x01\x02"
    for entry in entries:
        assert entry.path == dest / PurePosixPath(entry.relative_path)
        assert entry.path.is_file()
        assert entry.path.read_bytes() == (dest / entry.relative_path).read_bytes()
    # Directory members are validated and skipped, not materialized as empty files.
    assert not (dest / "dir").is_file()


def test_extract_tar_variants(tmp_path):
    items = [
        ("dir", "pkg/"),
        ("file", "pkg/a.txt", b"alpha"),
        ("file", "./pkg/b.txt", b"bravo"),
        ("dir", "./empty/"),
    ]
    for index, (suffix, mode) in enumerate(
        [(".tar", "w"), (".tar.gz", "w:gz"), (".tar.bz2", "w:bz2"), (".tar.xz", "w:xz")]
    ):
        case_dir = tmp_path / f"case{index}"
        case_dir.mkdir()
        entries, dest = extract_to(
            case_dir, f"bundle{suffix}", tar_bytes(items, mode=mode)
        )
        assert [(e.relative_path, e.size_bytes) for e in entries] == [
            ("pkg/a.txt", 5),
            ("pkg/b.txt", 5),
        ]
        assert (dest / "pkg" / "a.txt").read_bytes() == b"alpha"
        assert (dest / "pkg" / "b.txt").read_bytes() == b"bravo"
        assert all(e.path.is_file() for e in entries)


def test_extract_empty_zip_succeeds_with_no_entries(tmp_path):
    entries, dest = extract_to(tmp_path, "empty.zip", zip_bytes([]))
    assert entries == []
    assert dest.is_dir()


def test_extract_zip_directory_mode_is_skipped(tmp_path):
    data = zip_with_external_attr("folder/", b"", (stat.S_IFDIR | 0o755) << 16)
    entries, dest = extract_to(tmp_path, "dirs.zip", data)
    assert entries == []
    assert dest.is_dir()


# ------------------------------------------------------------ path traversal
@pytest.mark.parametrize(
    ("name", "is_dir_hint", "message"),
    [
        ("", False, "empty name"),
        ("a\x00b", False, "NUL byte"),
        ("a\\b.txt", False, "backslash"),
        ("C:/evil.txt", False, "colon"),
        ("a:b.txt", False, "colon"),
        ("file.txt:stream", False, "colon"),
        ("/absolute.txt", False, "absolute path"),
        ("../evil.txt", False, "traverses upward"),
        ("a/../../evil.txt", False, "traverses upward"),
        ("a/..", False, "traverses upward"),
        (".", False, "empty path"),
        ("..", True, "traverses upward"),
    ],
)
def test_normalize_member_name_rejects_unsafe_names(name, is_dir_hint, message):
    with pytest.raises(ArchiveUnsafeError, match=message):
        _normalize_member_name(name, is_dir_hint=is_dir_hint)


def test_normalize_member_name_cleans_safe_paths():
    assert _normalize_member_name("./dir//file.txt", is_dir_hint=False) == (
        ["dir", "file.txt"],
        False,
    )
    assert _normalize_member_name("dir/", is_dir_hint=False) == (["dir"], True)
    assert _normalize_member_name("file", is_dir_hint=True) == (["file"], True)
    assert _normalize_member_name(".", is_dir_hint=True) == ([], True)
    assert _normalize_member_name("././", is_dir_hint=False) == ([], True)
    assert _normalize_member_name("a/./b", is_dir_hint=False) == (["a", "b"], False)


@pytest.mark.parametrize(
    "name",
    ["../evil.txt", "a/../../evil.txt", "/absolute.txt", "C:/evil.txt", "a:b.txt"],
)
def test_extract_zip_rejects_unsafe_member_names_and_cleans_up(tmp_path, name):
    data = zip_bytes([("good.txt", b"good"), (name, b"evil")])
    archive = write_archive(tmp_path, "unsafe.zip", data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError):
        extract_archive(archive, dest)
    assert not dest.exists()
    assert not (tmp_path / "evil.txt").exists()
    assert not (tmp_path / "absolute.txt").exists()


@pytest.mark.parametrize(
    "name", ["../evil.txt", "/absolute.txt", "C:/evil.txt", "a\\b.txt", "a:b.txt"]
)
def test_extract_tar_rejects_unsafe_member_names_and_cleans_up(tmp_path, name):
    data = tar_bytes([("file", "good.txt", b"good"), ("file", name, b"evil")])
    archive = write_archive(tmp_path, "unsafe.tar", data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError):
        extract_archive(archive, dest)
    assert not dest.exists()


def test_extract_zip_rejects_nul_member_name(tmp_path):
    # Craft a ZIP whose raw stored name contains a NUL; the validator sees the
    # name before any filesystem operation.
    data = bytearray(zip_bytes([("safe.txt", b"x")]))
    local = data.find(b"PK\x03\x04")
    assert local >= 0
    data[local + 30 : local + 38] = b"a\x00b.txt\x00"
    # This hand-edited archive is intentionally malformed as a whole; what
    # matters is that no unsafe extraction happens.
    archive = tmp_path / "nul.zip"
    archive.write_bytes(bytes(data))
    dest = tmp_path / "out"
    with pytest.raises((ArchiveUnsafeError, ArchiveUnsupportedError)):
        extract_archive(archive, dest)
    assert not dest.exists()


# ----------------------------------------------------- links and special files
def test_extract_zip_rejects_symlink_member(tmp_path):
    data = zip_with_external_attr("link", b"/etc/passwd", (stat.S_IFLNK | 0o777) << 16)
    archive = write_archive(tmp_path, "link.zip", data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError, match="symbolic link"):
        extract_archive(archive, dest)
    assert not dest.exists()


@pytest.mark.parametrize("file_type", [stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK])
def test_extract_zip_rejects_special_member(tmp_path, file_type):
    data = zip_with_external_attr("special", b"", (file_type | 0o644) << 16)
    archive = write_archive(tmp_path, "special.zip", data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError, match="special file"):
        extract_archive(archive, dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("item", "message"),
    [
        (("symlink", "link", "target.txt"), "symbolic link"),
        (("hardlink", "hard", "target.txt"), "hard link"),
        (("fifo", "pipe"), "special file"),
        (("char", "device"), "special file"),
    ],
)
def test_extract_tar_rejects_links_and_special_members(tmp_path, item, message):
    data = tar_bytes([("file", "target.txt", b"target"), item])
    archive = write_archive(tmp_path, "link.tar", data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError, match=message):
        extract_archive(archive, dest)
    assert not dest.exists()


# ----------------------------------------------------- duplicates and collisions
@pytest.mark.parametrize(
    ("first", "second"),
    [("a.txt", "a.txt"), ("A.TXT", "a.txt"), ("Dir/File.bin", "dir/file.bin")],
)
def test_zip_duplicate_member_names_casefolded_are_rejected(tmp_path, first, second):
    archive = write_archive(
        tmp_path, "dup.zip", zip_bytes([(first, b"1"), (second, b"2")])
    )
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError, match="duplicate member name"):
        extract_archive(archive, dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("first", "second"),
    [("a.txt", "a.txt"), ("A.TXT", "a.txt"), ("./a.txt", "a.txt")],
)
def test_tar_duplicate_member_names_casefolded_are_rejected(tmp_path, first, second):
    archive = write_archive(
        tmp_path,
        "dup.tar",
        tar_bytes([("file", first, b"1"), ("file", second, b"2")]),
    )
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsafeError, match="duplicate member name"):
        extract_archive(archive, dest)
    assert not dest.exists()


def test_existing_destination_collision_is_rejected_and_cleaned(tmp_path):
    archive = write_archive(tmp_path, "bundle.zip", zip_bytes([("a.txt", b"new")]))
    dest = tmp_path / "out"
    dest.mkdir()
    (dest / "a.txt").write_bytes(b"existing")
    with pytest.raises(ArchiveUnsafeError, match="collides with an existing file"):
        extract_archive(archive, dest)
    assert not dest.exists()


def test_path_component_conflicting_with_existing_file_is_rejected(tmp_path):
    archive = write_archive(
        tmp_path, "bundle.zip", zip_bytes([("parent/child.txt", b"x")])
    )
    dest = tmp_path / "out"
    dest.mkdir()
    (dest / "parent").write_bytes(b"file not dir")
    with pytest.raises(ArchiveUnsafeError, match="conflicts with an existing file"):
        extract_archive(archive, dest)
    assert not dest.exists()


# ------------------------------------------------------ encrypted and malformed
def test_encrypted_zip_member_is_rejected(tmp_path):
    data = bytearray(zip_bytes([("secret.txt", b"secret")]))
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    data[local + 6] |= 0x01
    data[central + 8] |= 0x01
    archive = tmp_path / "encrypted.zip"
    archive.write_bytes(bytes(data))
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsupportedError, match="Encrypted ZIP member"):
        extract_archive(archive, dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("corrupt.zip", b"PK\x03\x04" + b"\x00" * 24),
        ("plain.zip", b"this is not an archive at all"),
        ("not-tar.gz", gzip.compress(b"only a compressed plain file")),
        ("not-tar.bz2", gzip.compress(b"gzip content under bz2 name")),
        ("not-tar.xz", lzma.compress(b"only xz-compressed plain data")),
        ("archive.7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32),
        ("archive.rar", b"Rar!\x1a\x07\x01\x00" + b"\x00" * 20),
        ("truncated.tar", tar_bytes([("file", "a.txt", b"abc")])[:300]),
    ],
)
def test_corrupt_unsupported_and_non_tar_compressed_files_are_unsupported(
    tmp_path, name, data
):
    archive = write_archive(tmp_path, name, data)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsupportedError):
        extract_archive(archive, dest)
    assert not dest.exists()


def test_missing_archive_or_directory_is_unsupported(tmp_path):
    dest = tmp_path / "out"
    with pytest.raises(ArchiveUnsupportedError, match="Archive not found"):
        extract_archive(tmp_path / "missing.zip", dest)
    directory = tmp_path / "folder.zip"
    directory.mkdir()
    with pytest.raises(ArchiveUnsupportedError, match="Archive not found"):
        extract_archive(directory, dest)


# ------------------------------------------------------------------- limits
def test_zip_entry_count_limit_includes_directories(tmp_path):
    data = zip_bytes([("dir/", b""), ("dir/a.txt", b"a")])
    archive = write_archive(tmp_path, "many.zip", data)
    dest = tmp_path / "out"
    config = ArchiveConfig(max_entries=1)
    with pytest.raises(ArchiveLimitError, match="more than the 1 entry limit"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


def test_tar_entry_count_limit(tmp_path):
    data = tar_bytes([("dir", "dir/"), ("file", "dir/a.txt", b"a")])
    archive = write_archive(tmp_path, "many.tar", data)
    dest = tmp_path / "out"
    config = ArchiveConfig(max_entries=1)
    with pytest.raises(ArchiveLimitError, match="more than the 1 entry limit"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


def test_declared_entry_size_limit(tmp_path):
    archive = write_archive(tmp_path, "big.zip", zip_bytes([("a.txt", b"payload")]))
    dest = tmp_path / "out"
    config = ArchiveConfig(max_entry_size_mb=0)
    with pytest.raises(ArchiveLimitError, match="per-entry limit"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


def test_declared_total_size_limit(tmp_path):
    archive = write_archive(tmp_path, "big.zip", zip_bytes([("a.txt", b"payload")]))
    dest = tmp_path / "out"
    config = ArchiveConfig(max_total_size_mb=0)
    with pytest.raises(ArchiveLimitError, match="total size limit"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


def test_compression_ratio_limit_for_highly_compressible_zip_bomb(tmp_path):
    payload = b"\x00" * (2 * 1024 * 1024)
    data = zip_bytes([("bomb.bin", payload)], compression=zipfile.ZIP_DEFLATED)
    assert len(data) < 10_000
    archive = write_archive(tmp_path, "bomb.zip", data)
    dest = tmp_path / "out"
    config = ArchiveConfig(max_compression_ratio=10.0)
    with pytest.raises(ArchiveLimitError, match="compression ratio above 10"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


def test_gzip_tar_bomb_total_declared_ratio_limit(tmp_path):
    payload = b"\x00" * (2 * 1024 * 1024)
    data = tar_bytes([("file", "bomb.bin", payload)], mode="w:gz")
    archive = write_archive(tmp_path, "bomb.tar.gz", data)
    dest = tmp_path / "out"
    config = ArchiveConfig(max_compression_ratio=10.0)
    with pytest.raises(ArchiveLimitError, match="compression ratio"):
        extract_archive(archive, dest, config)
    assert not dest.exists()


@dataclass
class TinyLimits:
    max_entry_bytes: int = 4
    max_total_bytes: int = 100
    max_compression_ratio: float = 1000.0
    max_entries: int = 10


def run_extract_member(
    tmp_path: Path,
    *,
    data: bytes = b"abcdefgh",
    declared_size: int = 2,
    config=None,
    archive_size: int = 4,
    total_declared: int = 0,
    total_actual: int = 0,
    parts: list[str] | None = None,
):
    dest = tmp_path / "dest"
    dest.mkdir(exist_ok=True)
    return _extract_member(
        dest,
        parts or ["member.bin"],
        source_factory=lambda: io.BytesIO(data),
        declared_size=declared_size,
        config=config or TinyLimits(),
        archive_size=archive_size,
        total_declared=total_declared,
        total_actual=total_actual,
        label="member.bin",
    )


def test_actual_stream_exceeding_entry_limit_is_stopped(tmp_path):
    with pytest.raises(ArchiveLimitError, match="expands beyond the 4 byte per-entry limit"):
        run_extract_member(tmp_path)


def test_actual_stream_exceeding_total_limit_is_stopped(tmp_path):
    config = TinyLimits(max_entry_bytes=100, max_total_bytes=5)
    with pytest.raises(ArchiveLimitError, match="expands beyond the 5 byte total size limit"):
        run_extract_member(tmp_path, config=config)


def test_actual_stream_exceeding_ratio_limit_is_stopped(tmp_path):
    config = TinyLimits(max_entry_bytes=100, max_total_bytes=100, max_compression_ratio=1.0)
    with pytest.raises(ArchiveLimitError, match="expands beyond the 1 compression ratio limit"):
        run_extract_member(tmp_path, config=config)


def test_total_actual_carries_previous_entries(tmp_path):
    config = TinyLimits(max_entry_bytes=100, max_total_bytes=10)
    with pytest.raises(ArchiveLimitError, match="total size limit"):
        run_extract_member(tmp_path, config=config, total_actual=7)


def test_negative_declared_size_is_rejected(tmp_path):
    with pytest.raises(ArchiveLimitError, match="negative size"):
        run_extract_member(tmp_path, declared_size=-1)


def test_total_declared_carries_previous_entries(tmp_path):
    with pytest.raises(ArchiveLimitError, match="total size limit"):
        run_extract_member(
            tmp_path,
            declared_size=4,
            total_declared=98,
            config=TinyLimits(max_entry_bytes=100, max_total_bytes=100),
        )


def test_declared_limits_are_inclusive_at_exact_boundary(tmp_path):
    config = TinyLimits(max_entry_bytes=4, max_total_bytes=4, max_compression_ratio=1000.0)
    entry, total_declared, total_actual = run_extract_member(
        tmp_path,
        data=b"abcd",
        declared_size=4,
        config=config,
        archive_size=4,
    )
    assert entry.size_bytes == 4
    assert total_declared == 4
    assert total_actual == 4
    with pytest.raises(
        ArchiveLimitError, match="declares 5 bytes, exceeding the 4 byte per-entry limit"
    ):
        run_extract_member(
            tmp_path,
            data=b"abcde",
            declared_size=5,
            config=config,
            archive_size=4,
        )


def test_large_declared_entry_limit_message_reports_exact_bytes_and_mib(tmp_path, caplog):
    with caplog.at_level(logging.DEBUG, logger="vet.intake.archive"):
        with pytest.raises(
            ArchiveLimitError,
            match=(
                r"declares 305,750,088 bytes \(291\.6 MiB\), exceeding the "
                r"67,108,864 byte \(64\.0 MiB\) per-entry limit "
                r"\(archive\.max_entry_size_mb=64\)"
            ),
        ):
            run_extract_member(
                tmp_path,
                declared_size=305_750_088,
                config=ArchiveConfig(),
                archive_size=225_800_047,
            )
    assert any(
        "declared_size=305750088" in record.getMessage()
        and "limit_bytes=67108864" in record.getMessage()
        and "exceeds=True" in record.getMessage()
        for record in caplog.records
    )


def test_declared_total_limit_message_reports_exact_bytes_and_mib(tmp_path):
    with pytest.raises(
        ArchiveLimitError,
        match=(
            r"268,435,456 byte \(256\.0 MiB\) total size limit "
            r"at member 'member\.bin' \(archive\.max_total_size_mb=256\)"
        ),
    ):
        run_extract_member(
            tmp_path,
            declared_size=4,
            total_declared=268_435_456,
            config=ArchiveConfig(max_entry_size_mb=512),
            archive_size=225_800_047,
        )


def test_streaming_read_error_is_mapped_to_unsupported(tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()

    def broken_source():
        class Broken(io.BytesIO):
            def read(self, size=-1):
                raise RuntimeError("read failed mid-stream")

        return Broken(b"whatever")

    with pytest.raises(ArchiveUnsupportedError, match="Could not read archive member"):
        _extract_member(
            dest,
            ["member.bin"],
            source_factory=broken_source,
            declared_size=4,
            config=TinyLimits(max_entry_bytes=100, max_total_bytes=100),
            archive_size=4,
            total_declared=0,
            total_actual=0,
            label="member.bin",
        )
    # Partial output stays in the destination until the caller removes the tree.
    assert (dest / "member.bin").exists()


# -------------------------------------------------------------- looks_like
def test_looks_like_archive_detects_formats_by_kind_and_extension(tmp_path):
    for kind in ("zip", "7z", "rar", "gzip", "bzip2", "xz"):
        assert looks_like_archive(tmp_path / "payload.bin", _file_type(kind, ".bin"))
    assert looks_like_archive(tmp_path / "payload.bin", _file_type("text", ".zip"))
    assert looks_like_archive(tmp_path / "payload.bin", _file_type("text", ".JAR"))
    assert not looks_like_archive(tmp_path / "payload.bin", _file_type("text", ".txt"))
    assert not looks_like_archive(tmp_path / "payload.exe", None)


def test_looks_like_archive_detects_magic_bytes_and_extensions(tmp_path):
    assert looks_like_archive(write_archive(tmp_path, "magic.bin", zip_bytes([("a", b"b")])))
    plain_tar = write_archive(tmp_path, "plain.bin", tar_bytes([("file", "a.txt", b"a")]))
    assert looks_like_archive(plain_tar)
    gz_tar = write_archive(
        tmp_path,
        "compressed.bin",
        tar_bytes([("file", "a.txt", b"a")], mode="w:gz"),
    )
    assert looks_like_archive(gz_tar)

    plain = tmp_path / "plain.txt"
    plain.write_bytes(b"just text, no archive magic")
    assert not looks_like_archive(plain)
    # Extension-only candidates are treated as archives so corrupt files fail closed.
    assert looks_like_archive(write_archive(tmp_path, "corrupt.zip", b"not really zip"))
    assert looks_like_archive(tmp_path / "missing.zip")
    assert not looks_like_archive(tmp_path / "missing.bin")


def _file_type(kind: str, extension: str):
    from vet.core.models import FileTypeInfo

    return FileTypeInfo(
        kind=kind,
        description=kind,
        extension=extension,
        expected_kind=kind,
    )


# --------------------------------------------------------------- permissions
def test_extracted_entries_use_exclusive_create_and_keep_expected_sizes(tmp_path):
    entries, _ = extract_to(tmp_path, "small.zip", zip_bytes([("a.txt", b"12345")]))
    assert entries[0].size_bytes == 5
    # Extract a second archive into the same destination: existing files collide.
    archive = write_archive(tmp_path, "small2.zip", zip_bytes([("a.txt", b"12345")]))
    with pytest.raises(ArchiveUnsafeError, match="collides with an existing file"):
        extract_archive(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_archive_limit_error_is_not_silently_converted(tmp_path):
    # ArchiveConfig limits are passed through; a zero-entry cap rejects all.
    archive = write_archive(tmp_path, "one.zip", zip_bytes([("a.txt", b"a")]))
    dest = tmp_path / "out"
    with pytest.raises(ArchiveLimitError):
        extract_archive(archive, dest, ArchiveConfig(max_entries=0))
    assert isinstance(ArchiveConfig().max_entry_bytes, int)
    assert not dest.exists()
    assert not isinstance(ArchiveLimitError("x"), ArchiveUnsafeError)
    assert not isinstance(ArchiveUnsupportedError("x"), ArchiveUnsafeError)
