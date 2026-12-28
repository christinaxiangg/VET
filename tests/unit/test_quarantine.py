from __future__ import annotations

import os
import stat
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from vet.core.errors import QuarantineError
from vet.core.models import SourceInfo
from vet.intake.hashing import hash_bytes
from vet.intake.quarantine import Quarantine, harden_directory


def test_ensure_creates_tree_and_hardens_root(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    quarantine.ensure()
    assert quarantine.root.is_dir()
    assert quarantine.files_dir.is_dir()
    assert quarantine.meta_dir.is_dir()
    assert quarantine.incoming_dir.is_dir()
    if os.name != "nt":
        assert stat.S_IMODE(quarantine.root.stat().st_mode) == 0o700
        assert stat.S_IMODE(quarantine.files_dir.stat().st_mode) == 0o700


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_windows_acl_has_no_inherited_entries(tmp_path):
    directory = tmp_path / "hardened"
    directory.mkdir()
    harden_directory(directory)
    listing = subprocess.run(
        ["icacls", str(directory)], capture_output=True, text=True, check=False
    )
    assert listing.returncode == 0
    assert "(I)" not in listing.stdout
    username = os.environ.get("USERNAME", "")
    assert username and username.lower() in listing.stdout.lower()


def test_new_incoming_path_is_unique_and_inside_incoming(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    first = quarantine.new_incoming_path()
    second = quarantine.new_incoming_path()
    assert first != second
    assert first.parent == quarantine.incoming_dir
    assert first.suffix == ".part"


def test_commit_stores_read_only_file_and_metadata(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    incoming = quarantine.new_incoming_path()
    payload = b"downloaded tool"
    incoming.write_bytes(payload)
    hashes = hash_bytes(payload)
    timestamp = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)
    source = SourceInfo(
        original_url="https://example.test/tool.bin",
        final_url="https://cdn.example.test/tool.bin",
        final_domain="cdn.example.test",
        downloaded_at=timestamp,
    )

    destination, already = quarantine.commit(
        incoming,
        hashes=hashes,
        size_bytes=len(payload),
        name="tool.bin",
        source=source,
        now=timestamp,
    )
    assert already is False
    assert destination == quarantine.files_dir / hashes.sha256
    assert destination.read_bytes() == payload
    assert not incoming.exists()
    if os.name == "nt":
        assert destination.stat().st_mode & stat.S_IWRITE == 0
    else:
        assert stat.S_IMODE(destination.stat().st_mode) == 0o444

    entry = quarantine.read_entry(hashes.sha256)
    assert entry is not None
    assert entry.name == "tool.bin"
    assert entry.sha256 == hashes.sha256
    assert entry.source.final_domain == "cdn.example.test"
    assert entry.quarantined_at == timestamp
    assert entry.file_path == destination


def test_commit_keeps_existing_file_and_first_provenance(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    payload = b"same bytes"
    hashes = hash_bytes(payload)
    first_incoming = quarantine.new_incoming_path()
    first_incoming.write_bytes(payload)
    first_source = SourceInfo(original_url="https://first.example/tool")
    first_dest, first_already = quarantine.commit(
        first_incoming,
        hashes=hashes,
        size_bytes=len(payload),
        name="first.bin",
        source=first_source,
        now=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
    )
    assert first_already is False

    second_incoming = quarantine.new_incoming_path()
    second_incoming.write_bytes(payload)
    second_dest, second_already = quarantine.commit(
        second_incoming,
        hashes=hashes,
        size_bytes=len(payload),
        name="second.bin",
        source=SourceInfo(original_url="https://second.example/tool"),
        now=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
    )
    assert second_already is True
    assert second_dest == first_dest
    assert not second_incoming.exists()
    entry = quarantine.read_entry(hashes.sha256)
    assert entry is not None
    assert entry.name == "first.bin"
    assert entry.source.original_url == "https://first.example/tool"


def test_read_entry_missing_returns_none(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    assert quarantine.read_entry("0" * 64) is None


def test_list_entries_newest_first(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    for index, payload in enumerate((b"one", b"two")):
        incoming = quarantine.new_incoming_path()
        incoming.write_bytes(payload)
        quarantine.commit(
            incoming,
            hashes=hash_bytes(payload),
            size_bytes=len(payload),
            name=f"{index}.bin",
            source=SourceInfo(original_url=f"https://example.test/{index}"),
            now=datetime(2026, 12, 19, 20 + index, 0, tzinfo=UTC),
        )
    entries = quarantine.list_entries()
    assert [entry.name for entry in entries] == ["1.bin", "0.bin"]


@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_windows_acl_failure_raises(tmp_path, monkeypatch):
    import vet.core.permissions as permissions_module

    monkeypatch.setattr(permissions_module, "icacls_executable", lambda: "definitely-not-icacls")
    directory = tmp_path / "hardened"
    directory.mkdir()
    from vet.core.errors import QuarantineError

    with pytest.raises(QuarantineError):
        harden_directory(directory)


def test_duplicate_commit_repairs_missing_sidecar(tmp_path):
    quarantine = Quarantine(tmp_path / "q")
    payload = b"orphaned artifact"
    hashes = hash_bytes(payload)
    incoming = quarantine.new_incoming_path()
    incoming.write_bytes(payload)
    destination, already = quarantine.commit(
        incoming,
        hashes=hashes,
        size_bytes=len(payload),
        name="first.bin",
        source=SourceInfo(original_url="https://first.example/tool.bin"),
    )
    assert already is False
    (quarantine.meta_dir / f"{hashes.sha256}.json").unlink()
    assert quarantine.read_entry(hashes.sha256) is None

    duplicate = quarantine.new_incoming_path()
    duplicate.write_bytes(payload)
    repaired_destination, already = quarantine.commit(
        duplicate,
        hashes=hashes,
        size_bytes=len(payload),
        name="second.bin",
        source=SourceInfo(original_url="https://second.example/tool.bin"),
    )
    assert already is True
    assert repaired_destination == destination
    assert not duplicate.exists()
    entry = quarantine.read_entry(hashes.sha256)
    assert entry is not None
    assert entry.name == "second.bin"
    assert entry.source.original_url == "https://second.example/tool.bin"
    assert destination.read_bytes() == payload


def test_commit_rolls_back_file_when_metadata_write_fails(tmp_path, monkeypatch):
    quarantine = Quarantine(tmp_path / "q")
    payload = b"rollback me"
    hashes = hash_bytes(payload)
    incoming = quarantine.new_incoming_path()
    incoming.write_bytes(payload)

    def fail_metadata(entry):
        raise OSError("disk full")

    monkeypatch.setattr(quarantine, "_write_metadata", fail_metadata)
    with pytest.raises(QuarantineError, match="Failed to store"):
        quarantine.commit(
            incoming,
            hashes=hashes,
            size_bytes=len(payload),
            name="tool.bin",
            source=SourceInfo(original_url="https://example.test/tool.bin"),
        )
    assert not (quarantine.files_dir / hashes.sha256).exists()
    assert quarantine.read_entry(hashes.sha256) is None


@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_acl_verification_listing_failure_raises(tmp_path, monkeypatch):
    import vet.core.permissions as permissions_module

    def fake_run(args, **kwargs):
        if len(args) <= 2:
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="access denied")
        return subprocess.CompletedProcess(args, 0, stdout="Successfully processed", stderr="")

    monkeypatch.setattr(permissions_module.subprocess, "run", fake_run)
    directory = tmp_path / "hardened"
    directory.mkdir()
    with pytest.raises(QuarantineError, match="Failed to verify permissions"):
        harden_directory(directory)
