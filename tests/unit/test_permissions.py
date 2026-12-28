from __future__ import annotations

import os
import stat
import subprocess
import sys

import pytest

from vet.core.errors import StorageError
from vet.core.permissions import (
    PermissionHardeningError,
    harden_directory,
    harden_file,
)
from vet.storage.db import Database


def acl_listing(path) -> str:
    result = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr or result.stdout
    return result.stdout


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_posix_harden_directory_and_file(tmp_path):
    directory = tmp_path / "state"
    directory.mkdir()
    os.chmod(directory, 0o755)
    artifact = directory / "file.bin"
    artifact.write_text("x", encoding="utf-8")
    os.chmod(artifact, 0o644)

    harden_directory(directory)
    harden_file(artifact)

    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_posix_harden_missing_file_raises(tmp_path):
    with pytest.raises(PermissionHardeningError, match="Failed to restrict permissions"):
        harden_file(tmp_path / "missing.bin")


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_windows_harden_directory_and_file_removes_inheritance(tmp_path):
    directory = tmp_path / "state"
    directory.mkdir()
    artifact = directory / "file.bin"
    artifact.write_text("x", encoding="utf-8")

    harden_directory(directory)
    harden_file(artifact)

    directory_acl = acl_listing(directory)
    file_acl = acl_listing(artifact)
    assert "(I)" not in directory_acl
    assert "(I)" not in file_acl
    username = os.environ.get("USERNAME", "")
    assert username and username.lower() in directory_acl.lower()
    assert username and username.lower() in file_acl.lower()


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_windows_harden_failure_raises(tmp_path, monkeypatch):
    import vet.core.permissions as permissions_module

    monkeypatch.setattr(permissions_module, "icacls_executable", lambda: "definitely-not-icacls")
    target = tmp_path / "state"
    target.mkdir()
    with pytest.raises(PermissionHardeningError, match="Failed to restrict permissions"):
        harden_directory(target)


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="icacls is Windows-only")
def test_windows_verification_rejects_inherited_entries(tmp_path, monkeypatch):
    import vet.core.permissions as permissions_module

    def fake_run(args, **kwargs):
        if len(args) <= 2:
            return subprocess.CompletedProcess(
                args, 0, stdout="NT AUTHORITY\\SYSTEM:(I)(F)\n", stderr=""
            )
        return subprocess.CompletedProcess(args, 0, stdout="Successfully processed", stderr="")

    monkeypatch.setattr(permissions_module.subprocess, "run", fake_run)
    target = tmp_path / "state"
    target.mkdir()
    with pytest.raises(PermissionHardeningError, match="inherited entries"):
        harden_directory(target)


def test_database_hardens_dedicated_state_directory_and_files(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    if os.name != "nt":
        os.chmod(state, 0o755)
        (state / "logs").mkdir()
        os.chmod(state / "logs", 0o755)
    db_path = state / "vet.db"
    Database(db_path)

    if os.name == "nt":
        assert "(I)" not in acl_listing(state)
        assert "(I)" not in acl_listing(db_path)
    else:
        assert stat.S_IMODE(state.stat().st_mode) == 0o700
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600


def test_database_hardens_existing_sidecar_files(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    sidecar = state / "vet.db-wal"
    sidecar.write_bytes(b"")
    if os.name != "nt":
        os.chmod(sidecar, 0o644)

    Database(state / "vet.db")

    if os.name == "nt":
        assert "(I)" not in acl_listing(sidecar)
    else:
        assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600


def test_database_in_shared_directory_hardens_only_database_files(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    notes = shared / "notes.txt"
    notes.write_text("keep me", encoding="utf-8")
    if os.name != "nt":
        os.chmod(shared, 0o755)
        os.chmod(notes, 0o644)
    before_acl = acl_listing(shared) if os.name == "nt" else ""

    db_path = shared / "vet.db"
    Database(db_path)

    if os.name == "nt":
        assert "(I)" not in acl_listing(db_path)
        # The shared directory's ACL is left untouched for unrelated files.
        assert acl_listing(shared) == before_acl
        assert "(I)" in before_acl
    else:
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(shared.stat().st_mode) == 0o755
        assert stat.S_IMODE(notes.stat().st_mode) == 0o644


def test_database_permission_failure_is_storage_error(tmp_path, monkeypatch):
    import vet.storage.db as db_module

    def fail_harden(path):
        raise PermissionHardeningError(f"denied: {path}")

    monkeypatch.setattr(db_module, "harden_file", fail_harden)
    with pytest.raises(StorageError, match="Cannot secure database storage"):
        Database(tmp_path / "state" / "vet.db")
