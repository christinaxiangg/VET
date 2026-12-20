from __future__ import annotations

from pathlib import Path

import pytest

from helpers import REPO_ROOT, write_config

_ENV_VARS = (
    "VET_CONFIG",
    "VET_DB_PATH",
    "VET_QUARANTINE_DIR",
    "VET_TOOLS_LOCK",
    "VET_LOG_LEVEL",
    "VET_LOG_FILE",
    "VET_VIRUSTOTAL_API_KEY",
    "VET_VIRUSTOTAL_ENABLED",
)


@pytest.fixture(autouse=True)
def _isolate_vet_environment(monkeypatch):
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def app_config(tmp_path: Path) -> Path:
    return write_config(tmp_path)


@pytest.fixture
def runner():
    from typer.testing import CliRunner

    return CliRunner()


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample.txt"
    path.write_text("hello vet\n", encoding="utf-8")
    return path
