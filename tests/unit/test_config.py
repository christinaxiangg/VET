from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from helpers import write_config
from vet.core.config import Config, VirusTotalConfig, find_config_path, load_config
from vet.core.errors import ConfigError


def test_repo_default_config_resolves_against_repo(repo_root):
    cfg = load_config(repo_root / "config" / "default.yaml")
    assert cfg.storage.db_path == (repo_root / ".vet" / "vet.db").resolve()
    assert cfg.quarantine.path == (repo_root / "quarantine").resolve()
    assert cfg.tools.lockfile == (repo_root / "tools.lock").resolve()
    assert cfg.logging.file == (repo_root / ".vet" / "logs" / "vet.log").resolve()
    assert cfg.source_path == (repo_root / "config" / "default.yaml").resolve()
    assert cfg.virustotal.enabled is True
    assert cfg.virustotal.api_key == ""
    assert cfg.download.max_size_mb == 512
    assert cfg.archive.max_entry_size_mb == 64
    assert cfg.archive.max_total_size_mb == 256
    assert cfg.archive.max_compression_ratio == 100.0


def test_archive_limits_can_be_raised_for_trusted_large_archives(tmp_path):
    cfg_path = write_config(
        tmp_path,
        {
            "archive": {
                "max_entry_size_mb": 512,
                "max_total_size_mb": 1024,
            }
        },
    )
    cfg = load_config(cfg_path)
    assert cfg.archive.max_entry_size_mb == 512
    assert cfg.archive.max_entry_bytes == 512 * 1024 * 1024
    assert cfg.archive.max_total_size_mb == 1024
    assert cfg.archive.max_total_bytes == 1024 * 1024 * 1024


def test_repo_default_config_is_discovered_from_cwd(repo_root):
    cfg = load_config(cwd=repo_root)
    assert cfg.source_path == (repo_root / "config" / "default.yaml").resolve()


def test_no_config_file_uses_builtin_defaults(tmp_path):
    cfg = load_config(cwd=tmp_path)
    assert cfg.source_path is None
    assert cfg.storage.db_path == Path(".vet/vet.db")
    assert cfg.download.max_size_mb == 512


def test_relative_paths_in_config_resolve_against_config_dir(tmp_path):
    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    (config_dir / "vet.yaml").write_text(
        yaml.safe_dump(
            {
                "storage": {"db_path": "../state/db.sqlite"},
                "quarantine": {"path": "../q"},
                "tools": {"lockfile": "../pins.lock"},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(config_dir / "vet.yaml", cwd=Path(tmp_path / "elsewhere"))
    assert cfg.storage.db_path == (tmp_path / "state" / "db.sqlite").resolve()
    assert cfg.quarantine.path == (tmp_path / "q").resolve()
    assert cfg.tools.lockfile == (tmp_path / "pins.lock").resolve()


def test_explicit_missing_config_is_an_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml")


def test_vet_config_env_var_is_used(tmp_path, monkeypatch):
    cfg_path = write_config(tmp_path)
    monkeypatch.setenv("VET_CONFIG", str(cfg_path))
    cfg = load_config(cwd=tmp_path)
    assert cfg.source_path == cfg_path.resolve()


def test_env_overrides(tmp_path, monkeypatch):
    cfg_path = write_config(tmp_path)
    db_path = tmp_path / "other" / "x.db"
    quarantine = tmp_path / "other-quarantine"
    lock = tmp_path / "other.lock"
    monkeypatch.setenv("VET_DB_PATH", str(db_path))
    monkeypatch.setenv("VET_QUARANTINE_DIR", str(quarantine))
    monkeypatch.setenv("VET_TOOLS_LOCK", str(lock))
    monkeypatch.setenv("VET_LOG_LEVEL", "debug")
    monkeypatch.setenv("VET_LOG_FILE", "none")
    monkeypatch.setenv("VET_VIRUSTOTAL_API_KEY", "secret-key")
    monkeypatch.setenv("VET_VIRUSTOTAL_ENABLED", "false")

    cfg = load_config(cfg_path)
    assert cfg.storage.db_path == db_path.resolve()
    assert cfg.quarantine.path == quarantine.resolve()
    assert cfg.tools.lockfile == lock.resolve()
    assert cfg.logging.level == "DEBUG"
    assert cfg.logging.file is None
    assert cfg.virustotal.api_key == "secret-key"
    assert cfg.virustotal.enabled is False


def test_invalid_env_boolean_is_rejected(tmp_path, monkeypatch):
    cfg_path = write_config(tmp_path)
    monkeypatch.setenv("VET_VIRUSTOTAL_ENABLED", "maybe")
    with pytest.raises(ConfigError):
        load_config(cfg_path)


@pytest.mark.parametrize(
    "content",
    [
        "- just\n- a list\n",
        "unknown_section:\n  a: 1\n",
        "storage:\n  db_path: x.db\n  typo: 1\n",
        "download:\n  max_size_mb: 0\n",
        "download:\n  max_size_mb: not-a-number\n",
        "download:\n  timeout_seconds: -1\n",
        "virustotal:\n  enabled: sometimes\n",
        "logging:\n  level: LOUD\n",
        "tools:\n  lockfile: [1, 2]\n",
    ],
)
def test_invalid_configs_are_rejected(tmp_path, content):
    path = tmp_path / "bad.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_invalid_yaml_is_rejected(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("storage: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(path)


def test_redacted_hides_api_key():
    cfg = Config(virustotal=VirusTotalConfig(api_key="super-secret"))
    redacted = cfg.redacted()
    assert redacted["virustotal"]["api_key"] == "***"
    assert "super-secret" not in str(redacted)
    assert "super-secret" not in repr(cfg.virustotal)


def test_download_max_bytes():
    cfg = Config()
    assert cfg.download.max_bytes == 512 * 1024 * 1024


def test_partial_config_uses_builtin_path_defaults(tmp_path):
    path = tmp_path / "minimal.yaml"
    path.write_text("virustotal:\n  enabled: false\n", encoding="utf-8")
    cfg = load_config(path)
    defaults = Config()
    assert cfg.storage.db_path == (tmp_path / defaults.storage.db_path).resolve()
    assert cfg.quarantine.path == (tmp_path / defaults.quarantine.path).resolve()
    assert cfg.tools.lockfile == (tmp_path / defaults.tools.lockfile).resolve()
    assert cfg.virustotal.enabled is False


def test_env_path_values_are_stripped(tmp_path, monkeypatch):
    cfg_path = write_config(tmp_path)
    db_path = tmp_path / "trimmed.db"
    quarantine = tmp_path / "trimmed-quarantine"
    lock = tmp_path / "trimmed.lock"
    monkeypatch.setenv("VET_DB_PATH", f"  {db_path}  ")
    monkeypatch.setenv("VET_QUARANTINE_DIR", f"\t{quarantine} ")
    monkeypatch.setenv("VET_TOOLS_LOCK", f" {lock}  ")
    cfg = load_config(cfg_path)
    assert cfg.storage.db_path == db_path.resolve()
    assert cfg.quarantine.path == quarantine.resolve()
    assert cfg.tools.lockfile == lock.resolve()


def test_explicit_config_path_is_stripped(tmp_path):
    cfg_path = write_config(tmp_path)
    assert find_config_path(f"  {cfg_path}  ") == cfg_path.resolve()


def test_invalid_utf8_config_is_rejected(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_bytes(b"storage:\n  db_path: \xff\xfe\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(path)
