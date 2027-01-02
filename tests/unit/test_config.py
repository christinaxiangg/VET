from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from helpers import REPO_ROOT, write_config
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


def test_risk_required_plugins_config(tmp_path):
    assert Config().risk.required_plugins is None
    assert load_config(REPO_ROOT / "config" / "default.yaml").risk.required_plugins is None

    path = tmp_path / "risk.yaml"
    path.write_text("risk:\n  required_plugins: [virustotal, yara]\n", encoding="utf-8")
    cfg = load_config(path)
    assert cfg.risk.required_plugins == ("virustotal", "yara")
    assert cfg.redacted()["risk"]["required_plugins"] == ["virustotal", "yara"]

    path.write_text("risk:\n  required_plugins: []\n", encoding="utf-8")
    assert load_config(path).risk.required_plugins == ()

    path.write_text("risk:\n  required_plugins: null\n", encoding="utf-8")
    assert load_config(path).risk.required_plugins is None

    for content, message in (
        ("risk:\n  required_plugins: virustotal\n", "must be null"),
        ("risk:\n  required_plugins: [unknown_check]\n", "Unknown plugin"),
        ("risk:\n  required_plugins: ['']\n", "non-empty strings"),
    ):
        path.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigError, match=message):
            load_config(path)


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


# ------------------------------------------------------- Phase 4 scanner config
def test_phase4_scanner_config_defaults_in_repo_config(repo_root):
    cfg = load_config(repo_root / "config" / "default.yaml")
    assert cfg.capa.timeout_seconds == 180.0
    assert cfg.floss.timeout_seconds == 180.0
    assert cfg.die.timeout_seconds == 120.0
    assert cfg.semgrep.timeout_seconds == 300.0
    assert cfg.semgrep.rules_manifest == (repo_root / "rules" / "semgrep" / "manifest.yaml").resolve()
    assert cfg.semgrep.max_rule_age_days == 365
    assert cfg.bandit.timeout_seconds == 180.0
    assert cfg.gitleaks.timeout_seconds == 120.0
    assert cfg.osv_scanner.timeout_seconds == 180.0
    assert cfg.syft.timeout_seconds == 180.0
    assert cfg.grype.timeout_seconds == 240.0

    redacted = cfg.redacted()
    for section in (
        "capa",
        "floss",
        "die",
        "semgrep",
        "bandit",
        "gitleaks",
        "osv_scanner",
        "syft",
        "grype",
    ):
        assert section in redacted
    assert redacted["semgrep"]["rules_manifest"] == str(cfg.semgrep.rules_manifest)
    assert redacted["semgrep"]["max_rule_age_days"] == 365


@pytest.mark.parametrize(
    "section",
    [
        "capa",
        "floss",
        "die",
        "semgrep",
        "bandit",
        "gitleaks",
        "osv_scanner",
        "syft",
        "grype",
    ],
)
def test_phase4_timeout_overrides(tmp_path, section):
    cfg_path = write_config(tmp_path, {section: {"timeout_seconds": 7.5}})
    cfg = load_config(cfg_path)
    assert getattr(cfg, section).timeout_seconds == 7.5


def test_semgrep_manifest_and_rule_age_overrides(tmp_path):
    cfg_path = write_config(
        tmp_path,
        {
            "semgrep": {
                "rules_manifest": "custom/semgrep.yaml",
                "max_rule_age_days": 7,
                "timeout_seconds": 12.5,
            }
        },
    )
    cfg = load_config(cfg_path)
    assert cfg.semgrep.rules_manifest == (tmp_path / "custom" / "semgrep.yaml").resolve()
    assert cfg.semgrep.max_rule_age_days == 7
    assert cfg.semgrep.timeout_seconds == 12.5


@pytest.mark.parametrize(
    "content",
    [
        "capa:\n  timeout_seconds: 0\n",
        "capa:\n  timeout_seconds: not-a-number\n",
        "floss:\n  extra: 1\n",
        "die:\n  timeout_seconds: -1\n",
        "semgrep:\n  timeout_seconds: 0\n",
        "semgrep:\n  max_rule_age_days: -1\n",
        "semgrep:\n  max_rule_age_days: 1.5\n",
        "semgrep:\n  unknown: true\n",
        "bandit:\n  enabled: true\n",
        "gitleaks:\n  timeout_seconds: 0\n",
        "osv_scanner:\n  timeout_seconds: -5\n",
        "syft:\n  timeout_seconds: 0\n",
        "grype:\n  timeout_seconds: 0\n",
        "grype:\n  extra: 1\n",
    ],
)
def test_invalid_phase4_scanner_configs_are_rejected(tmp_path, content):
    path = tmp_path / "bad.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)
