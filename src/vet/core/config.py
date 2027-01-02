"""YAML configuration with environment overrides.

Resolution order (later wins):
  1. built-in defaults
  2. the config file: --config / VET_CONFIG, else ./config/default.yaml
  3. environment overrides (API key, paths, log level)

Relative paths inside a config file are resolved against the directory that
contains that file, so the repo config works no matter where vet is invoked
from. Relative paths from environment variables are resolved against the
current working directory.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from vet import __version__
from vet.core.errors import ConfigError

DEFAULT_CONFIG_RELATIVE = Path("config") / "default.yaml"

_ENV_API_KEY = "VET_VIRUSTOTAL_API_KEY"
_ENV_VT_ENABLED = "VET_VIRUSTOTAL_ENABLED"
_ENV_DB_PATH = "VET_DB_PATH"
_ENV_QUARANTINE = "VET_QUARANTINE_DIR"
_ENV_LOCKFILE = "VET_TOOLS_LOCK"
_ENV_LOG_LEVEL = "VET_LOG_LEVEL"
_ENV_LOG_FILE = "VET_LOG_FILE"
_ENV_MALWAREBAZAAR_API_KEY = "VET_MALWAREBAZAAR_API_KEY"
_ENV_MALWAREBAZAAR_ENABLED = "VET_MALWAREBAZAAR_ENABLED"
_ENV_GITHUB_TOKEN = "VET_GITHUB_TOKEN"
_ENV_CLAMAV_DATABASE_DIR = "VET_CLAMAV_DATABASE_DIR"


@dataclass(frozen=True)
class StorageConfig:
    db_path: Path = Path(".vet/vet.db")


@dataclass(frozen=True)
class QuarantineConfig:
    path: Path = Path("quarantine")


@dataclass(frozen=True)
class LoggingConfig:
    level: str = "INFO"
    file: Path | None = Path(".vet/logs/vet.log")


@dataclass(frozen=True)
class DownloadConfig:
    max_size_mb: int = 512
    max_redirects: int = 10
    timeout_seconds: float = 30.0
    user_agent: str = f"vet/{__version__}"

    @property
    def max_bytes(self) -> int:
        return self.max_size_mb * 1024 * 1024


@dataclass(frozen=True)
class ArchiveConfig:
    """Safety limits for unpacking downloaded archives before scanning."""

    max_depth: int = 2
    max_entries: int = 1000
    max_entry_size_mb: int = 64
    max_total_size_mb: int = 256
    max_compression_ratio: float = 100.0

    @property
    def max_entry_bytes(self) -> int:
        return self.max_entry_size_mb * 1024 * 1024

    @property
    def max_total_bytes(self) -> int:
        return self.max_total_size_mb * 1024 * 1024


@dataclass(frozen=True)
class VirusTotalConfig:
    enabled: bool = True
    api_key: str = field(default="", repr=False)
    base_url: str = "https://www.virustotal.com/api/v3"
    timeout_seconds: float = 20.0
    cache_ttl_seconds: int = 86400
    not_found_cache_ttl_seconds: int = 3600
    min_interval_seconds: float = 15.0
    # Opt-in upload tuning. Uploading is only ever triggered by an explicit
    # per-scan flag/checkbox; there is deliberately no "always upload" config.
    upload_poll_interval_seconds: float = 20.0
    upload_poll_timeout_seconds: float = 300.0
    upload_max_file_size_mb: int = 650
    cache_version: int = 1

    @property
    def upload_max_file_bytes(self) -> int:
        return self.upload_max_file_size_mb * 1024 * 1024


@dataclass(frozen=True)
class MalwareBazaarConfig:
    enabled: bool = True
    api_key: str = field(default="", repr=False)
    base_url: str = "https://mb-api.abuse.ch/api/v1/"
    timeout_seconds: float = 20.0
    cache_ttl_seconds: int = 86400
    not_found_cache_ttl_seconds: int = 3600
    min_interval_seconds: float = 15.0
    cache_version: int = 1


@dataclass(frozen=True)
class OsvConfig:
    enabled: bool = True
    base_url: str = "https://api.osv.dev"
    timeout_seconds: float = 20.0
    cache_ttl_seconds: int = 86400
    min_interval_seconds: float = 0.0
    cache_version: int = 1
    max_lockfile_bytes: int = 2 * 1024 * 1024


@dataclass(frozen=True)
class ScorecardConfig:
    enabled: bool = True
    base_url: str = "https://api.securityscorecards.dev"
    timeout_seconds: float = 20.0
    cache_ttl_seconds: int = 86400
    min_interval_seconds: float = 0.0
    cache_version: int = 1


@dataclass(frozen=True)
class DefenderConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class ClamAVConfig:
    timeout_seconds: float = 180.0
    max_file_size_mb: int = 64
    max_scan_size_mb: int = 128
    database_dir: Path | None = None


@dataclass(frozen=True)
class YaraConfig:
    timeout_seconds: float = 120.0
    rules_manifest: Path = Path("rules/yara/manifest.yaml")
    max_rule_age_days: int = 365


@dataclass(frozen=True)
class CapaConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class FlossConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class DieConfig:
    timeout_seconds: float = 120.0


@dataclass(frozen=True)
class SemgrepConfig:
    timeout_seconds: float = 300.0
    rules_manifest: Path = Path("rules/semgrep/manifest.yaml")
    max_rule_age_days: int = 365


@dataclass(frozen=True)
class BanditConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class GitleaksConfig:
    timeout_seconds: float = 120.0


@dataclass(frozen=True)
class OsvScannerConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class SyftConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class GrypeConfig:
    timeout_seconds: float = 240.0


@dataclass(frozen=True)
class PackageConfig:
    pypi_base_url: str = "https://pypi.org/pypi"
    npm_base_url: str = "https://registry.npmjs.org"
    timeout_seconds: float = 30.0
    cache_ttl_seconds: int = 300
    max_metadata_bytes: int = 8 * 1024 * 1024


@dataclass(frozen=True)
class RepoConfig:
    github_api_base_url: str = "https://api.github.com"
    codeload_base_url: str = "https://codeload.github.com"
    token: str = field(default="", repr=False)
    timeout_seconds: float = 30.0
    cache_ttl_seconds: int = 300


@dataclass(frozen=True)
class GuarddogConfig:
    timeout_seconds: float = 180.0


@dataclass(frozen=True)
class RiskConfig:
    """Policy overrides for coverage requirements.

    ``None`` (the default) derives required checks from the risk policy's
    profile for the scan (default/package/repo). An explicit empty list means
    no required checks are configured (full coverage for any selection); a
    non-empty list replaces the profile's required set.
    """

    required_plugins: tuple[str, ...] | None = None


@dataclass(frozen=True)
class PrivacyConfig:
    default_confidential: bool = False


@dataclass(frozen=True)
class ToolsConfig:
    lockfile: Path = Path("tools.lock")
    powershell: str = "powershell.exe"
    inspect_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class Config:
    storage: StorageConfig = field(default_factory=StorageConfig)
    quarantine: QuarantineConfig = field(default_factory=QuarantineConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    download: DownloadConfig = field(default_factory=DownloadConfig)
    archive: ArchiveConfig = field(default_factory=ArchiveConfig)
    virustotal: VirusTotalConfig = field(default_factory=VirusTotalConfig)
    malwarebazaar: MalwareBazaarConfig = field(default_factory=MalwareBazaarConfig)
    osv: OsvConfig = field(default_factory=OsvConfig)
    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)
    defender: DefenderConfig = field(default_factory=DefenderConfig)
    clamav: ClamAVConfig = field(default_factory=ClamAVConfig)
    yara: YaraConfig = field(default_factory=YaraConfig)
    capa: CapaConfig = field(default_factory=CapaConfig)
    floss: FlossConfig = field(default_factory=FlossConfig)
    die: DieConfig = field(default_factory=DieConfig)
    semgrep: SemgrepConfig = field(default_factory=SemgrepConfig)
    bandit: BanditConfig = field(default_factory=BanditConfig)
    gitleaks: GitleaksConfig = field(default_factory=GitleaksConfig)
    osv_scanner: OsvScannerConfig = field(default_factory=OsvScannerConfig)
    syft: SyftConfig = field(default_factory=SyftConfig)
    grype: GrypeConfig = field(default_factory=GrypeConfig)
    package: PackageConfig = field(default_factory=PackageConfig)
    repo: RepoConfig = field(default_factory=RepoConfig)
    guarddog: GuarddogConfig = field(default_factory=GuarddogConfig)
    risk: RiskConfig = field(default_factory=RiskConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    tools: ToolsConfig = field(default_factory=ToolsConfig)
    source_path: Path | None = None

    def redacted(self) -> dict[str, Any]:
        """A JSON-friendly view of the config with secrets removed."""
        return {
            "source_path": str(self.source_path) if self.source_path else None,
            "storage": {"db_path": str(self.storage.db_path)},
            "quarantine": {"path": str(self.quarantine.path)},
            "logging": {
                "level": self.logging.level,
                "file": str(self.logging.file) if self.logging.file else None,
            },
            "download": {
                "max_size_mb": self.download.max_size_mb,
                "max_redirects": self.download.max_redirects,
                "timeout_seconds": self.download.timeout_seconds,
                "user_agent": self.download.user_agent,
            },
            "archive": {
                "max_depth": self.archive.max_depth,
                "max_entries": self.archive.max_entries,
                "max_entry_size_mb": self.archive.max_entry_size_mb,
                "max_total_size_mb": self.archive.max_total_size_mb,
                "max_compression_ratio": self.archive.max_compression_ratio,
            },
            "virustotal": {
                "enabled": self.virustotal.enabled,
                "api_key": "***" if self.virustotal.api_key else "",
                "base_url": self.virustotal.base_url,
                "timeout_seconds": self.virustotal.timeout_seconds,
                "cache_ttl_seconds": self.virustotal.cache_ttl_seconds,
                "not_found_cache_ttl_seconds": self.virustotal.not_found_cache_ttl_seconds,
                "min_interval_seconds": self.virustotal.min_interval_seconds,
                "upload_poll_interval_seconds": self.virustotal.upload_poll_interval_seconds,
                "upload_poll_timeout_seconds": self.virustotal.upload_poll_timeout_seconds,
                "upload_max_file_size_mb": self.virustotal.upload_max_file_size_mb,
                "cache_version": self.virustotal.cache_version,
            },
            "malwarebazaar": {
                "enabled": self.malwarebazaar.enabled,
                "api_key": "***" if self.malwarebazaar.api_key else "",
                "base_url": self.malwarebazaar.base_url,
                "timeout_seconds": self.malwarebazaar.timeout_seconds,
                "cache_ttl_seconds": self.malwarebazaar.cache_ttl_seconds,
                "not_found_cache_ttl_seconds": self.malwarebazaar.not_found_cache_ttl_seconds,
                "min_interval_seconds": self.malwarebazaar.min_interval_seconds,
                "cache_version": self.malwarebazaar.cache_version,
            },
            "osv": {
                "enabled": self.osv.enabled,
                "base_url": self.osv.base_url,
                "timeout_seconds": self.osv.timeout_seconds,
                "cache_ttl_seconds": self.osv.cache_ttl_seconds,
                "min_interval_seconds": self.osv.min_interval_seconds,
                "cache_version": self.osv.cache_version,
                "max_lockfile_bytes": self.osv.max_lockfile_bytes,
            },
            "scorecard": {
                "enabled": self.scorecard.enabled,
                "base_url": self.scorecard.base_url,
                "timeout_seconds": self.scorecard.timeout_seconds,
                "cache_ttl_seconds": self.scorecard.cache_ttl_seconds,
                "min_interval_seconds": self.scorecard.min_interval_seconds,
                "cache_version": self.scorecard.cache_version,
            },
            "defender": {"timeout_seconds": self.defender.timeout_seconds},
            "clamav": {
                "timeout_seconds": self.clamav.timeout_seconds,
                "max_file_size_mb": self.clamav.max_file_size_mb,
                "max_scan_size_mb": self.clamav.max_scan_size_mb,
                "database_dir": str(self.clamav.database_dir) if self.clamav.database_dir else None,
            },
            "yara": {
                "timeout_seconds": self.yara.timeout_seconds,
                "rules_manifest": str(self.yara.rules_manifest),
                "max_rule_age_days": self.yara.max_rule_age_days,
            },
            "capa": {"timeout_seconds": self.capa.timeout_seconds},
            "floss": {"timeout_seconds": self.floss.timeout_seconds},
            "die": {"timeout_seconds": self.die.timeout_seconds},
            "semgrep": {
                "timeout_seconds": self.semgrep.timeout_seconds,
                "rules_manifest": str(self.semgrep.rules_manifest),
                "max_rule_age_days": self.semgrep.max_rule_age_days,
            },
            "bandit": {"timeout_seconds": self.bandit.timeout_seconds},
            "gitleaks": {"timeout_seconds": self.gitleaks.timeout_seconds},
            "osv_scanner": {"timeout_seconds": self.osv_scanner.timeout_seconds},
            "syft": {"timeout_seconds": self.syft.timeout_seconds},
            "grype": {"timeout_seconds": self.grype.timeout_seconds},
            "package": {
                "pypi_base_url": self.package.pypi_base_url,
                "npm_base_url": self.package.npm_base_url,
                "timeout_seconds": self.package.timeout_seconds,
                "cache_ttl_seconds": self.package.cache_ttl_seconds,
                "max_metadata_bytes": self.package.max_metadata_bytes,
            },
            "repo": {
                "github_api_base_url": self.repo.github_api_base_url,
                "codeload_base_url": self.repo.codeload_base_url,
                "token": "***" if self.repo.token else "",
                "timeout_seconds": self.repo.timeout_seconds,
                "cache_ttl_seconds": self.repo.cache_ttl_seconds,
            },
            "guarddog": {"timeout_seconds": self.guarddog.timeout_seconds},
            "risk": {
                "required_plugins": (
                    None
                    if self.risk.required_plugins is None
                    else list(self.risk.required_plugins)
                )
            },
            "privacy": {"default_confidential": self.privacy.default_confidential},
            "tools": {
                "lockfile": str(self.tools.lockfile),
                "powershell": self.tools.powershell,
                "inspect_timeout_seconds": self.tools.inspect_timeout_seconds,
            },
        }


def find_config_path(explicit: str | Path | None = None, cwd: Path | None = None) -> Path | None:
    """Locate the config file to use, or None if vet should use defaults."""
    cwd = Path(cwd) if cwd is not None else Path.cwd()
    if isinstance(explicit, str):
        explicit = explicit.strip() or None
    if explicit is not None:
        candidate = Path(explicit).expanduser()
        if not candidate.is_file():
            raise ConfigError(f"Config file not found: {candidate}")
        return candidate.resolve()
    env_path = os.environ.get("VET_CONFIG", "").strip()
    if env_path:
        candidate = Path(env_path).expanduser()
        if not candidate.is_file():
            raise ConfigError(f"Config file from VET_CONFIG not found: {candidate}")
        return candidate.resolve()
    candidate = cwd / DEFAULT_CONFIG_RELATIVE
    if candidate.is_file():
        return candidate.resolve()
    return None


def load_config(config_path: str | Path | None = None, cwd: Path | None = None) -> Config:
    """Load, validate and resolve the vet configuration."""
    cwd = Path(cwd) if cwd is not None else Path.cwd()
    path = find_config_path(config_path, cwd)
    if path is None:
        cfg = Config()
    else:
        raw = _read_yaml(path)
        cfg = replace(_from_mapping(raw, path.parent), source_path=path)
    return _apply_env(cfg, cwd)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc}") from exc
    except UnicodeError as exc:
        raise ConfigError(f"Config file {path} is not valid UTF-8: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"Config file {path} must contain a mapping at the top level.")
    return raw


def _section(raw: dict[str, Any], name: str, allowed: set[str]) -> dict[str, Any]:
    value = raw.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"Config section '{name}' must be a mapping.")
    unknown = set(value) - allowed
    if unknown:
        raise ConfigError(
            f"Unknown option(s) in config section '{name}': {', '.join(sorted(unknown))}"
        )
    return value


def _as_str(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string, got {type(value).__name__}.")
    return value


def _as_path(value: Any, where: str) -> str | Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ConfigError(f"{where} must be a path string, got {type(value).__name__}.")
    return value


def _resolve_setting(mapping: dict[str, Any], key: str, default: Path, where: str, base_dir: Path) -> Path:
    """Resolve a path setting, falling back to ``default`` when absent or empty.

    The default is a :class:`~pathlib.Path`, so it is passed to ``_resolve``
    directly instead of through the string validator.
    """
    raw = mapping.get(key)
    if raw is None or raw == "":
        raw = default
    return _resolve(_as_path(raw, where), base_dir)


def _as_int(value: Any, where: str, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer, got {value!r}.")
    if minimum is not None and value < minimum:
        raise ConfigError(f"{where} must be >= {minimum}, got {value}.")
    return value


def _as_float(value: Any, where: str, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where} must be a number, got {value!r}.")
    result = float(value)
    if minimum is not None and result < minimum:
        raise ConfigError(f"{where} must be >= {minimum:g}, got {result:g}.")
    return result


def _as_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true or false, got {value!r}.")
    return value


def _resolve(value: str | Path, base_dir: Path) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve()


def _from_mapping(raw: dict[str, Any], base_dir: Path) -> Config:
    known_sections = {
        "storage",
        "quarantine",
        "logging",
        "download",
        "archive",
        "virustotal",
        "malwarebazaar",
        "osv",
        "scorecard",
        "defender",
        "clamav",
        "yara",
        "capa",
        "floss",
        "die",
        "semgrep",
        "bandit",
        "gitleaks",
        "osv_scanner",
        "syft",
        "grype",
        "package",
        "repo",
        "guarddog",
        "risk",
        "privacy",
        "tools",
    }
    unknown_sections = set(raw) - known_sections
    if unknown_sections:
        raise ConfigError(
            f"Unknown config section(s): {', '.join(sorted(unknown_sections))}. "
            f"Known sections: {', '.join(sorted(known_sections))}."
        )

    defaults = Config()

    storage = _section(raw, "storage", {"db_path"})
    db_path = _resolve_setting(
        storage, "db_path", defaults.storage.db_path, "storage.db_path", base_dir
    )

    quarantine = _section(raw, "quarantine", {"path"})
    quarantine_path = _resolve_setting(
        quarantine, "path", defaults.quarantine.path, "quarantine.path", base_dir
    )

    logging_cfg = _section(raw, "logging", {"level", "file"})
    log_level = defaults.logging.level
    if "level" in logging_cfg and logging_cfg["level"] is not None:
        log_level = _as_str(logging_cfg["level"], "logging.level").upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("logging.level must be DEBUG, INFO, WARNING, ERROR or CRITICAL.")
    log_file = (
        _resolve(defaults.logging.file, base_dir) if defaults.logging.file is not None else None
    )
    if "file" in logging_cfg:
        if logging_cfg["file"] is None or logging_cfg["file"] == "":
            log_file = None
        else:
            log_file = _resolve(_as_str(logging_cfg["file"], "logging.file"), base_dir)

    download = _section(
        raw, "download", {"max_size_mb", "max_redirects", "timeout_seconds", "user_agent"}
    )
    dl_defaults = defaults.download
    dl = DownloadConfig(
        max_size_mb=_as_int(
            download.get("max_size_mb", dl_defaults.max_size_mb), "download.max_size_mb", 1
        ),
        max_redirects=_as_int(
            download.get("max_redirects", dl_defaults.max_redirects), "download.max_redirects", 0
        ),
        timeout_seconds=_as_float(
            download.get("timeout_seconds", dl_defaults.timeout_seconds),
            "download.timeout_seconds",
            0.1,
        ),
        user_agent=_as_str(download.get("user_agent", dl_defaults.user_agent), "download.user_agent"),
    )

    archive = _section(
        raw,
        "archive",
        {
            "max_depth",
            "max_entries",
            "max_entry_size_mb",
            "max_total_size_mb",
            "max_compression_ratio",
        },
    )
    ar_defaults = defaults.archive
    ar = ArchiveConfig(
        max_depth=_as_int(archive.get("max_depth", ar_defaults.max_depth), "archive.max_depth", 0),
        max_entries=_as_int(
            archive.get("max_entries", ar_defaults.max_entries), "archive.max_entries", 1
        ),
        max_entry_size_mb=_as_int(
            archive.get("max_entry_size_mb", ar_defaults.max_entry_size_mb),
            "archive.max_entry_size_mb",
            1,
        ),
        max_total_size_mb=_as_int(
            archive.get("max_total_size_mb", ar_defaults.max_total_size_mb),
            "archive.max_total_size_mb",
            1,
        ),
        max_compression_ratio=_as_float(
            archive.get("max_compression_ratio", ar_defaults.max_compression_ratio),
            "archive.max_compression_ratio",
            1.0,
        ),
    )

    vt = _section(
        raw,
        "virustotal",
        {
            "enabled",
            "api_key",
            "base_url",
            "timeout_seconds",
            "cache_ttl_seconds",
            "not_found_cache_ttl_seconds",
            "min_interval_seconds",
            "upload_poll_interval_seconds",
            "upload_poll_timeout_seconds",
            "upload_max_file_size_mb",
            "cache_version",
        },
    )
    vt_defaults = defaults.virustotal
    vt_cfg = VirusTotalConfig(
        enabled=_as_bool(vt.get("enabled", vt_defaults.enabled), "virustotal.enabled"),
        api_key=_as_str(vt.get("api_key", vt_defaults.api_key), "virustotal.api_key").strip(),
        base_url=_as_str(vt.get("base_url", vt_defaults.base_url), "virustotal.base_url").rstrip("/"),
        timeout_seconds=_as_float(
            vt.get("timeout_seconds", vt_defaults.timeout_seconds), "virustotal.timeout_seconds", 0.1
        ),
        cache_ttl_seconds=_as_int(
            vt.get("cache_ttl_seconds", vt_defaults.cache_ttl_seconds),
            "virustotal.cache_ttl_seconds",
            0,
        ),
        not_found_cache_ttl_seconds=_as_int(
            vt.get("not_found_cache_ttl_seconds", vt_defaults.not_found_cache_ttl_seconds),
            "virustotal.not_found_cache_ttl_seconds",
            0,
        ),
        min_interval_seconds=_as_float(
            vt.get("min_interval_seconds", vt_defaults.min_interval_seconds),
            "virustotal.min_interval_seconds",
            0,
        ),
        upload_poll_interval_seconds=_as_float(
            vt.get(
                "upload_poll_interval_seconds",
                vt_defaults.upload_poll_interval_seconds,
            ),
            "virustotal.upload_poll_interval_seconds",
            0,
        ),
        upload_poll_timeout_seconds=_as_float(
            vt.get("upload_poll_timeout_seconds", vt_defaults.upload_poll_timeout_seconds),
            "virustotal.upload_poll_timeout_seconds",
            0.1,
        ),
        upload_max_file_size_mb=_as_int(
            vt.get("upload_max_file_size_mb", vt_defaults.upload_max_file_size_mb),
            "virustotal.upload_max_file_size_mb",
            1,
        ),
        cache_version=_as_int(
            vt.get("cache_version", vt_defaults.cache_version),
            "virustotal.cache_version",
            1,
        ),
    )

    mb = _section(
        raw,
        "malwarebazaar",
        {
            "enabled",
            "api_key",
            "base_url",
            "timeout_seconds",
            "cache_ttl_seconds",
            "not_found_cache_ttl_seconds",
            "min_interval_seconds",
            "cache_version",
        },
    )
    mb_defaults = defaults.malwarebazaar
    mb_cfg = MalwareBazaarConfig(
        enabled=_as_bool(mb.get("enabled", mb_defaults.enabled), "malwarebazaar.enabled"),
        api_key=_as_str(mb.get("api_key", mb_defaults.api_key), "malwarebazaar.api_key").strip(),
        base_url=_as_str(
            mb.get("base_url", mb_defaults.base_url), "malwarebazaar.base_url"
        ).rstrip("/"),
        timeout_seconds=_as_float(
            mb.get("timeout_seconds", mb_defaults.timeout_seconds),
            "malwarebazaar.timeout_seconds",
            0.1,
        ),
        cache_ttl_seconds=_as_int(
            mb.get("cache_ttl_seconds", mb_defaults.cache_ttl_seconds),
            "malwarebazaar.cache_ttl_seconds",
            0,
        ),
        not_found_cache_ttl_seconds=_as_int(
            mb.get("not_found_cache_ttl_seconds", mb_defaults.not_found_cache_ttl_seconds),
            "malwarebazaar.not_found_cache_ttl_seconds",
            0,
        ),
        min_interval_seconds=_as_float(
            mb.get("min_interval_seconds", mb_defaults.min_interval_seconds),
            "malwarebazaar.min_interval_seconds",
            0,
        ),
        cache_version=_as_int(
            mb.get("cache_version", mb_defaults.cache_version),
            "malwarebazaar.cache_version",
            1,
        ),
    )

    osv = _section(
        raw,
        "osv",
        {
            "enabled",
            "base_url",
            "timeout_seconds",
            "cache_ttl_seconds",
            "min_interval_seconds",
            "cache_version",
            "max_lockfile_bytes",
        },
    )
    osv_defaults = defaults.osv
    osv_cfg = OsvConfig(
        enabled=_as_bool(osv.get("enabled", osv_defaults.enabled), "osv.enabled"),
        base_url=_as_str(osv.get("base_url", osv_defaults.base_url), "osv.base_url").rstrip("/"),
        timeout_seconds=_as_float(
            osv.get("timeout_seconds", osv_defaults.timeout_seconds),
            "osv.timeout_seconds",
            0.1,
        ),
        cache_ttl_seconds=_as_int(
            osv.get("cache_ttl_seconds", osv_defaults.cache_ttl_seconds),
            "osv.cache_ttl_seconds",
            0,
        ),
        min_interval_seconds=_as_float(
            osv.get("min_interval_seconds", osv_defaults.min_interval_seconds),
            "osv.min_interval_seconds",
            0,
        ),
        cache_version=_as_int(
            osv.get("cache_version", osv_defaults.cache_version),
            "osv.cache_version",
            1,
        ),
        max_lockfile_bytes=_as_int(
            osv.get("max_lockfile_bytes", osv_defaults.max_lockfile_bytes),
            "osv.max_lockfile_bytes",
            1,
        ),
    )

    scorecard = _section(
        raw,
        "scorecard",
        {
            "enabled",
            "base_url",
            "timeout_seconds",
            "cache_ttl_seconds",
            "min_interval_seconds",
            "cache_version",
        },
    )
    sc_defaults = defaults.scorecard
    scorecard_cfg = ScorecardConfig(
        enabled=_as_bool(
            scorecard.get("enabled", sc_defaults.enabled), "scorecard.enabled"
        ),
        base_url=_as_str(
            scorecard.get("base_url", sc_defaults.base_url), "scorecard.base_url"
        ).rstrip("/"),
        timeout_seconds=_as_float(
            scorecard.get("timeout_seconds", sc_defaults.timeout_seconds),
            "scorecard.timeout_seconds",
            0.1,
        ),
        cache_ttl_seconds=_as_int(
            scorecard.get("cache_ttl_seconds", sc_defaults.cache_ttl_seconds),
            "scorecard.cache_ttl_seconds",
            0,
        ),
        min_interval_seconds=_as_float(
            scorecard.get("min_interval_seconds", sc_defaults.min_interval_seconds),
            "scorecard.min_interval_seconds",
            0,
        ),
        cache_version=_as_int(
            scorecard.get("cache_version", sc_defaults.cache_version),
            "scorecard.cache_version",
            1,
        ),
    )

    defender = _section(raw, "defender", {"timeout_seconds"})
    defender_defaults = defaults.defender
    defender_cfg = DefenderConfig(
        timeout_seconds=_as_float(
            defender.get("timeout_seconds", defender_defaults.timeout_seconds),
            "defender.timeout_seconds",
            0.1,
        )
    )

    clamav = _section(
        raw,
        "clamav",
        {
            "timeout_seconds",
            "max_file_size_mb",
            "max_scan_size_mb",
            "database_dir",
        },
    )
    clamav_defaults = defaults.clamav
    clamav_database_dir: Path | None = None
    if clamav.get("database_dir") not in (None, ""):
        clamav_database_dir = _resolve(
            _as_path(clamav["database_dir"], "clamav.database_dir"), base_dir
        )
    clamav_cfg = ClamAVConfig(
        timeout_seconds=_as_float(
            clamav.get("timeout_seconds", clamav_defaults.timeout_seconds),
            "clamav.timeout_seconds",
            0.1,
        ),
        max_file_size_mb=_as_int(
            clamav.get("max_file_size_mb", clamav_defaults.max_file_size_mb),
            "clamav.max_file_size_mb",
            1,
        ),
        max_scan_size_mb=_as_int(
            clamav.get("max_scan_size_mb", clamav_defaults.max_scan_size_mb),
            "clamav.max_scan_size_mb",
            1,
        ),
        database_dir=clamav_database_dir,
    )

    yara = _section(raw, "yara", {"timeout_seconds", "rules_manifest", "max_rule_age_days"})
    yara_defaults = defaults.yara
    yara_cfg = YaraConfig(
        timeout_seconds=_as_float(
            yara.get("timeout_seconds", yara_defaults.timeout_seconds),
            "yara.timeout_seconds",
            0.1,
        ),
        rules_manifest=_resolve_setting(
            yara,
            "rules_manifest",
            yara_defaults.rules_manifest,
            "yara.rules_manifest",
            base_dir,
        ),
        max_rule_age_days=_as_int(
            yara.get("max_rule_age_days", yara_defaults.max_rule_age_days),
            "yara.max_rule_age_days",
            0,
        ),
    )

    def _timeout_section(name: str, default_seconds: float) -> float:
        section = _section(raw, name, {"timeout_seconds"})
        return _as_float(
            section.get("timeout_seconds", default_seconds),
            f"{name}.timeout_seconds",
            0.1,
        )

    capa_cfg = CapaConfig(timeout_seconds=_timeout_section("capa", defaults.capa.timeout_seconds))
    floss_cfg = FlossConfig(
        timeout_seconds=_timeout_section("floss", defaults.floss.timeout_seconds)
    )
    die_cfg = DieConfig(timeout_seconds=_timeout_section("die", defaults.die.timeout_seconds))
    semgrep = _section(
        raw, "semgrep", {"timeout_seconds", "rules_manifest", "max_rule_age_days"}
    )
    semgrep_defaults = defaults.semgrep
    semgrep_cfg = SemgrepConfig(
        timeout_seconds=_as_float(
            semgrep.get("timeout_seconds", semgrep_defaults.timeout_seconds),
            "semgrep.timeout_seconds",
            0.1,
        ),
        rules_manifest=_resolve_setting(
            semgrep,
            "rules_manifest",
            semgrep_defaults.rules_manifest,
            "semgrep.rules_manifest",
            base_dir,
        ),
        max_rule_age_days=_as_int(
            semgrep.get("max_rule_age_days", semgrep_defaults.max_rule_age_days),
            "semgrep.max_rule_age_days",
            0,
        ),
    )
    bandit_cfg = BanditConfig(
        timeout_seconds=_timeout_section("bandit", defaults.bandit.timeout_seconds)
    )
    gitleaks_cfg = GitleaksConfig(
        timeout_seconds=_timeout_section("gitleaks", defaults.gitleaks.timeout_seconds)
    )
    osv_scanner_cfg = OsvScannerConfig(
        timeout_seconds=_timeout_section("osv_scanner", defaults.osv_scanner.timeout_seconds)
    )
    syft_cfg = SyftConfig(timeout_seconds=_timeout_section("syft", defaults.syft.timeout_seconds))
    grype_cfg = GrypeConfig(
        timeout_seconds=_timeout_section("grype", defaults.grype.timeout_seconds)
    )

    package = _section(
        raw,
        "package",
        {
            "pypi_base_url",
            "npm_base_url",
            "timeout_seconds",
            "cache_ttl_seconds",
            "max_metadata_bytes",
        },
    )
    package_defaults = defaults.package
    package_cfg = PackageConfig(
        pypi_base_url=_as_str(
            package.get("pypi_base_url", package_defaults.pypi_base_url),
            "package.pypi_base_url",
        ).rstrip("/"),
        npm_base_url=_as_str(
            package.get("npm_base_url", package_defaults.npm_base_url),
            "package.npm_base_url",
        ).rstrip("/"),
        timeout_seconds=_as_float(
            package.get("timeout_seconds", package_defaults.timeout_seconds),
            "package.timeout_seconds",
            0.1,
        ),
        cache_ttl_seconds=_as_int(
            package.get("cache_ttl_seconds", package_defaults.cache_ttl_seconds),
            "package.cache_ttl_seconds",
            0,
        ),
        max_metadata_bytes=_as_int(
            package.get("max_metadata_bytes", package_defaults.max_metadata_bytes),
            "package.max_metadata_bytes",
            1,
        ),
    )

    repo = _section(
        raw,
        "repo",
        {
            "github_api_base_url",
            "codeload_base_url",
            "token",
            "timeout_seconds",
            "cache_ttl_seconds",
        },
    )
    repo_defaults = defaults.repo
    repo_cfg = RepoConfig(
        github_api_base_url=_as_str(
            repo.get("github_api_base_url", repo_defaults.github_api_base_url),
            "repo.github_api_base_url",
        ).rstrip("/"),
        codeload_base_url=_as_str(
            repo.get("codeload_base_url", repo_defaults.codeload_base_url),
            "repo.codeload_base_url",
        ).rstrip("/"),
        token=_as_str(repo.get("token", repo_defaults.token), "repo.token").strip(),
        timeout_seconds=_as_float(
            repo.get("timeout_seconds", repo_defaults.timeout_seconds),
            "repo.timeout_seconds",
            0.1,
        ),
        cache_ttl_seconds=_as_int(
            repo.get("cache_ttl_seconds", repo_defaults.cache_ttl_seconds),
            "repo.cache_ttl_seconds",
            0,
        ),
    )

    guarddog = _section(raw, "guarddog", {"timeout_seconds"})
    guarddog_defaults = defaults.guarddog
    guarddog_cfg = GuarddogConfig(
        timeout_seconds=_as_float(
            guarddog.get("timeout_seconds", guarddog_defaults.timeout_seconds),
            "guarddog.timeout_seconds",
            0.1,
        )
    )

    risk = _section(raw, "risk", {"required_plugins"})
    raw_required = risk.get("required_plugins", defaults.risk.required_plugins)
    required_names: tuple[str, ...] | None
    if raw_required is None:
        required_names = None
    elif isinstance(raw_required, (list, tuple)):
        names: list[str] = []
        for item in raw_required:
            if not isinstance(item, str) or not item.strip():
                raise ConfigError("risk.required_plugins entries must be non-empty strings.")
            name = item.strip().lower()
            if name not in names:
                names.append(name)
        from vet.scanners.registry import available_plugins

        unknown = sorted(set(names) - set(available_plugins()))
        if unknown:
            raise ConfigError(
                f"Unknown plugin(s) in risk.required_plugins: {', '.join(unknown)}."
            )
        required_names = tuple(names)
    else:
        raise ConfigError(
            "risk.required_plugins must be null (use profile defaults) or a list of plugin names."
        )
    risk_cfg = RiskConfig(required_plugins=required_names)

    privacy = _section(raw, "privacy", {"default_confidential"})
    privacy_defaults = defaults.privacy
    privacy_cfg = PrivacyConfig(
        default_confidential=_as_bool(
            privacy.get("default_confidential", privacy_defaults.default_confidential),
            "privacy.default_confidential",
        )
    )

    tools = _section(raw, "tools", {"lockfile", "powershell", "inspect_timeout_seconds"})
    tools_defaults = defaults.tools
    tools_cfg = ToolsConfig(
        lockfile=_resolve_setting(
            tools, "lockfile", tools_defaults.lockfile, "tools.lockfile", base_dir
        ),
        powershell=_as_str(tools.get("powershell", tools_defaults.powershell), "tools.powershell"),
        inspect_timeout_seconds=_as_float(
            tools.get("inspect_timeout_seconds", tools_defaults.inspect_timeout_seconds),
            "tools.inspect_timeout_seconds",
            0.1,
        ),
    )

    return Config(
        storage=StorageConfig(db_path=db_path),
        quarantine=QuarantineConfig(path=quarantine_path),
        logging=LoggingConfig(level=log_level, file=log_file),
        download=dl,
        archive=ar,
        virustotal=vt_cfg,
        malwarebazaar=mb_cfg,
        osv=osv_cfg,
        scorecard=scorecard_cfg,
        defender=defender_cfg,
        clamav=clamav_cfg,
        yara=yara_cfg,
        capa=capa_cfg,
        floss=floss_cfg,
        die=die_cfg,
        semgrep=semgrep_cfg,
        bandit=bandit_cfg,
        gitleaks=gitleaks_cfg,
        osv_scanner=osv_scanner_cfg,
        syft=syft_cfg,
        grype=grype_cfg,
        package=package_cfg,
        repo=repo_cfg,
        guarddog=guarddog_cfg,
        risk=risk_cfg,
        privacy=privacy_cfg,
        tools=tools_cfg,
    )


def _env_path(cwd: Path, value: str) -> Path:
    return _resolve(value, cwd)


def _parse_env_bool(value: str, where: str) -> bool:
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{where} must be a boolean-like value (true/false), got {value!r}.")


def _apply_env(cfg: Config, cwd: Path) -> Config:
    env = os.environ

    if env.get(_ENV_DB_PATH, "").strip():
        cfg = replace(
            cfg, storage=replace(cfg.storage, db_path=_env_path(cwd, env[_ENV_DB_PATH].strip()))
        )
    if env.get(_ENV_QUARANTINE, "").strip():
        cfg = replace(
            cfg,
            quarantine=replace(
                cfg.quarantine, path=_env_path(cwd, env[_ENV_QUARANTINE].strip())
            ),
        )
    if env.get(_ENV_LOCKFILE, "").strip():
        cfg = replace(
            cfg,
            tools=replace(cfg.tools, lockfile=_env_path(cwd, env[_ENV_LOCKFILE].strip())),
        )
    if env.get(_ENV_LOG_LEVEL, "").strip():
        level = env[_ENV_LOG_LEVEL].strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"{_ENV_LOG_LEVEL} must be DEBUG, INFO, WARNING, ERROR or CRITICAL.")
        cfg = replace(cfg, logging=replace(cfg.logging, level=level))
    if env.get(_ENV_LOG_FILE, "").strip():
        raw_log = env[_ENV_LOG_FILE].strip()
        log_file = None if raw_log.lower() in {"none", "off", "disabled"} else _env_path(cwd, raw_log)
        cfg = replace(cfg, logging=replace(cfg.logging, file=log_file))

    vt = cfg.virustotal
    if env.get(_ENV_API_KEY, "").strip():
        vt = replace(vt, api_key=env[_ENV_API_KEY].strip())
    if env.get(_ENV_VT_ENABLED, "").strip():
        vt = replace(vt, enabled=_parse_env_bool(env[_ENV_VT_ENABLED], _ENV_VT_ENABLED))
    cfg = replace(cfg, virustotal=vt)

    mb = cfg.malwarebazaar
    if env.get(_ENV_MALWAREBAZAAR_API_KEY, "").strip():
        mb = replace(mb, api_key=env[_ENV_MALWAREBAZAAR_API_KEY].strip())
    if env.get(_ENV_MALWAREBAZAAR_ENABLED, "").strip():
        mb = replace(
            mb,
            enabled=_parse_env_bool(
                env[_ENV_MALWAREBAZAAR_ENABLED], _ENV_MALWAREBAZAAR_ENABLED
            ),
        )
    cfg = replace(cfg, malwarebazaar=mb)

    repo = cfg.repo
    if env.get(_ENV_GITHUB_TOKEN, "").strip():
        repo = replace(repo, token=env[_ENV_GITHUB_TOKEN].strip())
    cfg = replace(cfg, repo=repo)

    if env.get(_ENV_CLAMAV_DATABASE_DIR, "").strip():
        cfg = replace(
            cfg,
            clamav=replace(
                cfg.clamav,
                database_dir=_env_path(cwd, env[_ENV_CLAMAV_DATABASE_DIR].strip()),
            ),
        )
    return cfg
