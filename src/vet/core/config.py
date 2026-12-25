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
            },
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
    return cfg
