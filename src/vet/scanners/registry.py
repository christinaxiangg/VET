"""Plugin registry and factory.

To add a built-in plugin: implement ScannerPlugin in a new module, then
register its metadata and a builder here.  The core verifies any
``requires_tool`` against tools.lock before the plugin runs.

Trust classes:
  * built-in plugins (for example ``dummy``, ``virustotal``, ``artifact``,
    ``archive``, ``osv``, ``malwarebazaar``, ``scorecard``, package/repository
    provenance checks) are vet's trusted computing base and run in-process
    under metadata ``execution="builtin"``.
  * external scanner adapters subclass :class:`ExternalScannerPlugin` with
    ``execution="external"`` and run out-of-process through
    ``vet.scanners.worker``; their ``run`` method is never called.
  * third-party in-process plugin loading is disabled.  There is deliberately
    no way to register a plugin from an arbitrary file or package.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from vet.core.config import Config
from vet.core.errors import PluginError, UnknownPluginError
from vet.scanners.archive import ArchivePlugin
from vet.scanners.artifact import ArtifactProvenancePlugin
from vet.scanners.base import PluginMetadata, ScannerPlugin
from vet.scanners.dummy import DummyCheck
from vet.scanners.engines import (
    BanditPlugin,
    CapaPlugin,
    ClamAVPlugin,
    DefenderPlugin,
    DiePlugin,
    FlossPlugin,
    GitleaksPlugin,
    GrypePlugin,
    GuarddogPlugin,
    OsvScannerPlugin,
    SemgrepPlugin,
    SyftPlugin,
    YaraPlugin,
)
from vet.scanners.malwarebazaar import MalwareBazaarPlugin
from vet.scanners.osv import OsvPlugin
from vet.scanners.package_provenance import PackageProvenancePlugin
from vet.scanners.repo_provenance import RepoProvenancePlugin
from vet.scanners.scorecard import ScorecardPlugin
from vet.scanners.typosquat import TyposquatPlugin
from vet.scanners.virustotal import VirusTotalPlugin
from vet.storage.db import Database, SqlitePluginCache

# Third-party in-process plugins are never loaded. External scanners must run
# through the worker boundary as external adapters instead.
THIRD_PARTY_PLUGINS_ENABLED = False

# Recommended selections used by `vet package` / `vet repo` and the GUI. They
# are never enabled for ordinary local scans: default_plugin_names() stays
# exactly the default-enabled set (currently just virustotal).
PACKAGE_PLUGIN_NAMES: tuple[str, ...] = (
    "virustotal",
    "malwarebazaar",
    "package_provenance",
    "typosquat",
    "osv",
)
REPO_PLUGIN_NAMES: tuple[str, ...] = (
    "virustotal",
    "malwarebazaar",
    "repo_provenance",
    "scorecard",
    "osv",
)


def available_plugins() -> dict[str, PluginMetadata]:
    """All registered plugins, keyed by name."""
    metadata = (
        ArchivePlugin.metadata,
        ArtifactProvenancePlugin.metadata,
        BanditPlugin.metadata,
        CapaPlugin.metadata,
        ClamAVPlugin.metadata,
        DefenderPlugin.metadata,
        DiePlugin.metadata,
        DummyCheck.metadata,
        FlossPlugin.metadata,
        GitleaksPlugin.metadata,
        GrypePlugin.metadata,
        GuarddogPlugin.metadata,
        MalwareBazaarPlugin.metadata,
        OsvPlugin.metadata,
        OsvScannerPlugin.metadata,
        PackageProvenancePlugin.metadata,
        RepoProvenancePlugin.metadata,
        ScorecardPlugin.metadata,
        SemgrepPlugin.metadata,
        SyftPlugin.metadata,
        TyposquatPlugin.metadata,
        VirusTotalPlugin.metadata,
        YaraPlugin.metadata,
    )
    return {item.name: item for item in metadata}


def default_plugin_names() -> list[str]:
    return [name for name, meta in available_plugins().items() if meta.default_enabled]


def resolve_plugin_names(names: Sequence[str] | None) -> list[str]:
    """Expand user-supplied --plugin values (repeatable and/or comma separated)."""
    available = available_plugins()
    if not names:
        return default_plugin_names()
    resolved: list[str] = []
    for raw in names:
        for part in str(raw).split(","):
            name = part.strip().lower()
            if not name:
                continue
            if name not in available:
                raise UnknownPluginError(
                    f"Unknown plugin '{name}'. Available: {', '.join(sorted(available))}"
                )
            if name not in resolved:
                resolved.append(name)
    if not resolved:
        return default_plugin_names()
    return resolved


def load_third_party_plugin(*_args: Any, **_kwargs: Any) -> ScannerPlugin:
    """Refuse to load third-party in-process plugins (disabled by design)."""
    raise PluginError(
        "Third-party in-process plugin loading is disabled. Built-in plugins are part of "
        "vet's trusted computing base; external scanners must be implemented as "
        "out-of-process worker adapters."
    )


def _build_archive(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return ArchivePlugin(cache)


def _build_bandit(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return BanditPlugin(config, cache)


def _build_capa(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return CapaPlugin(config, cache)


def _build_artifact(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return ArtifactProvenancePlugin(
        cache, timeout=config.tools.inspect_timeout_seconds
    )


def _build_clamav(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return ClamAVPlugin(config, cache)


def _build_defender(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return DefenderPlugin(config, cache)


def _build_die(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return DiePlugin(config, cache)


def _build_dummy(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return DummyCheck(cache)


def _build_floss(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return FlossPlugin(config, cache)


def _build_gitleaks(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return GitleaksPlugin(config, cache)


def _build_grype(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return GrypePlugin(config, cache)


def _build_guarddog(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return GuarddogPlugin(config, cache)


def _build_malwarebazaar(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return MalwareBazaarPlugin(config.malwarebazaar, cache)


def _build_osv(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return OsvPlugin(config.osv, cache)


def _build_osv_scanner(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return OsvScannerPlugin(config, cache)


def _build_package_provenance(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return PackageProvenancePlugin(cache)


def _build_repo_provenance(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return RepoProvenancePlugin(cache)


def _build_scorecard(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return ScorecardPlugin(config.scorecard, cache)


def _build_semgrep(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return SemgrepPlugin(config, cache)


def _build_syft(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return SyftPlugin(config, cache)


def _build_typosquat(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return TyposquatPlugin(cache)


def _build_virustotal(
    config: Config, cache: SqlitePluginCache, *, upload_to_virustotal: bool = False
) -> ScannerPlugin:
    # Uploading is strictly per-scan opt-in; the default is hash-only lookup.
    return VirusTotalPlugin(config.virustotal, cache, upload=upload_to_virustotal)


def _build_yara(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return YaraPlugin(config, cache)


_BUILDERS = {
    "archive": _build_archive,
    "artifact": _build_artifact,
    "bandit": _build_bandit,
    "capa": _build_capa,
    "clamav": _build_clamav,
    "defender": _build_defender,
    "die": _build_die,
    "dummy": _build_dummy,
    "floss": _build_floss,
    "gitleaks": _build_gitleaks,
    "grype": _build_grype,
    "guarddog": _build_guarddog,
    "malwarebazaar": _build_malwarebazaar,
    "osv": _build_osv,
    "osv_scanner": _build_osv_scanner,
    "package_provenance": _build_package_provenance,
    "repo_provenance": _build_repo_provenance,
    "scorecard": _build_scorecard,
    "semgrep": _build_semgrep,
    "syft": _build_syft,
    "typosquat": _build_typosquat,
    "virustotal": _build_virustotal,
    "yara": _build_yara,
}


def _cache_for(db: Database, name: str) -> SqlitePluginCache:
    return SqlitePluginCache(db, provider=name)


def build_builtin_plugin(name: str, config: Config, db: Database) -> ScannerPlugin:
    """Instantiate one named built-in plugin directly.

    Used by the pipeline for internal plugins (for example automatic artifact
    provenance checks) without going through the public plugin selection.
    """
    key = str(name).strip().lower()
    if key not in _BUILDERS:
        raise UnknownPluginError(
            f"Unknown plugin '{name}'. Available plugins: {', '.join(sorted(_BUILDERS))}"
        )
    return _BUILDERS[key](config, _cache_for(db, key))


def build_plugins(
    config: Config,
    db: Database,
    names: Sequence[str] | None = None,
    *,
    upload_to_virustotal: bool = False,
) -> list[ScannerPlugin]:
    """Instantiate the requested plugins (or the default set) with scoped caches.

    ``upload_to_virustotal`` is the per-scan opt-in for the VirusTotal plugin
    (default ``False`` = hash-only lookup, never uploads). It has no effect on
    any other plugin.
    """
    plugins: list[ScannerPlugin] = []
    for name in resolve_plugin_names(names):
        cache = _cache_for(db, name)
        if name == "virustotal":
            plugins.append(
                _build_virustotal(
                    config, cache, upload_to_virustotal=upload_to_virustotal
                )
            )
        else:
            plugins.append(_BUILDERS[name](config, cache))
    return plugins
