"""Plugin registry and factory.

To add a built-in plugin: implement ScannerPlugin in a new module, then
register its metadata and a builder here.  The core verifies any
``requires_tool`` against tools.lock before the plugin runs.

Trust classes:
  * built-in plugins (``dummy``, ``virustotal``, ``artifact``, ``archive``)
    are vet's trusted computing base and run in-process under metadata
    ``execution="builtin"``.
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
from vet.scanners.virustotal import VirusTotalPlugin
from vet.storage.db import Database, SqlitePluginCache

# Third-party in-process plugins are never loaded. External scanners must run
# through the worker boundary as external adapters instead.
THIRD_PARTY_PLUGINS_ENABLED = False


def available_plugins() -> dict[str, PluginMetadata]:
    """All registered plugins, keyed by name."""
    return {
        ArchivePlugin.metadata.name: ArchivePlugin.metadata,
        ArtifactProvenancePlugin.metadata.name: ArtifactProvenancePlugin.metadata,
        DummyCheck.metadata.name: DummyCheck.metadata,
        VirusTotalPlugin.metadata.name: VirusTotalPlugin.metadata,
    }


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


def _build_artifact(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return ArtifactProvenancePlugin(
        cache, timeout=config.tools.inspect_timeout_seconds
    )


def _build_dummy(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return DummyCheck(cache)


def _build_virustotal(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return VirusTotalPlugin(config.virustotal, cache)


_BUILDERS = {
    "archive": _build_archive,
    "artifact": _build_artifact,
    "dummy": _build_dummy,
    "virustotal": _build_virustotal,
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
    config: Config, db: Database, names: Sequence[str] | None = None
) -> list[ScannerPlugin]:
    """Instantiate the requested plugins (or the default set) with scoped caches."""
    plugins: list[ScannerPlugin] = []
    for name in resolve_plugin_names(names):
        plugins.append(_BUILDERS[name](config, _cache_for(db, name)))
    return plugins
