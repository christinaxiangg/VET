"""Plugin registry and factory.

To add a plugin: implement ScannerPlugin in a new module, then register its
metadata and a builder here. The core verifies any ``requires_tool`` against
tools.lock before the plugin runs.
"""

from __future__ import annotations

from collections.abc import Sequence

from vet.core.config import Config
from vet.core.errors import UnknownPluginError
from vet.scanners.base import PluginMetadata, ScannerPlugin
from vet.scanners.dummy import DummyCheck
from vet.scanners.virustotal import VirusTotalPlugin
from vet.storage.db import Database, SqlitePluginCache


def available_plugins() -> dict[str, PluginMetadata]:
    """All registered plugins, keyed by name."""
    return {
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
                    f"Unknown plugin '{name}'. Available plugins: {', '.join(sorted(available))}"
                )
            if name not in resolved:
                resolved.append(name)
    if not resolved:
        return default_plugin_names()
    return resolved


def _build_dummy(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return DummyCheck(cache)


def _build_virustotal(config: Config, cache: SqlitePluginCache) -> ScannerPlugin:
    return VirusTotalPlugin(config.virustotal, cache)


_BUILDERS = {
    "dummy": _build_dummy,
    "virustotal": _build_virustotal,
}


def build_plugins(
    config: Config, db: Database, names: Sequence[str] | None = None
) -> list[ScannerPlugin]:
    """Instantiate the requested plugins (or the default set) with scoped caches."""
    plugins: list[ScannerPlugin] = []
    for name in resolve_plugin_names(names):
        cache = SqlitePluginCache(db, provider=name)
        plugins.append(_BUILDERS[name](config, cache))
    return plugins
