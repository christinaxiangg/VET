"""Plugin interface shared by every check, scanner and reputation lookup.

Contract:
  * ``run(artifact) -> list[Finding]`` is the only entry point.
  * A plugin always returns at least one Finding. If it could not complete
    its check it returns a Finding with status=INCOMPLETE; vet's risk engine
    then refuses to give a PASS.
  * A plugin never decides the verdict and never writes to the verdict
    database. It receives an immutable Artifact and, optionally, a namespaced
    PluginCache for expiring responses. The core records findings itself.
  * A plugin that needs an external tool declares it in
    ``metadata.requires_tool``. The core verifies that tool against
    tools.lock and skips the plugin (as INCOMPLETE) unless it is trusted.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from vet.core.models import Artifact, Finding


@dataclass(frozen=True)
class PluginMetadata:
    name: str
    version: str
    description: str
    kind: str = "check"  # "check" | "scanner" | "reputation" | "static"
    default_enabled: bool = True
    requires_tool: str | None = None
    external_lookup: bool = False


@runtime_checkable
class PluginCache(Protocol):
    """Namespaced expiring cache handed to plugins by the core."""

    def get(self, key: str) -> dict[str, Any] | None: ...

    def set(self, key: str, payload: dict[str, Any], ttl_seconds: int) -> None: ...


class ScannerPlugin(ABC):
    """Base class for all vet plugins."""

    metadata: PluginMetadata

    def __init__(self, cache: PluginCache | None = None) -> None:
        self.cache = cache

    @abstractmethod
    def run(self, artifact: Artifact) -> list[Finding]:
        """Inspect an artifact and return one or more findings."""
        raise NotImplementedError
