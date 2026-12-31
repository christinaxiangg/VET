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

Trust classes (``metadata.execution``):
  * ``builtin``  vet's own code (the trusted computing base), run in-process.
  * ``external`` adapters around external tools; the pipeline never calls
    their ``run``. It verifies ``requires_tool`` first and then executes a
    worker subprocess (``vet.scanners.worker``) in a fresh temporary working
    directory with an allowlisted environment, timeout and bounded output.
    This is process isolation under the same user account, not an OS sandbox.

Third-party in-process plugin loading is disabled; see
``vet.scanners.registry.load_third_party_plugin``.
"""

from __future__ import annotations

import sys
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from vet.core.errors import PluginError
from vet.core.models import Artifact, Finding

PLUGIN_EXECUTION_CLASSES = ("builtin", "external")


@dataclass(frozen=True)
class PluginMetadata:
    name: str
    version: str
    description: str
    kind: str = "check"  # "check" | "scanner" | "reputation" | "static" | "archive" | "provenance"
    default_enabled: bool = True
    requires_tool: str | None = None
    external_lookup: bool = False
    execution: str = "builtin"  # "builtin" (TCB, in-process) | "external" (worker)
    applicability: str = "all"
    timeout_seconds: float | None = None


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

    def bind_cancel_event(self, cancel_event: threading.Event | None) -> None:
        """Receive the scan's cancellation event before ``run`` (optional hook).

        The pipeline calls this before every in-process plugin run and resets it
        to ``None`` afterwards. Plugins that perform long-running network work
        (for example VirusTotal upload polling) can poll the event and fail
        closed as INCOMPLETE. Plugins that finish quickly can ignore it.
        """
        return None


class ExternalScannerPlugin(ScannerPlugin):
    """Adapter around an external scanner tool, executed only by the worker.

    Subclasses build a JSON-serializable worker request. They must not do any
    inspection in-process: the pipeline verifies ``metadata.requires_tool``,
    routes the request to ``vet.scanners.worker`` and validates the response.

    When ``needs_tool_path`` is true the pipeline adds the verified tool path
    to the request as ``"tool"`` after trust verification, so the adapter never
    guesses or resolves an executable on its own.
    """

    needs_tool_path: bool = False

    # Additional tools that must be verified against tools.lock before the
    # worker starts. The pipeline injects verified paths into the request as
    # ``"tools": {logical_name: path}``; the adapter never resolves tools.
    extra_tools: dict[str, str] = {}

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        """Return the worker request for this artifact (protocol 1)."""
        raise NotImplementedError

    def preflight(self, artifact: Artifact) -> Finding | None:
        """Check prerequisites in-process before the worker is started.

        Return an INCOMPLETE Finding when the plugin cannot safely run (for
        example a missing or stale YARA rule manifest). Return ``None`` when
        the worker may be started. Preflight must not execute external tools.
        """
        return None

    def worker_command(self) -> list[str]:
        """The argv used to start the worker process."""
        return [sys.executable, "-m", "vet.scanners.worker"]

    def run(self, artifact: Artifact) -> list[Finding]:
        raise PluginError(
            f"External plugin '{self.metadata.name}' cannot run in-process; "
            "the pipeline must execute it through the worker boundary."
        )
