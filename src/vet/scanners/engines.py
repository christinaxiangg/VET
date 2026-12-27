"""Built-in adapters around pinned local scanning engines.

Each class is an :class:`ExternalScannerPlugin`: it only builds the worker
request and declares which pinned tool must be verified against ``tools.lock``
before the pipeline injects the verified executable path.  No external scanner
is ever started in the core process.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from vet.core.config import Config
from vet.core.models import Artifact, CheckStatus, Finding, Severity
from vet.scanners.base import ExternalScannerPlugin, PluginCache, PluginMetadata
from vet.scanners.yara_rules import (
    YaraRuleManifestError,
    load_rule_manifest,
    ruleset_for_worker,
)


def _artifact_payload(artifact: Artifact) -> dict[str, Any]:
    return {
        "path": artifact.path,
        "name": artifact.name,
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
        "quarantined": artifact.quarantined,
    }


class _EnginePlugin(ExternalScannerPlugin):
    adapter: str = ""
    needs_tool_path = True

    def __init__(
        self,
        config: Config,
        cache: PluginCache | None = None,
        *,
        timeout_seconds: float,
    ) -> None:
        super().__init__(cache)
        self._timeout_seconds = float(timeout_seconds)
        self.metadata = replace(self.metadata, timeout_seconds=self._timeout_seconds)

    def _request(
        self, artifact: Artifact, options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return {
            "adapter": self.adapter,
            "artifact": _artifact_payload(artifact),
            "options": {
                "timeout_seconds": self._timeout_seconds,
                **(options or {}),
            },
            "timeout_seconds": self._timeout_seconds,
        }


class DefenderPlugin(_EnginePlugin):
    """Microsoft Defender on-demand scan through the pinned MpCmdRun.exe."""

    adapter = "defender"
    metadata = PluginMetadata(
        name="defender",
        version="1.0.0",
        description=(
            "Microsoft Defender on-demand scan via pinned MpCmdRun.exe "
            "(-DisableRemediation; Defender settings are never changed)"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="microsoft-defender-mpcmdrun",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.defender
        super().__init__(config, cache, timeout_seconds=config.defender.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact)


class ClamAVPlugin(_EnginePlugin):
    """ClamAV scan through the pinned clamscan binary and signature database."""

    adapter = "clamav"
    metadata = PluginMetadata(
        name="clamav",
        version="1.0.0",
        description=(
            "ClamAV scan via pinned clamscan with explicit file/scan size limits "
            "and signature database version capture"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="clamav-clamscan",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.clamav
        super().__init__(config, cache, timeout_seconds=config.clamav.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        options: dict[str, Any] = {
            "max_file_size_mb": self._config.max_file_size_mb,
            "max_scan_size_mb": self._config.max_scan_size_mb,
        }
        if self._config.database_dir is not None:
            options["database_dir"] = str(self._config.database_dir)
        return self._request(artifact, options)


class YaraPlugin(_EnginePlugin):
    """YARA scan using the verified signature-base snapshot and rule manifest."""

    adapter = "yara"
    metadata = PluginMetadata(
        name="yara",
        version="1.0.0",
        description=(
            "YARA scan via the pinned yara64 binary and a hash-pinned, "
            "manifest-verified signature-base ruleset"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="yara-yara64",
        execution="external",
        timeout_seconds=120.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.yara
        super().__init__(config, cache, timeout_seconds=config.yara.timeout_seconds)

    def _load_rules(self):
        return load_rule_manifest(
            self._config.rules_manifest,
            max_age_days=self._config.max_rule_age_days,
        )

    def preflight(self, artifact: Artifact) -> Finding | None:
        try:
            self._load_rules()
        except YaraRuleManifestError as exc:
            return Finding(
                check=self.metadata.name,
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Pinned YARA ruleset is missing, changed or stale",
                evidence=str(exc),
                details={"ruleset_valid": False},
            )
        return None

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        ruleset = self._load_rules()
        return self._request(
            artifact,
            {
                "rules": ruleset_for_worker(ruleset),
                "ruleset_commit": ruleset.commit,
                "ruleset_source": ruleset.source,
                "ruleset_license": ruleset.license,
            },
        )


class GuarddogPlugin(_EnginePlugin):
    """Static source-code risk scan of a PyPI/npm package with guarddog."""

    adapter = "guarddog"
    metadata = PluginMetadata(
        name="guarddog",
        version="1.0.0",
        description=(
            "guarddog static source analysis of PyPI/npm packages via a pinned "
            "external binary; package code is never executed"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="guarddog",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.guarddog
        super().__init__(config, cache, timeout_seconds=config.guarddog.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        ecosystem = ""
        if artifact.package is not None:
            ecosystem = artifact.package.registry
        return self._request(artifact, {"ecosystem": ecosystem})
