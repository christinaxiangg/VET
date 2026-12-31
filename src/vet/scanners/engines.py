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
from vet.scanners.semgrep_rules import SemgrepRuleManifestError
from vet.scanners.semgrep_rules import load_rule_manifest as load_semgrep_rule_manifest
from vet.scanners.semgrep_rules import ruleset_for_worker as semgrep_ruleset_for_worker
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
        "subject_kind": artifact.subject_kind,
        "file_type": artifact.file_type.to_dict(),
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
        archive = config.archive
        self._archive_options = {
            "max_depth": archive.max_depth,
            "max_entries": archive.max_entries,
            "max_entry_size_mb": archive.max_entry_size_mb,
            "max_total_size_mb": archive.max_total_size_mb,
            "max_compression_ratio": archive.max_compression_ratio,
        }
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


class CapaPlugin(_EnginePlugin):
    """capa binary capability analysis through a pinned external binary."""

    adapter = "capa"
    metadata = PluginMetadata(
        name="capa",
        version="1.0.0",
        description=(
            "capa binary capability analysis via a pinned external binary; "
            "capability matches are heuristic evidence, not a malware verdict"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="capa",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.capa
        super().__init__(config, cache, timeout_seconds=config.capa.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact)


class FlossPlugin(_EnginePlugin):
    """FLOSS suspicious-string extraction through a pinned external binary."""

    adapter = "floss"
    metadata = PluginMetadata(
        name="floss",
        version="1.0.0",
        description=(
            "FLOSS suspicious-string extraction via a pinned external binary; "
            "string matches are heuristic evidence, not a malware verdict"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="floss",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.floss
        super().__init__(config, cache, timeout_seconds=config.floss.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact)


class DiePlugin(_EnginePlugin):
    """Detect It Easy file-format and packer evidence through a pinned binary."""

    adapter = "die"
    metadata = PluginMetadata(
        name="die",
        version="1.0.0",
        description=(
            "Detect It Easy file-format and packer analysis via a pinned external "
            "binary; format/packer evidence only, not a verdict"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="die",
        execution="external",
        timeout_seconds=120.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.die
        super().__init__(config, cache, timeout_seconds=config.die.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact)


class SemgrepPlugin(_EnginePlugin):
    """Semgrep source scan with a hash-pinned, manifest-verified ruleset."""

    adapter = "semgrep"
    metadata = PluginMetadata(
        name="semgrep",
        version="1.0.0",
        description=(
            "Semgrep static source scanning of package/repository source trees "
            "with a hash-pinned, manifest-verified ruleset; source is never executed"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="semgrep",
        execution="external",
        timeout_seconds=300.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.semgrep
        super().__init__(config, cache, timeout_seconds=config.semgrep.timeout_seconds)

    def _load_rules(self):
        return load_semgrep_rule_manifest(
            self._config.rules_manifest,
            max_age_days=self._config.max_rule_age_days,
        )

    def preflight(self, artifact: Artifact) -> Finding | None:
        try:
            self._load_rules()
        except SemgrepRuleManifestError as exc:
            return Finding(
                check=self.metadata.name,
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Pinned Semgrep ruleset is missing, changed or stale",
                evidence=str(exc),
                details={"ruleset_valid": False},
            )
        return None

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        ruleset = self._load_rules()
        return self._request(
            artifact,
            {
                "rules": semgrep_ruleset_for_worker(ruleset),
                "ruleset_source": ruleset.source,
                "ruleset_license": ruleset.license,
                "ruleset_retrieved_at": ruleset.retrieved_at.isoformat(),
                "archive": self._archive_options,
            },
        )


class BanditPlugin(_EnginePlugin):
    """Bandit static Python source analysis through a pinned external binary."""

    adapter = "bandit"
    metadata = PluginMetadata(
        name="bandit",
        version="1.0.0",
        description=(
            "Bandit static Python source analysis of package/repository source "
            "trees via a pinned external binary; code is never executed"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="bandit",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.bandit
        super().__init__(config, cache, timeout_seconds=config.bandit.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact, {"archive": self._archive_options})


class GitleaksPlugin(_EnginePlugin):
    """gitleaks secret scanning of package/repository source trees."""

    adapter = "gitleaks"
    metadata = PluginMetadata(
        name="gitleaks",
        version="1.0.0",
        description=(
            "gitleaks secret scanning of package/repository source trees via a "
            "pinned external binary; matched secrets are redacted and never stored"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="gitleaks",
        execution="external",
        timeout_seconds=120.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.gitleaks
        super().__init__(config, cache, timeout_seconds=config.gitleaks.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact, {"archive": self._archive_options})


class OsvScannerPlugin(_EnginePlugin):
    """OSV-Scanner dependency scan for lockfiles, source trees and SBOMs."""

    adapter = "osv_scanner"
    metadata = PluginMetadata(
        name="osv_scanner",
        version="1.0.0",
        description=(
            "OSV-Scanner dependency analysis of package/repository source trees, "
            "lockfiles and SPDX/CycloneDX SBOMs via a pinned external binary"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="osv-scanner",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.osv_scanner
        super().__init__(config, cache, timeout_seconds=config.osv_scanner.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact, {"archive": self._archive_options})


class SyftPlugin(_EnginePlugin):
    """Syft SPDX SBOM generation for package/repository source trees."""

    adapter = "syft"
    metadata = PluginMetadata(
        name="syft",
        version="1.0.0",
        description=(
            "Syft SPDX SBOM generation for package/repository source trees via a "
            "pinned external binary; SBOM output is evidence only"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="syft",
        execution="external",
        timeout_seconds=180.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.syft
        super().__init__(config, cache, timeout_seconds=config.syft.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact, {"archive": self._archive_options})


class GrypePlugin(_EnginePlugin):
    """Grype vulnerability scan using a verified Syft-generated SBOM."""

    adapter = "grype"
    extra_tools = {"syft": "syft"}
    metadata = PluginMetadata(
        name="grype",
        version="1.0.0",
        description=(
            "Grype vulnerability analysis via a pinned external binary; package/"
            "repository sources are converted to an SBOM by the verified Syft tool"
        ),
        kind="scanner",
        default_enabled=False,
        requires_tool="grype",
        execution="external",
        timeout_seconds=240.0,
    )

    def __init__(self, config: Config, cache: PluginCache | None = None) -> None:
        self._config = config.grype
        super().__init__(config, cache, timeout_seconds=config.grype.timeout_seconds)

    def build_worker_request(self, artifact: Artifact) -> dict[str, Any]:
        return self._request(artifact, {"archive": self._archive_options})
