"""Scan pipeline: artifact -> plugins -> findings -> risk engine -> stored report.

The pipeline is the only component that decides verdicts and writes reports.
Plugins are isolated from storage: each one gets a namespaced cache only, and
any plugin that declares ``requires_tool`` is skipped as INCOMPLETE unless the
Trust Manager verifies that tool against tools.lock.
"""

from __future__ import annotations

import copy
import logging
import secrets
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from functools import partial
from pathlib import Path

from vet import VET_VERSION
from vet.core.config import Config
from vet.core.errors import LockfileError
from vet.core.models import (
    Artifact,
    CheckStatus,
    Finding,
    PluginRun,
    Report,
    Severity,
    utc_now,
)
from vet.core.risk import evaluate
from vet.intake.local import build_local_artifact
from vet.scanners.base import ScannerPlugin
from vet.scanners.registry import build_plugins
from vet.storage.db import Database
from vet.trust.authenticode import inspect_pe_windows
from vet.trust.lockfile import load_lockfile
from vet.trust.verifier import TrustManager

logger = logging.getLogger(__name__)


def new_scan_id(now: datetime) -> str:
    """Time-prefixed, hard-to-collide, easy-to-type scan identifier."""
    return f"{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


class ScanEngine:
    def __init__(
        self,
        config: Config,
        db: Database,
        *,
        trust: TrustManager | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.config = config
        self.db = db
        self._trust = trust
        self._clock = clock

    # ------------------------------------------------------------------ public
    def scan_path(self, path: str | Path, plugin_names: Sequence[str] | None = None) -> Report:
        """Scan a local file read-only (it is never copied, moved or executed)."""
        artifact = build_local_artifact(path)
        return self.scan_artifact(artifact, plugin_names)

    def scan_artifact(
        self, artifact: Artifact, plugin_names: Sequence[str] | None = None
    ) -> Report:
        """Run the selected plugins on an artifact, evaluate it and persist the report."""
        plugins = build_plugins(self.config, self.db, plugin_names)
        logger.info(
            "scan start artifact=%s sha256=%s plugins=%s",
            artifact.name,
            artifact.sha256,
            [plugin.metadata.name for plugin in plugins],
        )

        findings: list[Finding] = []
        runs: list[PluginRun] = []
        for plugin in plugins:
            run, plugin_findings = self._run_plugin(plugin, artifact)
            runs.append(run)
            findings.extend(plugin_findings)

        decision = evaluate(findings)
        now = self._clock()
        report = Report(
            scan_id=new_scan_id(now),
            created_at=now,
            vet_version=VET_VERSION,
            artifact=artifact,
            findings=tuple(findings),
            verdict=decision.verdict,
            complete=decision.complete,
            reasons=decision.reasons,
            plugins=tuple(runs),
        )
        self.db.save_report(report)
        logger.info(
            "scan stored id=%s verdict=%s complete=%s findings=%d",
            report.scan_id,
            report.verdict.value,
            report.complete,
            len(report.findings),
        )
        return report

    # --------------------------------------------------------------- internals
    def _run_plugin(
        self, plugin: ScannerPlugin, artifact: Artifact
    ) -> tuple[PluginRun, list[Finding]]:
        meta = plugin.metadata
        started = time.perf_counter()
        tool_version: str | None = None
        signature_db_version: str | None = None
        tool_verified: bool | None = None
        findings: list[Finding]

        blocked_reason: str | None = None
        if meta.requires_tool:
            tool_verified, tool_version, reasons = self._verify_tool(meta.requires_tool)
            if not tool_verified:
                blocked_reason = "; ".join(reasons) or "the required tool is not trusted"

        if blocked_reason is not None:
            logger.warning("plugin %s skipped: %s", meta.name, blocked_reason)
            findings = [
                Finding(
                    check=meta.name,
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title=f"Skipped: required tool '{meta.requires_tool}' is not trusted",
                    evidence=blocked_reason,
                )
            ]
        else:
            try:
                # Deep-copy at the boundary: the pipeline owns the findings it
                # evaluates and stores, so a plugin cannot mutate them later.
                findings = [copy.deepcopy(finding) for finding in plugin.run(artifact)]
            except Exception as exc:  # a broken plugin must fail closed, never PASS
                logger.exception("plugin %s raised an exception", meta.name)
                findings = [
                    Finding(
                        check=meta.name,
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title="Plugin failed to complete",
                        evidence=f"{type(exc).__name__}: {exc}",
                    )
                ]
            if not findings:
                findings = [
                    Finding(
                        check=meta.name,
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title="Plugin returned no findings",
                        evidence=(
                            "A plugin must return at least one finding; an empty result is "
                            "treated as incomplete."
                        ),
                    )
                ]

        duration_ms = int((time.perf_counter() - started) * 1000)
        run = PluginRun(
            name=meta.name,
            version=meta.version,
            duration_ms=duration_ms,
            kind=meta.kind,
            tool=meta.requires_tool,
            tool_version=tool_version,
            signature_db_version=signature_db_version,
            tool_verified=tool_verified,
        )
        return run, findings

    def _verify_tool(self, tool_name: str) -> tuple[bool, str | None, tuple[str, ...]]:
        try:
            manager = self._trust_manager()
        except LockfileError as exc:
            return False, None, (f"Trust store unavailable: {exc}",)
        result = manager.verify(tool_name, now=self._clock())
        self.db.record_tool_verification(result)
        return result.trusted, result.observed_version, result.reasons

    def _trust_manager(self) -> TrustManager:
        if self._trust is None:
            tools = self.config.tools
            lockfile = load_lockfile(tools.lockfile)
            inspector = partial(inspect_pe_windows, powershell=tools.powershell)
            self._trust = TrustManager(
                lockfile, inspector=inspector, timeout=tools.inspect_timeout_seconds
            )
        return self._trust
