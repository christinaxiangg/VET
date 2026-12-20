"""`vet download` - fetch over HTTPS into quarantine, then optionally scan."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, verdict_exit_code
from vet.core.errors import VetError
from vet.core.pipeline import ScanEngine
from vet.intake.download import download_to_quarantine
from vet.intake.quarantine import Quarantine
from vet.reporting.terminal import render_download_summary


def download(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="HTTPS URL to download into quarantine."),
    plugin: list[str] | None = typer.Option(
        None,
        "--plugin",
        "-p",
        help="Plugin(s) to run when scanning. Repeat the option or separate names with commas.",
    ),
    max_size_mb: int | None = typer.Option(
        None, "--max-size-mb", min=1, help="Override the configured download size limit."
    ),
    no_scan: bool = typer.Option(
        False, "--no-scan", help="Only download and quarantine; do not scan."
    ),
    output_format: str = typer.Option(
        "terminal", "--format", "-f", help="Report format: terminal, json or html."
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write a json or html report to this file."
    ),
) -> None:
    """Download an HTTPS URL into quarantine, hash it, and scan it."""
    state = get_state(ctx)
    try:
        config = state.config
        download_config = (
            config.download
            if max_size_mb is None
            else replace(config.download, max_size_mb=max_size_mb)
        )
        artifact = download_to_quarantine(
            url,
            quarantine=Quarantine(config.quarantine.path),
            config=download_config,
        )
    except VetError as exc:
        fail(str(exc))

    if no_scan:
        render_download_summary(artifact)
        raise typer.Exit(0)

    try:
        report = ScanEngine(config, state.db).scan_artifact(artifact, plugin_names=plugin)
    except VetError as exc:
        fail(str(exc))
    approval = state.db.get_latest_approval(report.artifact.sha256)
    present_report(report, approval, output_format, output)
    raise typer.Exit(verdict_exit_code(report.verdict))
