"""`vet scan` - inspect a local file without executing or moving it."""

from __future__ import annotations

from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, validate_report_options, verdict_exit_code
from vet.core.errors import VetError
from vet.core.pipeline import ScanEngine
from vet.intake.local import build_local_artifact


def scan(
    ctx: typer.Context,
    target: Path = typer.Argument(
        ..., help="Local file to inspect. The file is read only and never executed."
    ),
    plugin: list[str] | None = typer.Option(
        None,
        "--plugin",
        "-p",
        help=(
            "Plugin(s) to run: dummy, virustotal. Repeat the option or separate names "
            "with commas. Default: all default-enabled plugins."
        ),
    ),
    output_format: str = typer.Option(
        "terminal",
        "--format",
        "-f",
        help="Report format: terminal, json or html.",
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write a json or html report to this file."
    ),
) -> None:
    """Scan a local file and store the report. Nothing is executed."""
    state = get_state(ctx)
    validate_report_options(output_format, output)
    try:
        artifact = build_local_artifact(target)
        report = ScanEngine(state.config, state.db).scan_artifact(artifact, plugin_names=plugin)
        approval = state.db.get_latest_approval(report.artifact.sha256)
    except VetError as exc:
        fail(str(exc))
    present_report(report, approval, output_format, output)
    raise typer.Exit(verdict_exit_code(report.verdict))
