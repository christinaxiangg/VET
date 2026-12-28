"""`vet repo` - fetch a GitHub repository tarball into quarantine and scan it."""

from __future__ import annotations

from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, validate_report_options, verdict_exit_code
from vet.core.errors import VetError
from vet.core.workflow import scan_repo
from vet.intake.expectations import build_expectation

_PLUGIN_HELP = (
    "Plugin(s) to run. Default: the recommended repository profile "
    "(virustotal, malwarebazaar, repo_provenance, scorecard, osv)."
)

_UPLOAD_HELP = (
    "Opt-in: when VirusTotal has no record of the file's SHA-256 (confirmed 404), upload "
    "the file to VirusTotal, wait for the analysis and report the result. Uploaded files "
    "are added to VirusTotal's dataset. Off by default; never used for confidential scans."
)


def repo(
    ctx: typer.Context,
    url: str = typer.Argument(
        ..., help="HTTPS GitHub repository URL: https://github.com/owner/repo."
    ),
    ref: str | None = typer.Option(
        None, "--ref", help="Branch, tag or commit to fetch (default: the default branch)."
    ),
    plugin: list[str] | None = typer.Option(None, "--plugin", "-p", help=_PLUGIN_HELP),
    manifest: Path | None = typer.Option(
        None, "--manifest", help="Optional YAML manifest with provenance expectations."
    ),
    scan_archives: bool = typer.Option(
        False,
        "--scan-archives",
        help="Also unpack the downloaded tarball safely and scan each member.",
    ),
    confidential: bool = typer.Option(
        False,
        "--confidential",
        help="Skip every external lookup plugin (results are INCOMPLETE, never PASS).",
    ),
    refresh_lookups: bool = typer.Option(
        False,
        "--refresh-lookups",
        help=(
            "Clear cached results for the selected external lookup plugins and fetch fresh "
            "results (rate limits still apply; ignored for confidential scans)."
        ),
    ),
    upload_to_virustotal: bool = typer.Option(
        False,
        "--upload-to-virustotal",
        help=_UPLOAD_HELP,
    ),
    output_format: str = typer.Option(
        "terminal", "--format", "-f", help="Report format: terminal, json or html."
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write a json or html report to this file."
    ),
) -> None:
    """Download a GitHub repository snapshot and scan it. No git hooks or code are run."""
    state = get_state(ctx)
    validate_report_options(output_format, output)
    try:
        expectation = build_expectation(manifest=manifest)
        report = scan_repo(
            state.config,
            state.db,
            url,
            ref=ref,
            plugin_names=plugin,
            scan_archives=scan_archives,
            confidential=confidential or None,
            refresh_lookups=refresh_lookups,
            upload_to_virustotal=upload_to_virustotal,
            expectation=expectation,
        )
        approval = state.db.get_latest_approval(report.artifact.sha256)
    except VetError as exc:
        fail(str(exc))
    present_report(report, approval, output_format, output)
    raise typer.Exit(verdict_exit_code(report.verdict))
