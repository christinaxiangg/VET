"""`vet download` - fetch over HTTPS into quarantine, then optionally scan."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, validate_report_options, verdict_exit_code
from vet.core.errors import VetError
from vet.core.pipeline import ScanEngine
from vet.core.workflow import resolve_scan_plugins
from vet.intake.download import download_to_quarantine
from vet.intake.expectations import build_expectation
from vet.intake.quarantine import Quarantine
from vet.reporting.terminal import render_download_summary

_PLUGIN_HELP = (
    "Plugin(s) to run when scanning. Repeat the option or separate names with commas. "
    "Default: all default-enabled plugins."
)

_UPLOAD_HELP = (
    "Opt-in: when VirusTotal has no record of the file's SHA-256 (confirmed 404), upload "
    "the file to VirusTotal, wait for the analysis and report the result. Uploaded files "
    "are added to VirusTotal's dataset. Off by default; ignored for confidential scans and "
    "--no-scan runs."
)


def download(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="HTTPS URL to download into quarantine."),
    plugin: list[str] | None = typer.Option(
        None,
        "--plugin",
        "-p",
        help=_PLUGIN_HELP,
    ),
    expected_sha256: str | None = typer.Option(
        None,
        "--expected-sha256",
        help="Expected SHA-256 hex digest to compare with the downloaded artifact.",
    ),
    expected_publisher: str | None = typer.Option(
        None,
        "--expected-publisher",
        help="Expected publisher/company for Authenticode verification.",
    ),
    release_page: str | None = typer.Option(
        None,
        "--release-page",
        help="Official release page URL (recorded as evidence, not proof).",
    ),
    signature: str | None = typer.Option(
        None,
        "--signature",
        help="Detached signature file for gpg, minisign or cosign verification.",
    ),
    signature_type: str | None = typer.Option(
        None,
        "--signature-type",
        help="Signature type: authenticode, gpg, minisign or cosign.",
    ),
    signing_identity: str | None = typer.Option(
        None,
        "--signing-identity",
        help="Expected signing identity (fingerprint, public key or certificate identity).",
    ),
    signing_issuer: str | None = typer.Option(
        None,
        "--signing-issuer",
        help="Expected OIDC issuer (required for cosign).",
    ),
    manifest: Path | None = typer.Option(
        None,
        "--manifest",
        help="YAML manifest with provenance expectations (CLI flags override per field).",
    ),
    scan_archives: bool = typer.Option(
        False,
        "--scan-archives",
        help="Safely unpack ZIP/tar archives in quarantine and scan each member.",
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
            "results (rate limits still apply; ignored for confidential and no-scan runs)."
        ),
    ),
    upload_to_virustotal: bool = typer.Option(
        False,
        "--upload-to-virustotal",
        help=_UPLOAD_HELP,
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
    validate_report_options(output_format, output)
    source = ctx.get_parameter_source("output_format")
    format_given = source is not None and source.name != "DEFAULT"
    if no_scan and (format_given or output is not None):
        fail("--format and --output cannot be used together with --no-scan.")
    try:
        # Validate expectations before any network access starts.
        expectation = build_expectation(
            expected_sha256=expected_sha256,
            expected_publisher=expected_publisher,
            release_page=release_page,
            signature=signature,
            signature_type=signature_type,
            signing_identity=signing_identity,
            signing_issuer=signing_issuer,
            manifest=manifest,
        )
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
        selected = resolve_scan_plugins(plugin, scan_archives=scan_archives)
        marker = (
            confidential
            or config.privacy.default_confidential
            or expectation.confidential
        )
        expected_artifact = replace(
            artifact,
            expectation=expectation,
            confidential=bool(artifact.confidential or marker),
        )
        report = ScanEngine(config, state.db).scan_artifact(
            expected_artifact,
            plugin_names=selected,
            refresh_lookups=refresh_lookups,
            upload_to_virustotal=upload_to_virustotal,
        )
        approval = state.db.get_latest_approval(report.artifact.sha256)
    except VetError as exc:
        fail(str(exc))
    present_report(report, approval, output_format, output)
    raise typer.Exit(verdict_exit_code(report.verdict))
