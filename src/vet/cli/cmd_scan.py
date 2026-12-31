"""`vet scan` - inspect a local file without executing or moving it."""

from __future__ import annotations

from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, validate_report_options, verdict_exit_code
from vet.core.errors import VetError
from vet.core.workflow import scan_local
from vet.intake.expectations import build_expectation

_PLUGIN_HELP = (
    "Plugin(s) to run: virustotal, malwarebazaar, osv, scorecard, artifact, archive, "
    "package_provenance, repo_provenance, typosquat, defender, clamav, yara, guarddog, "
    "capa, floss, die, semgrep, bandit, gitleaks, osv_scanner, syft, grype, dummy. "
    "Repeat the option or separate names with commas. Default: all default-enabled plugins."
)

_UPLOAD_HELP = (
    "Opt-in: when VirusTotal has no record of the file's SHA-256 (confirmed 404), upload "
    "the file to VirusTotal, wait for the analysis and report the result. Uploaded files "
    "are added to VirusTotal's dataset. Off by default; never used for confidential scans."
)


def scan(
    ctx: typer.Context,
    target: Path = typer.Argument(
        ..., help="Local file to inspect. The file is read only and never executed."
    ),
    plugin: list[str] | None = typer.Option(
        None,
        "--plugin",
        "-p",
        help=_PLUGIN_HELP,
    ),
    expected_sha256: str | None = typer.Option(
        None,
        "--expected-sha256",
        help="Expected SHA-256 hex digest to compare with the artifact (mismatch is REJECT).",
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
    snapshot: bool = typer.Option(
        False,
        "--snapshot",
        help="Copy the file into immutable quarantine storage before scanning.",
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
        report = scan_local(
            state.config,
            state.db,
            target,
            plugin_names=plugin,
            expectation=expectation,
            snapshot=snapshot,
            confidential=confidential or None,
            scan_archives=scan_archives,
            refresh_lookups=refresh_lookups,
            upload_to_virustotal=upload_to_virustotal,
        )
        approval = state.db.get_latest_approval(report.artifact.sha256)
    except VetError as exc:
        fail(str(exc))
    present_report(report, approval, output_format, output)
    raise typer.Exit(verdict_exit_code(report.verdict))
