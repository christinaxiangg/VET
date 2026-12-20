"""`vet report` - re-render a stored scan."""

from __future__ import annotations

from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, present_report, validate_report_options
from vet.core.errors import VetError


def report(
    ctx: typer.Context,
    scan_id: str = typer.Argument(..., help="Scan ID (or unique prefix) from `vet history`."),
    output_format: str = typer.Option(
        "terminal", "--format", "-f", help="Report format: terminal, json or html."
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write a json or html report to this file."
    ),
) -> None:
    """Show a stored report in the terminal, as JSON or as HTML."""
    state = get_state(ctx)
    validate_report_options(output_format, output)
    try:
        db = state.db
        stored = db.get_report(scan_id)
        if stored is None:
            matches = db.find_scan_ids(scan_id)
            if not matches:
                fail(f"Scan not found: {scan_id}")
            if len(matches) > 1:
                preview = ", ".join(matches[:5])
                fail(
                    f"Scan ID prefix '{scan_id}' is ambiguous ({len(matches)} matches: "
                    f"{preview}{', ...' if len(matches) > 5 else ''})."
                )
            stored = db.get_report(matches[0])
            if stored is None:  # pragma: no cover - defensive
                fail(f"Scan not found: {scan_id}")
        approval = db.get_latest_approval(stored.artifact.sha256)
    except VetError as exc:
        fail(str(exc))
    present_report(stored, approval, output_format, output)
