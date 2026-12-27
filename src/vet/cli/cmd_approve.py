"""`vet approve` - record a human approval tied to an exact SHA-256."""

from __future__ import annotations

import typer
from rich.text import Text

from vet.cli.context import get_state
from vet.cli.output import console, fail
from vet.core.approval import record_approval
from vet.core.errors import ApprovalError
from vet.core.models import to_iso


def approve(
    ctx: typer.Context,
    sha256: str = typer.Argument(..., help="Full SHA-256 of the scanned artifact to approve."),
    note: str = typer.Option(..., "--note", "-n", help="Why you approved this exact file. Required."),
    force: bool = typer.Option(
        False,
        "--force",
        help="Approve even though the latest scan verdict is REJECT (only after independent verification).",
    ),
) -> None:
    """Record your decision to trust this exact SHA-256, with a timestamp and note."""
    state = get_state(ctx)
    try:
        outcome = record_approval(state.db, sha256, note, force=force)
    except ApprovalError as exc:
        fail(str(exc))

    approval = outcome.approval
    digest = approval.sha256
    console.print(
        Text.assemble(
            ("Approved ", "bold green"),
            (digest, ""),
        )
    )
    console.print(Text(f"  Recorded at: {to_iso(approval.approved_at)}"))
    console.print(
        Text(f"  Based on scan: {outcome.scan_id} (verdict {outcome.scan_verdict.value})")
    )
    console.print(Text(f"  Note: {approval.note}"))
    warning = outcome.warning
    if warning is not None:
        console.print(Text(warning, style="bold yellow"))
