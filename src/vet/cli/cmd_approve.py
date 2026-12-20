"""`vet approve` - record a human approval tied to an exact SHA-256."""

from __future__ import annotations

import re

import typer
from rich.text import Text

from vet.cli.context import get_state
from vet.cli.output import console, fail
from vet.core.errors import VetError
from vet.core.models import Verdict, to_iso

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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
    digest = sha256.strip().lower()
    if not _SHA256_RE.match(digest):
        fail("Approval must use the full 64-character SHA-256 hex digest, not a file name.")
    cleaned_note = note.strip()
    if not cleaned_note:
        fail("An approval note is required (--note).")

    state = get_state(ctx)
    try:
        db = state.db
        latest = db.latest_scan_for_hash(digest)
        if latest is None:
            fail(
                f"No scan found for SHA-256 {digest}. Scan the file first; approvals are only "
                "recorded for artifacts vet has seen."
            )
        if latest.verdict is Verdict.REJECT and not force:
            fail(
                f"Refusing to approve {digest[:16]}...: the latest scan ({latest.scan_id}) verdict "
                "is REJECT. Use --force only if you have independently verified the file."
            )
        approval = db.add_approval(digest, cleaned_note, scan_id=latest.scan_id)
    except VetError as exc:
        fail(str(exc))

    console.print(
        Text.assemble(
            ("Approved ", "bold green"),
            (digest, ""),
        )
    )
    console.print(Text(f"  Recorded at: {to_iso(approval.approved_at)}"))
    console.print(Text(f"  Based on scan: {latest.scan_id} (verdict {latest.verdict.value})"))
    console.print(Text(f"  Note: {approval.note}"))
    if latest.verdict is not Verdict.PASS:
        suffix = " (recorded with --force)" if force else ""
        console.print(
            Text(
                f"Warning: the latest verdict is {latest.verdict.value}, not PASS. The approval "
                f"records your own judgement, not a clean result.{suffix}",
                style="bold yellow",
            )
        )
