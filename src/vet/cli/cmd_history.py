"""`vet history` - list recent scans."""

from __future__ import annotations

import typer

from vet.cli.context import get_state
from vet.cli.output import fail, print_json
from vet.core.errors import VetError
from vet.reporting.terminal import render_history


def history(
    ctx: typer.Context,
    limit: int = typer.Option(20, "--limit", "-n", min=1, max=500, help="Number of scans to show."),
    as_json: bool = typer.Option(False, "--json", help="Print the history as JSON."),
) -> None:
    """List stored scans, newest first."""
    state = get_state(ctx)
    try:
        scans = state.db.list_scans(limit=limit)
    except VetError as exc:
        fail(str(exc))
    if as_json:
        print_json([scan.to_dict() for scan in scans])
        return
    render_history(scans)
