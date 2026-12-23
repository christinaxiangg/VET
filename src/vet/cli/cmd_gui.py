"""`vet gui` - open the drag-and-drop desktop window."""

from __future__ import annotations

from pathlib import Path

import typer

from vet.cli.context import get_state
from vet.cli.output import fail
from vet.core.errors import VetError


def gui(
    ctx: typer.Context,
    target: Path | None = typer.Argument(
        None,
        help="Optional local file to scan when the window opens.",
    ),
) -> None:
    """Open the desktop window. Drop a file on it to scan; nothing is executed."""
    state = get_state(ctx)
    from vet.gui.__main__ import run_gui

    try:
        code = run_gui(
            target=target,
            config_path=state.config_path,
        )
    except VetError as exc:
        fail(str(exc))
    if code:
        raise typer.Exit(code)
