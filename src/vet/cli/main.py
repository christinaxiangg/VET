"""vet command line entry point."""

from __future__ import annotations

from pathlib import Path

import typer

from vet import VET_VERSION
from vet.cli import (
    cmd_approve,
    cmd_download,
    cmd_gui,
    cmd_hashlist,
    cmd_history,
    cmd_package,
    cmd_repo,
    cmd_report,
    cmd_scan,
    cmd_tools,
)
from vet.cli.context import CliState
from vet.cli.output import EXIT_ERROR, console


def _remap_usage_error_exit_code() -> None:
    """Make command-line usage errors exit with 3 instead of Click's default 2.

    Exit code 2 is reserved for a REJECT verdict, so a mistyped option must not
    look like a malware verdict to a calling script.
    """
    try:
        from typer._click import exceptions as click_exceptions
    except ImportError:  # pragma: no cover - older Typer releases use standalone click
        try:
            import click as click_module
        except ImportError:
            return
        click_exceptions = click_module.exceptions
    click_exceptions.UsageError.exit_code = EXIT_ERROR


_remap_usage_error_exit_code()

app = typer.Typer(
    name="vet",
    help=(
        "Verify software downloaded from the internet: provenance, reputation, scanning "
        "and risk verdicts. A PASS means no known problems were found, never that a file is safe."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"vet {VET_VERSION}")
        raise typer.Exit()


@app.callback()
def main_callback(
    ctx: typer.Context,
    config: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        envvar="VET_CONFIG",
        help="Path to the YAML config file (default: ./config/default.yaml if it exists).",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the vet version and exit.",
    ),
) -> None:
    """vet - layered verification of downloaded software."""
    ctx.obj = CliState(config_path=config)


app.command("scan")(cmd_scan.scan)
app.command("download")(cmd_download.download)
app.command("package")(cmd_package.package)
app.command("repo")(cmd_repo.repo)
app.command("report")(cmd_report.report)
app.command("history")(cmd_history.history)
app.command("approve")(cmd_approve.approve)
app.command("block")(cmd_hashlist.block)
app.command("allow")(cmd_hashlist.allow)
app.command("gui")(cmd_gui.gui)
app.add_typer(cmd_tools.tools_app, name="tools")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
