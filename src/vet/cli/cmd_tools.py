"""`vet tools` - inspect and verify pinned tools from tools.lock."""

from __future__ import annotations

from functools import partial

import typer
from rich.text import Text

from vet.cli.context import CliState, get_state
from vet.cli.output import console, fail, print_json
from vet.core.errors import VetError
from vet.reporting.terminal import render_tool_verification, render_tools_table
from vet.trust.authenticode import inspect_pe_windows
from vet.trust.lockfile import load_lockfile
from vet.trust.verifier import TrustManager

tools_app = typer.Typer(
    help="Verify the scanners vet depends on against tools.lock.", no_args_is_help=True
)


def _make_trust_manager(state: CliState) -> TrustManager:
    config = state.config
    lockfile = load_lockfile(config.tools.lockfile)
    inspector = partial(inspect_pe_windows, powershell=config.tools.powershell)
    return TrustManager(lockfile, inspector=inspector, timeout=config.tools.inspect_timeout_seconds)


@tools_app.command("list")
def tools_list(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json", help="Print results as JSON."),
) -> None:
    """List pinned tools and verify each one now.

    Pending (unpinned or unapproved) and failed tools can never contribute to a PASS.
    """
    state = get_state(ctx)
    try:
        manager = _make_trust_manager(state)
        results = {}
        for tool_name in manager.pinned_names:
            result = manager.verify(tool_name)
            state.db.record_tool_verification(result)
            results[tool_name] = result
    except VetError as exc:
        fail(str(exc))

    if as_json:
        print_json({name: result.to_dict() for name, result in results.items()})
        return

    render_tools_table(manager.lockfile.tools, results, console)
    if not results:
        console.print(Text("No tools are pinned in tools.lock.", style="yellow"))
        return
    untrusted = sorted(name for name, result in results.items() if not result.trusted)
    if untrusted:
        console.print(
            Text(
                f"Not trusted: {', '.join(untrusted)}. Run 'vet tools verify <tool>' for details.",
                style="bold yellow",
            )
        )


@tools_app.command("verify")
def tools_verify(
    ctx: typer.Context,
    name: str | None = typer.Argument(
        None, help="Tool name from tools.lock. Omit to verify every pinned tool."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print results as JSON."),
) -> None:
    """Verify pinned tools: file hash, version, Authenticode signer, checklist and approval.

    Exits 0 only if every requested tool is trusted; exits 1 otherwise.
    """
    state = get_state(ctx)
    try:
        manager = _make_trust_manager(state)
    except VetError as exc:
        fail(str(exc))

    names = [name] if name else manager.pinned_names
    if not names:
        if as_json:
            print_json([])
        else:
            console.print(Text("No tools are pinned in tools.lock.", style="yellow"))
        return

    results = []
    try:
        for tool_name in names:
            result = manager.verify(tool_name)
            state.db.record_tool_verification(result)
            results.append(result)
    except VetError as exc:
        fail(str(exc))

    if as_json:
        print_json([result.to_dict() for result in results])
    else:
        for result in results:
            render_tool_verification(result, manager.get_pin(result.tool), console)
        failed = [result.tool for result in results if not result.trusted]
        if failed:
            console.print(Text(f"Verification failed for: {', '.join(failed)}", style="bold red"))
        else:
            console.print(Text("All requested tools are trusted.", style="bold green"))

    if any(not result.trusted for result in results):
        raise typer.Exit(1)
