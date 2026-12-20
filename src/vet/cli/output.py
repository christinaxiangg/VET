"""Shared console, exit codes and report output helpers for the CLI."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.text import Text

from vet.core.models import Approval, Report, Verdict
from vet.reporting import render_html, render_terminal, report_to_json

console = Console(highlight=False)

# Process exit codes for scan-like commands (scan, download with scan).
EXIT_PASS = 0
EXIT_REVIEW = 1
EXIT_REJECT = 2
# Operational errors: bad arguments, missing files, network failures, bad config.
EXIT_ERROR = 3


def verdict_exit_code(verdict: Verdict) -> int:
    if verdict is Verdict.PASS:
        return EXIT_PASS
    if verdict is Verdict.REVIEW:
        return EXIT_REVIEW
    return EXIT_REJECT


def fail(message: str, code: int = EXIT_ERROR) -> NoReturn:
    """Print a clean error message and exit with the error code."""
    console.print(Text.assemble(("Error: ", "bold red"), (str(message), "")))
    raise typer.Exit(code)


def present_report(
    report: Report,
    approval: Approval | None,
    output_format: str,
    output: Path | None = None,
) -> None:
    """Render a report as terminal text, JSON or HTML (stdout or a file)."""
    fmt = output_format.strip().lower()
    if fmt == "terminal":
        if output is not None:
            fail("--output is only supported with --format json or --format html.")
        render_terminal(report, approval, console)
        return
    if fmt == "json":
        rendered = report_to_json(report, approval)
    elif fmt == "html":
        rendered = render_html(report, approval)
    else:
        fail(f"Unsupported report format '{output_format}'. Choose terminal, json or html.")
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            fail(f"Could not write report to {output}: {exc}")
        console.print(Text(f"Report ({fmt}) written to {output}"))
    else:
        sys.stdout.write(rendered + "\n")
        sys.stdout.flush()


def print_json(data: object) -> None:
    import json

    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()


__all__ = [
    "EXIT_ERROR",
    "EXIT_PASS",
    "EXIT_REJECT",
    "EXIT_REVIEW",
    "console",
    "escape",
    "fail",
    "present_report",
    "print_json",
    "verdict_exit_code",
]
