"""Shared console, exit codes and report output helpers for the CLI."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.text import Text

from vet.core.models import Approval, Report, Verdict
from vet.reporting import render_html, render_terminal, report_to_json

logger = logging.getLogger(__name__)

console = Console(highlight=False)
error_console = Console(highlight=False, stderr=True)

_VALID_FORMATS = ("terminal", "json", "html")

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
    """Print a clean error message to stderr and exit with the error code.

    Keeping errors off stdout means ``--format json/html`` output redirected to
    a file stays valid even when the command fails.
    """
    error_console.print(Text.assemble(("Error: ", "bold red"), (str(message), "")))
    raise typer.Exit(code)


def validate_report_options(output_format: str, output: Path | None = None) -> str:
    """Validate --format/--output before doing any work, returning the format."""
    fmt = output_format.strip().lower()
    if fmt not in _VALID_FORMATS:
        fail(f"Unsupported report format '{output_format}'. Choose terminal, json or html.")
    if fmt == "terminal" and output is not None:
        fail("--output is only supported with --format json or --format html.")
    return fmt


def present_report(
    report: Report,
    approval: Approval | None,
    output_format: str,
    output: Path | None = None,
) -> None:
    """Render a report as terminal text, JSON or HTML (stdout or a file)."""
    fmt = validate_report_options(output_format, output)
    if fmt == "terminal":
        try:
            render_terminal(report, approval, console)
        except Exception:
            logger.exception(
                "report export failed scan_id=%s format=terminal", report.scan_id
            )
            raise
        logger.info(
            "report exported scan_id=%s format=terminal verdict=%s",
            report.scan_id,
            report.verdict.value,
        )
        return
    rendered = (
        report_to_json(report, approval) if fmt == "json" else render_html(report, approval)
    )
    if output is not None:
        output = output.expanduser()
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            logger.warning(
                "report export failed scan_id=%s format=%s output=%s error=%s",
                report.scan_id,
                fmt,
                output,
                exc,
            )
            fail(f"Could not write report to {output}: {exc}")
        logger.info(
            "report exported scan_id=%s format=%s output=%s bytes=%d",
            report.scan_id,
            fmt,
            output,
            len(rendered.encode("utf-8")),
        )
        console.print(Text(f"Report ({fmt}) written to {output}"))
    else:
        sys.stdout.write(rendered + "\n")
        sys.stdout.flush()
        logger.info(
            "report exported scan_id=%s format=%s output=stdout bytes=%d",
            report.scan_id,
            fmt,
            len(rendered.encode("utf-8")),
        )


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
    "validate_report_options",
    "verdict_exit_code",
]
