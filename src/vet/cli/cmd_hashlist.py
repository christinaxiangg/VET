"""`vet block` and `vet allow` - human hash-list decisions keyed by SHA-256."""

from __future__ import annotations

import typer
from rich.text import Text

from vet.cli.context import get_state
from vet.cli.output import console, fail
from vet.core.approval import record_allow, record_block
from vet.core.errors import HashListError, VetError
from vet.core.models import to_iso

_DIGEST_HELP = "Full 64-character SHA-256 hex digest of the exact artifact."


def _require_digest(sha256: str | None) -> str:
    if not (sha256 or "").strip():
        fail("A full SHA-256 hex digest is required (or use --list).")
    return sha256 or ""


def _require_note(note: str | None) -> str:
    if not (note or "").strip():
        fail("A note is required (--note) for hash-list decisions.")
    return note or ""


def block(
    ctx: typer.Context,
    sha256: str | None = typer.Argument(None, help=_DIGEST_HELP),
    note: str | None = typer.Option(
        None, "--note", "-n", help="Why this exact SHA-256 is blocked. Required."
    ),
    list_entries: bool = typer.Option(
        False, "--list", help="List current blocklist entries instead of adding one."
    ),
) -> None:
    """Blocklist an exact SHA-256 (always REJECT; never overridden)."""
    state = get_state(ctx)
    if list_entries:
        try:
            entries = state.db.list_blocklist()
        except VetError as exc:
            fail(str(exc))
        console.print(Text(f"Blocklist ({len(entries)} entry/entries):", style="bold"))
        for entry in entries:
            console.print(
                Text.assemble(
                    ("  ", ""),
                    (entry.sha256, "bold"),
                    (f"  {to_iso(entry.created_at)}  {entry.note}", "dim"),
                ),
                soft_wrap=True,
            )
        return
    digest = _require_digest(sha256)
    cleaned = _require_note(note)
    try:
        entry = record_block(state.db, digest, cleaned)
    except HashListError as exc:
        fail(str(exc))
    console.print(Text.assemble(("Blocklisted ", "bold red"), (entry.sha256, "")))
    console.print(Text(f"  Recorded at: {to_iso(entry.created_at)}"))
    console.print(Text(f"  Note: {entry.note}"))
    console.print(
        Text(
            "  A blocklist hit is a hard REJECT and cannot be overridden by an allowlist "
            "entry or approval.",
            style="dim",
        )
    )


def allow(
    ctx: typer.Context,
    sha256: str | None = typer.Argument(None, help=_DIGEST_HELP),
    note: str | None = typer.Option(
        None, "--note", "-n", help="Why this finding may be suppressed. Required."
    ),
    check: str = typer.Option(
        "", "--check", help="Limit suppression to findings from this plugin/check name."
    ),
    rule: str = typer.Option(
        "", "--rule", help="Limit suppression to findings with this rule ID."
    ),
    expires: str = typer.Option(
        "", "--expires", help="Optional expiry date for the entry (YYYY-MM-DD, UTC)."
    ),
    list_entries: bool = typer.Option(
        False, "--list", help="List current allowlist entries instead of adding one."
    ),
) -> None:
    """Allowlist an exact SHA-256 to suppress scoped REVIEW-level findings."""
    state = get_state(ctx)
    if list_entries:
        try:
            entries = state.db.list_allowlist()
        except VetError as exc:
            fail(str(exc))
        console.print(Text(f"Allowlist ({len(entries)} entry/entries):", style="bold"))
        for entry in entries:
            scope = ", ".join(
                part for part in (entry.check, entry.rule_id) if part
            ) or "all review-level findings"
            expires = to_iso(entry.expires_at) if entry.expires_at else "never"
            console.print(
                Text.assemble(
                    ("  ", ""),
                    (entry.sha256, "bold"),
                    (f"  scope: {scope}  expires: {expires}  {entry.note}", "dim"),
                ),
                soft_wrap=True,
            )
        return
    digest = _require_digest(sha256)
    cleaned = _require_note(note)
    try:
        entry = record_allow(
            state.db, digest, cleaned, check=check, rule_id=rule, expires=expires
        )
    except HashListError as exc:
        fail(str(exc))
    console.print(Text.assemble(("Allowlisted ", "bold green"), (entry.sha256, "")))
    console.print(Text(f"  Recorded at: {to_iso(entry.created_at)}"))
    scope = ", ".join(part for part in (entry.check, entry.rule_id) if part)
    console.print(Text(f"  Scope: {scope or 'all REVIEW-level findings'}"))
    console.print(
        Text(f"  Expires: {to_iso(entry.expires_at) if entry.expires_at else 'never'}")
    )
    console.print(Text(f"  Note: {entry.note}"))
    console.print(
        Text(
            "  Suppression applies only to REVIEW-level findings for this SHA-256. "
            "It never overrides REJECT, incomplete checks or signature failures; "
            "approval remains a separate decision.",
            style="dim",
        )
    )
