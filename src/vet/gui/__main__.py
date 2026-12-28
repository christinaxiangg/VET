"""Launch the vet desktop GUI: ``python -m vet.gui [FILE] [--config PATH]``."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from vet import VET_VERSION
from vet.core.config import find_config_path, load_config
from vet.core.errors import VetError
from vet.core.logging import setup_logging
from vet.gui.service import GuiScanService

logger = logging.getLogger(__name__)


class GuiUnavailableError(VetError):
    """The desktop window cannot be opened in this environment."""


def _resolve_gui_config_path(config_path: str | Path | None) -> Path | None:
    """Find the GUI config, including the checkout config when launched elsewhere."""
    path = find_config_path(config_path)
    if path is not None:
        return path
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "config" / "default.yaml"
        if candidate.is_file():
            return candidate
    return None


def enable_dpi_awareness() -> None:
    """Ask Windows for crisp rendering on high-DPI displays (best effort)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - DPI awareness is cosmetic only
        logger.debug("Could not enable DPI awareness", exc_info=True)


def create_root() -> tuple[Any, bool, str | None]:
    """Create the Tk root, using tkinterdnd2 when available.

    Returns ``(root, drag_drop_available, unavailable_reason)``. Missing
    tkinterdnd2 is not fatal: the window still supports Browse.
    """
    import tkinter as tk

    reason: str | None = None
    try:
        from tkinterdnd2 import TkinterDnD
    except Exception as exc:
        logger.info("tkinterdnd2 is unavailable: %s", exc)
        reason = "the optional tkinterdnd2 package is not installed"
    else:
        try:
            return TkinterDnD.Tk(), True, None
        except Exception as exc:
            logger.warning("Could not initialise tkinterdnd2: %s", exc)
            reason = "the drag-and-drop extension could not be loaded"
    try:
        return tk.Tk(), False, reason
    except Exception as exc:
        raise GuiUnavailableError(f"Cannot open a desktop window: {exc}") from exc


def run_gui(
    target: str | Path | None = None, config_path: str | Path | None = None
) -> int:
    """Open the desktop window and block until it is closed."""
    resolved_config_path = _resolve_gui_config_path(config_path)
    config = load_config(resolved_config_path)
    setup_logging(config.logging.level, config.logging.file)
    logger.info("GUI starting")
    enable_dpi_awareness()
    try:
        from vet.gui.app import VetApp
    except ImportError as exc:
        raise GuiUnavailableError(
            "Tkinter is not available in this Python installation. Install Python with "
            "Tcl/Tk support (the default python.org Windows installer includes it)."
        ) from exc

    root, drag_drop, reason = create_root()
    app = VetApp(
        root,
        GuiScanService(resolved_config_path),
        drag_drop=drag_drop,
        drag_drop_unavailable_reason=reason,
    )
    if target is not None:
        target_text = str(target)
        root.after(80, lambda: app.request_scan(target_text))
    root.mainloop()
    return 0


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="vet-gui",
        description=(
            "Open the vet desktop window. Drop a local file onto it to scan it read-only; "
            "nothing is executed or installed, and file bytes are only sent to VirusTotal "
            "when the opt-in upload option is ticked."
        ),
    )
    parser.add_argument("target", nargs="?", help="Optional local file to scan on startup.")
    parser.add_argument(
        "--config", "-c", metavar="PATH", help="Path to the YAML config file."
    )
    parser.add_argument(
        "--version", "-V", action="store_true", help="Show the vet version and exit."
    )
    return parser.parse_args(list(argv))


def _report_startup_error(message: str) -> None:
    """Show a startup failure even when pythonw has no console attached."""
    if sys.stderr is not None:
        try:
            print(f"Error: {message}", file=sys.stderr)
            return
        except Exception:  # pragma: no cover - broken stderr stream
            pass
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, "vet", 0x10)
        except Exception:  # pragma: no cover - message box unavailable
            logger.debug("Could not show startup error dialog", exc_info=True)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    if args.version:
        print(f"vet {VET_VERSION}")
        return 0
    try:
        return run_gui(target=args.target, config_path=args.config)
    except VetError as exc:
        _report_startup_error(str(exc))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
