"""Tkinter desktop window for vet.

The window collects a dropped or browsed file path and displays the outcome.
Scanning, verdict decisions, storage and HTML rendering happen in the core and
:mod:`vet.gui.service`, never here. The scanned file is read-only and is never
executed by the GUI.
"""

from __future__ import annotations

import contextlib
import logging
import queue
import threading
import webbrowser
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from vet import VET_VERSION
from vet.core.errors import VetError
from vet.core.models import CheckStatus, Finding, Severity, Verdict
from vet.gui.presentation import (
    approval_summary,
    choose_drop_target,
    file_type_text,
    reason_tone,
    verdict_badge_text,
    verdict_detail,
    verdict_meta,
    verdict_title,
)
from vet.gui.service import GuiScanService, ScanOutcome
from vet.reporting.terminal import DISCLAIMER, human_size

try:  # Tkinter is part of the standard library on Windows/macOS Python installs.
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, ttk
except ImportError:  # pragma: no cover - exercised only on Python builds without Tk
    tk = None  # type: ignore[assignment]
    tkfont = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# Palette shared with the HTML report style.
BG = "#f4f6f8"
CARD = "#ffffff"
BORDER = "#d9e1e8"
TEXT = "#1d2733"
MUTED = "#5b6b7c"
ACCENT = "#1f5f8b"
ACCENT_DARK = "#174a6d"
ACCENT_SOFT = "#eaf3fa"
DANGER = "#9d1c17"
DANGER_BG = "#fde2e1"
WARN = "#7a5300"
WARN_BG = "#fff3d1"
WARN_ACCENT = "#c58a00"
SUCCESS = "#146c3a"
SUCCESS_BG = "#e2f5e9"

_VERDICT_PALETTE = {
    Verdict.PASS: (SUCCESS, SUCCESS_BG, SUCCESS),
    Verdict.REVIEW: (WARN, WARN_BG, WARN_ACCENT),
    Verdict.REJECT: (DANGER, DANGER_BG, DANGER),
}

_SEVERITY_PALETTE = {
    Severity.CRITICAL: (DANGER_BG, DANGER),
    Severity.HIGH: (DANGER_BG, DANGER),
    Severity.MEDIUM: (WARN_BG, WARN),
    Severity.LOW: ("#e3f0fb", "#14507d"),
    Severity.INFO: ("#e8edf2", "#33475b"),
}

_REASON_COLORS = {
    "reject": DANGER,
    "review": WARN,
    "neutral": TEXT,
}

_COPY_ACTION = "copy"
_POLL_INTERVAL_MS = 30


def _breakable_path(value: str) -> str:
    """Add invisible break opportunities after separators for long paths."""
    return value.replace("\\", "\\\u200b").replace("/", "/\u200b")


class ScrollableFrame(tk.Frame if tk is not None else object):  # type: ignore[misc]
    """A vertically scrollable container with an inner frame."""

    def __init__(self, parent: Any, bg: str) -> None:
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(
            self, bg=bg, highlightthickness=0, bd=0, yscrollincrement=self._wheel_step()
        )
        self.scrollbar = ttk.Scrollbar(
            self,
            orient="vertical",
            command=self.canvas.yview,
            style="Vet.Vertical.TScrollbar",
        )
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.scrollbar.grid(row=0, column=1, sticky="ns", padx=(self._px(4), 0))
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        self.inner = tk.Frame(self.canvas, bg=bg)
        self._window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)

    def _px(self, value: float) -> int:
        """Scale a logical pixel value for the display DPI."""
        try:
            scale = float(self.winfo_fpixels("1i")) / 96.0
        except tk.TclError:  # pragma: no cover - headless fallback
            scale = 1.0
        return max(1, int(round(value * min(max(scale, 1.0), 3.0))))

    def _wheel_step(self) -> int:
        """Pixels per wheel unit, scaled for the display DPI."""
        return max(12, self._px(20))

    def _on_inner_configure(self, _event: Any = None) -> None:
        bbox = self.canvas.bbox("all")
        if bbox is not None:
            self.canvas.configure(scrollregion=bbox)

    def _on_canvas_configure(self, event: Any) -> None:
        self.canvas.itemconfigure(self._window, width=event.width)

    def bind_wheel(self, root: Any) -> None:
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            root.bind_all(sequence, self._on_mousewheel, add="+")

    def _on_mousewheel(self, event: Any) -> None:
        try:
            pointer_widget = self.winfo_containing(
                self.winfo_pointerx(), self.winfo_pointery()
            )
        except tk.TclError:
            return
        if pointer_widget is None:
            return
        inside = False
        widget: Any = pointer_widget
        while widget is not None:
            if widget is self.canvas or widget is self.inner:
                inside = True
                break
            widget = getattr(widget, "master", None)
        if not inside:
            return
        bbox = self.canvas.bbox("all")
        if bbox is None or (bbox[3] - bbox[1]) <= self.canvas.winfo_height():
            return
        num = getattr(event, "num", None)
        if num == 4:
            steps = -1
        elif num == 5:
            steps = 1
        else:
            delta = getattr(event, "delta", 0)
            if not delta:
                return
            steps = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
        if steps:
            self.canvas.yview_scroll(steps * 2, "units")


class VetApp:
    """The main vet window.

    ``service`` is injected so tests can use a stub. ``open_uri`` is injected
    for the HTML report button so tests never launch a real browser.
    """

    def __init__(
        self,
        root: Any,
        service: GuiScanService,
        *,
        drag_drop: bool = False,
        drag_drop_unavailable_reason: str | None = None,
        open_uri: Callable[[str], bool] | None = None,
    ) -> None:
        self.root = root
        self._service = service
        self.drag_drop = bool(drag_drop)
        self._drag_drop_unavailable_reason = drag_drop_unavailable_reason
        self._open_uri = open_uri or webbrowser.open

        self._scanning = False
        self._closing = False
        self._poll_after_id: str | None = None
        self._results: queue.Queue[tuple[ScanOutcome | None, str | None, bool]] = queue.Queue()
        self._outcome: ScanOutcome | None = None
        self._notice: str | None = None
        self._state_frame: Any = None
        self._wrap_labels: list[tuple[Any, int]] = []
        self._scale = self._detect_scale()
        self._last_width = self._px(980)
        self._drop_widgets: list[Any] = []
        self._zone_bg_widgets: list[tuple[Any, str]] = []

        self.open_report_button: Any = None
        self.copy_sha_button: Any = None
        self.browse_again_button: Any = None
        self.browse_button: Any = None
        self.dropzone: Any = None

        self._configure_root()
        self._setup_fonts()
        self._setup_styles()
        self._build_layout()
        if self.drag_drop:
            self._register_drop_targets()
        self._configure_dropzone_copy()
        self._build_empty_state()

        self.root.bind("<Configure>", self._on_root_configure, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._update_wrap_lengths()

    # ------------------------------------------------------------------ setup
    def _detect_scale(self) -> float:
        """Display scale relative to 96 DPI (fonts scale on their own; pixels do not)."""
        try:
            scale = float(self.root.winfo_fpixels("1i")) / 96.0
        except Exception:  # pragma: no cover - headless fallback
            scale = 1.0
        return min(max(scale, 1.0), 3.0)

    def _px(self, value: float) -> int:
        """Scale a logical pixel value for the current display DPI."""
        return int(round(value * self._scale))

    def _configure_root(self) -> None:
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = min(self._px(980), max(self._px(760), screen_w - self._px(40)))
        height = min(self._px(760), max(self._px(560), screen_h - self._px(90)))
        self.root.title("vet — check a file before you run it")
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(self._px(820), width), min(self._px(600), height))
        self.root.configure(bg=BG)
        self._last_width = width

    def _setup_fonts(self) -> None:
        available = set(tkfont.families(self.root))
        base_family = tkfont.nametofont("TkDefaultFont").cget("family")
        ui_family = "Segoe UI" if "Segoe UI" in available else base_family
        mono_family = "Consolas" if "Consolas" in available else base_family
        definitions = {
            "VetTitle": (ui_family, 22, "bold"),
            "VetSubtitle": (ui_family, 10, "normal"),
            "VetDropTitle": (ui_family, 15, "bold"),
            "VetHeading": (ui_family, 11, "bold"),
            "VetCardTitle": (ui_family, 13, "bold"),
            "VetBody": (ui_family, 10, "normal"),
            "VetBodyBold": (ui_family, 10, "bold"),
            "VetSmall": (ui_family, 9, "normal"),
            "VetSmallBold": (ui_family, 9, "bold"),
            "VetBadge": (ui_family, 21, "bold"),
            "VetMono": (mono_family, 9, "normal"),
        }
        for name, (family, size, weight) in definitions.items():
            try:
                font = tkfont.Font(root=self.root, name=name, exists=True)
            except tk.TclError:
                font = tkfont.Font(
                    root=self.root, name=name, family=family, size=size, weight=weight
                )
            font.configure(family=family, size=size, weight=weight)

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(
            "Vet.Vertical.TScrollbar",
            troughcolor=BG,
            background="#c3ccd6",
            darkcolor="#c3ccd6",
            lightcolor="#c3ccd6",
            bordercolor=BG,
            arrowcolor=MUTED,
            gripcount=0,
            arrowsize=self._px(12),
        )
        style.map("Vet.Vertical.TScrollbar", background=[("active", "#9fb0c0")])
        style.configure(
            "Vet.Horizontal.TProgressbar",
            troughcolor="#dde3ea",
            background=ACCENT,
            darkcolor=ACCENT,
            lightcolor=ACCENT,
            bordercolor=BG,
        )

    def _build_layout(self) -> None:
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=self._px(24), pady=(self._px(14), self._px(4)))
        title_col = tk.Frame(header, bg=BG)
        title_col.pack(side="left")
        tk.Label(
            title_col, text="vet", font="VetTitle", bg=BG, fg=TEXT
        ).pack(anchor="w")
        tk.Label(
            title_col,
            text="Check a downloaded file before you run it.",
            font="VetSubtitle",
            bg=BG,
            fg=MUTED,
        ).pack(anchor="w")
        tk.Label(
            header,
            text=f"Desktop  ·  v{VET_VERSION}",
            font="VetSmall",
            bg=BG,
            fg=MUTED,
        ).pack(side="right", anchor="n", pady=(self._px(8), 0))

        self._build_dropzone()

        status_frame = tk.Frame(self.root, bg=BG)
        status_frame.pack(fill="x", padx=self._px(24), pady=(0, self._px(6)))
        status_frame.grid_columnconfigure(1, weight=1)
        self.progress = ttk.Progressbar(
            status_frame,
            mode="indeterminate",
            length=self._px(110),
            style="Vet.Horizontal.TProgressbar",
        )
        self.progress.grid(row=0, column=0, sticky="w", padx=(0, self._px(10)))
        self.progress.grid_remove()
        self.status_label = tk.Label(
            status_frame,
            text="Ready.",
            font="VetSmallBold",
            bg=BG,
            fg=MUTED,
            anchor="w",
            justify="left",
        )
        self.status_label.grid(row=0, column=1, sticky="ew")

        self.scroll = ScrollableFrame(self.root, bg=BG)
        self.scroll.pack(
            fill="both", expand=True, padx=(self._px(24), self._px(10)), pady=(0, 0)
        )
        self.scroll.bind_wheel(self.root)

        footer = tk.Frame(self.root, bg=BG)
        footer.pack(fill="x", padx=self._px(24), pady=(self._px(4), self._px(10)))
        self.footer_label = tk.Label(
            footer,
            text=DISCLAIMER,
            font="VetSmall",
            bg=BG,
            fg=MUTED,
            anchor="w",
            justify="left",
        )
        self.footer_label.pack(side="left", fill="x", expand=True)
        tk.Label(
            footer, text=f"vet {VET_VERSION}", font="VetSmall", bg=BG, fg=MUTED
        ).pack(side="right", anchor="e", padx=(self._px(12), 0))

    def _build_dropzone(self) -> None:
        self.dropzone = tk.Frame(
            self.root,
            bg=CARD,
            highlightthickness=self._px(2),
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            cursor="hand2",
        )
        self.dropzone.pack(
            fill="x", padx=self._px(24), pady=(self._px(6), self._px(8))
        )
        zone_inner = tk.Frame(self.dropzone, bg=CARD, cursor="hand2")
        zone_inner.pack(fill="x", padx=self._px(18), pady=self._px(13))
        text_col = tk.Frame(zone_inner, bg=CARD, cursor="hand2")
        text_col.pack(side="left", fill="x", expand=True)
        self.zone_title = tk.Label(
            text_col,
            text="Drop a file here",
            font="VetDropTitle",
            bg=CARD,
            fg=TEXT,
            anchor="w",
            cursor="hand2",
        )
        self.zone_title.pack(anchor="w")
        self.zone_subtitle = tk.Label(
            text_col,
            text="",
            font="VetBody",
            bg=CARD,
            fg=MUTED,
            anchor="w",
            justify="left",
            cursor="hand2",
        )
        self.zone_subtitle.pack(anchor="w", pady=(self._px(3), 0))
        self.browse_button = self._button(
            zone_inner, "Browse…", self._browse, font="VetBodyBold"
        )
        self.browse_button.pack(
            side="right", anchor="center", padx=(self._px(16), 0)
        )

        self._drop_widgets = [
            self.dropzone,
            zone_inner,
            text_col,
            self.zone_title,
            self.zone_subtitle,
            self.browse_button,
        ]
        self._zone_bg_widgets = [
            (self.dropzone, CARD),
            (zone_inner, CARD),
            (text_col, CARD),
            (self.zone_title, CARD),
            (self.zone_subtitle, CARD),
            (self.browse_button, CARD),
        ]
        for widget in (self.dropzone, zone_inner, text_col, self.zone_title, self.zone_subtitle):
            widget.bind("<Button-1>", self._on_zone_click)

    def _configure_dropzone_copy(self) -> None:
        if self.drag_drop:
            self.zone_title.configure(text="Drop a file here")
            self.zone_subtitle.configure(
                text=(
                    "or click here / Browse. vet reads the file in place — nothing is run, "
                    "installed, or uploaded."
                )
            )
        else:
            self.zone_title.configure(text="Choose a file to scan")
            reason = self._drag_drop_unavailable_reason
            self.zone_subtitle.configure(
                text=(
                    "Drag and drop is unavailable"
                    + (f" ({reason})" if reason else "")
                    + ". Click here or use Browse to pick a file."
                )
            )
        self.zone_subtitle.configure(
            wraplength=max(self._px(300), self._last_width - self._px(280))
        )

    def _set_browse_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        if self.browse_button is not None:
            self.browse_button.configure(state=state)
        if self.browse_again_button is not None:
            self.browse_again_button.configure(state=state)

    # -------------------------------------------------------------- drag/drop
    def _register_drop_targets(self) -> None:
        try:
            from tkinterdnd2 import DND_FILES
        except Exception as exc:  # pragma: no cover - optional dependency missing
            logger.warning("Drag and drop unavailable: %s", exc)
            self.drag_drop = False
            self._drag_drop_unavailable_reason = "the optional tkinterdnd2 package is not installed"
            return
        registered = 0
        for widget in self._drop_widgets:
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<DropEnter>>", self._on_drag_enter)
                widget.dnd_bind("<<DropLeave>>", self._on_drag_leave)
                widget.dnd_bind("<<Drop>>", self._on_drop)
                registered += 1
            except Exception as exc:  # pragma: no cover - platform specific
                logger.warning("Could not register drop target on %s: %s", widget, exc)
        if registered == 0:
            self.drag_drop = False
            self._drag_drop_unavailable_reason = "the drag-and-drop extension could not be loaded"

    def _set_zone_active(self, active: bool) -> None:
        color = ACCENT if active else BORDER
        self.dropzone.configure(highlightbackground=color, highlightcolor=color)
        for widget, normal_bg in self._zone_bg_widgets:
            # pragma: no cover - a widget can be destroyed during a drag
            with contextlib.suppress(tk.TclError):
                widget.configure(bg=ACCENT_SOFT if active else normal_bg)

    def _on_drag_enter(self, _event: Any) -> str:
        self._set_zone_active(True)
        return _COPY_ACTION

    def _on_drag_leave(self, _event: Any) -> None:
        self._set_zone_active(False)

    def _on_drop(self, event: Any) -> str:
        self._set_zone_active(False)
        data = getattr(event, "data", "") or ""
        if isinstance(data, (tuple, list)):
            paths = [str(item) for item in data]
        else:
            raw = str(data)
            try:
                paths = list(self.root.tk.splitlist(raw))
            except tk.TclError:
                paths = [raw] if raw else []
        self._handle_drop_paths(paths)
        return _COPY_ACTION

    def _handle_drop_paths(self, paths: Sequence[str]) -> None:
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish before dropping another file.",
                tone="warning",
            )
            return
        selection = choose_drop_target(paths)
        if selection.path is None:
            self._set_status(selection.notice or "No file was found in the drop.", tone="error")
            return
        self.request_scan(selection.path, notice=selection.notice)

    def _on_zone_click(self, _event: Any) -> str:
        self._browse()
        return "break"

    def _browse(self) -> None:
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish.", tone="warning"
            )
            return
        try:
            path = filedialog.askopenfilename(
                parent=self.root,
                title="Choose a file to scan",
                mustexist=True,
            )
        except tk.TclError as exc:  # pragma: no cover - dialog failure
            self._set_status(f"Could not open the file picker: {exc}", tone="error")
            return
        if path:
            self.request_scan(path)

    # ------------------------------------------------------------------ scan
    def request_scan(self, path: str | Path, *, notice: str | None = None) -> None:
        """Start one background scan; a second request is refused while busy."""
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish.", tone="warning"
            )
            return
        target = str(path)
        self._scanning = True
        self._notice = notice
        self._outcome = None
        self._set_browse_enabled(False)
        self._build_scanning_state(target)
        filename = Path(target).name or target
        status = f"Scanning {filename}…"
        if notice:
            status = f"{notice} {status}"
        self._set_status(status, tone="busy")
        self.progress.grid()
        self.progress.start(12)
        threading.Thread(
            target=self._scan_worker,
            args=(target,),
            name="vet-gui-scan",
            daemon=True,
        ).start()
        self._poll_after_id = self.root.after(_POLL_INTERVAL_MS, self._poll_results)

    def _scan_worker(self, target: str) -> None:
        outcome: ScanOutcome | None = None
        error: str | None = None
        unexpected = False
        try:
            outcome = self._service.scan(target)
        except VetError as exc:
            error = str(exc)
        except Exception as exc:
            logger.exception("Unexpected error while scanning %s", target)
            error = f"Unexpected error ({type(exc).__name__}): {exc}"
            unexpected = True
        self._results.put((outcome, error, unexpected))

    def _poll_results(self) -> None:
        self._poll_after_id = None
        if self._closing:
            return
        try:
            outcome, error, unexpected = self._results.get_nowait()
        except queue.Empty:
            if self._scanning:
                self._poll_after_id = self.root.after(_POLL_INTERVAL_MS, self._poll_results)
            return
        self._finish_scan(outcome, error, unexpected)

    def _finish_scan(
        self, outcome: ScanOutcome | None, error: str | None, unexpected: bool = False
    ) -> None:
        if self._closing:
            return
        self._scanning = False
        self.progress.stop()
        self.progress.grid_remove()
        self._set_browse_enabled(True)
        if error is not None or outcome is None:
            self._outcome = None
            message = error or "The scan did not return a result."
            self._build_error_state(message)
            status = "Scan failed."
            if unexpected:
                status = "Scan failed with an unexpected error. See the log for details."
            if self._notice:
                status = f"{self._notice} {status}"
            self._set_status(status, tone="error")
            return
        self._outcome = outcome
        self._build_result_state(outcome)
        status = f"Scan complete — {verdict_badge_text(outcome.report)}"
        if self._notice:
            status = f"{self._notice} {status}"
        tone = "success" if outcome.report.verdict is Verdict.PASS else "warning"
        if outcome.report.verdict is Verdict.REJECT:
            tone = "error"
        self._set_status(status, tone=tone)

    # -------------------------------------------------------------- actions
    def copy_sha(self) -> None:
        if self._outcome is None:
            return
        digest = self._outcome.report.artifact.sha256
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(digest)
            self.root.update_idletasks()
        except tk.TclError as exc:  # pragma: no cover - clipboard unavailable
            self._set_status(f"Could not copy the SHA-256: {exc}", tone="error")
            return
        self._set_status("SHA-256 copied to the clipboard.", tone="success")

    def open_html_report(self) -> None:
        if self._outcome is None:
            return
        try:
            path = self._outcome.write_html()
        except VetError as exc:
            self._set_status(str(exc), tone="error")
            return
        try:
            opened = self._open_uri(path.resolve().as_uri())
        except Exception as exc:
            logger.warning("Could not open HTML report %s: %s", path, exc)
            self._set_status(
                f"HTML report saved to {path}, but it could not be opened: {exc}",
                tone="error",
            )
            return
        if not opened:
            self._set_status(
                f"HTML report saved to {path}, but no browser could be opened.", tone="warning"
            )
            return
        self._set_status(f"HTML report opened: {path}", tone="success")

    # ------------------------------------------------------------------ states
    def _begin_state(self) -> Any:
        self._reset_content()
        frame = tk.Frame(self.scroll.inner, bg=BG)
        frame.pack(
            fill="x",
            expand=False,
            padx=(0, self._px(14)),
            pady=(self._px(2), self._px(8)),
        )
        self._state_frame = frame
        self.scroll.canvas.yview_moveto(0.0)
        return frame

    def _reset_content(self) -> None:
        if self._state_frame is not None:
            with contextlib.suppress(tk.TclError):  # pragma: no cover - already destroyed
                self._state_frame.destroy()
        self._state_frame = None
        self._wrap_labels = []
        self._outcome = None
        self.open_report_button = None
        self.copy_sha_button = None
        self.browse_again_button = None

    def _build_empty_state(self) -> None:
        frame = self._begin_state()
        body = self._card(frame, padding=(22, 17))
        tk.Label(
            body, text="Scan without the command line", font="VetCardTitle", bg=CARD, fg=TEXT
        ).pack(anchor="w")
        intro = self._wrap(
            tk.Label(
                body,
                text=(
                    "Drop one file onto this window, or click the drop area / Browse. vet reads "
                    "the file in place: it is never executed, installed, or modified."
                ),
                font="VetBody",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            150,
        )
        intro.pack(fill="x", pady=(self._px(6), self._px(8)))
        steps = [
            ("1", "Drop or choose one local file."),
            ("2", "vet hashes it, detects its real type, and runs every enabled check."),
            ("3", "Read the verdict, reasons, and checks; open the HTML report for full detail."),
        ]
        for number, text in steps:
            row = tk.Frame(body, bg=CARD)
            row.pack(fill="x", pady=self._px(2))
            tk.Label(
                row,
                text=number,
                font="VetBodyBold",
                bg=ACCENT_SOFT,
                fg=ACCENT,
                width=3,
                pady=self._px(1),
            ).pack(side="left", anchor="n")
            self._wrap(
                tk.Label(
                    row,
                    text=text,
                    font="VetBody",
                    bg=CARD,
                    fg=TEXT,
                    anchor="w",
                    justify="left",
                ),
                190,
            ).pack(side="left", fill="x", expand=True, padx=(self._px(8), 0))
        note = self._wrap(
            tk.Label(
                body,
                text=(
                    "Good to know: VirusTotal is asked about the SHA-256 hash only, and only when "
                    "an API key is configured (VET_VIRUSTOTAL_API_KEY). Without a key that check "
                    "is incomplete, so the verdict is REVIEW (incomplete)."
                ),
                font="VetSmall",
                bg=CARD,
                fg=WARN,
                anchor="w",
                justify="left",
            ),
            150,
        )
        note.pack(fill="x", pady=(self._px(10), 0))

    def _build_scanning_state(self, target: str) -> None:
        frame = self._begin_state()
        body = self._card(frame, padding=(20, 16), accent=ACCENT)
        filename = Path(target).name or target
        self._wrap(
            tk.Label(
                body,
                text=f"Scanning {filename}…",
                font="VetCardTitle",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            160,
        ).pack(fill="x")
        self._wrap(
            tk.Label(
                body,
                text=(
                    "Fingerprinting the file and running the enabled checks. The file is read "
                    "only — nothing is run, installed, or uploaded."
                ),
                font="VetBody",
                bg=CARD,
                fg=MUTED,
                anchor="w",
                justify="left",
            ),
            160,
        ).pack(fill="x", pady=(self._px(6), 0))

    def _build_error_state(self, message: str) -> None:
        frame = self._begin_state()
        body = self._card(frame, padding=(20, 16), accent=DANGER)
        tk.Label(
            body, text="Could not scan this file", font="VetCardTitle", bg=CARD, fg=DANGER
        ).pack(anchor="w")
        self._wrap(
            tk.Label(
                body,
                text=message,
                font="VetBody",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            160,
        ).pack(fill="x", pady=(self._px(6), 0))
        self._wrap(
            tk.Label(
                body,
                text=(
                    "Nothing was run or changed. Fix the issue and drop another file, or use "
                    "Browse to choose a different one."
                ),
                font="VetSmall",
                bg=CARD,
                fg=MUTED,
                anchor="w",
                justify="left",
            ),
            160,
        ).pack(fill="x", pady=(self._px(8), 0))

    def _build_result_state(self, outcome: ScanOutcome) -> None:
        frame = self._begin_state()
        self._outcome = outcome
        report = outcome.report
        px = self._px

        # --- verdict -------------------------------------------------------
        verdict_fg, verdict_bg, verdict_accent = _VERDICT_PALETTE[report.verdict]
        body = self._card(frame, padding=(18, 14), accent=verdict_accent)
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(
            row,
            text=verdict_badge_text(report),
            font="VetBadge",
            bg=verdict_bg,
            fg=verdict_fg,
            padx=px(16),
            pady=px(7),
        ).pack(side="left", anchor="n")
        text_col = tk.Frame(row, bg=CARD)
        text_col.pack(side="left", fill="x", expand=True, padx=(px(16), 0))
        self._wrap(
            tk.Label(
                text_col,
                text=verdict_title(report),
                font="VetCardTitle",
                bg=CARD,
                fg=verdict_fg,
                anchor="w",
                justify="left",
            ),
            420,
        ).pack(fill="x")
        self._wrap(
            tk.Label(
                text_col,
                text=verdict_detail(report),
                font="VetBody",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            420,
        ).pack(fill="x", pady=(px(4), 0))
        self._wrap(
            tk.Label(
                body,
                text=verdict_meta(report),
                font="VetSmall",
                bg=CARD,
                fg=MUTED,
                anchor="w",
                justify="left",
            ),
            150,
        ).pack(fill="x", pady=(px(9), 0))

        # --- reasons -------------------------------------------------------
        reasons_body = self._card(frame, padding=(20, 14), accent=verdict_accent, pady=(0, 8))
        tk.Label(
            reasons_body, text="Why this verdict", font="VetHeading", bg=CARD, fg=TEXT
        ).pack(anchor="w", pady=(0, px(4)))
        for reason in report.reasons or ("No reasons were recorded.",):
            line = tk.Frame(reasons_body, bg=CARD)
            line.pack(fill="x", pady=px(2))
            tk.Label(
                line,
                text="•",
                font="VetBodyBold",
                bg=CARD,
                fg=_REASON_COLORS[reason_tone(reason)],
            ).pack(side="left", anchor="n")
            self._wrap(
                tk.Label(
                    line,
                    text=reason,
                    font="VetBody",
                    bg=CARD,
                    fg=_REASON_COLORS[reason_tone(reason)],
                    anchor="w",
                    justify="left",
                ),
                165,
            ).pack(side="left", fill="x", expand=True, padx=(px(7), 0))

        # --- actions -------------------------------------------------------
        actions = tk.Frame(frame, bg=BG)
        actions.pack(fill="x", pady=(0, px(10)))
        self.open_report_button = self._button(
            actions, "Open HTML report", self.open_html_report, primary=True
        )
        self.open_report_button.pack(side="left")
        self.copy_sha_button = self._button(actions, "Copy SHA-256", self.copy_sha)
        self.copy_sha_button.pack(side="left", padx=(px(8), 0))
        self.browse_again_button = self._button(actions, "Choose another file…", self._browse)
        self.browse_again_button.pack(side="left", padx=(px(8), 0))
        tk.Label(
            actions,
            text="Saved to scan history",
            font="VetSmall",
            bg=BG,
            fg=MUTED,
        ).pack(side="right", padx=(px(8), 0))

        # --- file details --------------------------------------------------
        details_body = self._card(frame, padding=(20, 14), pady=(0, 8))
        tk.Label(
            details_body, text="File details", font="VetHeading", bg=CARD, fg=TEXT
        ).pack(anchor="w", pady=(0, px(4)))
        grid = tk.Frame(details_body, bg=CARD)
        grid.pack(fill="x")
        grid.grid_columnconfigure(1, weight=1)
        artifact = report.artifact
        mismatch = artifact.file_type.extension_mismatch
        detail_rows = [
            ("Name", artifact.name, "VetBody", TEXT),
            (
                "File type",
                file_type_text(report),
                "VetBodyBold" if mismatch else "VetBody",
                DANGER if mismatch else TEXT,
            ),
            (
                "Size",
                f"{human_size(artifact.size_bytes)} ({artifact.size_bytes:,} bytes)",
                "VetBody",
                TEXT,
            ),
            ("SHA-256", artifact.sha256, "VetMono", TEXT),
            (
                "Path",
                _breakable_path(artifact.source.local_path or artifact.path),
                "VetBody",
                TEXT,
            ),
            ("Approval", approval_summary(outcome.approval), "VetBody", TEXT),
        ]
        for row_index, (label_text, value, font, color) in enumerate(detail_rows):
            tk.Label(
                grid,
                text=label_text,
                font="VetSmallBold",
                bg=CARD,
                fg=MUTED,
                anchor="nw",
                width=11,
            ).grid(row=row_index, column=0, sticky="nw", pady=px(2))
            self._wrap(
                tk.Label(
                    grid,
                    text=value,
                    font=font,
                    bg=CARD,
                    fg=color,
                    anchor="w",
                    justify="left",
                ),
                195,
            ).grid(row=row_index, column=1, sticky="ew", pady=px(2))

        # --- findings ------------------------------------------------------
        findings_body = self._card(frame, padding=(20, 14), pady=(0, 10))
        tk.Label(
            findings_body,
            text=f"Checks ({len(report.findings)})",
            font="VetHeading",
            bg=CARD,
            fg=TEXT,
        ).pack(anchor="w", pady=(0, px(4)))
        if not report.findings:
            self._wrap(
                tk.Label(
                    findings_body,
                    text="No checks were run. A scan without checks is incomplete, never PASS.",
                    font="VetBody",
                    bg=CARD,
                    fg=WARN,
                    anchor="w",
                    justify="left",
                ),
                165,
            ).pack(fill="x")
        for index, finding in enumerate(report.findings):
            if index:
                tk.Frame(findings_body, bg=BORDER, height=self._px(1)).pack(
                    fill="x", pady=px(8)
                )
            self._build_finding(findings_body, finding)

    def _build_finding(self, parent: Any, finding: Finding) -> None:
        px = self._px
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x")
        meta = tk.Frame(row, bg=CARD)
        meta.pack(fill="x")
        severity_bg, severity_fg = _SEVERITY_PALETTE[finding.severity]
        tk.Label(
            meta,
            text=finding.severity.value.upper(),
            font="VetSmallBold",
            bg=severity_bg,
            fg=severity_fg,
            padx=px(7),
            pady=px(1),
        ).pack(side="left")
        if finding.status is CheckStatus.COMPLETE:
            tk.Label(
                meta,
                text="COMPLETE",
                font="VetSmallBold",
                bg=SUCCESS_BG,
                fg=SUCCESS,
                padx=px(7),
                pady=px(1),
            ).pack(side="left", padx=(px(6), 0))
        else:
            tk.Label(
                meta,
                text="INCOMPLETE",
                font="VetSmallBold",
                bg=WARN_BG,
                fg=WARN,
                padx=px(7),
                pady=px(1),
            ).pack(side="left", padx=(px(6), 0))
        tk.Label(
            meta, text=finding.check, font="VetSmallBold", bg=CARD, fg=MUTED
        ).pack(side="left", padx=(px(9), 0))
        self._wrap(
            tk.Label(
                row,
                text=finding.title,
                font="VetBodyBold",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            165,
        ).pack(fill="x", pady=(px(5), 0))
        if finding.evidence:
            self._wrap(
                tk.Label(
                    row,
                    text=finding.evidence,
                    font="VetSmall",
                    bg=CARD,
                    fg=MUTED,
                    anchor="w",
                    justify="left",
                ),
                165,
            ).pack(fill="x", pady=(px(2), 0))

    # ------------------------------------------------------------- primitives
    def _card(
        self,
        parent: Any,
        *,
        padding: tuple[int, int] = (20, 14),
        pady: tuple[int, int] = (0, 8),
        accent: str | None = None,
    ) -> Any:
        px = self._px
        card = tk.Frame(
            parent,
            bg=CARD,
            highlightthickness=px(1),
            highlightbackground=BORDER,
        )
        card.pack(fill="x", expand=False, pady=(px(pady[0]), px(pady[1])))
        if accent is not None:
            stripe = tk.Frame(card, bg=accent, width=px(6))
            stripe.pack(side="left", fill="y")
            stripe.pack_propagate(False)
        body = tk.Frame(card, bg=CARD)
        body.pack(
            side="left",
            fill="both",
            expand=True,
            padx=px(padding[0]),
            pady=px(padding[1]),
        )
        return body

    def _button(
        self,
        parent: Any,
        text: str,
        command: Callable[[], None],
        *,
        primary: bool = False,
        font: str = "VetBodyBold",
    ) -> Any:
        px = self._px
        if primary:
            bg, fg, active_bg, border = ACCENT, "#ffffff", ACCENT_DARK, ACCENT
        else:
            bg, fg, active_bg, border = CARD, TEXT, "#e9eff5", "#c9d3dd"
        return tk.Button(
            parent,
            text=text,
            command=command,
            font=font,
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            disabledforeground="#9aa8b5",
            relief="flat",
            bd=0,
            highlightthickness=px(1),
            highlightbackground=border,
            highlightcolor=border,
            padx=px(13),
            pady=px(5),
            cursor="hand2",
        )

    def _wrap(self, label: Any, offset: int) -> Any:
        self._wrap_labels.append((label, offset))
        label.configure(wraplength=max(self._px(200), self._last_width - self._px(offset)))
        return label

    def _update_wrap_lengths(self) -> None:
        px = self._px
        for label, offset in self._wrap_labels:
            # pragma: no cover - defensive against a destroyed label
            with contextlib.suppress(tk.TclError):
                label.configure(
                    wraplength=max(px(200), self._last_width - px(offset))
                )
        self.status_label.configure(wraplength=max(px(240), self._last_width - px(170)))
        self.footer_label.configure(wraplength=max(px(240), self._last_width - px(160)))
        self.zone_subtitle.configure(wraplength=max(px(280), self._last_width - px(300)))

    def _on_root_configure(self, event: Any) -> None:
        if event.widget is not self.root:
            return
        self._last_width = max(int(event.width), self._px(320))
        self._update_wrap_lengths()

    def _set_status(self, message: str, *, tone: str = "normal") -> None:
        colors = {
            "normal": MUTED,
            "busy": ACCENT,
            "success": SUCCESS,
            "warning": WARN,
            "error": DANGER,
        }
        self.status_label.configure(text=message, fg=colors.get(tone, MUTED))

    # ------------------------------------------------------------------ close
    def close(self) -> None:
        self._closing = True
        if self._poll_after_id is not None:
            with contextlib.suppress(tk.TclError):  # pragma: no cover - already destroyed
                self.root.after_cancel(self._poll_after_id)
            self._poll_after_id = None
        with contextlib.suppress(tk.TclError):  # pragma: no cover - already destroyed
            self.root.destroy()


__all__ = ["VetApp", "ScrollableFrame"]
