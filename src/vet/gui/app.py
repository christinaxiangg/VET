"""Tkinter desktop window for vet.

The window collects a dropped or browsed file path and displays the outcome.
Scanning, verdict decisions, storage and HTML rendering happen in the core and
:mod:`vet.gui.service`, never here. The scanned file is read-only and is never
executed by the GUI.
"""

from __future__ import annotations

import contextlib
import inspect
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
    approval_eligible,
    approval_summary,
    archive_children,
    choose_drop_target,
    coverage_rows,
    decision_lines,
    file_type_text,
    reason_tone,
    scanner_notices,
    scanner_run_text,
    score_rows,
    signature_text,
    subject_rows,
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
        self._cancel_event: threading.Event | None = None
        self._approval_window: Any = None
        self._approval_note_entry: Any = None
        self._approval_note_var = tk.StringVar(master=self.root, value="")
        self._approval_confirm_var = tk.BooleanVar(master=self.root, value=False)
        self._approval_force_var = tk.BooleanVar(master=self.root, value=False)
        self._approval_error_label: Any = None
        self.approval_submit_button: Any = None
        self.plugins_var = tk.StringVar(master=self.root, value="")
        self.confidential_var = tk.BooleanVar(master=self.root, value=False)
        self.scan_archives_var = tk.BooleanVar(master=self.root, value=False)
        self.refresh_lookups_var = tk.BooleanVar(master=self.root, value=False)
        self.upload_to_virustotal_var = tk.BooleanVar(master=self.root, value=False)
        self.package_registry_var = tk.StringVar(master=self.root, value="pypi")
        self.package_name_var = tk.StringVar(master=self.root, value="")
        self.package_version_var = tk.StringVar(master=self.root, value="")
        self.repo_url_var = tk.StringVar(master=self.root, value="")
        self.repo_ref_var = tk.StringVar(master=self.root, value="")
        self._state_frame: Any = None
        self._wrap_labels: list[tuple[Any, int]] = []
        self._scale = self._detect_scale()
        self._last_width = self._px(980)
        self._drop_widgets: list[Any] = []
        self._zone_bg_widgets: list[tuple[Any, str]] = []

        self.open_report_button: Any = None
        self.copy_sha_button: Any = None
        self.browse_again_button: Any = None
        self.approve_button: Any = None
        self.browse_button: Any = None
        self.cancel_button: Any = None
        self.dropzone: Any = None
        self.plugin_entry: Any = None
        self.package_button: Any = None
        self.repo_button: Any = None
        self.package_name_entry: Any = None
        self.package_version_entry: Any = None
        self.repo_url_entry: Any = None
        self.repo_ref_entry: Any = None
        self._input_widgets: list[Any] = []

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

        self._build_options()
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
        self.cancel_button = self._button(
            status_frame, "Cancel scan", self.cancel_scan, font="VetSmallBold"
        )
        self.cancel_button.grid(row=0, column=2, sticky="e", padx=(self._px(8), 0))
        self.cancel_button.grid_remove()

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

    def _build_options(self) -> None:
        """Compact options and package/repository target controls shared with the CLI."""
        px = self._px
        card = tk.Frame(
            self.root,
            bg=CARD,
            highlightthickness=px(1),
            highlightbackground=BORDER,
        )
        card.pack(fill="x", padx=px(24), pady=(px(4), px(2)))
        inner = tk.Frame(card, bg=CARD)
        inner.pack(fill="x", padx=px(14), pady=px(8))
        inner.grid_columnconfigure(1, weight=1)

        tk.Label(
            inner, text="Plugins (optional, comma-separated)", font="VetSmall", bg=CARD, fg=MUTED
        ).grid(row=0, column=0, sticky="w", pady=px(2))
        self.plugin_entry = tk.Entry(
            inner, textvariable=self.plugins_var, font="VetSmall", width=32, relief="solid", bd=1
        )
        self.plugin_entry.grid(row=0, column=1, sticky="ew", padx=(px(8), px(10)), pady=px(2))
        tk.Label(
            inner,
            text="blank = default plugins; e.g. virustotal, defender, clamav, yara",
            font="VetSmall",
            bg=CARD,
            fg=MUTED,
        ).grid(row=0, column=2, columnspan=3, sticky="w", pady=px(2))
        tk.Checkbutton(
            inner,
            text="Confidential (skip all external lookups)",
            variable=self.confidential_var,
            font="VetSmall",
            bg=CARD,
            fg=TEXT,
            activebackground=CARD,
            selectcolor=CARD,
            anchor="w",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=px(2))
        tk.Checkbutton(
            inner,
            text="Scan archives safely (ZIP/tar members)",
            variable=self.scan_archives_var,
            font="VetSmall",
            bg=CARD,
            fg=TEXT,
            activebackground=CARD,
            selectcolor=CARD,
            anchor="w",
        ).grid(row=1, column=2, columnspan=3, sticky="w", pady=px(2))
        tk.Checkbutton(
            inner,
            text="Refresh cached lookups (fetch fresh external results)",
            variable=self.refresh_lookups_var,
            font="VetSmall",
            bg=CARD,
            fg=TEXT,
            activebackground=CARD,
            selectcolor=CARD,
            anchor="w",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=px(2))
        tk.Checkbutton(
            inner,
            text="Upload missing files to VirusTotal (opt-in; sends file bytes)",
            variable=self.upload_to_virustotal_var,
            font="VetSmall",
            bg=CARD,
            fg=TEXT,
            activebackground=CARD,
            selectcolor=CARD,
            anchor="w",
        ).grid(row=2, column=2, columnspan=3, sticky="w", pady=px(2))

        tk.Label(inner, text="Package", font="VetSmall", bg=CARD, fg=MUTED).grid(
            row=3, column=0, sticky="w", pady=px(2)
        )
        package_row = tk.Frame(inner, bg=CARD)
        package_row.grid(row=3, column=1, columnspan=4, sticky="ew", pady=px(2))
        self.package_registry_box = ttk.Combobox(
            package_row,
            textvariable=self.package_registry_var,
            values=("pypi", "npm"),
            state="readonly",
            width=6,
            font="VetSmall",
        )
        self.package_registry_box.pack(side="left")
        self.package_name_entry = tk.Entry(
            package_row,
            textvariable=self.package_name_var,
            font="VetSmall",
            width=24,
            relief="solid",
            bd=1,
        )
        self.package_name_entry.pack(side="left", fill="x", expand=True, padx=(px(6), px(6)))
        tk.Label(package_row, text="version", font="VetSmall", bg=CARD, fg=MUTED).pack(
            side="left"
        )
        self.package_version_entry = tk.Entry(
            package_row,
            textvariable=self.package_version_var,
            font="VetSmall",
            width=12,
            relief="solid",
            bd=1,
        )
        self.package_version_entry.pack(side="left", padx=(px(4), px(8)))
        self.package_button = self._button(
            package_row, "Scan package", self.request_package_scan, font="VetSmallBold"
        )
        self.package_button.pack(side="left")

        tk.Label(inner, text="GitHub repo", font="VetSmall", bg=CARD, fg=MUTED).grid(
            row=4, column=0, sticky="w", pady=(px(2), 0)
        )
        repo_row = tk.Frame(inner, bg=CARD)
        repo_row.grid(row=4, column=1, columnspan=4, sticky="ew", pady=(px(2), 0))
        self.repo_url_entry = tk.Entry(
            repo_row,
            textvariable=self.repo_url_var,
            font="VetSmall",
            width=42,
            relief="solid",
            bd=1,
        )
        self.repo_url_entry.pack(side="left", fill="x", expand=True)
        tk.Label(repo_row, text="ref", font="VetSmall", bg=CARD, fg=MUTED).pack(
            side="left", padx=(px(6), px(4))
        )
        self.repo_ref_entry = tk.Entry(
            repo_row,
            textvariable=self.repo_ref_var,
            font="VetSmall",
            width=12,
            relief="solid",
            bd=1,
        )
        self.repo_ref_entry.pack(side="left", padx=(0, px(8)))
        self.repo_button = self._button(
            repo_row, "Scan repo", self.request_repo_scan, font="VetSmallBold"
        )
        self.repo_button.pack(side="left")
        self._input_widgets = [
            self.plugin_entry,
            self.package_name_entry,
            self.package_version_entry,
            self.repo_url_entry,
            self.repo_ref_entry,
            self.package_registry_box,
        ]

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
                    "or click here / Browse. vet reads the file in place — nothing is run or "
                    "installed, and file bytes are only uploaded when you tick the VirusTotal "
                    "upload option."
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
        if self.package_button is not None:
            self.package_button.configure(state=state)
        if self.repo_button is not None:
            self.repo_button.configure(state=state)
        for widget in self._input_widgets:
            if widget is self.package_registry_box:
                widget.configure(state="readonly" if enabled else "disabled")
            else:
                widget.configure(state=state)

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
            )
        except tk.TclError as exc:  # pragma: no cover - dialog failure
            self._set_status(f"Could not open the file picker: {exc}", tone="error")
            return
        if path:
            self.request_scan(path)

    # ------------------------------------------------------------------ scan
    def _selected_plugins(self) -> list[str] | None:
        raw = self.plugins_var.get().strip()
        if not raw:
            return None
        return [part.strip() for part in raw.split(",") if part.strip()]

    def _service_kwargs(self, method: Any) -> dict[str, Any]:
        """Build only the optional keyword arguments the injected service supports.

        This keeps simple test doubles (``scan(path)``) working unchanged while
        the real service receives plugin selection, confidentiality, archive and
        cancellation options through the shared core workflow.
        """
        try:
            parameters = inspect.signature(method).parameters
        except (TypeError, ValueError):
            return {}
        accepts_any = any(
            param.kind is inspect.Parameter.VAR_KEYWORD for param in parameters.values()
        )

        def accepts(name: str) -> bool:
            return accepts_any or name in parameters

        kwargs: dict[str, Any] = {}
        if accepts("plugin_names"):
            kwargs["plugin_names"] = self._selected_plugins()
        if accepts("confidential"):
            kwargs["confidential"] = True if self.confidential_var.get() else None
        if accepts("scan_archives"):
            kwargs["scan_archives"] = bool(self.scan_archives_var.get())
        if accepts("refresh_lookups"):
            kwargs["refresh_lookups"] = bool(self.refresh_lookups_var.get())
        if accepts("upload_to_virustotal"):
            kwargs["upload_to_virustotal"] = bool(self.upload_to_virustotal_var.get())
        if accepts("cancel_event"):
            kwargs["cancel_event"] = self._cancel_event
        return kwargs

    def request_scan(self, path: str | Path, *, notice: str | None = None) -> None:
        """Start one background local scan; a second request is refused while busy."""
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish.", tone="warning"
            )
            return
        target = str(path)
        display = Path(target).name or target
        self._start_scan("local", target, display_name=display, notice=notice)

    def request_package_scan(self) -> None:
        """Start a package scan from the GUI input fields (never installs the package)."""
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish.", tone="warning"
            )
            return
        registry = (self.package_registry_var.get() or "pypi").strip().lower()
        name = self.package_name_var.get().strip()
        version = self.package_version_var.get().strip() or None
        if not name:
            self._set_status("Enter a package name to scan.", tone="error")
            return
        payload = {"registry": registry, "name": name, "version": version}
        display = f"package {registry}:{name}" + (f" {version}" if version else "")
        self._start_scan("package", payload, display_name=display)

    def request_repo_scan(self) -> None:
        """Start a repository snapshot scan from the GUI URL field."""
        if self._scanning:
            self._set_status(
                "A scan is already running. Wait for it to finish.", tone="warning"
            )
            return
        url = self.repo_url_var.get().strip()
        ref = self.repo_ref_var.get().strip() or None
        if not url:
            self._set_status("Enter a GitHub repository URL to scan.", tone="error")
            return
        payload = {"url": url, "ref": ref}
        self._start_scan("repo", payload, display_name=url)

    def _start_scan(
        self,
        kind: str,
        args: Any,
        *,
        display_name: str,
        notice: str | None = None,
    ) -> None:
        self._scanning = True
        self._notice = notice
        self._outcome = None
        self._cancel_event = threading.Event()
        self._set_browse_enabled(False)
        self._build_scanning_state(display_name)
        status = f"Scanning {display_name}…"
        if notice:
            status = f"{notice} {status}"
        self._set_status(status, tone="busy")
        self.progress.grid()
        self.progress.start(12)
        if self.cancel_button is not None:
            self.cancel_button.configure(state="normal")
            self.cancel_button.grid()
        # Read Tk variables on the main thread; worker threads must never touch Tk.
        service_kwargs = self._service_kwargs_for(kind)
        threading.Thread(
            target=self._scan_worker,
            args=(kind, args, service_kwargs),
            name="vet-gui-scan",
            daemon=True,
        ).start()
        self._poll_after_id = self.root.after(_POLL_INTERVAL_MS, self._poll_results)

    def cancel_scan(self) -> None:
        """Ask the running scan to stop between checks or terminate its worker."""
        if not self._scanning:
            return
        if self._cancel_event is not None:
            self._cancel_event.set()
        if self.cancel_button is not None:
            self.cancel_button.configure(state="disabled")
        self._set_status(
            "Cancelling scan… waiting for running checks to stop.", tone="warning"
        )
        logger.info("GUI scan cancel requested")

    def _service_kwargs_for(self, kind: str) -> dict[str, Any]:
        if kind == "package":
            method = getattr(self._service, "scan_package", None)
        elif kind == "repo":
            method = getattr(self._service, "scan_repo", None)
        else:
            method = self._service.scan
        if method is None:
            return {}
        return self._service_kwargs(method)

    def _call_service(self, kind: str, args: Any, kwargs: dict[str, Any]) -> ScanOutcome:
        if kind == "package":
            method = getattr(self._service, "scan_package", None)
            if method is None:
                raise VetError("Package scanning is not available in this build.")
            return method(args["registry"], args["name"], args["version"], **kwargs)
        if kind == "repo":
            method = getattr(self._service, "scan_repo", None)
            if method is None:
                raise VetError("Repository scanning is not available in this build.")
            return method(args["url"], ref=args["ref"], **kwargs)
        method = self._service.scan
        return method(args, **kwargs)

    def _scan_worker(self, kind: str, args: Any, kwargs: dict[str, Any]) -> None:
        outcome: ScanOutcome | None = None
        error: str | None = None
        unexpected = False
        try:
            outcome = self._call_service(kind, args, kwargs)
        except VetError as exc:
            logger.warning("GUI %s scan failed: %s", kind, exc)
            error = str(exc)
        except Exception as exc:
            logger.exception("Unexpected error while running %s scan for %s", kind, args)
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
        self._cancel_event = None
        self.progress.stop()
        self.progress.grid_remove()
        if self.cancel_button is not None:
            self.cancel_button.grid_remove()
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
        cancelled = any(
            finding.check == "cancelled" or finding.details.get("cancelled")
            for finding in outcome.report.findings
        )
        if cancelled:
            status = f"Scan cancelled — {verdict_badge_text(outcome.report)}"
        else:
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

    # -------------------------------------------------------------- approval
    def open_approval_dialog(self) -> None:
        """Open the explicit human-approval dialog for the current SHA-256."""
        if self._outcome is None:
            return
        if self._approval_window is not None:
            with contextlib.suppress(tk.TclError):
                self._approval_window.lift()
                self._approval_window.focus_set()
            return
        report = self._outcome.report
        artifact = report.artifact
        px = self._px
        window = tk.Toplevel(self.root)
        window.title("Approve this exact SHA-256")
        window.configure(bg=BG)
        window.transient(self.root)
        window.resizable(False, False)
        self._approval_window = window
        self._approval_note_var.set("")
        self._approval_confirm_var.set(False)
        self._approval_force_var.set(False)

        body = tk.Frame(window, bg=CARD, padx=px(18), pady=px(14))
        body.pack(fill="both", expand=True, padx=px(14), pady=px(14))
        tk.Label(
            body,
            text="Approve this exact SHA-256",
            font="VetCardTitle",
            bg=CARD,
            fg=TEXT,
            anchor="w",
        ).pack(fill="x")
        self._wrap(
            tk.Label(
                body,
                text=(
                    "Approval is a human decision tied to the exact bytes below. It does not "
                    "change the scan verdict and does not approve any other file."
                ),
                font="VetSmall",
                bg=CARD,
                fg=MUTED,
                anchor="w",
                justify="left",
            ),
            420,
        ).pack(fill="x", pady=(px(4), px(8)))
        tk.Label(
            body, text=artifact.name, font="VetBodyBold", bg=CARD, fg=TEXT, anchor="w"
        ).pack(fill="x")
        self._wrap(
            tk.Label(
                body,
                text=artifact.sha256,
                font="VetMono",
                bg=CARD,
                fg=TEXT,
                anchor="w",
                justify="left",
            ),
            420,
        ).pack(fill="x", pady=(px(2), px(8)))
        tk.Label(
            body, text="Why are you approving this file? (required)", font="VetSmallBold", bg=CARD, fg=MUTED
        ).pack(anchor="w")
        self._approval_note_entry = tk.Entry(
            body,
            textvariable=self._approval_note_var,
            font="VetBody",
            width=56,
            relief="solid",
            bd=1,
        )
        self._approval_note_entry.pack(fill="x", pady=(px(3), px(8)))
        tk.Checkbutton(
            body,
            text="I verified this exact SHA-256 and want to record my approval.",
            variable=self._approval_confirm_var,
            font="VetSmall",
            bg=CARD,
            fg=TEXT,
            activebackground=CARD,
            selectcolor=CARD,
            anchor="w",
            justify="left",
        ).pack(fill="x", anchor="w")
        if report.verdict is Verdict.REJECT:
            tk.Checkbutton(
                body,
                text=(
                    "Force approval despite the REJECT verdict (only after independent "
                    "verification)."
                ),
                variable=self._approval_force_var,
                font="VetSmall",
                bg=CARD,
                fg=DANGER,
                activebackground=CARD,
                selectcolor=CARD,
                anchor="w",
                justify="left",
            ).pack(fill="x", anchor="w", pady=(px(3), 0))
        self._approval_error_label = tk.Label(
            body, text="", font="VetSmall", bg=CARD, fg=DANGER, anchor="w", justify="left"
        )
        self._approval_error_label.pack(fill="x", pady=(px(6), px(4)))
        buttons = tk.Frame(body, bg=CARD)
        buttons.pack(fill="x", pady=(px(4), 0))
        self.approval_submit_button = self._button(
            buttons, "Record approval", self.submit_approval, primary=True
        )
        self.approval_submit_button.pack(side="right")
        self._button(buttons, "Cancel", self.close_approval_dialog).pack(
            side="right", padx=(0, px(8))
        )
        window.protocol("WM_DELETE_WINDOW", self.close_approval_dialog)
        with contextlib.suppress(tk.TclError):
            self._approval_note_entry.focus_set()
        logger.info(
            "GUI approval dialog opened sha256=%s verdict=%s",
            artifact.sha256,
            report.verdict.value,
        )

    def close_approval_dialog(self) -> None:
        if self._approval_window is not None:
            with contextlib.suppress(tk.TclError):
                self._approval_window.destroy()
        self._approval_window = None
        self._approval_note_entry = None
        self._approval_error_label = None
        self.approval_submit_button = None

    def _show_approval_error(self, message: str) -> None:
        if self._approval_error_label is not None:
            with contextlib.suppress(tk.TclError):
                self._approval_error_label.configure(text=message)
        self._set_status(message, tone="error")

    def submit_approval(self) -> None:
        """Validate the dialog and record the approval through the shared service."""
        if self._outcome is None:
            return
        digest = self._outcome.report.artifact.sha256
        note = self._approval_note_var.get().strip()
        if not note:
            logger.warning("GUI approval rejected sha256=%s reason=missing note", digest)
            self._show_approval_error("Enter a note explaining why you approved this exact file.")
            return
        if not self._approval_confirm_var.get():
            logger.warning("GUI approval rejected sha256=%s reason=confirmation unchecked", digest)
            self._show_approval_error(
                "Tick the confirmation box to confirm you verified this exact SHA-256."
            )
            return
        force = bool(
            self._outcome.report.verdict is Verdict.REJECT and self._approval_force_var.get()
        )
        approve = getattr(self._service, "approve", None)
        if approve is None:
            self._show_approval_error("Approval is not available in this build.")
            return
        try:
            result = approve(digest, note, force=force)
        except VetError as exc:
            logger.warning("GUI approval failed sha256=%s reason=%s", digest, exc)
            self._show_approval_error(str(exc))
            return
        except Exception as exc:
            logger.exception("Unexpected error while recording approval sha256=%s", digest)
            self._show_approval_error(f"Unexpected error ({type(exc).__name__}): {exc}")
            return
        updated = self._outcome.with_approval(result.approval)
        self.close_approval_dialog()
        self._build_result_state(updated)
        warning = result.warning
        if warning:
            self._set_status(f"Approval recorded — {warning}", tone="warning")
        else:
            self._set_status(
                "Approval recorded for this exact SHA-256.", tone="success"
            )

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
        self.approve_button = None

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
                    "Good to know: By default VirusTotal is asked about the SHA-256 hash only, "
                    "and only when an API key is configured (VET_VIRUSTOTAL_API_KEY). If you tick "
                    "'Upload missing files to VirusTotal', vet uploads the file when VirusTotal "
                    "has no record of its hash; uploaded files join VirusTotal's dataset. "
                    "Confidential scans never upload. Without a key that check is incomplete, so "
                    "the verdict is REVIEW (incomplete)."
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
                    "only — nothing is run or installed. File bytes are uploaded to VirusTotal "
                    "only if you ticked its upload option."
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

        # --- scanner / tool notices ---------------------------------------
        notices = scanner_notices(report)
        if notices:
            notice_body = self._card(frame, padding=(20, 14), accent=WARN, pady=(0, 8))
            tk.Label(
                notice_body,
                text="Scanner or tool unavailable",
                font="VetHeading",
                bg=CARD,
                fg=WARN,
            ).pack(anchor="w", pady=(0, px(4)))
            for notice in notices:
                self._wrap(
                    tk.Label(
                        notice_body,
                        text=notice,
                        font="VetBody",
                        bg=CARD,
                        fg=TEXT,
                        anchor="w",
                        justify="left",
                    ),
                    165,
                ).pack(fill="x", pady=px(2))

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

        # --- risk policy, coverage and score breakdown ----------------------
        policy_card = coverage_rows(report)
        score_card = score_rows(report)
        decisions_card = decision_lines(report)
        if policy_card or decisions_card:
            policy_body = self._card(frame, padding=(20, 14), accent=WARN, pady=(0, 8))
            tk.Label(
                policy_body,
                text="Risk policy and coverage",
                font="VetHeading",
                bg=CARD,
                fg=TEXT,
            ).pack(anchor="w", pady=(0, px(4)))
            policy_grid = tk.Frame(policy_body, bg=CARD)
            policy_grid.pack(fill="x")
            policy_grid.grid_columnconfigure(1, weight=1)
            for row_index, (label_text, value) in enumerate(policy_card):
                tk.Label(
                    policy_grid,
                    text=label_text,
                    font="VetSmallBold",
                    bg=CARD,
                    fg=MUTED,
                    anchor="nw",
                    width=22,
                ).grid(row=row_index, column=0, sticky="nw", pady=px(2))
                self._wrap(
                    tk.Label(
                        policy_grid,
                        text=value,
                        font="VetBody",
                        bg=CARD,
                        fg=TEXT,
                        anchor="w",
                        justify="left",
                    ),
                    170,
                ).grid(row=row_index, column=1, sticky="ew", pady=px(2))
            if score_card:
                tk.Label(
                    policy_body,
                    text="Score breakdown",
                    font="VetSmallBold",
                    bg=CARD,
                    fg=MUTED,
                    anchor="w",
                ).pack(anchor="w", pady=(px(8), px(2)))
                for label_text, value in score_card:
                    self._wrap(
                        tk.Label(
                            policy_body,
                            text=f"{label_text}: {value}",
                            font="VetSmall",
                            bg=CARD,
                            fg=TEXT,
                            anchor="w",
                            justify="left",
                        ),
                        165,
                    ).pack(fill="x")
            for line in decisions_card:
                self._wrap(
                    tk.Label(
                        policy_body,
                        text=line,
                        font="VetSmall",
                        bg=CARD,
                        fg=WARN if line.startswith("BLOCKLIST") else TEXT,
                        anchor="w",
                        justify="left",
                    ),
                    165,
                ).pack(fill="x", pady=px(2))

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
        self.approve_button = self._button(
            actions, "Approve this SHA-256…", self.open_approval_dialog
        )
        self.approve_button.pack(side="left", padx=(px(8), 0))
        if not approval_eligible(report):
            self.approve_button.configure(state="disabled")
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

        # --- package / repository provenance -------------------------------
        subject = subject_rows(artifact)
        if subject:
            subject_body = self._card(frame, padding=(20, 14), pady=(0, 8))
            subject_title = (
                "Package provenance"
                if artifact.package is not None
                else "Repository provenance"
            )
            tk.Label(
                subject_body,
                text=subject_title,
                font="VetHeading",
                bg=CARD,
                fg=TEXT,
            ).pack(anchor="w", pady=(0, px(4)))
            subject_grid = tk.Frame(subject_body, bg=CARD)
            subject_grid.pack(fill="x")
            subject_grid.grid_columnconfigure(1, weight=1)
            for row_index, (label_text, value) in enumerate(subject):
                tk.Label(
                    subject_grid,
                    text=label_text,
                    font="VetSmallBold",
                    bg=CARD,
                    fg=MUTED,
                    anchor="nw",
                    width=18,
                ).grid(row=row_index, column=0, sticky="nw", pady=px(2))
                self._wrap(
                    tk.Label(
                        subject_grid,
                        text=value,
                        font="VetBody",
                        bg=CARD,
                        fg=TEXT,
                        anchor="w",
                        justify="left",
                    ),
                    185,
                ).grid(row=row_index, column=1, sticky="ew", pady=px(2))

        # --- signature -----------------------------------------------------
        signature = signature_text(report)
        if signature is not None:
            signature_body = self._card(frame, padding=(20, 14), pady=(0, 8))
            tk.Label(
                signature_body, text="Signature", font="VetHeading", bg=CARD, fg=TEXT
            ).pack(anchor="w", pady=(0, px(4)))
            self._wrap(
                tk.Label(
                    signature_body,
                    text=signature,
                    font="VetBody",
                    bg=CARD,
                    fg=TEXT,
                    anchor="w",
                    justify="left",
                ),
                165,
            ).pack(fill="x")

        # --- tool / plugin status -----------------------------------------
        if report.plugins:
            tools_body = self._card(frame, padding=(20, 14), pady=(0, 8))
            tk.Label(
                tools_body,
                text=f"Checks and tools ({len(report.plugins)})",
                font="VetHeading",
                bg=CARD,
                fg=TEXT,
            ).pack(anchor="w", pady=(0, px(4)))
            for run in report.plugins:
                run_row = tk.Frame(tools_body, bg=CARD)
                run_row.pack(fill="x", pady=px(2))
                tk.Label(
                    run_row,
                    text=run.name,
                    font="VetBodyBold",
                    bg=CARD,
                    fg=TEXT,
                    anchor="nw",
                ).pack(side="left", anchor="n")
                self._wrap(
                    tk.Label(
                        run_row,
                        text=scanner_run_text(run),
                        font="VetSmall",
                        bg=CARD,
                        fg=MUTED,
                        anchor="w",
                        justify="left",
                    ),
                    165,
                ).pack(side="left", fill="x", expand=True, padx=(px(8), 0))

        # --- archive members ----------------------------------------------
        children = list(archive_children(report))
        if children:
            archive_body = self._card(frame, padding=(20, 14), pady=(0, 8))
            tk.Label(
                archive_body,
                text=f"Archive members ({len(children)})",
                font="VetHeading",
                bg=CARD,
                fg=TEXT,
            ).pack(anchor="w", pady=(0, px(4)))
            for depth, child in children:
                child_row = tk.Frame(archive_body, bg=CARD)
                child_row.pack(fill="x", pady=px(2))
                indent = "  " * max(depth - 1, 0)
                child_fg = _VERDICT_PALETTE[child.verdict][0]
                tk.Label(
                    child_row,
                    text=f"{indent}{verdict_badge_text(child)}",
                    font="VetSmallBold",
                    bg=CARD,
                    fg=child_fg,
                    anchor="nw",
                ).pack(side="left", anchor="n")
                parts = [child.artifact.name]
                if child.artifact.container_path:
                    parts.append(f"in {child.artifact.container_path}")
                parts.append(child.artifact.sha256)
                parts.append(f"{len(child.findings)} check(s)")
                self._wrap(
                    tk.Label(
                        child_row,
                        text=" — ".join(parts),
                        font="VetSmall",
                        bg=CARD,
                        fg=TEXT,
                        anchor="w",
                        justify="left",
                    ),
                    165,
                ).pack(side="left", fill="x", expand=True, padx=(px(8), 0))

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
        if self._cancel_event is not None:
            self._cancel_event.set()
        self.close_approval_dialog()
        if self._poll_after_id is not None:
            with contextlib.suppress(tk.TclError):  # pragma: no cover - already destroyed
                self.root.after_cancel(self._poll_after_id)
            self._poll_after_id = None
        with contextlib.suppress(tk.TclError):  # pragma: no cover - already destroyed
            self.root.destroy()


__all__ = ["VetApp", "ScrollableFrame"]
