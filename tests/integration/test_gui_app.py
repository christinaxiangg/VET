from __future__ import annotations

import contextlib
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import make_artifact, make_finding, make_report
from vet.core.errors import IntakeError
from vet.core.models import CheckStatus, Severity
from vet.gui.service import ScanOutcome
from vet.reporting.terminal import DISCLAIMER


class FakeService:
    """Stub for GuiScanService that can pause a scan on a threading.Event."""

    def __init__(self, *results: object) -> None:
        self.results = list(results)
        self.calls: list[str] = []
        self.gate: threading.Event | None = None
        self.entered = threading.Event()

    def scan(self, path: str | Path) -> ScanOutcome:
        self.calls.append(str(path))
        self.entered.set()
        if self.gate is not None and not self.gate.wait(5):
            raise RuntimeError("test gate timed out")
        if not self.results:
            raise AssertionError("FakeService has no result queued")
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result  # type: ignore[return-value]


@pytest.fixture(scope="session")
def _tk_session_root():
    """Keep one hidden Tk interpreter for the whole module.

    Creating a second Tcl interpreter after the first one is destroyed can
    fail to locate Tcl's init.tcl while pytest captures stdout/stderr on
    Windows. Each test therefore gets a fresh hidden Toplevel window on one
    shared, never-shown root.
    """
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk is not available in this environment: {exc}")
    root.withdraw()
    yield root
    with contextlib.suppress(Exception):
        root.destroy()


@pytest.fixture
def app_factory(_tk_session_root):
    windows = []

    def _make(
        service: object,
        *,
        open_uri=None,
        drag_drop: bool = False,
        drag_drop_unavailable_reason: str | None = None,
    ):
        import tkinter as tk

        window = tk.Toplevel(_tk_session_root)
        window.withdraw()
        windows.append(window)
        from vet.gui import app as app_module

        app = app_module.VetApp(
            window,
            service,
            drag_drop=drag_drop,
            drag_drop_unavailable_reason=drag_drop_unavailable_reason,
            open_uri=open_uri or (lambda _uri: True),
        )
        window.update()
        return window, app

    yield _make
    for window in windows:
        with contextlib.suppress(Exception):
            window.destroy()


def make_outcome(
    tmp_path: Path, kind: str = "review", *, artifact=None
) -> ScanOutcome:
    if kind == "pass":
        findings = [
            make_finding(
                check="virustotal",
                severity=Severity.INFO,
                title="VirusTotal: no detections",
                evidence="0 of 66 engines flagged this file.",
            )
        ]
    elif kind == "reject":
        findings = [
            make_finding(
                check="virustotal",
                severity=Severity.CRITICAL,
                title="VirusTotal: 4 of 66 engines flag this file as malicious",
                evidence="EngineA: Trojan.Test; EngineB: Trojan.Test",
            )
        ]
    elif kind == "review-complete":
        findings = [
            make_finding(
                check="virustotal",
                severity=Severity.MEDIUM,
                title="VirusTotal: 1 of 66 engines flags this file",
                evidence="EngineA: Heuristic",
            )
        ]
    else:
        findings = [
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="VirusTotal API key not configured",
                evidence="Set VET_VIRUSTOTAL_API_KEY to enable hash-only lookups.",
            )
        ]
    report = make_report(findings, artifact=artifact)
    return ScanOutcome(report=report, approval=None, reports_dir=tmp_path / "reports")


def pump_until_idle(root, app, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        root.update()
        if not app._scanning and app._poll_after_id is None:
            root.update()
            return
        time.sleep(0.005)
    raise AssertionError("scan did not finish in time")


def widget_texts(widget) -> str:
    parts: list[str] = []
    for child in widget.winfo_children():
        if child.winfo_class() == "Label":
            parts.append(str(child.cget("text")))
        parts.append(widget_texts(child))
    return "\n".join(part for part in parts if part)


def test_drop_scans_file_and_renders_verdict_reasons_details_and_checks(
    app_factory, tmp_path
):
    dropped = tmp_path / "tool setup.exe"
    dropped.write_bytes(b"placeholder")
    artifact = make_artifact(b"placeholder", name=dropped.name, path=str(dropped))
    outcome = make_outcome(tmp_path, "review", artifact=artifact)
    service = FakeService(outcome)
    root, app = app_factory(service)
    try:
        data = root.tk.call("list", str(dropped))
        action = app._on_drop(SimpleNamespace(data=data))
        assert action == "copy"
        pump_until_idle(root, app)

        assert service.calls == [str(dropped)]
        status = app.status_label.cget("text")
        assert "Scan complete" in status
        assert "REVIEW (incomplete)" in status
        assert app._outcome is outcome
        assert app.open_report_button is not None
        assert app.copy_sha_button is not None
        assert app.browse_again_button is not None

        rendered = widget_texts(app.scroll.inner)
        assert "REVIEW (incomplete)" in rendered
        assert "Scan incomplete — file not cleared" in rendered
        assert "Why this verdict" in rendered
        assert (
            "INCOMPLETE: virustotal did not produce a complete result: "
            "VirusTotal API key not configured"
        ) in rendered
        assert "File details" in rendered
        assert artifact.name in rendered
        assert artifact.sha256 in rendered
        assert str(dropped) in rendered.replace("\u200b", "")
        assert "Not approved." in rendered
        assert "Checks (1)" in rendered
        assert "LOW" in rendered
        assert "INCOMPLETE" in rendered
        assert "virustotal" in rendered
        assert "VirusTotal API key not configured" in rendered
        assert "Set VET_VIRUSTOTAL_API_KEY to enable hash-only lookups." in rendered
        assert app.footer_label.cget("text") == DISCLAIMER
    finally:
        app.close()


def test_pass_and_reject_verdicts_render_with_expected_copy(app_factory, tmp_path):
    mismatch_artifact = make_artifact(
        b"not really a pdf",
        name="invoice.pdf.exe",
        kind="pdf",
        extension=".exe",
        extension_mismatch=True,
    )
    passing = make_outcome(tmp_path, "pass", artifact=mismatch_artifact)
    rejected = make_outcome(tmp_path, "reject")
    service = FakeService(passing, rejected)
    root, app = app_factory(service)
    try:
        app.request_scan(tmp_path / "invoice.pdf.exe")
        pump_until_idle(root, app)
        rendered = widget_texts(app.scroll.inner)
        assert "PASS" in rendered
        assert "No known problems found" in rendered
        assert "EXTENSION MISMATCH: .exe suggests pdf" in rendered
        assert "INFO" in rendered
        assert "COMPLETE" in rendered
        assert "Checks (1)" in rendered

        app.request_scan(tmp_path / "malware.exe")
        pump_until_idle(root, app)
        rendered = widget_texts(app.scroll.inner)
        assert "REJECT" in rendered
        assert "High-confidence problem found" in rendered
        assert "Do not run or install" in rendered
        assert "CRITICAL" in rendered
        assert "COMPLETE" in rendered
        assert "VirusTotal: 4 of 66 engines flag this file as malicious" in rendered
        assert "EngineA: Trojan.Test; EngineB: Trojan.Test" in rendered
        assert "INCOMPLETE" not in rendered
    finally:
        app.close()


def test_new_scan_clears_previous_result_and_refuses_work_while_busy(
    app_factory, tmp_path, monkeypatch
):
    from vet.gui import app as app_module

    def fail_dialog(**_kwargs):
        pytest.fail("file dialog must not open while a scan is running")

    monkeypatch.setattr(app_module.filedialog, "askopenfilename", fail_dialog)

    first = make_outcome(tmp_path, "pass")
    second = make_outcome(tmp_path, "reject")
    service = FakeService(first, second)
    root, app = app_factory(service)
    gate = threading.Event()
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        assert app._outcome is first
        assert app.open_report_button is not None
        assert str(app.browse_button.cget("state")) == "normal"

        service.gate = gate
        service.entered.clear()
        app.request_scan(tmp_path / "second.bin")
        assert app._scanning is True
        assert app._outcome is None
        assert app.open_report_button is None
        assert app.copy_sha_button is None
        assert app.browse_again_button is None
        assert str(app.browse_button.cget("state")) == "disabled"
        status = app.status_label.cget("text")
        assert status.startswith("Scanning ")
        assert "second.bin" in status

        assert service.entered.wait(2)
        app._handle_drop_paths([str(tmp_path / "third.bin")])
        assert "already running" in app.status_label.cget("text")
        assert len(service.calls) == 2

        app.request_scan(tmp_path / "fourth.bin")
        assert "already running" in app.status_label.cget("text")
        assert len(service.calls) == 2

        app._browse()
        assert "Wait for it to finish" in app.status_label.cget("text")
        assert len(service.calls) == 2
        gate.set()
        pump_until_idle(root, app)

        assert app._outcome is second
        assert service.calls == [str(tmp_path / "first.bin"), str(tmp_path / "second.bin")]
        assert app.open_report_button is not None
        assert str(app.browse_button.cget("state")) == "normal"
        assert "Scan complete" in app.status_label.cget("text")
    finally:
        gate.set()
        app.close()


def test_mixed_drop_uses_the_first_file_and_reports_a_notice(app_factory, tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    real_file = tmp_path / "real.bin"
    real_file.write_bytes(b"content")
    service = FakeService(make_outcome(tmp_path, "pass"))
    root, app = app_factory(service)
    try:
        app._handle_drop_paths([])
        assert app.status_label.cget("text") == "No file was found in the drop."
        assert service.calls == []

        app._handle_drop_paths([str(folder), str(real_file)])
        pump_until_idle(root, app)
        assert service.calls == [str(real_file)]
        status = app.status_label.cget("text")
        assert status.startswith(
            "One file at a time: scanning real.bin; ignored 1 other dropped item(s)."
        )
        assert "Scan complete" in status
    finally:
        app.close()


def test_browse_scans_the_selected_file_and_ignores_cancel(
    app_factory, tmp_path, monkeypatch
):
    from vet.gui import app as app_module

    chosen = tmp_path / "chosen.bin"
    chosen.write_bytes(b"content")
    answers = iter(["", str(chosen)])
    monkeypatch.setattr(
        app_module.filedialog, "askopenfilename", lambda **_kwargs: next(answers)
    )
    service = FakeService(make_outcome(tmp_path, "pass"))
    root, app = app_factory(service)
    try:
        app.browse_button.invoke()
        assert service.calls == []
        assert app._scanning is False
        assert app.status_label.cget("text") == "Ready."

        app.browse_button.invoke()
        pump_until_idle(root, app)
        assert service.calls == [str(chosen)]
        assert "Scan complete" in app.status_label.cget("text")
    finally:
        app.close()


def test_scan_error_clears_previous_result_and_shows_error_card(app_factory, tmp_path):
    passing = make_outcome(tmp_path, "pass")
    service = FakeService(passing, IntakeError(r"File not found: C:\nope.exe"))
    root, app = app_factory(service)
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        assert app._outcome is passing

        app.request_scan(r"C:\nope.exe")
        pump_until_idle(root, app)
        assert app._outcome is None
        assert app.open_report_button is None
        assert app.copy_sha_button is None
        assert app.browse_again_button is None
        assert app.status_label.cget("text") == "Scan failed."
        assert str(app.browse_button.cget("state")) == "normal"

        rendered = widget_texts(app.scroll.inner)
        assert "Could not scan this file" in rendered
        assert r"File not found: C:\nope.exe" in rendered
        assert "Nothing was run or changed." in rendered
        assert len(service.calls) == 2
    finally:
        app.close()


def test_unexpected_scan_error_shows_generic_status(app_factory, tmp_path):
    service = FakeService(RuntimeError("boom"))
    root, app = app_factory(service)
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        assert app._outcome is None
        assert app.open_report_button is None
        assert app.status_label.cget("text") == (
            "Scan failed with an unexpected error. See the log for details."
        )
        rendered = widget_texts(app.scroll.inner)
        assert "Could not scan this file" in rendered
        assert "Unexpected error (RuntimeError): boom" in rendered
    finally:
        app.close()


def test_copy_sha_and_open_html_report(app_factory, tmp_path):
    outcome = make_outcome(tmp_path, "review-complete")
    opened: list[str] = []
    service = FakeService(outcome)
    root, app = app_factory(
        service, open_uri=lambda uri: opened.append(uri) or True
    )
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)

        app.copy_sha()
        assert app.status_label.cget("text") == "SHA-256 copied to the clipboard."
        try:
            clipboard = root.clipboard_get()
        except Exception:
            clipboard = None
        if clipboard is None:
            pytest.skip("clipboard is not readable in this environment")
        assert clipboard == outcome.report.artifact.sha256

        app.open_html_report()
        report_path = outcome.html_report_path
        assert report_path.is_file()
        assert outcome.report.artifact.sha256 in report_path.read_text(encoding="utf-8")
        assert opened == [report_path.resolve().as_uri()]
        assert app.status_label.cget("text") == f"HTML report opened: {report_path}"
    finally:
        app.close()


def test_html_report_opener_failure_keeps_report_and_explains(app_factory, tmp_path):
    outcome = make_outcome(tmp_path, "pass")
    service = FakeService(outcome)
    root, app = app_factory(service, open_uri=lambda _uri: False)
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)

        app.open_html_report()
        report_path = outcome.html_report_path
        assert report_path.is_file()
        assert app.status_label.cget("text") == (
            f"HTML report saved to {report_path}, but no browser could be opened."
        )

        def raise_error(_uri: str) -> bool:
            raise RuntimeError("no browser")

        app._open_uri = raise_error
        app.open_html_report()
        assert app.status_label.cget("text") == (
            f"HTML report saved to {report_path}, but it could not be opened: no browser"
        )
    finally:
        app.close()


def test_html_report_write_failure_is_shown_without_opening(app_factory, tmp_path):
    outcome = make_outcome(tmp_path, "pass")
    blocker = tmp_path / "blocked-reports"
    blocker.write_text("a file, not a directory", encoding="utf-8")
    outcome = ScanOutcome(
        report=outcome.report, approval=None, reports_dir=blocker
    )
    opened: list[str] = []
    service = FakeService(outcome)
    root, app = app_factory(service, open_uri=lambda uri: opened.append(uri) or True)
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        app.open_html_report()
        assert app.status_label.cget("text").startswith(
            f"Could not write HTML report to {outcome.html_report_path}:"
        )
        assert opened == []
    finally:
        app.close()


def test_missing_drag_drop_extension_falls_back_to_browse(app_factory):
    service = FakeService()
    root, app = app_factory(service, drag_drop=True)
    try:
        assert app.drag_drop is False
        assert app.zone_title.cget("text") == "Choose a file to scan"
        subtitle = app.zone_subtitle.cget("text")
        assert "Drag and drop is unavailable" in subtitle
        assert "the drag-and-drop extension could not be loaded" in subtitle
        assert "use Browse" in subtitle
        assert app.browse_button is not None
    finally:
        app.close()


def test_drop_highlight_events_and_unavailable_reason_copy(app_factory):
    from vet.gui import app as app_module

    service = FakeService()
    root, app = app_factory(
        service,
        drag_drop=False,
        drag_drop_unavailable_reason="the optional tkinterdnd2 package is not installed",
    )
    try:
        subtitle = app.zone_subtitle.cget("text")
        assert "Drag and drop is unavailable" in subtitle
        assert "the optional tkinterdnd2 package is not installed" in subtitle
        assert "Click here or use Browse" in subtitle

        assert app._on_drag_enter(None) == "copy"
        assert app.dropzone.cget("highlightbackground") == app_module.ACCENT
        assert app.zone_title.cget("bg") == app_module.ACCENT_SOFT
        app._on_drag_leave(None)
        assert app.dropzone.cget("highlightbackground") == app_module.BORDER
        assert app.zone_title.cget("bg") == app_module.CARD
    finally:
        app.close()
