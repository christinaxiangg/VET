from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from helpers import make_artifact, make_finding, make_report
from vet.core.approval import ApprovalOutcome
from vet.core.errors import ApprovalError, IntakeError
from vet.core.models import (
    Approval,
    CheckStatus,
    PackageSubject,
    PluginRun,
    RepoSubject,
    Severity,
    SignatureInfo,
    Verdict,
)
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
    picker_calls: list[dict[str, object]] = []

    def fake_picker(**kwargs):
        picker_calls.append(kwargs)
        return next(answers)

    monkeypatch.setattr(app_module.filedialog, "askopenfilename", fake_picker)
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
        # tk_getOpenFile rejects options outside this set (notably -mustexist).
        valid_tk_options = {
            "defaultextension",
            "filetypes",
            "initialdir",
            "initialfile",
            "multiple",
            "parent",
            "title",
            "typevariable",
        }
        assert picker_calls
        for call in picker_calls:
            assert set(call).issubset(valid_tk_options), call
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


# ------------------------------------------ Phase 3 GUI controls and results
class RecordingService:
    """Service double that records every call and its keyword arguments."""

    def __init__(self, *results: object) -> None:
        self.results = list(results)
        self.calls: list[tuple[str, dict]] = []
        self.approve_calls: list[dict] = []
        self.approve_results: list[object] = []
        self.gate: threading.Event | None = None
        self.entered = threading.Event()

    def _resolve(self) -> ScanOutcome:
        self.entered.set()
        if self.gate is not None and not self.gate.wait(5):
            raise RuntimeError("test gate timed out")
        if not self.results:
            raise AssertionError("RecordingService has no result queued")
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result  # type: ignore[return-value]

    def scan(
        self,
        path,
        plugin_names=None,
        *,
        confidential=None,
        scan_archives=False,
        refresh_lookups=False,
        upload_to_virustotal=False,
        cancel_event=None,
        expectation=None,
    ) -> ScanOutcome:
        self.calls.append(
            (
                "local",
                {
                    "path": str(path),
                    "plugin_names": list(plugin_names) if plugin_names is not None else None,
                    "confidential": confidential,
                    "scan_archives": scan_archives,
                    "refresh_lookups": refresh_lookups,
                    "upload_to_virustotal": upload_to_virustotal,
                    "cancel_event": cancel_event,
                    "expectation": expectation,
                },
            )
        )
        return self._resolve()

    def scan_package(
        self,
        registry,
        name,
        version=None,
        *,
        plugin_names=None,
        confidential=None,
        scan_archives=False,
        refresh_lookups=False,
        upload_to_virustotal=False,
        cancel_event=None,
    ) -> ScanOutcome:
        self.calls.append(
            (
                "package",
                {
                    "registry": registry,
                    "name": name,
                    "version": version,
                    "plugin_names": list(plugin_names) if plugin_names is not None else None,
                    "confidential": confidential,
                    "scan_archives": scan_archives,
                    "refresh_lookups": refresh_lookups,
                    "upload_to_virustotal": upload_to_virustotal,
                    "cancel_event": cancel_event,
                },
            )
        )
        return self._resolve()

    def scan_repo(
        self,
        url,
        *,
        ref=None,
        plugin_names=None,
        confidential=None,
        scan_archives=False,
        refresh_lookups=False,
        upload_to_virustotal=False,
        cancel_event=None,
    ) -> ScanOutcome:
        self.calls.append(
            (
                "repo",
                {
                    "url": url,
                    "ref": ref,
                    "plugin_names": list(plugin_names) if plugin_names is not None else None,
                    "confidential": confidential,
                    "scan_archives": scan_archives,
                    "refresh_lookups": refresh_lookups,
                    "upload_to_virustotal": upload_to_virustotal,
                    "cancel_event": cancel_event,
                },
            )
        )
        return self._resolve()

    def approve(self, sha256: str, note: str, *, force: bool = False) -> ApprovalOutcome:
        self.approve_calls.append({"sha256": sha256, "note": note, "force": force})
        if not self.approve_results:
            raise AssertionError("RecordingService has no approval result queued")
        result = self.approve_results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result  # type: ignore[return-value]


def package_outcome(tmp_path: Path, *, name: str = "alpha", version: str = "1.0.0"):
    package = PackageSubject(
        registry="pypi",
        name=name,
        version=version,
        integrity="sha256:" + "a" * 64,
        integrity_verified=True,
        integrity_detail="Downloaded SHA-256 matches the PyPI-provided digest.",
        install_scripts={"setup.py": "from setuptools import setup"},
        maintainers=("Alice",),
        published_at="2026-01-02T03:04:05Z",
        repository_url="https://github.com/acme/alpha",
        license="MIT",
    )
    artifact = replace(
        make_artifact(b"package bytes", name=f"{name}-{version}.tar.gz", path="C:/q/pkg.tar.gz"),
        package=package,
        subject_kind="package",
        quarantined=True,
    )
    report = make_report(
        [
            make_finding(
                check="package_provenance",
                title="Registry integrity verified for the downloaded package archive",
            )
        ],
        artifact=artifact,
    )
    return ScanOutcome(report=report, approval=None, reports_dir=tmp_path / "reports")


def repo_outcome(tmp_path: Path, *, commit: str = "c" * 40):
    repository = RepoSubject(
        host="github.com",
        owner="acme",
        name="widget",
        url="https://github.com/acme/widget",
        commit_sha=commit,
        default_branch="main",
        created_at="2020-01-01T00:00:00Z",
        pushed_at="2026-12-01T00:00:00Z",
        archived=False,
        license="MIT",
        maintainers=("alice", "bob"),
        metadata_complete=True,
    )
    artifact = replace(
        make_artifact(b"repo bytes", name=f"widget-{commit[:12]}.tar.gz", path="C:/q/repo.tar.gz"),
        repository=repository,
        subject_kind="repo",
        quarantined=True,
    )
    report = make_report(
        [make_finding(check="repo_provenance", title="Repository metadata is complete")],
        artifact=artifact,
    )
    return ScanOutcome(report=report, approval=None, reports_dir=tmp_path / "reports")


def checkbutton_texts(widget) -> list[str]:
    texts: list[str] = []
    for child in widget.winfo_children():
        if child.winfo_class() == "Checkbutton":
            texts.append(str(child.cget("text")))
        texts.extend(checkbutton_texts(child))
    return texts


def approval_result(
    report,
    note: str,
    *,
    scan_verdict=None,
    forced: bool = False,
) -> ApprovalOutcome:
    verdict = scan_verdict or report.verdict
    approval = Approval(
        sha256=report.artifact.sha256,
        note=note,
        approved_at=datetime(2026, 12, 27, 15, 30, tzinfo=UTC),
        scan_id=report.scan_id,
    )
    return ApprovalOutcome(
        approval=approval,
        scan_id=report.scan_id,
        scan_verdict=verdict,
        forced=forced,
    )


def test_local_scan_options_are_read_and_forwarded_through_the_shared_workflow(
    app_factory, tmp_path
):
    first = make_outcome(tmp_path, "pass")
    second = make_outcome(tmp_path, "review")
    service = RecordingService(first, second)
    root, app = app_factory(service)
    try:
        checkbuttons = checkbutton_texts(root)
        assert any("Refresh cached lookups" in text for text in checkbuttons)
        upload_label = next(
            text for text in checkbuttons if "Upload missing files to VirusTotal" in text
        )
        assert "opt-in" in upload_label
        assert "sends file bytes" in upload_label
        assert app.upload_to_virustotal_var.get() is False
        app.plugins_var.set(" dummy, defender ")
        app.confidential_var.set(True)
        app.scan_archives_var.set(True)
        app.refresh_lookups_var.set(True)
        app.upload_to_virustotal_var.set(True)
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)

        kind, payload = service.calls[0]
        assert kind == "local"
        assert payload["path"] == str(tmp_path / "first.bin")
        assert payload["plugin_names"] == ["dummy", "defender"]
        assert payload["confidential"] is True
        assert payload["scan_archives"] is True
        assert payload["refresh_lookups"] is True
        assert payload["upload_to_virustotal"] is True
        assert isinstance(payload["cancel_event"], threading.Event)
        assert payload["expectation"] is None
        assert app._outcome is first

        app.plugins_var.set("  ")
        app.confidential_var.set(False)
        app.scan_archives_var.set(False)
        app.refresh_lookups_var.set(False)
        app.upload_to_virustotal_var.set(False)
        app.request_scan(tmp_path / "second.bin")
        pump_until_idle(root, app)
        kind, payload = service.calls[1]
        assert payload["plugin_names"] is None
        assert payload["confidential"] is None
        assert payload["scan_archives"] is False
        assert payload["refresh_lookups"] is False
        assert payload["upload_to_virustotal"] is False
        assert isinstance(payload["cancel_event"], threading.Event)
        assert app._outcome is second
    finally:
        app.close()


def test_package_button_requests_package_scan_and_renders_provenance(app_factory, tmp_path):
    outcome = package_outcome(tmp_path)
    service = RecordingService(outcome)
    root, app = app_factory(service)
    try:
        app.package_name_var.set("   ")
        app.request_package_scan()
        assert app.status_label.cget("text") == "Enter a package name to scan."
        assert service.calls == []

        app.package_registry_var.set("PyPI")
        app.package_name_var.set("alpha")
        app.package_version_var.set("1.0.0")
        app.plugins_var.set("package_provenance")
        app.confidential_var.set(True)
        app.scan_archives_var.set(True)
        app.refresh_lookups_var.set(True)
        app.upload_to_virustotal_var.set(True)
        app.request_package_scan()
        assert app.status_label.cget("text") == "Scanning package pypi:alpha 1.0.0\u2026"
        pump_until_idle(root, app)

        kind, payload = service.calls[-1]
        assert kind == "package"
        assert payload["registry"] == "pypi"
        assert payload["name"] == "alpha"
        assert payload["version"] == "1.0.0"
        assert payload["plugin_names"] == ["package_provenance"]
        assert payload["confidential"] is True
        assert payload["scan_archives"] is True
        assert payload["refresh_lookups"] is True
        assert payload["upload_to_virustotal"] is True
        assert isinstance(payload["cancel_event"], threading.Event)
        assert app.status_label.cget("text") == "Scan complete \u2014 PASS"

        rendered = widget_texts(app.scroll.inner)
        assert "Package provenance" in rendered
        assert "Registry" in rendered
        assert "pypi" in rendered
        assert "alpha 1.0.0" in rendered
        assert "Registry integrity" in rendered
        assert "verified" in rendered
        assert "Downloaded SHA-256 matches the PyPI-provided digest." in rendered
        assert "sha256:" + "a" * 64 in rendered
        assert "Install/build scripts (static)" in rendered
        assert "setup.py: from setuptools import setup" in rendered
        assert "Maintainers" in rendered
        assert "Alice" in rendered
        assert "License" in rendered
        assert "MIT" in rendered
        assert "Repository provenance" not in rendered
    finally:
        app.close()


def test_repo_button_requests_repo_scan_and_renders_provenance(app_factory, tmp_path):
    commit = "c" * 40
    outcome = repo_outcome(tmp_path, commit=commit)
    again = repo_outcome(tmp_path, commit=commit)
    service = RecordingService(outcome, again)
    root, app = app_factory(service)
    try:
        app.repo_url_var.set("")
        app.request_repo_scan()
        assert app.status_label.cget("text") == "Enter a GitHub repository URL to scan."
        assert service.calls == []

        app.repo_url_var.set("https://github.com/acme/widget")
        app.repo_ref_var.set("main")
        app.refresh_lookups_var.set(True)
        app.upload_to_virustotal_var.set(True)
        app.repo_url_entry.focus_set()
        app.request_repo_scan()
        pump_until_idle(root, app)

        kind, payload = service.calls[-1]
        assert kind == "repo"
        assert payload["url"] == "https://github.com/acme/widget"
        assert payload["ref"] == "main"
        assert payload["plugin_names"] is None
        assert payload["confidential"] is None
        assert payload["scan_archives"] is False
        assert payload["refresh_lookups"] is True
        assert payload["upload_to_virustotal"] is True
        assert isinstance(payload["cancel_event"], threading.Event)
        assert app.status_label.cget("text") == "Scan complete \u2014 PASS"

        rendered = widget_texts(app.scroll.inner)
        assert "Repository provenance" in rendered
        assert "github.com" in rendered
        assert "acme/widget" in rendered
        assert "https://github.com/acme/widget" in rendered
        assert commit in rendered
        assert "main" in rendered
        assert "Created at" in rendered
        assert "Archived" in rendered
        assert "no" in rendered
        assert "alice, bob" in rendered
        assert "Metadata complete" in rendered
        assert "Package provenance" not in rendered

        app.repo_ref_var.set("   ")
        app.request_repo_scan()
        pump_until_idle(root, app)
        assert service.calls[-1][1]["ref"] is None
    finally:
        app.close()


def test_package_and_repo_buttons_report_unavailable_service(app_factory, tmp_path):
    service = FakeService()
    root, app = app_factory(service)
    try:
        app.package_name_var.set("alpha")
        app.request_package_scan()
        pump_until_idle(root, app)
        assert app.status_label.cget("text") == "Scan failed."
        assert "Package scanning is not available in this build." in widget_texts(app.scroll.inner)

        app.repo_url_var.set("https://github.com/acme/widget")
        app.request_repo_scan()
        pump_until_idle(root, app)
        assert app.status_label.cget("text") == "Scan failed."
        assert "Repository scanning is not available in this build." in widget_texts(
            app.scroll.inner
        )
        assert service.calls == []
    finally:
        app.close()


def test_package_scan_error_shows_error_card_without_leaving_busy_state(app_factory, tmp_path):
    service = RecordingService(IntakeError("PyPI metadata request returned HTTP 404."))
    root, app = app_factory(service)
    try:
        app.package_name_var.set("missing")
        app.request_package_scan()
        pump_until_idle(root, app)
        assert app._scanning is False
        assert app.status_label.cget("text") == "Scan failed."
        assert "PyPI metadata request returned HTTP 404." in widget_texts(app.scroll.inner)
        assert str(app.browse_button.cget("state")) == "normal"
    finally:
        app.close()


def test_cancel_button_sets_event_and_cancelled_outcome_shows_cancelled_status(
    app_factory, tmp_path
):
    cancelled_report = make_report(
        [
            make_finding(
                check="cancelled",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Scan cancelled by the user",
                evidence="The scan was cancelled before plugin 'defender'.",
                details={"cancelled": True},
            )
        ]
    )
    outcome = ScanOutcome(
        report=cancelled_report, approval=None, reports_dir=tmp_path / "reports"
    )
    service = RecordingService(outcome)
    gate = threading.Event()
    service.gate = gate
    root, app = app_factory(service)
    try:
        app.cancel_scan()  # not scanning: no-op
        app.request_scan(tmp_path / "big.bin")
        assert service.entered.wait(2)
        assert app._scanning is True
        assert app.cancel_button.winfo_manager() == "grid"
        assert str(app.cancel_button.cget("state")) == "normal"

        app.cancel_scan()
        cancel_event = service.calls[0][1]["cancel_event"]
        assert cancel_event.is_set() is True
        assert str(app.cancel_button.cget("state")) == "disabled"
        assert app.status_label.cget("text") == (
            "Cancelling scan\u2026 waiting for running checks to stop."
        )

        gate.set()
        pump_until_idle(root, app)
        assert app.status_label.cget("text") == (
            "Scan cancelled \u2014 REVIEW (incomplete)"
        )
        rendered = widget_texts(app.scroll.inner)
        assert "Scan cancelled by the user" in rendered
        assert app._scanning is False
        assert app.cancel_button.winfo_manager() == ""

        app.cancel_scan()  # finished: no-op, status is not overwritten
        assert app.status_label.cget("text") == (
            "Scan cancelled \u2014 REVIEW (incomplete)"
        )
    finally:
        gate.set()
        app.close()


def test_pending_tool_notice_tool_rows_signature_and_archive_members_render(
    app_factory, tmp_path
):
    child_artifact = replace(
        make_artifact(b"inner", name="inner.py", path="C:/q/children/inner.py"),
        container_path="bundle.zip",
        parent_sha256="b" * 64,
        depth=1,
    )
    child = make_report(
        [make_finding(check="yara", title="YARA matched rule test_rule")],
        artifact=child_artifact,
    )
    artifact = replace(
        make_artifact(b"outer", name="bundle.zip", path="C:/q/bundle.zip"),
        signature=SignatureInfo(
            method="Authenticode",
            status="Valid",
            signer_subject="CN=Acme",
            publisher_company="Acme Corp",
            chain_trusted=True,
            verified=True,
        ),
    )
    plugins = (
        PluginRun(
            name="clamav",
            version="1.0.0",
            duration_ms=10,
            kind="scanner",
            tool="clamav-clamscan",
            tool_version="1.5.5",
            signature_db_version="28222",
            tool_verified=False,
            exit_code=1,
        ),
        PluginRun(name="dummy", version="1.0.0", duration_ms=0),
    )
    report = replace(
        make_report(
            [
                make_finding(
                    check="clamav",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="ClamAV engine unavailable",
                    evidence="clamav-clamscan is pending human approval",
                ),
                make_finding(check="dummy", title="Dummy check completed"),
            ],
            artifact=artifact,
            plugins=plugins,
        ),
        children=(child,),
    )
    outcome = ScanOutcome(report=report, approval=None, reports_dir=tmp_path / "reports")
    root, app = app_factory(RecordingService(outcome))
    try:
        app.request_scan(tmp_path / "bundle.zip")
        pump_until_idle(root, app)
        rendered = widget_texts(app.scroll.inner)

        assert "Scanner or tool unavailable" in rendered
        assert "clamav: ClamAV engine unavailable. clamav-clamscan is pending human approval" in rendered
        assert "Signature" in rendered
        assert (
            "Authenticode: Valid | signer CN=Acme | publisher Acme Corp | "
            "chain trusted: yes | verified: yes"
        ) in rendered
        assert "Checks and tools (2)" in rendered
        assert "clamav-clamscan 1.5.5 (NOT VERIFIED), signature db 28222, exit 1" in rendered
        assert "built-in check; no external tool" in rendered
        assert "Archive members (1)" in rendered
        assert (
            f"inner.py \u2014 in bundle.zip \u2014 {child_artifact.sha256} \u2014 1 check(s)"
        ) in rendered
        assert "PASS" in rendered  # child verdict badge
    finally:
        app.close()


def test_approval_dialog_validates_note_and_confirmation_then_records_pass(
    app_factory, tmp_path
):
    outcome = make_outcome(tmp_path, "pass")
    service = RecordingService(outcome)
    root, app = app_factory(service)
    try:
        app.open_approval_dialog()  # no result yet: no-op
        assert app._approval_window is None

        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        digest = outcome.report.artifact.sha256
        assert app.approve_button is not None

        app.open_approval_dialog()
        window = app._approval_window
        assert window is not None
        assert window.title() == "Approve this exact SHA-256"
        dialog_text = widget_texts(window)
        assert outcome.report.artifact.name in dialog_text
        assert digest in dialog_text
        assert "Approval is a human decision tied to the exact bytes below" in dialog_text
        assert "Force approval" not in "\n".join(checkbutton_texts(window))

        app.open_approval_dialog()  # already open: focuses the existing dialog
        assert app._approval_window is window

        app.submit_approval()
        assert service.approve_calls == []
        assert app._approval_window is window
        assert app.status_label.cget("text") == (
            "Enter a note explaining why you approved this exact file."
        )
        assert app._approval_error_label.cget("text") == (
            "Enter a note explaining why you approved this exact file."
        )

        app._approval_note_var.set("  Verified vendor release  ")
        app.submit_approval()
        assert service.approve_calls == []
        assert app._approval_window is window
        message = "Tick the confirmation box to confirm you verified this exact SHA-256."
        assert app.status_label.cget("text") == message
        assert app._approval_error_label.cget("text") == message

        app._approval_confirm_var.set(True)
        app._approval_force_var.set(True)  # ignored for a non-REJECT verdict
        result = approval_result(outcome.report, "Verified vendor release")
        service.approve_results.append(result)
        app.submit_approval()

        assert service.approve_calls == [
            {"sha256": digest, "note": "Verified vendor release", "force": False}
        ]
        assert app._approval_window is None
        assert app._outcome.approval is result.approval
        assert app.status_label.cget("text") == "Approval recorded for this exact SHA-256."
        rendered = widget_texts(app.scroll.inner)
        assert "Approved 2026-12-27 15:30:00 UTC \u2014 Verified vendor release" in rendered

        # Reopening the dialog starts with empty fields again.
        app.open_approval_dialog()
        assert app._approval_note_var.get() == ""
        assert app._approval_confirm_var.get() is False
        assert app._approval_force_var.get() is False
        app.close_approval_dialog()
        assert app._approval_window is None
    finally:
        app.close()


def test_approval_dialog_review_warning_and_service_error(app_factory, tmp_path):
    outcome = make_outcome(tmp_path, "review-complete")
    service = RecordingService(outcome)
    root, app = app_factory(service)
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        digest = outcome.report.artifact.sha256
        app.open_approval_dialog()
        app._approval_note_var.set("Checked the behaviour myself")
        app._approval_confirm_var.set(True)

        service.approve_results.append(ApprovalError("storage is unavailable"))
        app.submit_approval()
        assert app._approval_window is not None
        assert app.status_label.cget("text") == "storage is unavailable"
        assert app._approval_error_label.cget("text") == "storage is unavailable"
        assert app._outcome.approval is None

        result = approval_result(
            outcome.report, "Checked the behaviour myself", scan_verdict=Verdict.REVIEW
        )
        service.approve_results.append(result)
        app.submit_approval()
        assert [call["force"] for call in service.approve_calls] == [False, False]
        assert all(call["sha256"] == digest for call in service.approve_calls)
        assert app._approval_window is None
        status = app.status_label.cget("text")
        assert status.startswith("Approval recorded \u2014 ")
        assert "the latest verdict is REVIEW, not PASS" in status
        assert "--force" not in status
        assert app._outcome.approval is result.approval
    finally:
        app.close()


def test_approval_dialog_force_checkbox_only_for_reject_and_requires_force(
    app_factory, tmp_path
):
    outcome = make_outcome(tmp_path, "reject")
    service = RecordingService(outcome)
    root, app = app_factory(service)
    try:
        app.request_scan(tmp_path / "malware.exe")
        pump_until_idle(root, app)
        app.open_approval_dialog()
        window = app._approval_window
        assert window is not None
        buttons = "\n".join(checkbutton_texts(window))
        assert "Force approval despite the REJECT verdict" in buttons

        app._approval_note_var.set("Independently verified in a lab")
        app._approval_confirm_var.set(True)
        service.approve_results.append(
            ApprovalError(
                "Refusing to approve a scan whose latest verdict is REJECT. "
                "Pass --force only after independent verification."
            )
        )
        app.submit_approval()
        assert service.approve_calls[-1]["force"] is False
        assert app._approval_window is window
        assert "Refusing to approve" in app.status_label.cget("text")
        assert app._outcome.approval is None

        app._approval_force_var.set(True)
        result = approval_result(
            outcome.report,
            "Independently verified in a lab",
            scan_verdict=Verdict.REJECT,
            forced=True,
        )
        service.approve_results.append(result)
        app.submit_approval()
        assert service.approve_calls[-1]["force"] is True
        assert app._approval_window is None
        status = app.status_label.cget("text")
        assert status.startswith("Approval recorded \u2014 Warning: the latest verdict is REJECT")
        assert "(recorded with --force)" in status
        assert app._outcome.approval is result.approval
        rendered = widget_texts(app.scroll.inner)
        assert "Approved 2026-12-27 15:30:00 UTC \u2014 Independently verified in a lab" in rendered
    finally:
        app.close()


def test_approval_dialog_reports_missing_approval_service(app_factory, tmp_path):
    outcome = make_outcome(tmp_path, "pass")
    root, app = app_factory(FakeService(outcome))
    try:
        app.request_scan(tmp_path / "first.bin")
        pump_until_idle(root, app)
        app.open_approval_dialog()
        app._approval_note_var.set("Verified")
        app._approval_confirm_var.set(True)
        app.submit_approval()
        assert app._approval_window is not None
        assert app.status_label.cget("text") == "Approval is not available in this build."
        assert app._approval_error_label.cget("text") == "Approval is not available in this build."
    finally:
        app.close()
