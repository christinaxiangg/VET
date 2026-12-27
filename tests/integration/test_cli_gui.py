from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from vet.cli.main import app


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def test_gui_help_describes_the_desktop_window(runner):
    result = runner.invoke(app, ["gui", "--help"])
    assert result.exit_code == 0, result.output
    assert "desktop window" in result.output.lower()
    assert "[target]" in result.output.lower()


def test_gui_command_delegates_to_run_gui(monkeypatch, runner, app_config, tmp_path):
    import vet.gui.__main__ as gui_main

    calls: dict[str, object] = {}

    def fake_run_gui(*, target, config_path):
        calls["target"] = target
        calls["config_path"] = config_path
        return 0

    monkeypatch.setattr(gui_main, "run_gui", fake_run_gui)
    target = tmp_path / "setup.exe"
    result = invoke(runner, app_config, "gui", str(target))
    assert result.exit_code == 0, result.output
    assert calls == {"target": target, "config_path": app_config}


def test_gui_command_without_target_opens_empty_window(monkeypatch, runner, app_config):
    import vet.gui.__main__ as gui_main

    calls: dict[str, object] = {}

    def fake_run_gui(*, target, config_path):
        calls["target"] = target
        calls["config_path"] = config_path
        return 0

    monkeypatch.setattr(gui_main, "run_gui", fake_run_gui)
    result = invoke(runner, app_config, "gui")
    assert result.exit_code == 0, result.output
    assert calls == {"target": None, "config_path": app_config}


def test_opening_gui_uses_checkout_config_from_nested_working_directory(
    monkeypatch, tmp_path
):
    from types import SimpleNamespace

    import vet.gui.__main__ as gui_main
    import vet.gui.app as gui_app
    from helpers import write_config
    from vet.core.logging import setup_logging

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    test_config = write_config(checkout)
    config_dir = checkout / "config"
    config_dir.mkdir()
    (config_dir / "default.yaml").write_text(
        test_config.read_text(encoding="utf-8"), encoding="utf-8"
    )
    working_dir = checkout / "src" / "vet" / "gui"
    working_dir.mkdir(parents=True)
    monkeypatch.chdir(working_dir)
    monkeypatch.setattr(gui_main, "__file__", str(working_dir / "__main__.py"))
    root = SimpleNamespace(mainloop=lambda: None)
    monkeypatch.setattr(gui_main, "enable_dpi_awareness", lambda: None)
    monkeypatch.setattr(gui_main, "create_root", lambda: (root, False, None))
    monkeypatch.setattr(gui_app, "VetApp", lambda *args, **kwargs: object())

    try:
        assert gui_main.run_gui() == 0
        log_file = checkout / "state" / "vet.log"
        assert log_file.is_file()
        assert "GUI starting" in log_file.read_text(encoding="utf-8")
    finally:
        setup_logging(log_file=None)


def test_gui_command_reports_unavailable_window(monkeypatch, runner, app_config):
    import vet.gui.__main__ as gui_main
    from vet.gui.__main__ import GuiUnavailableError

    def fail_run_gui(*, target, config_path):
        raise GuiUnavailableError("Cannot open a desktop window: no display")

    monkeypatch.setattr(gui_main, "run_gui", fail_run_gui)
    result = invoke(runner, app_config, "gui")
    assert result.exit_code == 3, result.output
    assert "Cannot open a desktop window: no display" in result.output


def test_python_m_vet_gui_version_and_help():
    version = subprocess.run(
        [sys.executable, "-m", "vet.gui", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == "vet 0.1.0"

    help_result = subprocess.run(
        [sys.executable, "-m", "vet.gui", "--help"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert help_result.returncode == 0, help_result.stderr
    assert "vet-gui" in help_result.stdout
    assert "--config" in help_result.stdout
    assert "drop" in help_result.stdout.lower()
