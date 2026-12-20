"""Report rendering: terminal, JSON and HTML."""

from vet.reporting.html_report import render_html
from vet.reporting.serialize import report_to_dict, report_to_json
from vet.reporting.terminal import render_terminal

__all__ = ["render_html", "render_terminal", "report_to_dict", "report_to_json"]
