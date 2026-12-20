"""JSON serialization of reports."""

from __future__ import annotations

import json
from typing import Any

from vet.core.models import Approval, Report


def report_to_dict(report: Report, approval: Approval | None = None) -> dict[str, Any]:
    """Full JSON-friendly report, optionally annotated with the latest approval."""
    data = report.to_dict()
    data["approval"] = approval.to_dict() if approval is not None else None
    return data


def report_to_json(report: Report, approval: Approval | None = None) -> str:
    return json.dumps(report_to_dict(report, approval), indent=2, ensure_ascii=False)
