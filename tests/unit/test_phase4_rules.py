"""Offline checks for the project-local YARA and Semgrep rule fixtures.

The external engines are not required: the YARA regex/condition subset used by
these rules and the Semgrep ``pattern-regex`` rules are evaluated with Python's
``re`` so the checked-in positive/negative fixtures stay meaningful.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
YARA_DIR = REPO_ROOT / "rules" / "yara" / "vet"
SEMGREP_DIR = REPO_ROOT / "rules" / "semgrep" / "rules"
YARA_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "rules" / "yara"
SEMGREP_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "rules" / "semgrep"
CATEGORIES = (
    "installer_behaviour",
    "install_scripts",
    "persistence",
    "suspicious_powershell",
)
SEMGREP_FILES = {
    "installer_behaviour": "installer",
    "install_scripts": "install_scripts",
    "persistence": "persistence",
    "suspicious_powershell": "suspicious_powershell",
}

_YARA_STRING_RE = re.compile(
    r"^\s*(\$\w+)\s*=\s*/(.*)/\s*(nocase)?\s*$", re.MULTILINE
)
_META_LINE_RE = re.compile(r'^\s*(\w+)\s*=\s*"([^"]*)"', re.MULTILINE)


def _parse_yara_rule(path: Path) -> tuple[dict[str, str], dict[str, re.Pattern[str]], str]:
    text = path.read_text(encoding="utf-8")
    match = re.search(r"rule\s+\w+\s*\{(?P<body>.*)\}", text, re.DOTALL)
    assert match, f"no rule block in {path.name}"
    body = match.group("body")
    meta_match = re.search(r"meta:\s*(?P<meta>.*?)\s*strings:", body, re.DOTALL)
    assert meta_match, f"no meta block in {path.name}"
    meta = dict(_META_LINE_RE.findall(meta_match.group("meta")))
    strings: dict[str, re.Pattern[str]] = {}
    for name, pattern, nocase in _YARA_STRING_RE.findall(body):
        flags = re.IGNORECASE if nocase else 0
        strings[name] = re.compile(pattern.replace(r"\/", "/"), flags)
    assert strings, f"no strings in {path.name}"
    condition_match = re.search(
        r"condition:\s*(?P<condition>.*?)\s*$", body, re.DOTALL
    )
    assert condition_match, f"no condition in {path.name}"
    return meta, strings, condition_match.group("condition")


def _evaluate_yara_condition(
    condition: str, matched: dict[str, bool]
) -> bool:
    def replace_any(match: re.Match[str]) -> str:
        names = re.findall(r"\$\w+", match.group(1))
        assert names, "empty any-of list"
        return "(" + " or ".join(
            "True" if matched.get(name, False) else "False" for name in names
        ) + ")"

    expression = re.sub(r"any\s+of\s*\(([^)]*)\)", replace_any, condition)
    expression = re.sub(
        r"\$\w+",
        lambda match: "True" if matched.get(match.group(0), False) else "False",
        expression,
    )
    expression = " ".join(expression.split())
    tokens = re.findall(r"[A-Za-z]+", expression)
    assert set(tokens) <= {"True", "False", "and", "or", "not"}, (
        condition,
        tokens,
    )
    return bool(eval(expression, {"__builtins__": {}}, {}))  # noqa: S307


@pytest.mark.parametrize("category", CATEGORIES)
def test_custom_yara_rule_matches_positive_fixture_only(category):
    rule_path = YARA_DIR / f"{category}.yar"
    meta, strings, condition = _parse_yara_rule(rule_path)
    assert meta["id"].startswith("VET-YARA-")
    assert meta["category"] == category
    assert meta["license"] == "Project-local (VET repository)"
    assert meta["severity"] in {"low", "medium", "high", "critical"}

    positive = (YARA_FIXTURES / category / "positive.txt").read_text(encoding="utf-8")
    negative = (YARA_FIXTURES / category / "negative.txt").read_text(encoding="utf-8")
    assert positive.strip()
    assert negative.strip()
    positive_matches = {
        name: pattern.search(positive) is not None
        for name, pattern in strings.items()
    }
    negative_matches = {
        name: pattern.search(negative) is not None
        for name, pattern in strings.items()
    }
    assert _evaluate_yara_condition(condition, positive_matches) is True
    assert _evaluate_yara_condition(condition, negative_matches) is False


def test_custom_yara_rules_are_unique_and_cover_all_fixture_categories():
    rule_paths = sorted(YARA_DIR.glob("*.yar"))
    assert {path.stem for path in rule_paths} == set(CATEGORIES)
    ids = []
    for path in rule_paths:
        meta, strings, condition = _parse_yara_rule(path)
        ids.append(meta["id"])
        assert strings
        assert condition.strip()
    assert len(ids) == len(set(ids)) == len(CATEGORIES)


@pytest.mark.parametrize("category", CATEGORIES)
def test_custom_semgrep_rule_matches_positive_fixture_only(category):
    rule_path = SEMGREP_DIR / f"{SEMGREP_FILES[category]}.yaml"
    raw = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    rules = raw.get("rules")
    assert isinstance(rules, list) and len(rules) == 1
    rule = rules[0]
    assert rule["id"].startswith("vet-")
    assert rule["languages"] == ["generic"]
    assert rule["severity"] in {"ERROR", "WARNING", "INFO"}
    assert isinstance(rule["message"], str) and rule["message"].strip()
    metadata = rule["metadata"]
    assert metadata["id"].startswith("VET-SEMGREP-")
    assert metadata["category"] == category
    assert metadata["description"]
    assert metadata["severity"] in {"low", "medium", "high", "critical"}
    assert "*" in rule["paths"]["include"]

    pattern = re.compile(rule["pattern-regex"], re.IGNORECASE)
    positive = (SEMGREP_FIXTURES / category / "positive.txt").read_text(
        encoding="utf-8"
    )
    negative = (SEMGREP_FIXTURES / category / "negative.txt").read_text(
        encoding="utf-8"
    )
    assert pattern.search(positive) is not None
    assert pattern.search(negative) is None


def test_custom_semgrep_rules_are_unique_and_match_yara_metadata():
    rule_paths = sorted(SEMGREP_DIR.glob("*.yaml"))
    assert {path.stem for path in rule_paths} == set(SEMGREP_FILES.values())
    ids = []
    metadata_ids = []
    categories = []
    for path in rule_paths:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule = raw["rules"][0]
        ids.append(rule["id"])
        metadata_ids.append(rule["metadata"]["id"])
        categories.append(rule["metadata"]["category"])
        assert rule["pattern-regex"].strip()
    assert len(ids) == len(set(ids)) == len(CATEGORIES)
    assert len(metadata_ids) == len(set(metadata_ids)) == len(CATEGORIES)
    assert set(categories) == set(CATEGORIES)
