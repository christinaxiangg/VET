"""Typosquat heuristic for package names.

This is deliberately a weak heuristic.  It compares the requested package
name against a small curated list of popular names using homoglyph
normalization and Levenshtein edit distance.  A suspect result is a MEDIUM
finding (REVIEW), never a PASS on its own and never proof of malice.
Popularity is not trust: an exact match with a popular name is neutral
information, not an endorsement.
"""

from __future__ import annotations

from vet.core.models import Artifact, CheckStatus, Finding, Severity
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin

POPULAR_NAMES: dict[str, tuple[str, ...]] = {
    "pypi": (
        "requests",
        "urllib3",
        "numpy",
        "pandas",
        "flask",
        "django",
        "setuptools",
        "pip",
        "wheel",
        "cryptography",
        "pyyaml",
        "boto3",
        "pytest",
        "pillow",
        "scipy",
        "aiohttp",
        "click",
        "jinja2",
        "sqlalchemy",
        "fastapi",
        "pydantic",
        "packaging",
        "certifi",
        "idna",
        "six",
        "colorama",
        "attrs",
        "rich",
        "python-dateutil",
        "beautifulsoup4",
    ),
    "npm": (
        "react",
        "react-dom",
        "lodash",
        "express",
        "axios",
        "chalk",
        "typescript",
        "webpack",
        "next",
        "vue",
        "moment",
        "underscore",
        "commander",
        "debug",
        "dotenv",
        "eslint",
        "prettier",
        "jest",
        "vite",
        "nodemon",
        "socket.io",
        "mongoose",
        "request",
        "async",
        "bluebird",
        "fs-extra",
        "minimist",
        "semver",
        "uuid",
        "yargs",
    ),
}

_HOMOGLYPHS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)


def normalize_package_name(name: str) -> str:
    """Lowercase, fold common lookalike characters and drop separators."""
    folded = name.strip().lower().translate(_HOMOGLYPHS)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return "".join(ch for ch in folded if ch.isalnum())


def levenshtein_distance(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_ch in enumerate(left, start=1):
        current = [i]
        for j, right_ch in enumerate(right, start=1):
            cost = 0 if left_ch == right_ch else 1
            current.append(
                min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            )
        previous = current
    return previous[-1]


def find_closest_popular(
    name: str, registry: str
) -> tuple[str | None, int | None]:
    """Return the closest curated name and normalized edit distance."""
    candidates = POPULAR_NAMES.get(registry.lower(), ())
    if not candidates:
        return None, None
    normalized = normalize_package_name(name)
    if not normalized:
        return None, None
    best_name: str | None = None
    best_distance: int | None = None
    for candidate in candidates:
        normalized_candidate = normalize_package_name(candidate)
        distance = levenshtein_distance(normalized, normalized_candidate)
        # An exact normalized match means the requested name is the popular
        # package (or a pure homoglyph spelling of it, which is suspicious
        # only when the literal spelling differs from the popular name).
        if normalized == normalized_candidate and name.strip().lower() != candidate.lower():
            distance = 1
        if best_distance is None or distance < best_distance:
            best_name = candidate
            best_distance = distance
            if distance == 0:
                break
    return best_name, best_distance


def _is_suspect(name: str, candidate: str | None, distance: int | None) -> bool:
    if candidate is None or distance is None:
        return False
    if name.strip().lower() == candidate.lower():
        return False
    normalized = normalize_package_name(name)
    normalized_candidate = normalize_package_name(candidate)
    if normalized == normalized_candidate and name.strip().lower() != candidate.lower():
        return True
    length = max(len(normalized), len(normalized_candidate))
    if length < 4:
        return False
    threshold = 1 if length < 8 else 2
    return distance <= threshold


class TyposquatPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="typosquat",
        version="1.0.0",
        description=(
            "Weak typo/homoglyph heuristic comparing a package name with a curated list "
            "of popular names; a hit is REVIEW evidence, never proof of malice"
        ),
        kind="check",
        default_enabled=False,
        execution="builtin",
        applicability="package",
    )

    def __init__(self, cache: PluginCache | None = None) -> None:
        super().__init__(cache)

    def run(self, artifact: Artifact) -> list[Finding]:
        subject = artifact.package
        if subject is None:
            return [
                Finding(
                    check="typosquat",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="Typosquat check not applicable",
                    evidence="The artifact is not a package, so there is no package name to compare.",
                    details={"applicable": False},
                )
            ]
        registry = (subject.registry or "").lower()
        name = subject.requested_name or subject.name
        if registry not in POPULAR_NAMES:
            return [
                Finding(
                    check="typosquat",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="Typosquat check not applicable to this registry",
                    evidence=(
                        f"No curated popular-name list exists for registry '{registry or 'unknown'}'; "
                        "no similarity comparison was made."
                    ),
                    details={"applicable": False, "registry": registry},
                )
            ]
        candidate, distance = find_closest_popular(name, registry)
        details = {
            "applicable": True,
            "registry": registry,
            "requested_name": name,
            "resolved_name": subject.name,
            "normalized_name": normalize_package_name(name),
            "closest_popular": candidate,
            "distance": distance,
        }
        if _is_suspect(name, candidate, distance):
            return [
                Finding(
                    check="typosquat",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.COMPLETE,
                    title=f"Possible typosquat of popular package '{candidate}'",
                    evidence=(
                        f"Requested package name '{name}' is very close to the popular "
                        f"{registry} package '{candidate}' (normalized edit distance "
                        f"{distance}). This is a weak heuristic and requires human review; "
                        "popularity is not trust."
                    ),
                    details={**details, "suspect": True, "weak_heuristic": True},
                )
            ]
        if candidate is not None and name.strip().lower() == candidate.lower():
            title = f"Package name matches popular {registry} package '{candidate}'"
            evidence = (
                "The requested name exactly matches a curated popular package name. "
                "This is neutral information, not an endorsement or trust signal."
            )
        else:
            title = "No close popular-name match found"
            evidence = (
                f"Requested package name '{name}' was compared with the curated {registry} "
                f"list (closest: '{candidate}', normalized edit distance {distance}). "
                "This weak heuristic cannot prove the package is safe."
            )
        return [
            Finding(
                check="typosquat",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title=title,
                evidence=evidence,
                details={**details, "suspect": False, "weak_heuristic": True},
            )
        ]
