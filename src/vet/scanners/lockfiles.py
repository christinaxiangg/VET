"""Static lockfile parsers shared by OSV.dev checks and later static analysis.

Parsing is purely textual: no package manager, build backend or repository code
is ever executed.  Recognized lockfiles map to exact ``(ecosystem, name,
version)`` dependencies that can be queried against OSV.dev.  A malformed
recognized lockfile raises :class:`LockfileParseError`, which the OSV plugin
reports as INCOMPLETE instead of silently treating it as empty.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePath
from typing import Any

import yaml


class LockfileParseError(ValueError):
    """A recognized lockfile could not be parsed safely."""


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    manifest: str

    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


_REQUIREMENTS_RE = re.compile(r"^requirements(?:[._-].+)?\.txt$", re.IGNORECASE)
_REQ_LINE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?)\s*==\s*([^\s;\\#]+)"
)


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements(text: str, manifest: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for raw_line in text.splitlines():
        line = raw_line.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "--")) or "://" in line:
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        name = match.group(1).split("[", 1)[0]
        version = match.group(2).strip().rstrip(",")
        if name and version:
            deps.append(Dependency("PyPI", _normalize_pypi(name), version, manifest))
    return deps


def _parse_poetry(text: str, manifest: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileParseError(f"Invalid TOML in {manifest}: {exc}") from exc
    packages = data.get("package")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise LockfileParseError(f"{manifest}: 'package' must be an array of tables.")
    deps: list[Dependency] = []
    for item in packages:
        if not isinstance(item, dict):
            raise LockfileParseError(f"{manifest}: package entry is not a table.")
        name = item.get("name")
        version = item.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileParseError(f"{manifest}: package entry is missing name or version.")
        deps.append(Dependency("PyPI", _normalize_pypi(name), version.strip(), manifest))
    return deps


def _parse_pipfile_lock(text: str, manifest: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise LockfileParseError(f"Invalid JSON in {manifest}: {exc}") from exc
    if not isinstance(data, dict):
        raise LockfileParseError(f"{manifest}: top-level JSON must be an object.")
    deps: list[Dependency] = []
    for section in ("default", "develop"):
        packages = data.get(section)
        if packages is None:
            continue
        if not isinstance(packages, dict):
            raise LockfileParseError(f"{manifest}: '{section}' must be an object.")
        for name, entry in packages.items():
            if not isinstance(entry, dict):
                raise LockfileParseError(f"{manifest}: entry for {name!r} must be an object.")
            raw_version = entry.get("version")
            if not isinstance(raw_version, str):
                continue
            version = raw_version.strip().lstrip("=").strip()
            if version:
                deps.append(Dependency("PyPI", _normalize_pypi(str(name)), version, manifest))
    return deps


def _npm_name_from_path(path: str) -> str:
    marker = "node_modules/"
    index = path.rfind(marker)
    return path[index + len(marker) :] if index >= 0 else path


def _parse_package_lock_v1(dependencies: Any, manifest: str, out: list[Dependency]) -> None:
    if not isinstance(dependencies, dict):
        raise LockfileParseError(f"{manifest}: 'dependencies' must be an object.")
    for name, entry in dependencies.items():
        if not isinstance(entry, dict):
            raise LockfileParseError(f"{manifest}: dependency {name!r} must be an object.")
        version = entry.get("version")
        if isinstance(version, str) and version.strip():
            out.append(Dependency("npm", str(name).lower(), version.strip(), manifest))
        nested = entry.get("dependencies")
        if nested is not None:
            if not isinstance(nested, dict):
                raise LockfileParseError(
                    f"{manifest}: dependency {name!r} 'dependencies' must be an object."
                )
            _parse_package_lock_v1(nested, manifest, out)


def _parse_package_lock(text: str, manifest: str, *, yarn: bool = False) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise LockfileParseError(f"Invalid JSON in {manifest}: {exc}") from exc
    if not isinstance(data, dict):
        raise LockfileParseError(f"{manifest}: top-level JSON must be an object.")
    deps: list[Dependency] = []
    packages = data.get("packages")
    if packages is not None and not isinstance(packages, dict):
        raise LockfileParseError(f"{manifest}: 'packages' must be an object.")
    if isinstance(packages, dict) and packages:
        for path, entry in packages.items():
            if not isinstance(entry, dict):
                raise LockfileParseError(f"{manifest}: package {path!r} must be an object.")
            if not path or entry.get("link") is True:
                continue
            version = entry.get("version")
            if not isinstance(version, str) or not version.strip():
                continue
            raw_name = entry.get("name")
            name = (
                str(raw_name)
                if isinstance(raw_name, str) and raw_name.strip()
                else _npm_name_from_path(str(path))
            )
            if not name:
                continue
            deps.append(Dependency("npm", name.lower(), version.strip(), manifest))
        return deps
    raw_dependencies = data.get("dependencies")
    if raw_dependencies is not None:
        if not isinstance(raw_dependencies, dict):
            raise LockfileParseError(f"{manifest}: 'dependencies' must be an object.")
        if raw_dependencies:
            _parse_package_lock_v1(raw_dependencies, manifest, deps)
            return deps
        if yarn and not packages:
            return []
    elif yarn and not packages:
        return []
    return deps


def _parse_yarn(text: str, manifest: str) -> list[Dependency]:
    deps: list[Dependency] = []
    current_name: str | None = None
    current_range = ""
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            header = raw_line.strip()
            current_name = None
            current_range = ""
            if not header.endswith(":"):
                continue
            descriptors = header[:-1].split(",")
            first = descriptors[0].strip().strip('"').strip("'")
            if first.startswith("__metadata"):
                continue
            if "@" not in first.lstrip("@"):
                continue
            name, _, rng = first.rpartition("@")
            if not name or not rng:
                continue
            current_name = name
            current_range = rng
            if current_range.startswith(("workspace:", "link:", "portal:", "file:")):
                current_name = None
            continue
        if current_name is None:
            continue
        match = re.match(r'^\s+version(?:\s+|:\s+)"?([^"\s]+)"?\s*$', raw_line)
        if not match:
            continue
        version = match.group(1).strip()
        if version and not version.startswith("0.0.0-use.local"):
            deps.append(Dependency("npm", current_name.lower(), version, manifest))
        current_name = None
    return deps


def _parse_pnpm_key(key: str) -> tuple[str, str] | None:
    text = key.strip()
    if not text or text in {"."}:
        return None
    text = text.lstrip("/").split("(", 1)[0]
    if not text:
        return None
    if text.startswith("@"):
        if "@" not in text[1:]:
            return None
        name, _, version = text.rpartition("@")
        return (name, version) if name and version else None
    if "/" in text:
        head, _, tail = text.rpartition("/")
        if re.match(r"^\d", tail):
            return head, tail
    if "@" in text:
        name, _, version = text.rpartition("@")
        return (name, version) if name and version else None
    return None


def _parse_pnpm(text: str, manifest: str) -> list[Dependency]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise LockfileParseError(f"Invalid YAML in {manifest}: {exc}") from exc
    if data is None:
        return []
    if not isinstance(data, dict):
        raise LockfileParseError(f"{manifest}: top-level YAML must be a mapping.")
    packages = data.get("packages")
    if packages is None:
        packages = {}
    if not isinstance(packages, dict):
        raise LockfileParseError(f"{manifest}: 'packages' must be a mapping.")
    deps: list[Dependency] = []
    for raw_key, entry in packages.items():
        if not isinstance(entry, dict):
            raise LockfileParseError(f"{manifest}: package {raw_key!r} must be a mapping.")
        parsed = _parse_pnpm_key(str(raw_key))
        if parsed is None:
            continue
        name, version = parsed
        if name and version:
            deps.append(Dependency("npm", name.lower(), version, manifest))
    return deps


def _parse_go_mod(text: str, manifest: str) -> list[Dependency]:
    deps: list[Dependency] = []
    block: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if block is not None:
            if line == ")":
                block = None
                continue
            if block == "require":
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith("v"):
                    deps.append(Dependency("Go", parts[0], parts[1], manifest))
            continue
        if line.startswith("require"):
            rest = line[len("require") :].strip()
            if rest.startswith("("):
                block = "require"
                continue
            parts = rest.split()
            if len(parts) >= 2 and parts[1].startswith("v"):
                deps.append(Dependency("Go", parts[0], parts[1], manifest))
        elif line.startswith(("replace", "exclude", "retract")):
            rest = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
            if rest.startswith("("):
                block = line.split(None, 1)[0]
    return deps


def _parse_cargo_lock(text: str, manifest: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileParseError(f"Invalid TOML in {manifest}: {exc}") from exc
    packages = data.get("package")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise LockfileParseError(f"{manifest}: 'package' must be an array of tables.")
    deps: list[Dependency] = []
    for item in packages:
        if not isinstance(item, dict):
            raise LockfileParseError(f"{manifest}: package entry is not a table.")
        if "source" not in item:
            # The workspace/root package itself is not a registry dependency.
            continue
        name = item.get("name")
        version = item.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileParseError(f"{manifest}: package entry is missing name or version.")
        deps.append(Dependency("crates.io", name.lower(), version.strip(), manifest))
    return deps


def lockfile_kind(filename: str) -> str | None:
    """Return the recognized lockfile format for ``filename`` or None."""
    name = PurePath(filename.replace("\\", "/")).name
    lower = name.lower()
    if _REQUIREMENTS_RE.match(name):
        return "requirements"
    if lower == "poetry.lock":
        return "poetry"
    if lower == "pipfile.lock":
        return "pipfile"
    if lower in {"package-lock.json", "npm-shrinkwrap.json"}:
        return "npm"
    if lower == "yarn.lock":
        return "yarn"
    if lower in {"pnpm-lock.yaml", "pnpm-lock.yml"}:
        return "pnpm"
    if lower == "go.mod":
        return "go"
    if lower == "cargo.lock":
        return "cargo"
    return None


def parse_lockfile(filename: str, text: str, *, manifest: str | None = None) -> list[Dependency]:
    """Parse a recognized lockfile into exact dependencies (never executes code)."""
    kind = lockfile_kind(filename)
    label = manifest or filename
    if kind is None:
        return []
    if kind == "requirements":
        return _parse_requirements(text, label)
    if kind == "poetry":
        return _parse_poetry(text, label)
    if kind == "pipfile":
        return _parse_pipfile_lock(text, label)
    if kind == "npm":
        return _parse_package_lock(text, label)
    if kind == "yarn":
        return _parse_yarn(text, label)
    if kind == "pnpm":
        return _parse_pnpm(text, label)
    if kind == "go":
        return _parse_go_mod(text, label)
    if kind == "cargo":
        return _parse_cargo_lock(text, label)
    return []
