"""Static lockfile parser tests (no package manager is ever executed)."""

from __future__ import annotations

import pytest

from vet.scanners.lockfiles import (
    Dependency,
    LockfileParseError,
    lockfile_kind,
    parse_lockfile,
)


def keys(deps: list[Dependency]) -> list[str]:
    return [dep.key() for dep in deps]


@pytest.mark.parametrize(
    ("filename", "kind"),
    [
        ("requirements.txt", "requirements"),
        ("requirements-dev.txt", "requirements"),
        ("requirements_prod.txt", "requirements"),
        ("REQUIREMENTS.TXT", "requirements"),
        ("poetry.lock", "poetry"),
        ("Pipfile.lock", "pipfile"),
        ("package-lock.json", "npm"),
        ("npm-shrinkwrap.json", "npm"),
        ("yarn.lock", "yarn"),
        ("pnpm-lock.yaml", "pnpm"),
        ("pnpm-lock.yml", "pnpm"),
        ("go.mod", "go"),
        ("Cargo.lock", "cargo"),
        ("C:/repo/path/package-lock.json", "npm"),
        ("C:\\repo\\path\\go.mod", "go"),
    ],
)
def test_recognized_lockfile_names(filename, kind):
    assert lockfile_kind(filename) == kind


@pytest.mark.parametrize(
    "filename",
    ["setup.py", "requirements.txt.bak", "requirements", "package.json", "notes.txt", ""],
)
def test_unrecognized_file_names_are_not_lockfiles(filename):
    assert lockfile_kind(filename) is None
    assert parse_lockfile(filename, "anything") == []


def test_requirements_parsing_skips_non_pinned_and_comments():
    text = "\n".join(
        [
            "# pinned dependencies",
            "",
            "requests==2.32.3",
            "Django[argon2]==5.0.1  # web framework",
            "urllib3 == 2.2.1",
            "-r other.txt",
            "--index-url https://pypi.example/simple",
            "git+https://github.com/org/repo.git#egg=thing",
            "unpinned>=1.0",
            "bounded<2.0",
            "Flask_Login==0.6.3",
            "pkg[extra] == 1.0.0",
        ]
    )
    deps = parse_lockfile("requirements-dev.txt", text, manifest="requirements-dev.txt")
    assert keys(deps) == [
        "PyPI:requests@2.32.3",
        "PyPI:django@5.0.1",
        "PyPI:urllib3@2.2.1",
        "PyPI:flask-login@0.6.3",
        "PyPI:pkg@1.0.0",
    ]
    assert all(dep.manifest == "requirements-dev.txt" for dep in deps)


def test_poetry_lock_parses_package_tables():
    text = """
[[package]]
name = "Requests"
version = "2.32.3"
description = "HTTP library"

[[package]]
name = "charset_normalizer"
version = "3.3.2"

[metadata]
lock-version = "2.0"
"""
    deps = parse_lockfile("poetry.lock", text)
    assert keys(deps) == ["PyPI:requests@2.32.3", "PyPI:charset-normalizer@3.3.2"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[[package]\nname = ", "Invalid TOML"),
        ("package = 'not a list'\n", "array of tables"),
        ("[[package]]\nname = 'x'\n", "missing name or version"),
    ],
)
def test_poetry_lock_malformed_is_rejected(text, message):
    with pytest.raises(LockfileParseError, match=message):
        parse_lockfile("poetry.lock", text)


def test_pipfile_lock_default_and_develop_sections():
    text = (
        '{"default": {"requests": {"version": "==2.32.3"}, "local": {"path": "."}},'
        ' "develop": {"pytest": {"version": "==8.1.1"}, "bogus": {"version": 5}}}'
    )
    deps = parse_lockfile("Pipfile.lock", text)
    assert keys(deps) == ["PyPI:requests@2.32.3", "PyPI:pytest@8.1.1"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not json", "Invalid JSON"),
        ("[]", "top-level JSON must be an object"),
        ('{"default": []}', "'default' must be an object"),
        ('{"default": {"requests": "1.0"}}', "must be an object"),
    ],
)
def test_pipfile_lock_malformed_is_rejected(text, message):
    with pytest.raises(LockfileParseError, match=message):
        parse_lockfile("Pipfile.lock", text)


def test_package_lock_v3_packages_handles_scopes_links_and_paths():
    text = """
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.21"},
    "node_modules/@scope/pkg": {"version": "1.2.3"},
    "node_modules/linked": {"version": "9.9.9", "link": true},
    "node_modules/aliased": {"name": "real-name", "version": "2.0.0"},
    "node_modules/@scope/nested/node_modules/inner": {"version": "0.1.0"},
    "unusual/key": {"version": "5.0.0"}
  }
}
"""
    deps = parse_lockfile("package-lock.json", text)
    assert keys(deps) == [
        "npm:lodash@4.17.21",
        "npm:@scope/pkg@1.2.3",
        "npm:real-name@2.0.0",
        "npm:inner@0.1.0",
        "npm:unusual/key@5.0.0",
    ]


def test_package_lock_v1_dependencies_recurses():
    text = """
{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {"version": "1.0.0", "dependencies": {"nested": {"version": "2.0.0"}}},
    "b": {"version": "1.1.0"}
  }
}
"""
    deps = parse_lockfile("npm-shrinkwrap.json", text)
    assert keys(deps) == ["npm:a@1.0.0", "npm:nested@2.0.0", "npm:b@1.1.0"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{bad", "Invalid JSON"),
        ("[]", "top-level JSON must be an object"),
        ('{"packages": {"node_modules/a": "1.0"}}', "must be an object"),
        ('{"dependencies": {"a": "1.0"}}', "must be an object"),
        ('{"dependencies": []}', "'dependencies' must be an object"),
        ('{"dependencies": {"a": {"version": "1.0", "dependencies": []}}}', "must be an object"),
    ],
)
def test_package_lock_malformed_is_rejected(text, message):
    with pytest.raises(LockfileParseError, match=message):
        parse_lockfile("package-lock.json", text)


def test_yarn_lock_parses_descriptors_and_ignores_local_and_metadata():
    text = """
# yarn lockfile v1

"@babel/core@^7.24.0", "@babel/core@^7.0.0":
  version "7.24.5"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.5.tgz"

lodash@^4.17.20:
  version "4.17.21"

local-pkg@workspace:packages/local:
  version "0.0.0-use.local"

__metadata:
  version: 6
  cacheKey: 8

no-version-key@^1.0.0:
  resolved "https://example.test/x.tgz"
"""
    deps = parse_lockfile("yarn.lock", text)
    assert keys(deps) == ["npm:@babel/core@7.24.5", "npm:lodash@4.17.21"]


def test_yarn_lock_is_lenient_text():
    assert parse_lockfile("yarn.lock", "") == []
    assert keys(parse_lockfile("yarn.lock", 'foo@npm:^1:\n  version: "1.0.0"\n')) == [
        "npm:foo@1.0.0"
    ]


def test_pnpm_lock_parses_package_keys():
    text = """
lockfileVersion: '9.0'
packages:
  .:
    resolution: {integrity: sha512-root}
  lodash@4.17.21:
    resolution: {integrity: sha512-x}
  '@scope/pkg@1.2.3(peer@2.0.0)':
    resolution: {integrity: sha512-y}
  /legacy@0.9.0:
    resolution: {integrity: sha512-z}
  /slash/1.0.0:
    resolution: {integrity: sha512-w}
  '@scope/onlyname':
    resolution: {integrity: sha512-v}
"""
    deps = parse_lockfile("pnpm-lock.yaml", text)
    assert keys(deps) == [
        "npm:lodash@4.17.21",
        "npm:@scope/pkg@1.2.3",
        "npm:legacy@0.9.0",
        "npm:slash@1.0.0",
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("packages: [unclosed", "Invalid YAML"),
        ("- a\n- b\n", "top-level YAML must be a mapping"),
        ("packages: []\n", "'packages' must be a mapping"),
        ("packages:\n  foo@1.0.0: text\n", "must be a mapping"),
    ],
)
def test_pnpm_lock_malformed_is_rejected(text, message):
    with pytest.raises(LockfileParseError, match=message):
        parse_lockfile("pnpm-lock.yaml", text)


def test_pnpm_empty_document_returns_no_dependencies():
    assert parse_lockfile("pnpm-lock.yaml", "") == []


def test_go_mod_requires_and_blocks():
    text = """
module example.test/app

go 1.22

require github.com/single/dep v1.2.3 // indirect

require (
    golang.org/x/text v0.14.0
    github.com/other/lib v2.1.0+incompatible
    not-a-version
)

replace (
    github.com/other/lib => ../local
)
exclude github.com/bad/mod v0.1.0
"""
    deps = parse_lockfile("go.mod", text)
    assert keys(deps) == [
        "Go:github.com/single/dep@v1.2.3",
        "Go:golang.org/x/text@v0.14.0",
        "Go:github.com/other/lib@v2.1.0+incompatible",
    ]


def test_cargo_lock_skips_root_package_without_source():
    text = """
[[package]]
name = "local-root"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.203"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    deps = parse_lockfile("Cargo.lock", text)
    assert keys(deps) == ["crates.io:serde@1.0.203"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[[package]\n", "Invalid TOML"),
        ("package = 'x'\n", "array of tables"),
        ('[[package]]\nname = "x"\nsource = "s"\n', "missing name or version"),
    ],
)
def test_cargo_lock_malformed_is_rejected(text, message):
    with pytest.raises(LockfileParseError, match=message):
        parse_lockfile("Cargo.lock", text)


def test_dependency_key_format():
    dep = Dependency("PyPI", "requests", "2.32.3", "requirements.txt")
    assert dep.key() == "PyPI:requests@2.32.3"
