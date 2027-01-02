# VET Project Status

Last updated: 2027-01-01 (Phase 5 risk policy, coverage guard, allow/block lists, report schema v3, tests and documentation sync)

## Repository

- Path: `C:\workspace\VET`
- Branch / HEAD: `main` at `552271f` (`phase 4 finished, might need more test`, matches `origin/main`)
- Working tree: **not clean** — Phase 4 implementation/tests/docs plus the Phase 5 implementation/tests/docs are uncommitted in the working tree; `current_status.md` remains untracked. Do not discard these changes.
- Previous milestone commits: `4266f7f` (`Fix bug`, archive-limit diagnostics), `36ab00d` (`finished phase 4`, Phase 0-3 documentation and permission hardening).
- Python environment: `.venv` (CPython 3.12.10)
- Test command: `.\.venv\Scripts\python.exe -m pytest -q`
- Lint command: `.\.venv\Scripts\python.exe -m ruff check src tests`

## Completed milestones

- Phases 0–3 are complete, with explicit unresolved blockers documented rather than silently waived.
- Phase 4 ("Advanced static analysis") is implemented at the adapter/rules/fixture level: nine opt-in external plugins/adapters (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`), 23 registered plugins total, 13 worker adapters, `extra_tools` verification (`grype` -> `syft`), guarded package/repo source extraction, SBOM validation and gitleaks redaction; `rules/yara/manifest.yaml` has 10 files (6 `signature-base` + 4 project-local `vet/`), `rules/semgrep/manifest.yaml` has 4 project-local rules, with positive/negative fixtures. Config has 27 YAML sections (28 dataclass fields incl. `source_path`). All nine Phase 4 tools remain unpinned/pending in `tools.lock`; no real Phase 4 engine integration tests exist, and every Phase 4 plugin fails closed as `REVIEW (incomplete)` before starting a worker.
- Phase 5 ("Risk engine, policy and reports") is **implemented (uncommitted at `552271f`)**:
  - Frozen `RiskPolicy` (`policy_version = 1.0`) in `src/vet/core/risk.py`: severity weights (info 0, low 1, medium 5, high 20, critical 50, max 100), deterministic score breakdown, per-check caps, required-check profiles and explicit hard-rule flags. Hard rules run first (blocklist hit, mandatory-signature failure, high/critical, incomplete, partial coverage). Custom weights/thresholds bump `policy_version` deterministically.
  - `Finding.rule_id` and stable `Finding.fingerprint` derived from check/rule/severity/status/title (excluding volatile evidence/details).
  - Coverage guard: `RiskPolicy.required_check_profiles` (`default` = `virustotal`; `package`/`repo` = recommended profiles), `risk.required_plugins` config override (`null` = profile, `[]` = disabled, explicit list = required set), `CoverageInfo` stored in reports. `--plugin` diagnostic subsets are `coverage=partial`, capped at `REVIEW` and refused by `vet approve` even with `--force`.
  - Hash allowlist/blocklist keyed by exact SHA-256: `vet block <sha256> --note` (hard REJECT), `vet allow <sha256> --note [--check NAME] [--rule ID] [--expires YYYY-MM-DD]` (scoped suppression of REVIEW-level COMPLETE non-signature findings only; expired entries ignored; approval remains separate). Every applied suppression is visible in `allow_block` and `SUPPRESSED:` reasons. New `blocklist` and `allowlist` SQLite tables.
  - Report schema v3 (`REPORT_SCHEMA_VERSION = 3`, `SCHEMA_VERSION = 3`): `policy_version`, `score`, `score_breakdown`, `coverage`, `allow_block`, `Finding.rule_id`/`fingerprint` in JSON/HTML/SQLite; idempotent v1/v2 -> v3 migration preserving `report_schema_version=2` for legacy rows/dicts.
  - Reporting and GUI: terminal/HTML/JSON show policy, coverage, score breakdown, rule IDs/fingerprints, allow/block decisions; GUI shows the same card and disables the approve button for `coverage=partial`.
  - Tests: `tests/unit/test_phase5_{policy,storage,reporting,gui}.py`, `tests/integration/test_cli_phase5.py`, golden JSON/HTML in `tests/fixtures/golden/`, plus updated config/storage/reporting tests. Deterministic verdict/score, coverage guard, allow/block, expiry, schema migration, golden reports and CLI/GUI presentation covered.

## Current verification baseline

- Full suite: `1505 passed, 6 skipped` (~63s, 2027-01-01)
- Ruff: clean
- Skipped tests are expected blockers:
  - ClamAV 1.5.5 and YARA 4.6.0 weak `sha256-pin` entries are pending human approval.
  - Real-engine tests and the two-engine EICAR gate require at least two trusted local engines; only Microsoft Defender is currently trusted.
  - POSIX permission-bit tests are skipped on Windows.

## Latest completed work: Phase 5 policy, coverage and reports (uncommitted at `552271f`)

Key files added/changed: `src/vet/core/{models,risk,config,pipeline,workflow,approval,errors}.py`, `src/vet/cli/{main,cmd_hashlist}.py`, `src/vet/storage/db.py`, `src/vet/reporting/{terminal,html_report}.py`, `src/vet/gui/{presentation,app}.py`, `config/default.yaml`, `tests/helpers.py`, `tests/unit/test_phase5_*.py`, `tests/integration/test_cli_phase5.py`, `tests/fixtures/golden/`, and updated plan/README/docs.

Coverage semantics reminder: `risk.required_plugins: null` (default config) requires `virustotal` for local default scans; `--plugin dummy` is a diagnostic subset (`coverage=partial`, capped at REVIEW, approval refused). The shared test harness (`tests/helpers.py:write_config`) sets `risk.required_plugins: []` so isolated plugin tests keep full coverage; coverage tests override it explicitly.

## Blockers / items awaiting human action

1. ClamAV 1.5.5 and YARA 4.6.0 weak `sha256-pin` approvals remain pending; do not fabricate approvals.
2. The two-engine EICAR integration gate remains blocked until at least two local engines are trusted.
3. `guarddog` remains unpinned/pending and outside the recommended package profile until environment-attestation design and human approval.
4. All nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) have no `tools.lock` entries or human approvals; real Phase 4 engine validation is blocked, and real integration tests are absent. `grype` additionally requires a separately verified `syft` extra tool.
5. Phase 6 (dynamic analysis) and Phase 7 automation (downloads monitor, scheduled updates, rescanning, backup/restore, standalone permission audit, CI matrix) remain unstarted.

## Next steps for fresh session

1. Inspect `git status` and `git diff --stat` in `C:\workspace\VET`; review and commit the Phase 4 + Phase 5 work product when ready (do not discard changes).
2. Resolve human approvals for ClamAV/YARA pins (and later guarddog / nine Phase 4 tools); never fabricate pins or approvals.
3. Do not weaken coverage defaults, hash-decision guarantees, or archive security checks; do not mark pending tool approvals complete without human approval.
4. Never expose or persist VirusTotal API keys in docs, logs, status files, or responses.
