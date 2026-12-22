# Deterministic Hooks, CI Gate, and `SPECS-GOVERNOR`

![Deterministic Guardrails and CI Pipeline (light PNG)](assets/pr11-deterministic-guardrails-pipeline.png)

This slice wires deterministic pre-commit, pre-push, and GitHub Actions enforcement on top of `SMard-Agent-Flow v0.7.0`, keeping all reviewer choices strictly operator-local.

## Enforcement Layers

- **Pre-commit (`scripts/run_git_hook.py`):** Runs `scripts/check_guardrails.py --mode pre-commit --require-gitleaks` against a locked staged index fingerprint.
- **Pre-push:** Verifies non-fast-forward history protection, micro-PR file and line ceilings (`<= 20` reviewable files, `<= 800` changed lines), secret scanning, and `.txt` / symlink / personal-path bans.
- **GitHub Actions (`.github/workflows/pr-deterministic-gate.yml`):** Replays SHA-256-verified `gitleaks`, base-branch trusted `check_guardrails.py`, `SPECS-GOVERNOR` FTS5 indexing, offline Python tests, reference checks, and PowerShell plugin tests.
- **Bundled Provider-Agnostic Dual Reviewer (`scripts/dual_reviewer.py`):** Invoked by `scripts/run_git_hook.py` using operator-local configuration (`SMARD_REVIEWER_PROVIDER`, `SMARD_REVIEWER_MODEL`, `SMARD_REVIEWER_EFFORT`, optional `.smard-guardrails.local.json`, or local CLI settings; fails closed when `SMARD_REQUIRE_REVIEWER=1`), backed by cryptographic per-batch SHA-256 `PASS` caching (`<git-dir>/smard-reviews/batch-cache.json`) and fault-isolated incremental finding emission. Zero private provider or model identifiers are hardcoded in repository config.

## `SPECS-GOVERNOR` and Tree-sitter Context Injection

- Public engine declarations live in `spec_governor/catalog.json`; private local engines belong in ignored `spec_governor/catalog.local.json`.
- Runtime databases and local caches belong under ignored `.SPECS-GOVERNOR/` or `spec_governor/*.db`.
- Pair SQLite FTS5 ADR resolution (`spec_governor/resolve.py`) with optional Tree-sitter AST symbol queries before modifying code so agents receive grounded constraints before editing.

## Operator-Only Merge Rule

Automated gates may block or warn; only the human operator merges pull requests.
