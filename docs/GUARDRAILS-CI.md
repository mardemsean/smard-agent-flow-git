# Deterministic Hooks, CI Gate, and `SPECS-GOVERNOR`

![Deterministic Guardrails and CI Pipeline (light PNG)](assets/pr11-deterministic-guardrails-pipeline.png)

This slice wires deterministic pre-commit, pre-push, and GitHub Actions enforcement on top of `SMard-Agent-Flow v0.7.0`, keeping all reviewer choices strictly operator-local.

## Enforcement Layers

- **Pre-commit (`scripts/run_git_hook.py`):** Runs `scripts/check_guardrails.py --mode pre-commit --require-gitleaks` against a locked staged index fingerprint.
- **Pre-push:** Verifies non-fast-forward history protection, micro-PR file and line ceilings (`<= 20` reviewable files, `<= 800` changed lines), secret scanning, and `.txt` / symlink / personal-path bans.
- **GitHub Actions (`.github/workflows/pr-deterministic-gate.yml`):** Replays SHA-256-verified `gitleaks`, base-branch trusted `check_guardrails.py`, `SPECS-GOVERNOR` FTS5 indexing, offline Python tests, reference checks, and PowerShell plugin tests.
- **Operator-Local Reviewer Plugin:** `scripts/run_git_hook.py` optionally invokes a local `dual_reviewer.py` module when placed in the hook runtime (or fails closed when `SMARD_REQUIRE_REVIEWER=1`). No provider or model identifier is hardcoded in public repository config.

## `SPECS-GOVERNOR` and Tree-sitter Context Injection

- Public engine declarations live in `spec_governor/catalog.json`; private local engines belong in ignored `spec_governor/catalog.local.json`.
- Runtime databases and local caches belong under ignored `.SPECS-GOVERNOR/` or `spec_governor/*.db`.
- Pair SQLite FTS5 ADR resolution (`spec_governor/resolve.py`) with optional Tree-sitter AST symbol queries before modifying code so agents receive grounded constraints before editing.

## Operator-Only Merge Rule

Automated gates may block or warn; only the human operator merges pull requests.
