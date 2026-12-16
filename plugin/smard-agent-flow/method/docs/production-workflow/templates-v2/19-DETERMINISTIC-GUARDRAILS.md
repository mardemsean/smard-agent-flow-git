---
doc_id: "TPL-19"
doc_type: "deterministic-gates"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Deterministic Pre-Commit & PR Gate Contract"
project: "{{PROJECT_SLUG}}"
state: "draft"
version: "0.7.0"
git_repo: "{{GIT_REMOTE_OR_LOCAL_ROOT}}"
git_branch: "{{GIT_BRANCH}}"
git_commit_sha: "{{GIT_HEAD_SHA}}"
created_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
updated_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
human_authority: "Professor Sean Mardem, PhD"
agent_collaborator: "{{HARNESS_AND_MODEL}}"
ratification_receipt: "pending"
applies_to: ["**"]
upstream_refs: []
prev_doc: "18-SPECS-TASKS-BRIDGE.md"
next_doc: "20-PULL-REQUEST-TEMPLATE.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "deterministic-gates"]
---

# Deterministic Guardrails & PR Automation Contract

> Eliminates manual babysitting across 100+ sessions by enforcing fail-closed AST, path, format, and secret gates locally and in GitHub CI.

## 1. Local Pre-Commit & CI Gate Pipeline

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Git Stage"] --> N2["2. AST Max 180 LOC"]
    N2 --> N3["3. Upstream Import"]
    N3 --> N4["4. No .txt / Paths"]
    N4 --> N5["5. Gitleaks 0"]
    N5 --> N6["6. PR CI Green"]
```

- **Local Hooks (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.githooks/pre-commit` and `.githooks/pre-push` -> `scripts/run_git_hook.py` -> `scripts/check_guardrails.py` + `scripts/codex_dual_reviewer.py` (`gpt-6.3-astra`, `effort="max"`), chaining any pre-existing repository hooks.
- **CI Workflow (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.github/workflows/pr-deterministic-gate.yml` runs `scripts/check_guardrails.py --ci` (enforcing `<= 20` reviewable files and `<= 800` changed lines per micro-PR), `spec_governor/indexer.py`, `tests/verify_templates_v2.py`, `unittest`, and `gitleaks`.

## 2. Deterministic Exit-Code Contract

| Check | Tool / Script | Failure Condition | Exit Code |
| :--- | :--- | :--- | :---: |
| Micro-PR, Thin-Adapter & Import AST | `scripts/check_guardrails.py` | `> 20` reviewable files, `> 800` changed lines, `> 180` adapter LOC, missing `required_import` | `1` |
| Protected Deletions, Append-Only & `.txt` Ban | `scripts/check_guardrails.py` | Deleting ADR/`REFERENCES/`/ledger rows or adding `.txt` doc | `1` |
| Dual Automated Review (`pre-commit` & `pre-push`) | `scripts/codex_dual_reviewer.py` | `BLOCK` or any `P0`/`P1`/`P2` finding from parallel code + security `gpt-6.3-astra` `max` reviewers | `1` |
| Secret Scan | `gitleaks git . --redact` | Any credential or secret leak detected | `1` |

## 3. Zero-Bypass Rule

- Agents are strictly forbidden from disabling hooks (`--no-verify`), mutating hook scripts to pass a check, or relaxing test assertions.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-18 Specs-Tasks Bridge](18-SPECS-TASKS-BRIDGE.md)
- **Current Template (`doc_id`):** `TPL-19` — `19-DETERMINISTIC-GUARDRAILS.md`
- **Next Document (`next_doc`):** [TPL-20 Pull Request Template ->](20-PULL-REQUEST-TEMPLATE.md)
<!-- smard-doc-chain:end -->
