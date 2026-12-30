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

![Visual overview (14a-pipeline): 19-DETERMINISTIC-GUARDRAILS](../../assets/v2-docs-production-workflow-templates-v2-19-deterministic-guardrails.png)

- **Local Hooks (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.githooks/pre-commit` and `.githooks/pre-push` -> `scripts/run_git_hook.py` -> `scripts/check_guardrails.py` + optional operator-local `dual_reviewer.py` (`reviewer_gate`, `effort="max"`, enforced fail-closed when `SMARD_REQUIRE_REVIEWER=1`), chaining any pre-existing repository hooks.
- **CI Workflow (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.github/workflows/pr-deterministic-gate.yml` runs `scripts/check_guardrails.py --ci` (enforcing `<= 20` reviewable files and `<= 800` changed lines per micro-PR), `spec_governor/indexer.py`, `tests/verify_templates_v2.py`, `unittest`, and `gitleaks`.

## 2. Deterministic Exit-Code Contract

| Check | Tool / Script | Failure Condition | Exit Code |
| :--- | :--- | :--- | :---: |
| Micro-PR, Thin-Adapter & Import AST | `scripts/check_guardrails.py` | `> 20` reviewable files, `> 800` changed lines, `> 180` adapter LOC, missing `required_import` | `1` |
| Protected Deletions, Append-Only & `.txt` Ban | `scripts/check_guardrails.py` | Deleting ADR/`REFERENCES/`/ledger rows or adding `.txt` doc | `1` |
| Dual Automated Review (`pre-commit` & `pre-push`) | `dual_reviewer.py` (`operator-local-env`) | `BLOCK` or any `P0`/`P1`/`P2` finding from parallel code + security reviewers (`effort="max"`) | `1` |
| Secret Scan | `gitleaks git . --redact` | Any credential or secret leak detected | `1` |
| Antepilot Contracts (`F1`–`F7-c`) | `python -I -B -m spec_governor.v090_guards` | Missing `F1` receipt, `< 7` options without justification, audience/cell/font breach, `F4`/`F5` hygiene breach, `F6-a/b/c` violation, or `F7-a/b/c` gate violation | `1` |

## 3. Zero-Bypass Rule

- Agents are strictly forbidden from disabling hooks (`--no-verify`), mutating hook scripts to pass a check, or relaxing test assertions.

## 4. Antepilot Verification Checklist (`F1`–`F7-c`)

- [ ] `F1`: `intent_certification_receipt` verified before pre-spec or stack matrix.
- [ ] `F2`: `Persuasion by Clarification and Seven-Option Minimum Repertoire` verified (`0` pre-selected, measured vs. estimated).
- [ ] `F3-a/b/c`: `data-smaf-audience` commercial neutral boundary, `<= 28` words / `<= 200` chars per cell, sticky `14px..24px` (`2px` step) bar.
- [ ] `F4`: `11..15` words ideal (max `25`), final-line question, zero inline `U+0060` to TTS.
- [ ] `F5`: Multisemiotic two-word session tag (no `"Sessão"`/`"Session"`), TTS prefix cleanup, 45-day `Session Miner -> Session Classifier` schema.
- [ ] `F6-a/b/c`: SOTA human comments (`#![deny(missing_docs)]` + semantic), `<= 50` effective LOC/function AST ceiling, `0` mutable globals / generic `AppState` / `static mut`.
- [ ] `F7-a/b/c`: Clean hook banners (zero `handoff` leak), `BUS-D` before HTML menu, `Carbon` strictly human-exclusive.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-18 Specs-Tasks Bridge](18-SPECS-TASKS-BRIDGE.md)
- **Current Template (`doc_id`):** `TPL-19` — `19-DETERMINISTIC-GUARDRAILS.md`
- **Next Document (`next_doc`):** [TPL-20 Pull Request Template ->](20-PULL-REQUEST-TEMPLATE.md)
<!-- smard-doc-chain:end -->
