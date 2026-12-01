---
doc_id: "TPL-18"
doc_type: "deterministic-gates"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Deterministic Pre-Commit & PR Gate Contract"
project: "{{PROJECT_SLUG}}"
state: "draft"
version: "0.7.0"
git_repo: "{{GIT_REMOTE_OR_LOCAL_ROOT}}"
git_branch: "{{GIT_BRANCH}}"
git_commit_sha: "{{GIT_HEAD_SHA}}"
file_sha256: "{{EXACT_BYTES_SHA256}}"
created_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
updated_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
human_authority: "Professor Sean Mardem, PhD"
agent_collaborator: "{{HARNESS_AND_MODEL}}"
ratification_receipt: "pending"
applies_to: ["**"]
upstream_refs: []
prev_doc: "17-SPECS-TASKS-BRIDGE.md"
next_doc: "19-PULL-REQUEST-TEMPLATE.md"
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

- **Local Hook:** `.githooks/pre-commit` (`git config core.hooksPath .githooks`) -> `scripts/check_guardrails.py`.
- **CI Workflow:** `.github/workflows/pr-deterministic-gate.yml` runs `--ci`, `spec_governor/indexer.py`, `unittest`, and `gitleaks`.

## 2. Deterministic Exit-Code Contract

| Check | Tool / Script | Failure Condition | Exit Code |
| :--- | :--- | :--- | :---: |
| Thin-Adapter & Import AST | `scripts/check_guardrails.py` | `> 180` LOC, missing `required_import`, banned pkg | `1` |
| Protected Deletions & `.txt` Ban | `scripts/check_guardrails.py` | Deleting ADR/`REFERENCES/` or adding `.txt` doc | `1` |
| Secret Scan | `gitleaks git . --redact` | Any credential or secret leak detected | `1` |

## 3. Zero-Bypass Rule

- Agents are strictly forbidden from disabling hooks (`--no-verify`), mutating hook scripts to pass a check, or relaxing test assertions.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-17 Specs-Tasks Bridge](17-SPECS-TASKS-BRIDGE.md)
- **Current Template (`doc_id`):** `TPL-18` — `18-DETERMINISTIC-GUARDRAILS.md`
- **Next Document (`next_doc`):** [TPL-19 Pull Request Template ->](19-PULL-REQUEST-TEMPLATE.md)
<!-- smard-doc-chain:end -->
