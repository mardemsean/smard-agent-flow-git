---
doc_id: "TPL-15"
doc_type: "decision-index"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Architectural Decision Index (`Applies To` Registry)"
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
prev_doc: "14-ADR-MADR.md"
next_doc: "16-SPEC-NATIVE.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "decision-index"]
---

# Architectural Decisions Index — `{{PROJECT_NAME}}`

> Canonical map parsed by `spec_governor/indexer.py` (provisioned by `scripts/bootstrap-smard-repo.ps1`) and optional advisory tools (`MnemeHQ/mneme`). Accepted ADRs are immutable in place (`scripts/check_guardrails.py`, provisioned by bootstrap and wired into `.githooks/` and CI, blocks deletion when active).

![Visual overview (21-trade-off): 15-ADR-INDEX](../../assets/v2-docs-production-workflow-templates-v2-15-adr-index.png)

## 1. Active Decision & Scope Registry

| ADR | Title | Status | Date | `Applies To` Globs | Supersedes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [ADR-001](14-ADR-MADR.md) | `[Short single-decision title]` | `Accepted` | `YYYY-MM-DD` | `**` | `None` |

## 2. Supersession & `Mneme` Synchronization Ledger

- **Project Memory File:** `.mneme/project_memory.json` (`mneme check` status)
- **Last `spec_governor/indexer.py` Rebuild:** `[Timestamp and {adrs, engines} counts]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-14 MADR ADR](14-ADR-MADR.md)
- **Current Template (`doc_id`):** `TPL-15` — `15-ADR-INDEX.md`
- **Next Document (`next_doc`):** [TPL-16 Feature Spec ->](16-SPEC-NATIVE.md)
<!-- smard-doc-chain:end -->
