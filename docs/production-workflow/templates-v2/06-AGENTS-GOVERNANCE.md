---
doc_id: "TPL-06"
doc_type: "agent-contract"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Agent Governance & Harness Routing Contract"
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
prev_doc: "05-REPOSITORY-CONSTITUTION.md"
next_doc: "07-CAPABILITIES-INTEGRATIONS.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "agent-contract"]
---

# AGENTS.md — Operational Governance & Deterministic Routing

> Single-source operational contract for all AI harnesses; routes to canonical docs without inventing divergent rules.

## 1. Operator Authority, Voice & Read Order

- **Human Principal & Voice Standard:** Preserve `<Operator_Writing_Own_Voice>` directives and house epistemic rigor (`NEVER simulate knowledge`).
- **Mandatory Read Order Before Coding:** `INTENT.md` -> `REPOSITORY-CONSTITUTION.md` -> `docs/decisions/INDEX.md` -> `upstream_manifest.json` -> active `specs/`.

![Visual overview (04-solar-system): 06-AGENTS-GOVERNANCE](../../assets/v2-docs-production-workflow-templates-v2-06-agents-governance.png)

## 2. Mandatory Context Injection & Thin-Adapter Rules

1. Run `python spec_governor/resolve.py --path <target>` (deployed by `scripts/bootstrap-smard-repo.ps1`) before modifying source modules; if `spec_governor/` is not yet deployed in an unbootstrapped checkout, run `scripts/bootstrap-smard-repo.ps1` from the `SMard-Agent-Flow` distribution or inspect `docs/decisions/` directly.
2. Adapters must stay within `<= 180` effective LOC and import declared upstreams from `upstream_manifest.json`.
3. Never create new `.txt` documentation files (strict `.md` standard).

## 3. Harness Adapter Routing

| Harness | Discovery File | Points To | Divergent Rules Permitted? |
| :--- | :--- | :--- | :--- |
| Claude / Codex / Antigravity | `AGENTS.md` / `CLAUDE.md` | Canonical method & ADRs | `No` |
| Spec-Kit | `.specify/memory/constitution.md` | `INTENT.md` + `REQUIREMENT-ZERO.md` | `No` |

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-05 Repository Constitution](05-REPOSITORY-CONSTITUTION.md)
- **Current Template (`doc_id`):** `TPL-06` — `06-AGENTS-GOVERNANCE.md`
- **Next Document (`next_doc`):** [TPL-07 Capabilities ->](07-CAPABILITIES-INTEGRATIONS.md)
<!-- smard-doc-chain:end -->
