---
doc_id: "TPL-18"
doc_type: "execution-bridge"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Specs-Tasks Execution Bridge & Bounded Mandate"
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
prev_doc: "17-REQUIREMENT-GAP.md"
next_doc: "19-DETERMINISTIC-GUARDRAILS.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "execution-bridge"]
---

# Execution Bridge — `{{INITIATIVE_NAME}}`

> Maps ratified requirements to executor specs/tasks without duplicating specs, and binds a bounded autonomy mandate.

## 1. Intent-to-Criterion Coverage Map

| Requirement / Boundary | Spec & Criterion | Verification Method | Canonical Task |
| :--- | :--- | :--- | :--- |
| `REQ-001` | `Spec NNN` | `[Offline unittest / AST / live probe]` | `T001` |

![Visual overview (04-solar-system): 18-SPECS-TASKS-BRIDGE](../../assets/v2-docs-production-workflow-templates-v2-18-specs-tasks-bridge.png)

## 2. Bounded Autonomy Mandate

- **Authorized Code/Data Scope & Limits:** `[Paths, cost, timeout, attempt limit]`
- **Delegated Local Choices vs. Reserved Human Decisions:** `[Human owns merge, remote visibility, budget, ADR acceptance]`
- **Interrupt Triggers:** `[Conflict with intent, failing oracle twice, scope widening]`

## 3. PR Slicing & Review Organization

- **PR Slices, Required Checks & Reviewers:** `[Logical PR boundaries]`

## 4. Mid-Execution Discovery Routing

- **Discovery -> Impact -> Treatment:** `[local_fix | spec_revision | new_ADR | reopen_ZERO]`

## 5. Post-Promotion Task Immutability Lock

- **Immutable Signed Tasks:** Once a governing contract is promoted under Mechanism 3A with its open `.receipt.json` sidecar, every canonical task row linked to that contract in this bridge is **byte-immutable**.
- **Prohibited Direct Mutation:** Agents and executors MUST NOT edit, drop, or reinterpret a signed task criterion after 3A promotion.
- **Amendment Path:** Any task change requires opening a fresh draft under `specs/drafts/<name>-DRAFT.md`, passing blind five-lens review, and completing a new human 3A promotion linking `prev_receipt_sha256`.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-17 Spec-to-Intent Gap](17-REQUIREMENT-GAP.md)
- **Current Template (`doc_id`):** `TPL-18` — `18-SPECS-TASKS-BRIDGE.md`
- **Next Document (`next_doc`):** [TPL-19 Deterministic Gates ->](19-DETERMINISTIC-GUARDRAILS.md)
<!-- smard-doc-chain:end -->
