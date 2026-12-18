---
doc_id: "TPL-03"
doc_type: "rationale-mission"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Developer Rationale & Institutional Mission"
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
prev_doc: "02-EXPLORATION.md"
next_doc: "04-WHAT-PRESPEC.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "rationale-mission"]
---

# Why & Mission — `{{PROJECT_NAME}}`

> Consolidates internal architectural rationale (`WHY`) and external institutional clarity (`MISSION`) without duplicating policy.

![Visual overview (21-trade-off): 03-WHY-AND-MISSION](../../assets/v2-docs-production-workflow-templates-v2-03-why-and-mission.png)

## 1. Internal Developer Rationale (`WHY`)

- **Problem Root:** `[Why existing tools or workflows fail the operator]`
- **Architectural Thesis:** `[Core structural bet and why simpler alternatives fell short]`
- **Epistemic Limits:** `[Assumptions that remain empirical hypotheses until production observation]`

## 2. Public / Institutional Mission (`MISSION`)

- **Who Benefits:** `[Operator, maintainers, researchers, or target audience]`
- **Value Delivered in Plain Language:** `[Concrete operational transformation]`
- **Success Signals:** `[Observable outcomes in daily use, never vanity activity counts]`

## 3. Non-Goals & Boundary Table

| Dimension | Inside Mission | Explicit Non-Goal | Reason |
| :--- | :--- | :--- | :--- |
| Scope | `[Core capability]` | `[Excluded feature]` | `[Focus / risk / cost]` |
| Governance | `[Human authority]` | `[Autonomous unratified merge]` | `[R3 & Law 05]` |

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-02 Exploration](02-EXPLORATION.md)
- **Current Template (`doc_id`):** `TPL-03` — `03-WHY-AND-MISSION.md`
- **Next Document (`next_doc`):** [TPL-04 What Pre-Spec ->](04-WHAT-PRESPEC.md)
<!-- smard-doc-chain:end -->
