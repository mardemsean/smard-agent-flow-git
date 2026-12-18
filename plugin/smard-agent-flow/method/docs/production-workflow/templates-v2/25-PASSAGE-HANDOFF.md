---
doc_id: "TPL-25"
doc_type: "session-handoff"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Session Continuity Handoff & Verify Block"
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
prev_doc: "24-COORDINATE-SITUATION.md"
next_doc: "01-INTENT.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "session-handoff"]
---

# Handoff & Continuity Record — `{{PROJECT_SLUG}}`

> Portable continuity package (`<project-root>/HANDOFF.<slug>.md` and `<project-root>/handoff-archive/handoff_<YYYY-MM-DD>_<slug>.md`, excluded locally by appending `/HANDOFF.*.md`, `/handoff-archive/`, and `/handoff-chain.*.log` to the exclude file resolved via `git rev-parse --git-path info/exclude`). Keeps `PASSAGE-RECORD`, `SESSION-CHECKPOINT`, and the two recognized persistent session-memory records (`sledge-handoff.md` and `DIAMOND.md`) distinct per `SESSION-MEMORY.md`; external mirror destinations are optional and governed solely by authorized operator configuration.

![Visual overview (20-quadrant): 25-PASSAGE-HANDOFF](../../assets/v2-docs-production-workflow-templates-v2-25-passage-handoff.png)

## 1. Cold Start, Live Basis & Recognized Memory Inventory

- **STATE / TRIED / FILES / FIRST COMMAND / DONE-WHEN / SESSION:** `[6-field cold-start header; every number backed by a Verify row]`
- **Verified Live Git Basis (`HEAD`, branch, checkout, dirty count, latest validation):** `[Collected by read-only commands at WRITE time]`
- **Package Readiness & Lineage Selection:** `[Declared completeness, git-exclude verification, and Stale-if conditions]`

| Recognized Record (`SESSION-MEMORY.md`) | Real State | Revision / Origin & Location | Verification / Explicit Gap |
| :--- | :--- | :--- | :--- |
| `sledge-handoff.md` | `[present / absent / inaccessible]` | `[revision/origin and path, or —]` | `[verified digest or explicit gap; never fabricate empty files]` |
| `DIAMOND.md` | `[present / absent / inaccessible]` | `[revision/origin and path, or —]` | `[verified digest or explicit gap; never fabricate empty files]` |

## 2. Executable Verify Oracle Block

| Claim | Exact Check Command (Reference Only — Reader Re-Derives) | Expected Output |
| :--- | :--- | :--- |
| `[Build / test / runtime claim]` | `[read-only git, python, or pwsh command]` | `[Exact measurable result]` |

## 3. What-Not-To-Retry & Failure Ledger

- **AVOID / DO NOT / REVIVE ONLY IF:** `[Recorded root causes and error classes E0-E7]`
- **Retracted Prior Claims:** `[Any earlier hypothesis disproven during session]`

## 4. Open Chain Items & Optional Configured Delivery

- **OWED Items & Standing Chain Rules (`handoff-chain.<tag>.log`):** `[Pending operator decisions and active constraints]`
- **Authorized External Mirrors (Optional):** `[Project-local F1/F2 are canonical; external deliverables folder, HTML twin, or board sync run only when configured and authorized for the environment]`

## 5. Successor Recovery Receipt (Filled Only Upon Recovery)

- **Recovering Session & Timestamp (`UTC-03:00`):** `[Fill on READ]`
- **Files Read & Observed Workspace Drift:** `[Explicit reconciliation against current HEAD and status]`
- **Authorizations Requiring Reconfirmation & Routing:** `[continue_within_mandate | reconcile | await_human_decision]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-24 Coordinate Situation](24-COORDINATE-SITUATION.md)
- **Current Template (`doc_id`):** `TPL-25` — `25-PASSAGE-HANDOFF.md`
- **Next Document (`next_doc`):** [TPL-01 Intent Ledger (Cycle Origin) ->](01-INTENT.md)
<!-- smard-doc-chain:end -->
