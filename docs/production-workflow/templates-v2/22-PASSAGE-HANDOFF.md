---
doc_id: "TPL-22"
doc_type: "session-handoff"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Session Continuity Handoff & Verify Block"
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
prev_doc: "21-COORDINATE-SITUATION.md"
next_doc: "01-INTENT.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "session-handoff"]
---

# Handoff & Continuity Record — `{{PROJECT_SLUG}}`

> Unifies `PASSAGE-RECORD`, `SESSION-CHECKPOINT`, and `smard-ledger-handoff` into one portable, untrusted-until-verified continuity contract. Delivered to `C:\Users\CODEMASTER\Desktop\agent-deliverables\handoff_<YYYY-MM-DD>_<slug>.md`.

## 1. Cold Start & Live Basis Snapshot

- **STATE / TRIED / FILES / FIRST COMMAND / DONE-WHEN:** `[5-line terse cold-start header]`
- **Verified Live Git Basis (`HEAD`, branch, worktree, dirty count):** `[Commands run at WRITE time]`
- **Sledge / Diamond / `nmem` Memory Pointers:** `[Locations only; never fabricate missing files]`

## 2. Executable Verify Oracle Block

| Claim | Exact Check Command | Expected Output |
| :--- | :--- | :--- |
| `[Build / test / runtime claim]` | `[powershell or python command]` | `[Exact measurable result]` |

## 3. What-Not-To-Retry & Failure Ledger

- **AVOID / DO NOT / REVIVE ONLY IF:** `[Recorded root causes and error signatures]`
- **Retracted Prior Claims:** `[Any earlier hypothesis disproven during session]`

## 4. Open Chain Items & JSON Continuity Ledger

- **OWED Items & Active Session Rules:** `[Pending operator decisions and hard session constraints]`
- **Dual Delivery & Kanban Sync:** `[Canonical MD + HTML twin in agent-deliverables & B:\ + kanban card status]`

```json
{
  "schema": 1,
  "session": "{{SESSION_SLUG}}",
  "goal": "{{GOAL}}",
  "phase": "{{PHASE}}",
  "next": "{{NEXT_STEP}}",
  "verified_at": "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
}
```

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-21 Coordinate Situation](21-COORDINATE-SITUATION.md)
- **Current Template (`doc_id`):** `TPL-22` — `22-PASSAGE-HANDOFF.md`
- **Next Document (`next_doc`):** [TPL-01 Intent Ledger (Cycle Origin) ->](01-INTENT.md)
<!-- smard-doc-chain:end -->
