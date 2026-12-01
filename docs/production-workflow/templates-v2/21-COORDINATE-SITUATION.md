---
doc_id: "TPL-21"
doc_type: "multi-session-coordination"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Multi-Session Coordination & Adversarial Retake Gate"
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
prev_doc: "20-LEARNING-DELIVERY.md"
next_doc: "22-PASSAGE-HANDOFF.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "multi-session-coordination"]
---

# Coordinate Situation Report & Retake Plan — `{{PROJECT_NAME}}`

> Prevents multi-session drift and documentation stalls across concurrent harnesses by surveying live git/board state before acting.

## 1. Multi-Session Live State Survey

- **Sessions / Branches / Worktrees Surveyed:** `[Live git worktree list, kanban cards, and handoff chain]`
- **Elected Coordinator & Authority:** `[Single coordinating session]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Survey Sessions"] --> N2["2. Situation JSON"]
    N2 --> N3["3. Draft Retake"]
    N3 --> N4["4. Adversarial Check"]
    N4 --> N5["5. Operator Gate"]
```

## 2. Executed vs. Owed Commitments

| Commitment / Workfront | State in Live Workspace | Owed By | Next Verifiable Action |
| :--- | :--- | :--- | :--- |
| `[...]` | `[executed | partial | stalled]` | `[agent | operator]` | `[...]` |

## 3. Adversarial Retake Review (4 Fixed Classes)

- **Scope Creep:** `[Any unratified expansion?]`
- **Reserved Operator Decisions:** `[Does plan decide anything owned by operator?]`
- **Checkability:** `[Does every step have an executable oracle?]`
- **Cost Containment:** `[Quota % used vs week % elapsed + USD cap]`

## 4. Operator Gate & Verdict

- **Retake Verdict:** `[approve | revise | split | halt]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-20 Learning & Delivery](20-LEARNING-DELIVERY.md)
- **Current Template (`doc_id`):** `TPL-21` — `21-COORDINATE-SITUATION.md`
- **Next Document (`next_doc`):** [TPL-22 Passage & Handoff ->](22-PASSAGE-HANDOFF.md)
<!-- smard-doc-chain:end -->
