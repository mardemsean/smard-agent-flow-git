---
doc_id: "TPL-12"
doc_type: "ratification-receipt"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Documentary Ratification Receipt (Exact Bytes SHA-256)"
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
prev_doc: "11-requirement-NNNN.md"
next_doc: "13-PREFLIGHT.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "ratification-receipt"]
---

# Ratification Receipt — `{{INITIATIVE_AND_REVISION}}`

> Proves byte-exact identity, chat disclosure, and explicit human consent (`R3`). The agent is strictly forbidden to self-ratify.

## 1. Candidate Content & Exact Byte `SHA-256`

| Document | Snapshot / Path | Exact `SHA-256` (No EOL Normalization) | Encoding / EOL | Provenance |
| :--- | :--- | :--- | :--- | :--- |
| `[...]` | `[...]` | `[64-hex-digest]` | `UTF-8 / LF` | `[...]` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'state':{'fontSize':26}}}%%
stateDiagram-v2
    [*] --> Proposal
    Proposal --> Presented : SHA256 + Chat Review
    Presented --> AwaitingResponse : Decision Request
    AwaitingResponse --> Ratified : Human Approval (R3)
    AwaitingResponse --> Rejected : Human Rejection
    AwaitingResponse --> Paused : Human Pause
    Ratified --> Superseded : New Material Edit
```

## 2. Chat Presentation Record

- **Channel & Recoverable Reference:** `[Session ID / date / exposed sections]`
- **Added Agent Interpretations & Open Divergences:** `[Explicitly separated]`

## 3. Verifiable Human Manifestation

- **Response State:** `[not_yet_received | received]`
- **Verifiable Response Reference:** `[Recoverable session/commit/PR locator — reference private evidence without copying private transcripts into public docs]`
- **Effective Human Decision:** `[pending | approved | approved_with_reservations | returned | rejected]`
- **Recorded Reservations & Scope Limits:** `[Explicit conditions or None; transition to Ratified requires received + approved/approved_with_reservations]`
- **Who Executed `resume` / Approval:** `[Exclusively the human operator]`
- **Post-Ratification Edit Rule:** Every subsequent byte change is `material` by default unless expressly declared `editorial` by the human.

## 4. Engine Binding & Assurance Check

- **Workflow `run_id` / `step_id` / `verdict_input`:** `[...]`
- **Assurance Level:** `[assisted | independent_control]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-11 requirement-NNNN](11-requirement-NNNN.md)
- **Current Template (`doc_id`):** `TPL-12` — `12-DOCUMENTARY-RATIFICATION.md`
- **Next Document (`next_doc`):** [TPL-13 Preflight ->](13-PREFLIGHT.md)
<!-- smard-doc-chain:end -->
