---
doc_id: "TPL-14"
doc_type: "architectural-decision"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — MADR Architectural Decision Record (`Mneme` + `SpecGovernor` Compatible)"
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
prev_doc: "13-PREFLIGHT.md"
next_doc: "15-ADR-INDEX.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "architectural-decision"]
---

# ADR-`{{NNNN}}`: `{{SHORT_DECISION_TITLE}}`

Status: Proposed | Accepted | Superseded | Deprecated
Date: `{{YYYY-MM-DD}}`
Owner: Professor Sean Mardem, PhD
Related work: `{{INTENT_REQ_SPEC_IDS}}`

## 1. Context and Evaluated Options

- **Forces & Constraints:** `[Technical, cost, hardware, and epistemic boundaries]`
- **Option A / Option B Comparison:**

| Option | Upstream / Mechanism | Key Gain | Key Trade-Off | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| Option A | `[...]` | `[...]` | `[...]` | `Selected` |
| Option B | `[...]` | `[...]` | `[...]` | `Rejected` |

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Accepted : Human / Mneme Accept
    Proposed --> Rejected : Human Reject
    Accepted --> Superseded : New ADR Supersedes
    Accepted --> Deprecated : Retired
```

## 2. Decision

`[Clear imperative statement of what was chosen and why.]`

## 3. Consequences and Reconsider Triggers

- **Positive & Negative Consequences:** `[Operational, data, and maintenance impacts]`
- **Reconsider When:** `[Explicit falsifiable trigger conditions]`

## 4. `Applies To` Globs & Supersession Chain

## Applies To
- `src/**`

## Supersedes
None

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-13 Preflight](13-PREFLIGHT.md)
- **Current Template (`doc_id`):** `TPL-14` — `14-ADR-MADR.md`
- **Next Document (`next_doc`):** [TPL-15 ADR Index ->](15-ADR-INDEX.md)
<!-- smard-doc-chain:end -->
