---
doc_id: "TPL-10"
doc_type: "founding-requirement"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — REQUIREMENT-ZERO (Founding Product Commitment)"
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
prev_doc: "09-SPEC-GOVERNOR.md"
next_doc: "11-requirement-NNNN.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "founding-requirement"]
---

# REQUIREMENT-ZERO — `{{PROJECT_NAME}}`

> Bridge between lived discomfort/exploration (`INTENT.md`) and formal commitments (`SPECS` / `ADRs`), without becoming a premature architecture dump.

## 1. Discomfort & Who This Matters To

- **Originating Discomfort:** `[Preserve human words and lived trigger]`
- **Beneficiaries, Operators & Harm Analysis:** `[Who uses, maintains, or bears side effects]`
- **Current Alternative (Including Doing Nothing):** `[...]`

## 2. Desired Transformation

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["Today Pain"] --> N2["Desired Outcome"]
    N2 --> N3["Identity Guard"]
    N3 --> N4["First Thin Cut"]
    N4 --> N5["Observable Signal"]
```

- **Today -> Desired State:** `[Concrete operational shift without forcing stack choices]`
- **How Improvement Is Observed:** `[Real signals, not activity counts]`

## 3. Explored Paths & Epistemic Ledger

| Statement / Possibility | Nature | Source & Date | Limitation | Effect on Decision |
| :--- | :--- | :--- | :--- | :--- |
| `[...]` | `[observation | inference | simulation]` | `[...]` | `[...]` | `[...]` |

- **Most Dangerous Hypothesis & Proportional Test:** `[...]`

## 4. Founding Intent & Boundaries of First Commitment

- **This Product Exists To:** `[Plain-language commitment]`
- **Included Now / Outside Now / Real Constraints:** `[Tight learnable cut + explicit exclusions]`
- **Identity Commitments:** `[Qualities whose loss breaks the product]`

## 5. Human-Agent Mandate, Horizon & Passage

- **Delegated vs. Reserved Decisions:** `[Human keeps ratification, budget, security, visibility]`
- **Signals Reopening Intent:** `[What ages badly and triggers requirement-NNNN]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-09 Spec Governor](09-SPEC-GOVERNOR.md)
- **Current Template (`doc_id`):** `TPL-10` — `10-REQUIREMENT-ZERO.md`
- **Next Document (`next_doc`):** [TPL-11 requirement-NNNN ->](11-requirement-NNNN.md)
<!-- smard-doc-chain:end -->
