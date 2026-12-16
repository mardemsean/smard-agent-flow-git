---
doc_id: "TPL-01"
doc_type: "intent-ledger"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Clinical Append-Only Intent Ledger"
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
prev_doc: "25-PASSAGE-HANDOFF.md"
next_doc: "02-EXPLORATION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "intent-ledger"]
---

# INTENT — Clinical Append-Only Ledger of Human Intent

> Software is a social and institutional construction born from concrete human discomfort before it ever crystallizes into specs or code.

## 1. Ledger Invariants, Human Co-Enunciator Voice & Demarcation

1. **Human Co-Enunciator Prose (`R11`):** Every natural-language document in the repository is written as a human writes for a human co-enunciator/reader — with lucid reasoning, sobriety, and zero mechanical "for-agents-only" boilerplate.
2. **Append-Only Immutability:** Prior entries (`INTENT-001`, `INTENT-002`, ...) are never rewritten or deleted; pivots or scope expansions are appended chronologically with explicit provenance.
3. **Tripartite Demarcation:** Every entry separates *(a) Human Discomfort & Originating Voice*, *(b) Empirical Trigger*, and *(c) Contractual Acceptance Boundary*, while `REQUIREMENT.md` (`17-REQUIREMENT-GAP.md`) tracks what still separates the latest approved `SPEC.md` from this ledger.
4. **Downstream Precedence:** `REQUIREMENT-ZERO`, `SPECS`, atomic `ADRs`, and PRs derive legitimacy from this ledger and may never silently contradict an active entry.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Human Discomfort"] --> N2["2. Append Intent"]
    N2 --> N3["3. Trace to ZERO"]
    N3 --> N4["4. Ratify & Spec"]
    N4 --> N5["5. Audit Delivery"]
    N5 -- "New Signal" --> N2
```

## 2. Chronological Intent Entries

| Entry ID | Date (`UTC-03:00`) | Provenance | Originating Discomfort | Empirical Trigger | Contractual Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `INTENT-001` | `YYYY-MM-DD` | `[live-session / retrospective]` | `[Preserve verbatim human words]` | `[Concrete incident, defect, or operational friction]` | `[Observable criterion that must hold]` |

## 3. Elaboration and Chat Disclosure

- **Presented in chat:** `[Revision, exact byte SHA-256, and open points]`
- **Agent interpretations separated from human words:** `[Explicit list or None]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-25 Passage & Handoff](25-PASSAGE-HANDOFF.md)
- **Current Template (`doc_id`):** `TPL-01` — `01-INTENT.md`
- **Next Document (`next_doc`):** [TPL-02 Exploration ->](02-EXPLORATION.md)
<!-- smard-doc-chain:end -->
