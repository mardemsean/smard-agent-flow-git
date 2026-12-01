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
file_sha256: "{{EXACT_BYTES_SHA256}}"
created_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
updated_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
human_authority: "Professor Sean Mardem, PhD"
agent_collaborator: "{{HARNESS_AND_MODEL}}"
ratification_receipt: "pending"
applies_to: ["**"]
upstream_refs: []
prev_doc: "22-PASSAGE-HANDOFF.md"
next_doc: "02-EXPLORATION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "intent-ledger"]
---

# INTENT — Clinical Append-Only Ledger of Human Intent

> Software is a social and institutional construction born from concrete human discomfort before it ever crystallizes into specs or code.

## 1. Ledger Invariants and Voice Demarcation

1. **Append-Only Immutability:** Prior entries (`INTENT-001`, `INTENT-002`, ...) are never rewritten or deleted; pivots or scope expansions are appended chronologically with explicit provenance.
2. **Tripartite Demarcation:** Every entry separates *(a) Human Discomfort & Originating Voice*, *(b) Empirical Trigger*, and *(c) Contractual Acceptance Boundary* for `converge` and `analyze` audits.
3. **Downstream Precedence:** `REQUIREMENT-ZERO`, `SPECS`, `ADRs`, and PRs derive legitimacy from this ledger and may never silently contradict an active entry.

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

| Entry ID | Date (`UTC-03:00`) | Provenance | Originating Discomfort | Contractual Boundary |
| :--- | :--- | :--- | :--- | :--- |
| `INTENT-001` | `YYYY-MM-DD` | `[live-session / retrospective]` | `[Preserve verbatim human trigger]` | `[Observable criterion that must hold]` |

## 3. Elaboration and Chat Disclosure

- **Presented in chat:** `[Revision, exact byte SHA-256, and open points]`
- **Agent interpretations separated from human words:** `[Explicit list or None]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-22 Passage & Handoff](22-PASSAGE-HANDOFF.md)
- **Current Template (`doc_id`):** `TPL-01` — `01-INTENT.md`
- **Next Document (`next_doc`):** [TPL-02 Exploration ->](02-EXPLORATION.md)
<!-- smard-doc-chain:end -->
