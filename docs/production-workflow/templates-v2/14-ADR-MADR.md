---
doc_id: "TPL-14"
doc_type: "architectural-decision"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Atomic MADR Architectural Decision Record (`Mneme` + `SpecGovernor` Compatible)"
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

## 1. Jurisdictional Gate (Rule vs. Case) & Context

- **Strict Decision Atomicity (`R12`):** Exactly **one** distinct architectural or directorial decision per `ADR-00X-<slug>.md` file. Bundling two different decisions into one ADR is forbidden.
- **Normative-Level Axiom (Mined ASR):** An ADR is valid **only** for a *Rule-Level / Constitutional Judgment* (creating, revoking, or replacing a governing rule $R \mapsto R'$ for an entire class of future instances). An *Instance-Level Conformance Failure* (e.g., a crooked vector, broken link, or defective frame violating an already-ratified rule) belongs strictly in `CONFORMANCE-CHECKUP-R0X.md` -> `BUG-TRIAGE-LEDGER.md` and **never** generates an ADR.
- **Forces & Evaluated Options:**

| Option | Upstream / Mechanism | Key Gain | Key Trade-Off | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| Option A | `[...]` | `[...]` | `[...]` | `Selected` |
| Option B | `[...]` | `[...]` | `[...]` | `Rejected` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'state':{'fontSize':26}}}%%
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Proposed : Mneme Advisory Check
    Proposed --> Accepted : Human Ratifies (R3)
    Proposed --> Rejected : Human Reject
    Accepted --> Superseded : New ADR Supersedes
    Accepted --> Deprecated : Retired
```

- **Human-Only Acceptance (`R3`):** Automated tools (including `Mneme`) provide advisory drift checks only and may never transition a decision to `Accepted`; acceptance requires an identified human decider and ratification receipt.

## 2. Decision

`[Clear imperative statement in authentic human prose of the single rule chosen and why.]`

## 3. Consequences and Reconsider Triggers

- **Positive & Negative Consequences:** `[Operational, data, and maintenance impacts]`
- **Reconsider When:** `[Explicit falsifiable trigger conditions]`

## 4. `Applies To` Globs & Supersession Chain

### Applies To
- `src/**`

### Supersedes
None

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-13 Preflight](13-PREFLIGHT.md)
- **Current Template (`doc_id`):** `TPL-14` — `14-ADR-MADR.md`
- **Next Document (`next_doc`):** [TPL-15 ADR Index ->](15-ADR-INDEX.md)
<!-- smard-doc-chain:end -->
