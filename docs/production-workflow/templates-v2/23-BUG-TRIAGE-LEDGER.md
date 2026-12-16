---
doc_id: "TPL-23"
doc_type: "bug-triage-ledger"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Centralized Append-Only Bug-Triage & Continuous Evaluation Ledger"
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
prev_doc: "22-CONFORMANCE-CHECKUP.md"
next_doc: "24-COORDINATE-SITUATION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "bug-triage-ledger"]
---

# Bug-Triage & Continuous Evaluation Ledger (*Append-Only*)

> Benthamian diachronic book-keeping + Red Hat Real-World Conformance Ledger: immutable chronological events exposing carryover/recidivism while turning every significant fix into a permanent evaluation oracle.

## 1. Ledger Invariants & Anti-Witch-Hunt Economic Law

1. **Strict Append-Only Immutability:** Historical rows (`EV-0001`, `EV-0002`, ...) are never deleted or overwritten; state transitions append as new chronological events under the same `DEF-NNN` (eliminating any noisy separate "age" column).
2. **Economic Proportionality on Axis 5 (`SKIP:DIRECT-FIX-CHEAPER`):** Forensic root-cause hunting is prohibited when direct repair + verification costs less than investigation. Full causal attribution (`CAUSE:*`) triggers **only** on `CARRYOVER`, `REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` rules candidate for a new `ADR-00X`.
3. **Continuous Evaluation Closure Clause:** No `CARRYOVER`, `REOPENED`, or `REGRESSION` defect may transition to `CLOSED` without depositing an executable probe, assertion, or inspection rubric.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Round Checkup"] --> N2["2. 5-Axis Triage"]
    N2 --> N3["3. Append Event"]
    N3 --> N4["4. Economic Gate"]
    N4 --> N5["5. Fix + Oracle"]
    N5 --> N6["6. Closed Event"]
```

## 2. Five-Axis Reference Vocabulary

| Axis | Allowed Categorical Values | Filled By |
| :--- | :--- | :--- |
| **1. Variance** | `BREACH` · `UNDERSPECIFIED` · `PHASE-DEFERRED` | Human or Agent |
| **2. Genealogy** | `UNIMPLEMENTED/MISSED` · `CONGENITAL` · `REGRESSION` · `EMERGENT` | Human or Agent |
| **3. Persistence** | `FIRST-SEEN` · `CARRYOVER` · `REOPENED` | Human or Agent |
| **4. Domain** | `FUNCTIONAL-DEFECT` · `KINEMATIC-TEMPORAL` · `OPTICAL-GEOMETRIC` · `CHROMATIC-SEMIOTIC` · `RUNTIME-BUDGET` | Agent Only |
| **5. Causal Locus** | `SKIP:DIRECT-FIX-CHEAPER` · `CAUSE:NORM` · `CAUSE:HANDOFF-SCOPE` · `CAUSE:ALGORITHM-MATH` · `CAUSE:COUPLING` · `CAUSE:BLIND-ORACLE` · `CAUSE:SUBSTRATE` | Agent (Gated) |

## 3. Chronological Event Ledger (*Append-Only*)

| Event / Date (`UTC-03:00`) | Defect ID | Round / Target | Non-Conformance Summary | Axis 1 | Axis 2 | Axis 3 | Axis 4 (Agent) | Axis 5 (Gated) | State & Continuous Evaluation Oracle |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

<!-- Example row format (never seed fabricated rows into a repository's live ledger):
| `EV-XXXX` · `YYYY-MM-DD` | `DEF-XXX` | `R01` (`target`) | `[Concise factual summary]` | `BREACH` | `CONGENITAL` | `FIRST-SEEN` | `FUNCTIONAL-DEFECT` | `SKIP:DIRECT-FIX-CHEAPER` | `OPEN` -> `[probe required on close]` |
-->

## 4. Active Continuous Evaluation Oracles Graduated From Past Defects

- *(Append graduated evaluation oracles here as `ORACLE-001`, ... when closing `CARRYOVER`, `REOPENED`, or `REGRESSION` defects; start empty with zero fabricated history.)*

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-22 Conformance Checkup](22-CONFORMANCE-CHECKUP.md)
- **Current Template (`doc_id`):** `TPL-23` — `23-BUG-TRIAGE-LEDGER.md`
- **Next Document (`next_doc`):** [TPL-24 Coordinate Situation ->](24-COORDINATE-SITUATION.md)
<!-- smard-doc-chain:end -->
