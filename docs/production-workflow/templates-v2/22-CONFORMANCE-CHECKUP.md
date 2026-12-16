---
doc_id: "TPL-22"
doc_type: "conformance-checkup"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Synchronous Round Conformance Checkup & Pre-Carved Tick-Form"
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
prev_doc: "21-LEARNING-DELIVERY.md"
next_doc: "23-BUG-TRIAGE-LEDGER.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "conformance-checkup"]
---

# Conformance Checkup — Round `{{R0X}}` (`{{DELIVERABLE_ARTIFACT}}`)

> Synchronous per-round evaluation sheet returning execution complaints directly to the production line (`BUG-TRIAGE-LEDGER.md`) without polluting architectural ADRs (`R12`). Paired with the interactive `19px` HTML tick-form `assets/conformance-checkup-tick-form.html`.

## 1. Inspected Artifact & Phase Maturity Scope

- **Deliverable & Exact `SHA-256`:** `{{ARTIFACT_PATH}}` (`{{SHA256}}` · Branch/Commit: `{{GIT_BRANCH}}@{{GIT_HEAD_SHA}}`)
- **In Full Judgment This Round:** `[Components/scenes actively evaluated at current maturity]`
- **Explicitly Deferred (`PHASE-DEFERRED` in `REQUIREMENT.md`):** `[Components excluded from nitpicking in this round]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Round Artifact"] --> N2["2. Human Tick-Form"]
    N2 --> N3{"3. Rule or Case?"}
    N3 -- "Case Defect" --> N4["4. Append Ledger"]
    N4 --> N6["6. Production Fix"]
    N3 -- "Flawed Rule" --> N5["5. New Atomic ADR"]
```

## 2. Five-Axis Ontology Guide (3 Optional Human Axes + 2 Agentic Axes)

- **Axis 1 — Contractual Variance (Oracle Fairness):** `BREACH` (violated explicit rule) · `UNDERSPECIFIED` (prior rule vague/silent; no execution blame) · `PHASE-DEFERRED` (scheduled for later phase)
- **Axis 2 — Genealogy:** `UNIMPLEMENTED/MISSED` · `CONGENITAL` (first delivery born defective) · `REGRESSION` (worked previously, broken now) · `EMERGENT` (only perceptible once materialized)
- **Axis 3 — Persistence:** `FIRST-SEEN` · `CARRYOVER` (persisted across round boundary) · `REOPENED` (recurred after prior closure)
- **Axis 4 — Phenomenal Domain *(Agent-Filled)*:** `FUNCTIONAL-DEFECT` · `KINEMATIC-TEMPORAL` · `OPTICAL-GEOMETRIC` · `CHROMATIC-SEMIOTIC` · `RUNTIME-BUDGET`
- **Axis 5 — Causal Locus *(Agent-Filled under Economic Trigger)*:** `SKIP:DIRECT-FIX-CHEAPER` by default for simple `FIRST-SEEN` items; forensic attribution (`CAUSE:NORM` | `CAUSE:HANDOFF-SCOPE` | `CAUSE:ALGORITHM-MATH` | `CAUSE:COUPLING` | `CAUSE:BLIND-ORACLE` | `CAUSE:SUBSTRATE`) mandatory only on `CARRYOVER`/`REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` ADR boundaries.

## 3. Pre-Carved Evaluation Form (Single Choice Per Axis & Quick Complaint Line)

### Unit / Scene `{{UNIT_01}}` — `{{UNIT_DESCRIPTION}}`
- [ ] **Non-conformance observed** — **Quick complaint:** ``
  - **Axis 1 (Variance):** - [ ] `BREACH` · - [ ] `UNDERSPECIFIED` · - [ ] `PHASE-DEFERRED`
  - **Axis 2 (Genealogy):** - [ ] `UNIMPLEMENTED/MISSED` · - [ ] `CONGENITAL` · - [ ] `REGRESSION` · - [ ] `EMERGENT`
  - **Axis 3 (Persistence):** - [ ] `FIRST-SEEN` · - [ ] `CARRYOVER` · - [ ] `REOPENED`
  - *Agentic triage:* `Axis 4: —` · `Axis 5: —` · `Ledger ID: —`

## 4. Global Rhythm, Integration & Authorial Notes

- **Free-form author notes:** ``

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-21 Learning & Delivery](21-LEARNING-DELIVERY.md)
- **Current Template (`doc_id`):** `TPL-22` — `22-CONFORMANCE-CHECKUP.md`
- **Next Document (`next_doc`):** [TPL-23 Bug-Triage Ledger ->](23-BUG-TRIAGE-LEDGER.md)
<!-- smard-doc-chain:end -->
