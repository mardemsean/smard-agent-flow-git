---
doc_id: "TPL-17"
doc_type: "spec-to-intent-gap"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — REQUIREMENT.md — Explicit Gap Between Approved SPEC and Human INTENT"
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
prev_doc: "16-SPEC-NATIVE.md"
next_doc: "18-SPECS-TASKS-BRIDGE.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "spec-to-intent-gap"]
---

# REQUIREMENT.md — What Remains Between Approved `SPEC` and Human `INTENT`

> Prevents teams and agents from mistaking green partial checks for completion by stating, in plain human prose, the exact distance still separating the latest approved `SPEC` from the deliverable envisioned in `INTENT.md`.

## 1. Epistemic Purpose & Baseline Anchors

- **Departure Baseline (`As-Specified`):** `[Latest approved SPEC.md revision and commit SHA]`
- **Arrival Horizon (`As-Intended`):** `[Active entries in INTENT.md]`
- **Anti-Illusion Principle:** Passing unit/E2E checks on an intermediate slice proves slice stability, never fulfillment of the full human work.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Ratified INTENT"] --> N3["3. Measure Delta"]
    N2["2. Approved SPEC"] --> N3
    N3 --> N4["4. REQUIREMENT.md"]
    N4 --> N5["5. Next Spec / PR"]
```

## 2. Unbridged Workfronts (`SPEC` -> `INTENT` Delta Matrix)

| Workfront | State in Latest Approved `SPEC` | Progress Reached in Latest Round | What Still Remains Until `INTENT.md` |
| :--- | :--- | :--- | :--- |
| `[Core Runtime / Interactive Route]` | `[...]` | `[...]` | `[Concrete unbuilt or unported capability]` |
| `[Architecture / Sensory Quality]` | `[...]` | `[...]` | `[Prototype or production gap]` |

## 3. Phase-Deferred Commitments (`PHASE-DEFERRED`)

- **Explicitly Deferred to Later Phase:** `[Items intentionally excluded from current round checkups so reviewers focus on phase-relevant criteria]`

## 4. Closure Criteria & Ratification Trail

- **Condition to Shrink Each Row:** `[Verifiable runtime/artifact proof + human ratification]`
- **Chat Disclosure & Ratification Stamp:** `[Date UTC-03:00, revision SHA, and human authority]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-16 Feature Spec](16-SPEC-NATIVE.md)
- **Current Template (`doc_id`):** `TPL-17` — `17-REQUIREMENT-GAP.md`
- **Next Document (`next_doc`):** [TPL-18 Specs-Tasks Bridge ->](18-SPECS-TASKS-BRIDGE.md)
<!-- smard-doc-chain:end -->
