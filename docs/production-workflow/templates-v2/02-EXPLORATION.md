---
doc_id: "TPL-02"
doc_type: "exploration"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Accompanied Exploration & Bounded Spike"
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
prev_doc: "01-INTENT.md"
next_doc: "03-WHY-AND-MISSION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "exploration"]
---

# Exploration — `{{TOPIC_OR_PROVISIONAL_ID}}`

> Exploration welcomes discomfort without demanding a product name, repository, or premature specification (`R1`).

## 1. What Is Alive and Companionship Mode

- **Human Discomfort / Question:** `[Preserve human framing; label agent inferences separately]`
- **Agreed Mode:** `[listening | ideation | research | grill_me | simulation | prototyping]`
- **Intensity, Limits & Stop Condition:** `[Agreed provocation depth and explicit stop signal]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Listen Openly"] --> N2{"2. Need Confront?"}
    N2 -- "Yes" --> N3["3. Grill / Spike"]
    N2 -- "No" --> N4["4. Synthesize"]
    N3 --> N4
    N4 --> N5{"5. Direction?"}
    N5 -- "Pause" --> N6["6. Incubate"]
    N5 -- "Advance" --> N7["7. Move to WHY"]
```

## 2. Emergent Possibilities & Non-Build Alternative

| Possibility | Why It Matters | Key Uncertainty | Current Destination |
| :--- | :--- | :--- | :--- |
| `[Alternative or existing OSS tool]` | `[...]` | `[...]` | `[explore | keep | discard]` |

- **Alternative of Not Building / Reusing Existing Code:** `[Named upstream or manual workflow]`
- **Preserved Divergences:** `[Do not collapse disagreement into false consensus]`

## 3. Bounded Experiments and Prototypes

- **Hypothesis & Environment:** `[Question, isolation sandbox, cost/time cap]`
- **Observed Result vs. Undemonstrated:** `[Empirical evidence only; prototypes never prove production readiness]`
- **Artifact Destination:** `[discard | quarantine | promote after review]`

## 4. Synthesis Without Forced Closure

- **Human-Recognized Direction:** `[...]`
- **Next Move Chosen:** `[continue | incubate | experiment | formalize ZERO | close without building]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-01 Intent Ledger](01-INTENT.md)
- **Current Template (`doc_id`):** `TPL-02` — `02-EXPLORATION.md`
- **Next Document (`next_doc`):** [TPL-03 Why & Mission ->](03-WHY-AND-MISSION.md)
<!-- smard-doc-chain:end -->
