---
doc_id: "TPL-13"
doc_type: "preflight-simulation"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Preflight Risk Analysis & Temporal Simulation"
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
prev_doc: "12-DOCUMENTARY-RATIFICATION.md"
next_doc: "14-ADR-MADR.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "preflight-simulation"]
---

# Preflight — `{{DECISION_UNDER_EXAMINATION}}`

> Examines competing options, real forces, and failure horizons before freezing an architectural commitment (`ADR`).

## 1. Candidate Options & Real Constraints

| Option | Benefit | Cost & Drawback | Evidence / Gap | Reversibility |
| :--- | :--- | :--- | :--- | :---: |
| Option A (Recommended) | `[...]` | `[...]` | `[...]` | `[High / Med / Low]` |
| Option B (Status Quo / Delay) | `[...]` | `[...]` | `[...]` | `[High]` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Candidate Options"] --> N2["2. Premortem Horizons"]
    N2 --> N3{"3. Evidence Solid?"}
    N3 -- "Yes" --> N4["4. Draft Atomic ADR"]
    N3 -- "Gap" --> N5["5. Empirical Spike"]
```

## 2. Premortem & Temporal Failure Horizons

| Horizon / Scenario | Premises & Procedure | Foreseen Failure | Mitigation / Invalidation Signal |
| :--- | :--- | :--- | :--- |
| `T+1 week` / Load spike | `[...]` | `[...]` | `[...]` |
| `T+6 months` / Upstream drift | `[...]` | `[...]` | `[...]` |

## 3. Routing Verdict

- **Routing:** `[decide_adr | run_empirical_spike | revise_requirement | return_to_exploration]`
- **Blocking Gaps & Residual Risk Acceptance:** `[Explicit owner or pending]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-12 Ratification Receipt](12-DOCUMENTARY-RATIFICATION.md)
- **Current Template (`doc_id`):** `TPL-13` — `13-PREFLIGHT.md`
- **Next Document (`next_doc`):** [TPL-14 MADR ADR ->](14-ADR-MADR.md)
<!-- smard-doc-chain:end -->
