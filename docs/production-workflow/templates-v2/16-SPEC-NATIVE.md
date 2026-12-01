---
doc_id: "TPL-16"
doc_type: "feature-specification"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Feature Specification (Spec-Kit + ADR Bound)"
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
prev_doc: "15-ADR-INDEX.md"
next_doc: "17-SPECS-TASKS-BRIDGE.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "feature-specification"]
---

# Spec `{{NNN}}`: `{{FEATURE_NAME}}`

Status: Draft | Approved | Implemented
Related work: `{{INTENT_AND_REQ_IDS}}`

## 1. What and Why (Technology-Free Acceptance Criteria)

- **Problem & Outcome:** `[For whom and why]`
- **Acceptance Criteria:** `[Testable behavioral assertions without premature stack lock]`

## 2. Applicable Decisions & Conflict Check

| ADR | Constraint Imposed on This Feature | Conflict? |
| :--- | :--- | :---: |
| `ADR-NNN` | `[Constraint verified via spec_governor/resolve.py]` | `None` |

## 3. Technical Plan & Pipeline Architecture

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Input Source"] --> N2["2. Thin Adapter"]
    N2 --> N3["3. Core Transform"]
    N3 --> N4["4. Local Store"]
    N4 --> N5["5. Oracle Check"]
```

- **Target Modules & Upstream Manifest Compliance:** `[Exact files; <= 180 effective LOC per adapter]`

## 4. Tasks & Candidate ADRs

- [ ] `T001`: `[Executable task linked to criterion]`
- [ ] `ADR Candidate`: `[Any irreversible choice surfaced during planning]`

## 5. Verification Oracle & Append-Only Changelog

- **Executable Verification Commands:** `[Exact commands and expected outputs]`

| Date | Change | Why | PR / Commit | ADR |
| :--- | :--- | :--- | :--- | :--- |
| `YYYY-MM-DD` | `[Initial spec]` | `[Baseline]` | `[branch]` | `ADR-NNN` |

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-15 ADR Index](15-ADR-INDEX.md)
- **Current Template (`doc_id`):** `TPL-16` — `16-SPEC-NATIVE.md`
- **Next Document (`next_doc`):** [TPL-17 Specs-Tasks Bridge ->](17-SPECS-TASKS-BRIDGE.md)
<!-- smard-doc-chain:end -->
