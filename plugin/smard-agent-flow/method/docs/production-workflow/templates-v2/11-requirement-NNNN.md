---
doc_id: "TPL-11"
doc_type: "requirement-amendment"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Requirement Amendment & Scope Delta"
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
prev_doc: "10-REQUIREMENT-ZERO.md"
next_doc: "12-DOCUMENTARY-RATIFICATION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "requirement-amendment"]
---

# `requirement-{{NNNN}}` — `{{CHANGE_TITLE}}`

> Grounds a post-ZERO change or scope expansion and traces its effects on ADRs, specs, and tests.

![Visual overview (05-timeline): 11-requirement-NNNN](../../assets/v2-docs-production-workflow-templates-v2-11-requirement-nnnn.png)

## 1. Motivating Signal & Origin

- **Signal:** `[Production observation, incident, operator correction, or new capability]`
- **Parent Reference:** `REQUIREMENT-ZERO` (revision `{{ZERO_REV}}`) & `INTENT-NNN`

## 2. Delta Against `REQUIREMENT-ZERO`

| Dimension | Previous Baseline | Proposed Change | Alters Foundation? |
| :--- | :--- | :--- | :---: |
| Scope / Actors | `[...]` | `[...]` | `[Yes / No]` |
| Constraints / Risks | `[...]` | `[...]` | `[Yes / No]` |

## 3. Downstream Impact on ADRs, Specs & Contracts

- **Affected ADRs:** `[ADR-NNN or None]`
- **Affected Specs & Acceptance Criteria:** `[specs/NNN-.../spec.md]`

## 4. Ratification Status & Chat Disclosure

- **Presented in chat:** `[Summary of material delta + exact SHA-256]`
- **Ratification Receipt:** `[Link to 12-DOCUMENTARY-RATIFICATION or pending]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-10 REQUIREMENT-ZERO](10-REQUIREMENT-ZERO.md)
- **Current Template (`doc_id`):** `TPL-11` — `11-requirement-NNNN.md`
- **Next Document (`next_doc`):** [TPL-12 Ratification Receipt ->](12-DOCUMENTARY-RATIFICATION.md)
<!-- smard-doc-chain:end -->
