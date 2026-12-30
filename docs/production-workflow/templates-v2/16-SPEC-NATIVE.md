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
created_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
updated_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
human_authority: "Professor Sean Mardem, PhD"
agent_collaborator: "{{HARNESS_AND_MODEL}}"
ratification_receipt: "pending"
applies_to: ["**"]
upstream_refs: []
prev_doc: "15-ADR-INDEX.md"
next_doc: "17-REQUIREMENT-GAP.md"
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

![Visual overview (22-wbs): 16-SPEC-NATIVE](../../assets/v2-docs-production-workflow-templates-v2-16-spec-native.png)

- **Target Modules & Upstream Manifest Compliance:** `[Exact files; <= 180 effective LOC per adapter]`

## 4. Tasks & Candidate ADRs

- [ ] `T001`: `[Executable task linked to criterion]`
- [ ] `ADR Candidate`: `[Any irreversible choice surfaced during planning]`

## 5. Verification Oracle & Append-Only Changelog

- **Executable Verification Commands:** `python -I -B -m spec_governor.v090_guards` `[plus feature-specific test commands and expected outputs]`

### Antepilot Guardrail Checklist (`F1`–`F7-c`)

- [ ] `F1`: `intent_certification_receipt` confirmed and not `"pending"` before pre-spec or stack tables.
- [ ] `F2`: `Persuasion by Clarification and Seven-Option Minimum Repertoire` applied (`>= 7` real options, measured vs. estimated separated, `0` pre-selected).
- [ ] `F3-a/b/c`: `data-smaf-audience` declared (neutral zero-neon commercial UI for multi-user products), cells `<= 28` words / `<= 200` chars, sticky font bar `14px..24px` (`2px` step).
- [ ] `F4`: Single graphic sentence per idea (`11..15` words, max `25`), question on final line, zero inline `U+0060` sent to TTS.
- [ ] `F5`: Multisemiotic two-word session tag without `"Sessão"`/`"Session"`, TTS prefix cleaned, 45-day `Session Miner -> Session Classifier` contract respected.
- [ ] `F6-a/b/c`: SOTA human comments (`#![deny(missing_docs)]` in Rust + semantic check), `<= 50` effective LOC/function AST ceiling, `0` mutable global state / generic `AppState` / `static mut`.
- [ ] `F7-a/b/c`: Zero `handoff` vocabulary in visible hook banners, `BUS-D` completed before any HTML menu, `Carbon` strictly human-exclusive (`Carbon (Low)` blocked in main chat).

| Date | Change | Why | PR / Commit | ADR |
| :--- | :--- | :--- | :--- | :--- |
| `YYYY-MM-DD` | `[Initial spec]` | `[Baseline]` | `[branch]` | `ADR-NNN` |

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-15 ADR Index](15-ADR-INDEX.md)
- **Current Template (`doc_id`):** `TPL-16` — `16-SPEC-NATIVE.md`
- **Next Document (`next_doc`):** [TPL-17 Spec-to-Intent Gap ->](17-REQUIREMENT-GAP.md)
<!-- smard-doc-chain:end -->
