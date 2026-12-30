---
doc_id: "TPL-26"
doc_type: "risk-raid-constraints"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} : Risk, RAID, and Constraints Register"
project: "{{PROJECT_SLUG}}"
state: "draft"
version: "0.9.0"
website: "https://github.com/mardemsean/smaf"
changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
copyright: "2026 Sean Mardem and SMard Labs®️"
git_repo: "{{GIT_REMOTE_OR_LOCAL_ROOT}}"
git_branch: "{{GIT_BRANCH}}"
git_commit_sha: "{{GIT_HEAD_SHA}}"
created_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
updated_at: "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
human_authority: "{{HUMAN_AUTHORITY}}"
agent_collaborator: "{{HARNESS_AND_MODEL}}"
ratification_receipt: "pending"
applies_to: ["**"]
upstream_refs: ["01-INTENT.md", "10-REQUIREMENT-ZERO.md", "11-requirement-NNNN.md"]
prev_doc: "25-PASSAGE-HANDOFF.md"
next_doc: "27-SUNSET-MIGRATION.md"
refresh_cadence: "per_gate"
tags: ["smard-agent-flow", "v0.9.0", "risk-raid-constraints"]
---

# Risk, RAID, and Constraints Register: `{{PROJECT_NAME}}`

> Companion `v0.9.0` template feeding Gate 2 (`G2`) and Gate 3 (`G3`) in [GATE-BASED-INTERFACE-FIRST-SDLC.md](../GATE-BASED-INTERFACE-FIRST-SDLC.md). Separates **measured evidence** from **estimates** per `RULES.md` R2 and R9 so unverified assumptions route explicitly into bounded Phase `d` prototypes.

## 1. Risk Register

Score likelihood (`L`) and impact (`I`) as `Low`, `Medium`, `High`, or `Critical`. Keep every cell concise (`<= 28` words, `<= 200` chars).

| ID | Risk Description | Evidence Status | L / I | Trigger Signal | Mitigation or Spike | Owner | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `RSK-01` | `[Concrete failure mode]` | `[measured | estimated]` | `[M / H]` | `[Observable threshold]` | `[Action or prototype path]` | `[Role]` | `[open | mitigated | accepted]` |

## 2. Assumptions and Validation Probes

List assumptions that would invalidate architecture or cost targets if false. Route uncertain technical assumptions to `specs/drafts/prototypes/` before Gate 3 (`G3`).

| ID | Assumption | Basis (Measured vs. Assumed) | Falsification Probe | Impact if False | Revisit Gate | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ASM-01` | `[Bounded technical or user claim]` | `[measured | assumed]` | `[Command, benchmark, or spike]` | `[Rework scope]` | `[G2 | G3 | G5]` | `[untested | validated | falsified]` |

## 3. Issues and External Dependencies

| Kind | ID | Summary | Blocking Impact | Owner / External Party | Target Resolution | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ISSUE` | `ISS-01` | `[Active defect, blocker, or gap]` | `[Blocked gate or surface]` | `[Owner]` | `[Date or milestone]` | `[open | resolved]` |
| `DEP` | `DEP-01` | `[Library, API, OS, or upstream service]` | `[Version pin, license, fallback]` | `[Owner / Vendor]` | `[Check cadence]` | `[active | at-risk | retired]` |

## 4. Binding Constraints and Gate Rulings

- **Hard Architectural and Code Constraints (`R7`, `F6-a/b/c`):** `[SOTA human comments, 50-line AST ceiling, zero mutable global state, offline/network rules]`
- **Visual Audience and Accessibility (`R11`, `F3-a/b/c`):** `[commercial-product neutral light/dark vs. personal-operator-report vs. headless-cli; font scaling]`
- **Regulatory, Privacy, and License Boundaries (`R7`, `R9`):** `[Data residency, retention, MIT vs. copyleft separation, zero secret storage]`
- **Resource and Cost Ceilings:** `[Latency p95/p99 ms, memory/disk caps, API quota budget]`
- **Operator Acceptance of Residual Risks:** `[Formal ruling: APPROVED | CONDITIONALLY_APPROVED | DEFERRED | REJECTED; 3A SHA-256 receipt reference]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.9.0` Extension):**
- **Previous Document (`prev_doc`):** [<- TPL-25 Passage & Handoff](25-PASSAGE-HANDOFF.md)
- **Current Template (`doc_id`):** `TPL-26` : `26-RISK-RAID-CONSTRAINTS.md`
- **Next Document (`next_doc`):** [TPL-27 Sunset & Migration ->](27-SUNSET-MIGRATION.md)
<!-- smard-doc-chain:end -->
