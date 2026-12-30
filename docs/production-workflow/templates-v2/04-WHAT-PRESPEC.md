---
doc_id: "TPL-04"
doc_type: "pre-specification"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Pre-Specification Scope & System Context"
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
prev_doc: "03-WHY-AND-MISSION.md"
next_doc: "05-REPOSITORY-CONSTITUTION.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "pre-specification"]
---

# What — Pre-Specification Scope (`{{PROJECT_NAME}}`)

> Defines actors, capability slices, and external boundaries before locking technology or executor tasks.

## 1. System Context & Actors

![Visual overview (22-wbs): 04-WHAT-PRESPEC](../../assets/v2-docs-production-workflow-templates-v2-04-what-prespec.png)

- **Intent Certification Receipt (F1 Gate — must not be pending):** `intent_certification_receipt: "[confirmed-receipt-id]"`
- **Artifact Audience Classification (F3-a: commercial-product | personal-operator-report | headless-cli):** `data-smaf-audience="[commercial-product | personal-operator-report | headless-cli]"`
- **Primary Actors:** `[Human principal, agent harnesses, scheduled/CLI entrypoints]`
- **System Boundary:** `[Inputs accepted and observable outputs guaranteed]`

## 2. Capability Slices

| Slice ID | Capability Description | Input | Observable Output | Priority |
| :--- | :--- | :--- | :--- | :--- |
| `CAP-01` | `[Core slice]` | `[...]` | `[...]` | `P0` |
| `CAP-02` | `[Secondary slice]` | `[...]` | `[...]` | `P1` |

## 3. Explicit Exclusions & Open Forks

- **Out of Scope in This Cycle:** `[Named deferrals]`
- **Open Architectural Forks:** `[Choices deferred to Preflight / ADR]`

## 4. Founding Code Quality Invariants (F6-a | F6-b | F6-c)

Every source file introduced under this specification must enforce three
founding invariants from entry onward, verified via
`python -I -B -m spec_governor.v090_guards`:

- **`F6-a` — SOTA Human Comments:** File-top purpose and invariants, public
  interface contracts (inputs, outputs, errors, mutual obligations), and
  rationale for non-obvious decisions. Rust modules include
  `#![deny(missing_docs)]` alongside semantic review.
- **`F6-b` — `<= 50` Effective LOC/Function AST:** Verified via AST parsing and
  static linting, excluding docstrings, comments, blank lines, and `@generated`
  files (test-function policy stated explicitly).
- **`F6-c` — Zero Mutable Globals & Zero Generic `AppState`:** No global or
  universal mutable state variables (`0` generic `AppState`, `0` `static mut`),
  clearly distinguished from immutable constants per language.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-03 Why & Mission](03-WHY-AND-MISSION.md)
- **Current Template (`doc_id`):** `TPL-04` — `04-WHAT-PRESPEC.md`
- **Next Document (`next_doc`):** [TPL-05 Repository Constitution ->](05-REPOSITORY-CONSTITUTION.md)
<!-- smard-doc-chain:end -->
