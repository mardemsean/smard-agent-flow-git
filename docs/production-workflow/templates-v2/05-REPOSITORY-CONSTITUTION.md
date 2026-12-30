---
doc_id: "TPL-05"
doc_type: "constitution"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Repository Constitution & Applicability Inventory"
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
prev_doc: "04-WHAT-PRESPEC.md"
next_doc: "06-AGENTS-GOVERNANCE.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "constitution"]
---

# Repository Constitution & Inventory — `{{PROJECT_NAME}}`

> Governs repository birth, principle derivation, authority separation, and trigger-driven obligations.

## 1. Need for Repository & Destination

- **Concrete Need:** `[Versioning, secret gate, collaborative review, or reproducible packaging]`
- **Destination & Status:** `[Existing path or proposed repo; pending human branch/visibility ratification]`

![Visual overview (08-org-chart): 05-REPOSITORY-CONSTITUTION](../../assets/v2-docs-production-workflow-templates-v2-05-repository-constitution.png)

## 2. Principle Origin Map (Explicit Derivation)

| Principle in Project | Practical Consequence | Canonical Origin |
| :--- | :--- | :--- |
| `P1. Intent Precedes Spec` | `[INTENT.md append-only ledger]` | `[SMard-Agent-Flow IDD]` |
| `P2. Self-Contained Tree` | `[Relative paths only; zero external worktrees]` | `[House Law 07]` |
| `P3. Zero-Secret Hygiene` | `[gitleaks 0 leaks; DPAPI/env isolation]` | `[House Law 05]` |
| `P4. SOTA Human Code Comments (F6-a)` | `[Top-of-file invariants, API contracts, non-obvious rationale; #![deny(missing_docs)] in Rust plus semantic check]` | `[RULES.md R7 / F6-a]` |
| `P5. 50-Line Function AST Ceiling (F6-b)` | `[<= 50 effective LOC per function via AST + linter, excluding docstrings, comments, blanks, and @generated files]` | `[RULES.md R7 / F6-b]` |
| `P6. Zero Mutable Global State (F6-c)` | `[0 generic AppState containers, 0 static mut; distinct from immutable constants]` | `[RULES.md R7 / F6-c]` |

## 3. Operations & Authority Matrix

| Operation | Destination | Competent Authority | State |
| :--- | :--- | :--- | :--- |
| `git init` / branch creation | `[Local repo]` | `[Human operator]` | `[pending | in_force]` |
| Remote creation / visibility | `[GitHub private/public]` | `[Human owner]` | `[not_triggered | in_force]` |

## 4. Applicability Inventory

| Obligation | Trigger | Canonical Record | State | Owner |
| :--- | :--- | :--- | :--- | :--- |
| Constitution & Spec-Kit Pointer | Repo adoption | `.specify/memory/constitution.md` | `[draft | in_force]` | `[Maintainer]` |
| Upstream Manifest & AST Gate | Production code | `upstream_manifest.json` | `[not_triggered | in_force]` | `[Maintainer]` |
| License / Notice | External distribution | `LICENSE` | `[not_applicable | in_force]` | `[Rights holder]` |

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-04 What Pre-Spec](04-WHAT-PRESPEC.md)
- **Current Template (`doc_id`):** `TPL-05` — `05-REPOSITORY-CONSTITUTION.md`
- **Next Document (`next_doc`):** [TPL-06 Agents Governance ->](06-AGENTS-GOVERNANCE.md)
<!-- smard-doc-chain:end -->
