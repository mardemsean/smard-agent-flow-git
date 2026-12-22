---
doc_id: "TPL-07"
doc_type: "capabilities-inventory"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Capabilities, Skills, Plugins & MCP Inventory"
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
prev_doc: "06-AGENTS-GOVERNANCE.md"
next_doc: "08-UPSTREAM-MANIFEST.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "capabilities-inventory"]
---

# Capabilities & Integrations Inventory — `{{PROJECT_NAME}}`

> Distinguishes **available**, **installed**, and **authorized** across skills, plugins, MCP servers, and executors.

![Visual overview (14a-pipeline): 07-CAPABILITIES-INTEGRATIONS](../../assets/v2-docs-production-workflow-templates-v2-07-capabilities-integrations.png)

## 1. Contextual Capability Catalog

| ID / Type | Purpose & Trigger | Origin / Version | Scope | Real State & Verification | Owner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `[skill / mcp / plugin / cli]` | `[...]` | `[repo@tag]` | `[project | user]` | `[proposed | verified | enabled]` | `[...]` |

## 2. Execution, Secret & Removal Contract

- **Inputs / Outputs / Side Effects:** `[Explicit tools and state mutations]`
- **Secret Mechanism:** `[DPAPI / env ref only; NEVER literal values]`
- **Reversibility & Uninstall:** `[Exact cleanup steps]`

## 3. Adoption Decision & Reassessment

- **Alternatives & Risks:** `[...]`
- **Authorizing Decision & Date:** `[Pending or ADR-NNN]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-06 Agents Governance](06-AGENTS-GOVERNANCE.md)
- **Current Template (`doc_id`):** `TPL-07` — `07-CAPABILITIES-INTEGRATIONS.md`
- **Next Document (`next_doc`):** [TPL-08 Upstream Manifest ->](08-UPSTREAM-MANIFEST.md)
<!-- smard-doc-chain:end -->
