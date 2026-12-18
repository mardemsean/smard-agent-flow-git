---
doc_id: "TPL-09"
doc_type: "reference-knowledge-injector"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Deterministic Reference-Knowledge Injector (SPECS-GOVERNOR)"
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
prev_doc: "08-UPSTREAM-MANIFEST.md"
next_doc: "10-REQUIREMENT-ZERO.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "reference-knowledge-injector"]
---

# SPECS-GOVERNOR — Deterministic Context & ADR Injector

> Replaces fragile prompt memory with an embedded **SQLite FTS5** resolver (`spec_governor/`, local state ignored under `.SPECS-GOVERNOR/`), optional **Tree-sitter AST** structural lookup, and operator-local `catalog.local.json` overrides.

## 1. Knowledge Schema (`spec_governor/index.db`)

![Visual overview (12-exploded-view): 09-SPEC-GOVERNOR](../../assets/v2-docs-production-workflow-templates-v2-09-spec-governor.png)

## 2. Deterministic Resolution Contract

- **Inputs:** `--path <relative-file>`, `--domain <tag>`, `--deterministic-only`, `--ram <MB>`, `--q <fts-query>`.
- **Output (`RESOLVED` vs `UNSATISFIABLE`):** Returns exact `winner`, ranked `alternatives`, `rejected` with reasons, `forbidden` anti-patterns, and matching `Accepted` ADRs.

| Resolution Field | Source | Fail-Closed Behavior |
| :--- | :--- | :--- |
| `applicable_adrs` | `docs/decisions/ADR-*.md` (`Applies To`) | Blocks edits violating accepted constraints |
| `winner.forbidden` | `spec_governor/catalog.json` | Prevents banned imports/patterns |

## 3. CLI & MCP Invocation Before Coding

- **CLI:** `python spec_governor/resolve.py --path <target> --domain <domain>`
- **MCP Tool:** Expose `resolve_reference_knowledge` inside the project's `.mcp.json` server.

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-08 Upstream Manifest](08-UPSTREAM-MANIFEST.md)
- **Current Template (`doc_id`):** `TPL-09` — `09-SPEC-GOVERNOR.md`
- **Next Document (`next_doc`):** [TPL-10 REQUIREMENT-ZERO ->](10-REQUIREMENT-ZERO.md)
<!-- smard-doc-chain:end -->
