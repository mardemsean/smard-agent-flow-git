---
doc_id: "TPL-09"
doc_type: "reference-knowledge-injector"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Deterministic Reference-Knowledge Injector (Spec Governor)"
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

# Spec Governor — Deterministic Context & ADR Injector

> Replaces fragile prompt memory with an embedded **SQLite FTS5** resolver (`spec_governor/`) injecting active ADRs and winning engines on demand.

## 1. Knowledge Schema (`spec_governor/index.db`)

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'er':{'fontSize':26}}}%%
erDiagram
    ADRS ||--o{ TARGET_FILES : governs_via_glob
    ENGINES ||--|| ENGINES_FTS : indexed_by
    ENGINES {
        text id PK
        text layer
        text pkg
        int deterministic
        int needs_gpu
        int min_ram_mb
        json forbidden
    }
    ADRS {
        text id PK
        text status
        json scopes
        text decision
    }
```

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
