---
doc_id: "TPL-08"
doc_type: "upstream-manifest-contract"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — Upstream-First Manifest & Anti-NIH Contract"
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
prev_doc: "07-CAPABILITIES-INTEGRATIONS.md"
next_doc: "09-SPEC-GOVERNOR.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "upstream-manifest-contract"]
---

# Upstream Manifest Contract (`upstream_manifest.json`)

> Enforces **call > copy > adapt > write new** by freezing approved open-source upstreams and adapter LOC ceilings.

## 1. Anti-NIH Priority Hierarchy

1. **Call** an already-installed CLI/HTTP/library upstream directly.
2. **Copy/Vendor** pinned reference logic with attribution and license compliance.
3. **Adapt** via a thin glue module (`<= 180` effective LOC) importing the declared upstream.
4. **Write New** only when no audited upstream satisfies the requirement (record the provenance justification in this manifest; an atomic `ADR` is required only when the choice creates, modifies, or revokes a governing rule per `R12`).

![Visual overview (02-decision-matrix): 08-UPSTREAM-MANIFEST](../../assets/v2-docs-production-workflow-templates-v2-08-upstream-manifest.png)

## 2. Registered Upstreams & Adapter Contract

| Adapter Stem | Upstream Repo | License | Mode | `required_import` | Max LOC |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `[adapter_name]` | `[https://github.com/...]` | `[MIT | Apache-2.0]` | `[python-pkg | http | cli]` | `[pkg]` | `180` |

## 3. Protected & Forbidden Paths

- **Protected (Deletion Blocked):** `REFERENCES/`, `docs/decisions/ADR-`, `upstream_manifest.json`, `INTENT.md`, `REPOSITORY-CONSTITUTION.md`
- **Forbidden in Git:** `raw/`, `secrets-vault/`, `.venv/`, `models/`, `.spec-governor/`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-07 Capabilities](07-CAPABILITIES-INTEGRATIONS.md)
- **Current Template (`doc_id`):** `TPL-08` — `08-UPSTREAM-MANIFEST.md`
- **Next Document (`next_doc`):** [TPL-09 Spec Governor ->](09-SPEC-GOVERNOR.md)
<!-- smard-doc-chain:end -->
