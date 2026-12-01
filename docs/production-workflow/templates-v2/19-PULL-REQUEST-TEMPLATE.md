---
doc_id: "TPL-19"
doc_type: "pull-request-gate"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — GitHub Pull Request Template (`DEL` & Traceability Block)"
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
prev_doc: "18-DETERMINISTIC-GUARDRAILS.md"
next_doc: "20-LEARNING-DELIVERY.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "pull-request-gate"]
---

# Pull Request — `{{PR_TITLE}}`

## 1. Traceability Chain (`INTENT -> REQ -> ADR -> SPEC`)

- **Intent Entry:** `INTENT-NNN` (`INTENT.md`)
- **Requirement:** `requirement-NNNN` (`requirements/`)
- **Specification:** `specs/NNN-.../spec.md`
- **Applicable ADRs:** `docs/decisions/ADR-NNN` (verified via `spec_governor/resolve.py`)

## 2. Deterministic Gate Checklist (Mandatory Before Merge)

| Gate | Command | Expected | Status |
| :--- | :--- | :--- | :---: |
| AST & Upstream Guardrails | `python scripts/check_guardrails.py --ci` | Exit `0` | `[ ]` |
| Spec Governor Indexer | `python spec_governor/indexer.py` | Valid `index.db` | `[ ]` |
| Offline Test Suite | `python -m unittest discover -s tests -v` | `0` failures | `[ ]` |
| Zero-Leak Scan | `gitleaks git . --redact` | `no leaks found` | `[ ]` |

## 3. Delivery (`DEL`) Summary & Residual Risks

- **Effective Behavioral Change & Limits:** `[Plain words; do not equate task checklist with verified criteria]`
- **Chat Disclosure Reference:** `[Exact link/date where full delta was presented]`
- **What Merge Does Not Authorize:** `[Production deploy / visibility change / unratified scope]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-18 Deterministic Gates](18-DETERMINISTIC-GUARDRAILS.md)
- **Current Template (`doc_id`):** `TPL-19` — `19-PULL-REQUEST-TEMPLATE.md`
- **Next Document (`next_doc`):** [TPL-20 Learning & Delivery ->](20-LEARNING-DELIVERY.md)
<!-- smard-doc-chain:end -->
