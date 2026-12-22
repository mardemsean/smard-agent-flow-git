---
doc_id: "TPL-20"
doc_type: "pull-request-gate"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} — GitHub Pull Request Template (`DEL`, Round Versioning & Traceability Block)"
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
prev_doc: "19-DETERMINISTIC-GUARDRAILS.md"
next_doc: "21-LEARNING-DELIVERY.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "pull-request-gate"]
---

# Pull Request — `{{PR_TITLE}}`

![Visual overview (02-decision-matrix): 20-PULL-REQUEST-TEMPLATE](../../assets/v2-docs-production-workflow-templates-v2-20-pull-request-template.png)

## 1. Traceability Chain (`INTENT -> REQUIREMENT -> ADR -> SPEC`)

- **Intent & Gap Record:** `INTENT-NNN` (`INTENT.md`) · `REQUIREMENT.md` (Spec-to-Intent delta)
- **Specification:** `specs/NNN-.../spec.md`
- **Applicable Atomic ADRs:** `docs/decisions/ADR-00X-*.md` (1 decision per file)
- **Immediate Working-Round Versioning Policy:** Working rounds (including imperfect iterations and instructive errors) are committed on dedicated feature branches and pushed to remote PRs immediately upon round completion (`0` production asset mutations, `0` secret leaks, no force-push), preserving evolutionary engineering memory.

## 2. Deterministic Gate Checklist (Mandatory Before Merge)

| Gate | Command | Expected | Status |
| :--- | :--- | :--- | :---: |
| Micro-PR, AST & Upstream Guardrails | `python -B scripts/check_guardrails.py --ci` | Exit `0` | `[ ]` |
| Dual Automated Branch Review (`effort="max"`) | `python -B .git/smard-hooks/runtime/dual_reviewer.py --stage pre-push` | `PASS` or non-blocking `WARN` receipt | `[ ]` |
| Spec Governor Indexer | `python -B spec_governor/indexer.py` | Valid `index.db` | `[ ]` |
| Template Chain Verification (`templates-v2`) | `python -B tests/verify_templates_v2.py` | `0` failures | `[ ]` |
| Offline Python Unit Suite | `python -B -m unittest discover -s tests -p "test_*.py" -v` | `0` failures | `[ ]` |
| Zero-Leak Scan | `gitleaks git . --redact` | `no leaks found` | `[ ]` |

## 3. Delivery (`DEL`) Summary & Residual Risks

- **Effective Behavioral Change & Limits:** `[Human prose; do not equate task checklist with verified criteria]`
- **Chat Disclosure Reference:** `[Exact link/date where full delta was presented]`
- **What Merge Does Not Authorize:** `[Production deploy / visibility change / unratified scope]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- TPL-19 Deterministic Gates](19-DETERMINISTIC-GUARDRAILS.md)
- **Current Template (`doc_id`):** `TPL-20` — `20-PULL-REQUEST-TEMPLATE.md`
- **Next Document (`next_doc`):** [TPL-21 Learning & Delivery ->](21-LEARNING-DELIVERY.md)
<!-- smard-doc-chain:end -->
