---
doc_id: "TPL-27"
doc_type: "sunset-migration"
record_id: "{{RECORD_ID}}"
title: "{{PROJECT_NAME}} : Safe Sunset, Migration, and Archival Plan"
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
upstream_refs: ["01-INTENT.md", "12-DOCUMENTARY-RATIFICATION.md", "26-RISK-RAID-CONSTRAINTS.md"]
prev_doc: "26-RISK-RAID-CONSTRAINTS.md"
next_doc: "01-INTENT.md"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.9.0", "sunset-migration", "gate-7"]
---

# Safe Sunset, Migration, and Archival Plan: `{{PROJECT_NAME}}`

> Companion `v0.9.0` template governing Gate 7 (`G7`) retirement in [GATE-BASED-INTERFACE-FIRST-SDLC.md](../GATE-BASED-INTERFACE-FIRST-SDLC.md). Enforces non-destructive archival, verified data migration, and preserved history (`RULES.md` R8, R9, R10).

## 1. Decommissioning Scope, Trigger, and Freeze Dates

- **Retirement Trigger and Replacement Target:** `[ADR revisit signal, deprecation notice, or successor repository/service]`
- **Read-Only Freeze Timestamp (`UTC-03:00`):** `[When writes stop and export snapshot starts]`
- **Final Cutover / Decommission Timestamp (`UTC-03:00`):** `[When traffic routes exclusively to successor or archival banner]`
- **Affected Consumers, Integrations, and Credentials:** `[Users, webhooks, scheduled jobs, MCP/API clients, secrets scheduled for revocation]`

## 2. Data Migration and Checksum Verification

| Dataset / Artifact | Source Location | Destination | Format and Schema | Verification Oracle (`SHA-256` / Count) | Rollback Window |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `[Records, state, files]` | `[Origin path or DB]` | `[Target store or archive]` | `[Versioned schema]` | `[Row count + raw SHA-256 match]` | `[Duration before point of no return]` |

- **Dry-Run Rehearsal Evidence:** `[Measured duration, error count, and sample diff from isolated staging migration]`
- **Point of No Return and Reversal Steps:** `[Exact timestamp/action after which rollback requires restoring from snapshot]`

## 3. Retention, Legal Holds, and Non-Destructive Archival

- **Preservation Policy (Move, Never Silently Delete):** `[Archive bundle path, read-only Git tag, release checksum manifest, Recycle Bin or cold vault]`
- **Retention Schedule and Disposal Trigger:** `[Mandatory retention period, regulatory/audit holds, and explicit owner for post-hold disposal]`
- **History and Provenance Preserved:** `[Commit graph, NEWS.md, ratified ADRs, 12-DOCUMENTARY-RATIFICATION.md, BUG-TRIAGE-LEDGER.md]`
- **Secret and Token Revocation:** `[Order for revoking active credentials, API tokens, and webhook signing secrets after cutover]`

## 4. Consumer Notice and Gate 7 Sign-Off Receipt

- **Advance Notice Schedule and Migration Guide Link:** `[Communication milestones, export instructions, support contact]`
- **Residual Obligations After Sunset:** `[Read-only redirect, security-advisory window, dependency archival tag]`
- **Final Gate 7 Verification Checks:**
  - [ ] Full export verified by record count and `SHA-256` parity against frozen source.
  - [ ] Active credentials, webhooks, and scheduled automation revoked or repointed cleanly.
  - [ ] Read-only archive and provenance ledger accessible without relying on retired services.
- **Operator 3A Promotion Receipt:** `[Ruling: APPROVED | CONDITIONALLY_APPROVED | DEFERRED | REJECTED; local password confirmation and open SHA-256 receipt reference]`

---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.9.0` Extension):**
- **Previous Document (`prev_doc`):** [<- TPL-26 Risk, RAID, and Constraints](26-RISK-RAID-CONSTRAINTS.md)
- **Current Template (`doc_id`):** `TPL-27` : `27-SUNSET-MIGRATION.md`
- **Next Document (`next_doc`):** [TPL-01 Intent Ledger (Cycle Origin) ->](01-INTENT.md)
<!-- smard-doc-chain:end -->
