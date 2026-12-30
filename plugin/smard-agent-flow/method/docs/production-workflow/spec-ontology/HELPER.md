<!--
Version: 0.9.0-dev
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Added v0.9.0 quick reference covering 7 commands, 14 pipeline skills, 16 ontological roles, and 10 how-to guide slots
Copyright: 2026 Sean Mardem and SMard Labs®️
-->

# SMard Agent Flow v0.9.0: Quick Reference Helper

Compact offline guide to the seven CLI helpers, fourteen skill roster entries, sixteen ontological specification roles, and ten transversal how-to guides. Follow `RULES.md` (`R1` to `R12`) and `docs/production-workflow/spec-ontology/INDEX.md` as the governing contracts.

## 1. Seven Helper Commands

| Command | Purpose | Primary Output / Gate |
| :--- | :--- | :--- |
| `specs-help` | Print this command, skill, role, and guide summary offline | Console summary (`exit 0`) |
| `specs-guides` | List the 16 role guides and 10 transversal how-to guides | Indexed catalog (`exit 0`) |
| `specs-grill` | Launch one-axis-at-a-time ontological interview with Seven-Option Minimum Repertoire (`RULES.md` R2) | Structured options; zero pre-selected boxes |
| `specs-explain` | Resolve governing `.sdd` authority (`Owns`, `Can modify`, `Forbids`) before edits | Scoped authority report (`exit 0` or conflict) |
| `specs-size` | Estimate functional change scope (COSMIC E/X/R/W and caller fan-in) before slicing PRs | Scope report for micro-PR sizing |
| `specs-doctor` | Run local readiness diagnostics (mirrors, UTF-8, guardrails, index, `v090_guards.py`) | Diagnostic checklist (`exit 0` when healthy) |
| `specs-promote` | Promote a `-DRAFT` artifact under Mechanism 3A human consent | Local password dialog (interactive terminal fallback) + open JSON receipt (`utc`, `nonce`, `sha256`) |

`specs-promote` strictly requires human presence via the local password window (or interactive human terminal fallback when no GUI is active) and emits an auditable JSON receipt recording UTC timestamp, random nonce, and raw byte `SHA-256`.

## 2. Fourteen-Skill Pipeline Roster

Pipeline stages (`01` through `10`) plus three transversal skills and one compatibility alias:

| Stage / Slot | Skill | Role |
| :--- | :--- | :--- |
| `01` | `01-start-flow` (`start-flow`) | Entry gate, workspace maturity check, and state-aware router |
| `02` | `02-explore` (`explore`) | Accompanied exploration, unified brainstorming (Decision 2A), and Intent Certification (`F1`) |
| `03` | `03-governance-constitute` (`governance-constitute`) | Repository constitution, principle derivation, and baseline inventory |
| `04` | `04-retrofit` (`retrofit`) | Read-only brownfield archaeology and retroactive spec baseline |
| `05` | `05-intent-crystallize` (`intent-crystallize`) | Founding or amending `01-INTENT.md` and `10-REQUIREMENT-ZERO.md` |
| `06` | `06-architecture-decide` (`architecture-decide`) | Preflight scrutiny and atomic rule-level ADRs (`R12`) |
| `07` | `07-specs-forge` / `contract-sign` (alias) | Native specs, `REQUIREMENT.md` gap disclosure, and bounded execution bridge |
| `08` | `08-audit` (`audit`) | Read-only custody audit across intent, ADR, spec, task, and evidence |
| `09` | `09-implement` (`implement`) | Human-invoked Red-Green execution inside a ratified bridge slice |
| `10` | `10-converge` (`converge`) | Empirical delivery review, conformance checkup, and 5-axis triage ledger |
| Transversal | `coordinate` | Multi-session resumption, situation report, and coordinator election |
| Transversal | `handoff-ledger` | Pre-compaction continuity ledger (`sledge-handoff.md`, `DIAMOND.md`) |
| Transversal | `rewrite-clear` | Plain technical English and literal Portuguese rewrite (`"Esclareça!"`) |

`contract-sign` remains active as the compatibility alias for slot `07` so existing prompts and workflows keep resolving cleanly.

## 3. Sixteen Ontological Specification Roles

See [INDEX.md](./INDEX.md) for placement rules and authority invariants:

1. `specs-root-project` · 2. `specs-repository` · 3. `specs-package` · 4. `specs-library`
5. `specs-module` · 6. `specs-feature` · 7. `specs-service` · 8. `specs-api`
9. `specs-adapter` · 10. `specs-ui-component` · 11. `specs-model` · 12. `specs-job`
13. `specs-event` *(new in v0.9.0, see [specs-event.md](./specs-event.md))* · 14. `specs-policy` · 15. `specs-plugin` · 16. `specs-mcp`

## 4. Ten Transversal How-To Guides (Planned Slots `01` to `10`)

Clean-room guides scheduled under `docs/production-workflow/spec-ontology/how-to/` in upcoming v0.9.0 documentation PRs:

| # | Guide File | Focus |
| :--- | :--- | :--- |
| `01` | `how-to/01-sections-and-grammar-reference.md` | All `.sdd` sections, precedence rules, and comment hygiene |
| `02` | `how-to/02-incremental-brownfield-and-legacy-triage.md` | 2D legacy triage matrix preventing accidental bugs becoming `Must` |
| `03` | `how-to/03-refactoring-moves-splits-and-retirement.md` | Refactor-vs-behavior gate, spec co-moves, and clean retirement |
| `04` | `how-to/04-backwards-compatibility-and-deprecation.md` | Deprecation state machine and zero-caller removal check |
| `05` | `how-to/05-security-authz-privacy-and-idempotency.md` | AuthZ dimensions, error redaction, and idempotency guards |
| `06` | `how-to/06-edge-cases-observability-and-performance.md` | Anti-silent-fallback invariants, telemetry PII, and load bounds |
| `07` | `how-to/07-design-smells-and-boundary-encapsulation.md` | Avoiding god-units, ADR pushdown, and owner-vs-caller tests |
| `08` | `how-to/08-pre-edit-explain-plan-and-re-resolution.md` | `specs-explain`, overlap checks, and mid-session re-resolution |
| `09` | `how-to/09-testing-negative-constraints-and-coverage.md` | Clause-level negative coverage and honest skipped-check tables |
| `10` | `how-to/10-troubleshooting-and-harness-smoke-tests.md` | Conflict triage and cross-harness canary smoke verification |
