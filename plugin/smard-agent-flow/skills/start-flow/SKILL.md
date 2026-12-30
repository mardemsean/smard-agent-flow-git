---
name: start-flow
description: Entry gate and directional state-aware router of the smard-agent-flow-git method (Discomfort -> INTENT -> Social Object). Inspects actual workspace maturity, resolves the canonical method ROOT, and routes co-enunciators to the pertinent skill and documentary contract without premature ceremony.
---

# /smard-agent-flow:start-flow — Entry Gate and State-Aware Router

Software begins long before a repository has a name or a task runner has a ticket. It begins when a person notices
a concrete discomfort with how things stand, explores whether anything should be built at all, crystallizes an
authorial *INTENT*, settles rule-level architectural trade-offs, signs a bounded mandate for deterministic
Red-Green execution, and finally confronts the delivered artifact in lived practice as a Social Object.

This chapter is the front porch of `mardemsean/smard-agent-flow-git`. Rather than forcing every visitor through a
rigid checklist (`RULES.md` R1, R5) or maintaining a duplicate policy (`RULES.md` R6),
`/smard-agent-flow:start-flow` opens the canonical method texts at `ROOT`, inspects the actual files and Git state
on disk, and directs human and agent co-enunciators to the chapter that matches real project maturity.

- Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Canonicalize any configured root, reject relative `..` traversal or symlink/junction escapes, verify that `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, and `INDEX.md` are regular files beneath that canonical directory, and fall back to the packaged copy (or inform the operator and stop if neither validates) without improvising rules.
- **Public canonical repository:** `mardemsean/smard-agent-flow-git`.
- **Intertextual position (`◄──` & `──►`):** `◄──` Entered from `/smard-agent-flow`, resumed on cold start via `/smard-agent-flow:handoff-ledger` or `/smard-agent-flow:coordinate`, or re-entered after `/smard-agent-flow:rewrite-clear` restores intelligible prose; `──►` dispatches forward to the exact lifecycle chapter below that matches observed workspace maturity.

## 1. Mandatory First Reading at `ROOT`

Before proposing or routing an action, read in order: `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, and `INDEX.md`.
Expose any material conflict between canonical sources or local project rules explicitly to the human
co-enunciator; never resolve a normative conflict in silence.

## 2. State-Aware Routing Across the Method Arc

Inspect the target workspace first (`git status --short` and existing records) so routing follows observed reality:

| Observed workspace state or human request | Route to chapter | Canonical readings and `templates-v2` records at `ROOT` |
| --- | --- | --- |
| Raw doubt, unnamed discomfort, open tension, or request for maieutic questioning | `/smard-agent-flow:explore` | `docs/production-workflow/WORKFLOW.md`, `docs/production-workflow/prompts/accompanied-exploration.md`, `docs/production-workflow/templates-v2/02-EXPLORATION.md`, `docs/production-workflow/templates-v2/03-WHY-AND-MISSION.md`, `docs/production-workflow/templates-v2/04-WHAT-PRESPEC.md` |
| Greenfield repository birth, principle derivation, or triggered baseline inventory | `/smard-agent-flow:governance-constitute` | `docs/production-workflow/METHOD-BASELINE.md`, `docs/production-workflow/DOCUMENTARY-CONTRACT.md`, `docs/production-workflow/templates-v2/05-REPOSITORY-CONSTITUTION.md`, `docs/production-workflow/templates-v2/06-AGENTS-GOVERNANCE.md`, `docs/production-workflow/templates-v2/07-CAPABILITIES-INTEGRATIONS.md`, `docs/production-workflow/templates-v2/09-SPEC-GOVERNOR.md` |
| **In-flight or brownfield workspace with uncommitted or undocumented code/specs on disk** | **`/smard-agent-flow:retrofit` (coercive first stop)** | `docs/production-workflow/DOCUMENTARY-CONTRACT.md`, `docs/production-workflow/templates-v2/08-UPSTREAM-MANIFEST.md`, `docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md` |
| Founding or amending authorial *INTENT* and *Requirement Zero* | `/smard-agent-flow:intent-crystallize` | `docs/production-workflow/templates-v2/01-INTENT.md`, `docs/production-workflow/templates-v2/10-REQUIREMENT-ZERO.md`, `docs/production-workflow/templates-v2/11-requirement-NNNN.md`, `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md` |
| Risk preflight or single-decision rule-level architectural ruling (`RULES.md` R12) | `/smard-agent-flow:architecture-decide` | `docs/production-workflow/templates-v2/13-PREFLIGHT.md`, `docs/production-workflow/templates-v2/14-ADR-MADR.md`, `docs/production-workflow/templates-v2/15-ADR-INDEX.md` |
| Drafting quarantined specifications with the 7 `specs-*` commands and 5-lens blind Gate 3 review | `/smard-agent-flow:specs-forge` | `docs/production-workflow/spec-ontology/HELPER.md`, `docs/production-workflow/GATE-BASED-INTERFACE-FIRST-SDLC.md`, `docs/production-workflow/PHASE-D-INTERFACE-FIRST-PROTOTYPING.md` |
| Signing promoted specs under Mechanism 3A (`SHA-256` receipt) into the immutable execution bridge | `/smard-agent-flow:specs-contract-sign` | `docs/production-workflow/templates-v2/16-SPEC-NATIVE.md`, `docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`, `docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`, `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md` |
| Backward-compatible v0.8.1 alias for stabilizing native specs and bounded execution mandate | `/smard-agent-flow:contract-sign` | `docs/production-workflow/SPECKIT-ADAPTATION.md`, `docs/production-workflow/templates-v2/16-SPEC-NATIVE.md`, `docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`, `docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`, `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md` |
| Read-only custody audit of intent -> ADR -> spec -> task -> evidence chain | `/smard-agent-flow:audit` | `REFERENCIAS.md`, `docs/production-workflow/templates-v2/09-SPEC-GOVERNOR.md`, `docs/production-workflow/templates-v2/19-DETERMINISTIC-GUARDRAILS.md` |
| Operator-invoked deterministic Red-Green task execution under a ratified bridge | `/smard-agent-flow:implement` | `docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`, `docs/production-workflow/templates-v2/20-PULL-REQUEST-TEMPLATE.md` (`disable-model-invocation: true`) |
| Empirical confrontation, delivery learning, release `NEWS.md`, and 5-axis Social Object triage | `/smard-agent-flow:converge` | `NEWS.md`, `templates/NEWS.md`, `docs/production-workflow/templates-v2/21-LEARNING-DELIVERY.md`, `docs/production-workflow/templates-v2/22-CONFORMANCE-CHECKUP.md`, `docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md` |
| Multi-session project resumption, situation report, retake plan, or coordinator election | `/smard-agent-flow:coordinate` | `docs/production-workflow/SESSION-MEMORY.md`, `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`, `docs/production-workflow/templates-v2/24-COORDINATE-SITUATION.md` |
| Pre-compaction checkpoint, session passage ledger, or cold-start succession | `/smard-agent-flow:handoff-ledger` | `docs/production-workflow/SESSION-MEMORY.md`, `docs/production-workflow/templates-v2/25-PASSAGE-HANDOFF.md` |
| Opaque reply or dense prose requiring plain technical English and literal Portuguese (`"Esclareça!"`) | `/smard-agent-flow:rewrite-clear` | `RULES.md` (R11) and `reference/ste-rules.md` inside the `rewrite-clear` skill |

Whenever deterministic governance has already been authorized in the target repository, connect routing checks to
the live engines on disk (`scripts/bootstrap-smard-repo.ps1`, `spec_governor/indexer.py`,
`spec_governor/resolve.py`, `scripts/check_guardrails.py`, and `scripts/dual_reviewer.py`).

### Scope Profiles and Gate 1 to Gate 7 Cycle

Select the smallest matching profile from `scope_profiles` in `.smard-guardrails.json`. Profiles size slice budgets and documentary depth only; `secrets_scan`, `gitleaks_required`, `law14_liveness_floor`, and `require_human_ratification` remain strictly `true` in every profile:

| Profile | Max reviewable files | Max changed lines | Typical entry and gate path |
| :--- | :---: | :---: | :--- |
| `localized-fix` | `5` | `200` | Tight bugfix: Gate 1 -> Gate 3 -> Gate 4 -> Gate 5 -> Gate 6 |
| `express` | `10` | `400` | Small scoped addition: Gate 1 -> Gate 3 -> Gate 4 -> Gate 5 -> Gate 6 |
| `security-patch` | `12` | `500` | Security remediation: Gate 1 -> Gate 2 -> Gate 3 -> Gate 4 -> Gate 5 -> Gate 6 |
| `mvp` | `20` | `800` | First end-to-end slice: Gate 1 -> Gate 2 -> Gate 3 -> Gate 4 -> Gate 5 -> Gate 6 |
| `refactor` | `20` | `800` | Behavior-preserving cleanup: Gate 1 -> Gate 3 -> Gate 4 -> Gate 5 -> Gate 6 |
| `feature` | `20` | `800` | Full capability lifecycle: Gate 1 through Gate 7 |

The seven canonical gates (`docs/production-workflow/GATE-BASED-INTERFACE-FIRST-SDLC.md`) align the arc: **Gate 1 (G1): Charter and Root Scope** (problem framing, intent certification, boundaries, and `:retrofit` inventory), **Gate 2 (G2): Requirements and RAID Baseline** (testable functional/NFR budgets, candid gap, and measured vs. estimated RAID), **Gate 3 (G3): Interface-First Lock** (prototypes, 4 surfaces, 5 blind adversarial lenses, and 3A promotion receipt before code), **Gate 4 (G4): Mandate Code and Guardrails** (micro-PR inside promoted `Owns`/`Can modify`, `gitleaks`, Red-Green tests, `F6-a/b/c`, and dual review), **Gate 5 (G5): Custody Audit and Conformance QA** (read-only custody audit, `100%` `Done when`, and 5-axis append-only triage ledger), **Gate 6 (G6): Release Readiness** (version parity, 4-harness smoke install, rollback, and `SHA-256` attestation), and **Gate 7 (G7): Operations, Revisit, and Sunset** (live SLO health, ADR revisit signals, and non-destructive migration/archival).

## 3. Programmatic Speech-Act Gate

Stop / Refuse before acting if:

- `ROOT` cannot be verified on disk from the configured method repository or the packaged method directory;
- The workspace already holds unrecorded implementation code or drifted specs and an action attempts greenfield
  founding instead of routing first through `/smard-agent-flow:retrofit`;
- Any step attempts to write documentation silently (`RULES.md` R2), treat a draft, merge, or green CI run as
  human ratification (`docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`), classify a
  post-ratification byte edit as "merely editorial" without an express human ruling, inject `resume` or `approve`
  autonomously (`RULES.md` R3), file an ADR for an instance-level defect instead of the conformance checkup and
  bug-triage ledger (`RULES.md` R12), or auto-trigger `/smard-agent-flow:implement` without an explicit human
  command (`disable-model-invocation: true`);
- **Antepilot entry gates (`RULES.md` R1, R2, R7, R10, R11):** any attempt to emit stack/crate matrices or
  `04-WHAT-PRESPEC.md` before `intent_certification_receipt` is confirmed (`F1`); offer binary or pre-checked
  menus instead of Persuasion by Clarification and Seven-Option Minimum Repertoire (`F2`, zero pre-selected);
  omit founding code invariants (`F6-a` SOTA human comments, `F6-b` `<= 50` effective LOC/function AST,
  `F6-c` zero mutable globals/generic `AppState`/`static mut`); exceed `F4` single-sentence hygiene (`11..15`
  words, max `25`, final-line question, zero inline `U+0060` to TTS) or `F5` two-word tag format without
  `"Sessão"`/`"Session"`; emit an HTML menu before `BUS-D` completes (`F7-b`); or run `Carbon (Low)` in primary
  interactive chat without explicit human command (`F7-c`).

## 4. Epistemic Provenance and Verification Oracle

Write every assessment for a human co-enunciator (`RULES.md` R11) and mark factual claims with four explicit
provenance tiers:

- `[operator-ratified: "<verbatim quote>"]` — commitment expressly approved by the human authority;
- `[verified-this-run: <cmd> -> <out>]` — primary evidence observed directly on disk or in Git during this turn;
- `[carried-forward from <src>]` — statement inherited from an identified prior record, re-checked before use;
- `[inference — draft pending human ruling]` — agent synthesis or routing proposal awaiting human judgment
  (`fill-before-waive`: ask one direct question rather than guessing reserved choices).

**Verification oracle (cross-platform `pwsh` and POSIX):** before routing, inspect primary disk state directly:

- `git status --short --branch` (when inside a Git worktree, to detect uncommitted brownfield reality);
- `python -I -B scripts/check_guardrails.py` (when `.smard-guardrails.json` is present, to verify active custody);
- `python -I -B spec_governor/v090_guards.py` (when checking `F1`–`F7-c` contractual invariants).

Operator input: $ARGUMENTS
