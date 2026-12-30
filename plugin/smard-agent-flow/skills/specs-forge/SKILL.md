---
name: specs-forge
description: Draft quarantined specifications under specs/drafts/<name>-DRAFT.md using the 7 specs-* helper commands and 5-lens blind Gate 3 review without self-promotion.
argument-hint: "[specification target, ontological role, or draft path]"
---

# /smard-agent-flow:specs-forge: Quarantined Specification Forging

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Every relative path below starts at `ROOT`.

## Purpose and Quarantine Law

`specs-forge` creates and refines technical and ontological specifications safely inside quarantine (`specs/drafts/<name>-DRAFT.md`) before human promotion unlocks implementation. It enforces `RULES.md` `R1`, `R2`, `R3`, `R6`, `R7`, `R11`, and `R12`, keeping drafting strictly separate from commitment.

1. **Quarantined Birth:** Write every new or revised specification as `specs/drafts/<name>-DRAFT.md` (with sibling `.sdd` draft where applicable). Never write straight into promoted `specs/<name>.md` or `docs/specs/<subject>.specs-<role>.md`.
2. **Zero Agent Self-Promotion (`R3`):** Agents cannot run `specs-promote`, cannot strip `-DRAFT`, cannot open the human local password window, and cannot fabricate a promotion receipt.
3. **Human-Readable Rigor (`R11`):** Keep table cells `<= 28` words and `<= 200` characters, tag visual artifacts with `data-smaf-audience` (`commercial-product`, `personal-operator-report`, or `headless-cli`), and ground every interface in measured evidence separated from estimates.

## Seven Helper Commands (`docs/production-workflow/spec-ontology/HELPER.md`)

Run only the helpers needed for the active task:

| Command | Role in Forging | Key Output |
| :--- | :--- | :--- |
| `specs-help` | Print offline command, skill, role, and guide summary | Console summary (`exit 0`) |
| `specs-guides` | List the 16 ontological role guides and 10 how-to guides | Indexed catalog (`exit 0`) |
| `specs-grill` | Run one-axis-at-a-time interview with at least 7 real options (`R2`, zero pre-checked boxes) | Structured option table or finite-domain note |
| `specs-explain` | Resolve governing `.sdd` authority (`Owns`, `Can modify`, `Forbids`) before edits | Scoped authority report |
| `specs-size` | Estimate functional change scope (COSMIC E/X/R/W and fan-in) before slicing PRs | Micro-PR sizing report |
| `specs-doctor` | Check local readiness (mirrors, UTF-8, guardrails, index, `v090_guards.py`) | Diagnostic checklist |
| `specs-promote` | **Human-only** Mechanism 3A promotion (local password dialog with interactive terminal fallback) | Atomic move + open `SHA-256` JSON receipt |

## Stepwise Forging Workflow

1. **Verify Upstream Readiness:** Confirm `intent_certification_receipt` is distinct from `"pending"` (`F1`), read `01-INTENT.md`, applicable `Accepted` ADRs, and `spec-ontology/INDEX.md`, and run `specs-explain` for every affected path.
2. **Clarify Forks (`R2`, `F2`):** When a specification faces open design choices, use `specs-grill` to present one justified primary proposal plus at least six real alternatives (or state a transparent finite-domain justification), separating measured data from estimates.
3. **Draft in Quarantine:** Write `specs/drafts/<name>-DRAFT.md` with explicit `Accepts`, `Returns`, `Raises`, `Handles`, `Must`, `Must not`, `Done when`, and `Scenario` clauses, plus `F6-a/b/c` invariants (SOTA human comments, `<= 50` effective LOC per function, zero mutable global state).
4. **Size and Validate:** Run `specs-size`, `specs-doctor`, and `python -I -B spec_governor/v090_guards.py` (when `spec_governor/` exists) before requesting Gate 3 review.

## Gate 3 Collective Blind Review in Five Lenses

Before asking the human operator to run `specs-promote`, evaluate the finished `-DRAFT` package independently across **five blind lenses** (each lens writes its verdict before seeing peer findings):

1. **Format:** Schema validity, frontmatter completeness, UTF-8 without BOM, LF line endings, cell ceilings (`<= 28` words / `<= 200` chars), and link integrity.
2. **Security:** Trust boundaries, authorization rules, least privilege, secret redaction, path/symlink safety, and absence of untrusted-input bypasses.
3. **Contracts:** Exhaustive `Accepts`/`Returns`/`Raises`/`Handles` clauses, idempotency, error translation, acyclic `Depends on`/`Forbids`, and zero duplicate prose (`R6`).
4. **Interface (UI):** `data-smaf-audience` compliance (`commercial-product` sober neutral light/dark with zero personal neon), sticky `14px..24px` font controls where human UI applies, and SVG/headless prototype checks.
5. **Tests:** Real independent oracles, negative-constraint assertions, Red-Green coverage mapped 1:1 to `Done when` and `Scenario`, and explicit skipped-check disclosures.

Require `0` unresolved `P0` through `P2` findings across all five lenses, then hand the dossier to the human operator for personal **Mechanism 3A** `specs-promote` and subsequent routing to `/smard-agent-flow:specs-contract-sign`.

## Stop / Refuse Before Acting If

- Upstream intent lacks `intent_certification_receipt` (`F1`), or an unruled architectural fork awaits an atomic ADR in `/smard-agent-flow:architecture-decide`.
- Any step asks the agent to execute `specs-promote`, bypass quarantine, strip `-DRAFT`, or edit `promoter_verifier.json`.
- Any draft embeds secrets, `.env` values, raw personal workstation paths, or circular mock-only acceptance checks (`R7`).

## What This Skill Does Not Do

- Does not promote `-DRAFT` artifacts, create cryptographic receipts, or grant implementation authority (`R3`).
- Does not invoke `/smard-agent-flow:implement` or modify production source files.

Operator input: $ARGUMENTS
