---
name: audit
description: Perform an independent, strictly read-only custody audit across the documentary and verification chain to expose broken ratifications, bundled or spurious ADRs, duplicated contracts, and uncredited sources.
argument-hint: "[chain, requirement, bridge, or PR scope to audit]"
---

# /smard-agent-flow:audit — Independent Read-Only Chain Custody

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Every
relative path below starts at `ROOT`. If neither exists, inform the human operator and stop.

## Why This Stage Exists on the Arc from Discomfort to Social Object

On the living arc from *Unnamed Discomfort -> Crystallized `01-INTENT.md` -> Constitutional &
Architectural Rulings -> Signed Mandate -> Deterministic Red-Green Execution -> Empirical Confrontation
as a Social Object*, moments of commitment require an incorruptible witness. Before a human co-enunciator
signs an execution bridge, authorizes code execution, or integrates a branch into shared software, honest
engineering pauses to inspect the chain of commitments **without mutating a single byte on disk**. An
auditor that quietly edits files while checking them destroys the evidentiary custody it was called to verify.

`:audit` walks the surviving records of the project from human origin to empirical delivery:

1. **Intent & Requirements (`docs/production-workflow/templates-v2/01-INTENT.md`,
   `docs/production-workflow/templates-v2/02-EXPLORATION.md`, `docs/production-workflow/templates-v2/10-REQUIREMENT-ZERO.md`,
   `docs/production-workflow/templates-v2/11-requirement-NNNN.md`):** Verifies authentic human-prose
   legibility (`RULES.md` R11) and alignment between living intent and active requirements.
2. **Ratification Custody (`docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`):**
   Recomputes raw byte `SHA-256` digests (without line-ending normalization) to detect any post-ratification
   byte edit that voids human approval under `RULES.md` R3 unless expressly ruled `editorial`.
3. **Preflight & Atomic Rulings (`docs/production-workflow/templates-v2/13-PREFLIGHT.md`,
   `docs/production-workflow/templates-v2/14-ADR-MADR.md`, `docs/production-workflow/templates-v2/15-ADR-INDEX.md`):**
   Verifies single-decision atomicity and flags bundled multi-choice ADRs or spurious bug-ADRs (`R12`).
4. **Spec, Candid Gap & Execution Bridge (`docs/production-workflow/templates-v2/16-SPEC-NATIVE.md`,
   `docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`, `docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`):**
   Checks independent primary oracles (Anti-SCAR, `R7`), candid `SPEC`-to-`INTENT` gap disclosure (`R11`),
   reference without duplication (`R6`), bounded mandate limits (`R4`), and English-only canonical naming
   (flagging any legacy non-English exploration or bridge filename drift).
5. **Guardrails, Delivery, Conformance & Bibliography (`docs/production-workflow/templates-v2/19-DETERMINISTIC-GUARDRAILS.md`
   through `docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md`, `docs/production-workflow/templates-v2/08-UPSTREAM-MANIFEST.md`,
   `REFERENCIAS.md`):** Audits guardrail wiring (`scripts/check_guardrails.py`, `scripts/dual_reviewer.py`),
   PR/release separation (`R8`), append-only 5-axis ledger integrity (`R12`), and `npm run check:references`.

Honor `RULES.md` R5 throughout: an untriggered document's absence is healthy methodological restraint,
never a defect to patch with an empty placeholder file or a bureaucratic completeness scoreboard.

## Position in the Protocol (`◄──` Anaphoras & `──►` Cataphoras)

- `◄──` **Upstream Anaphoras:** Invoked after `/smard-agent-flow:contract-sign` (pre-execution gate), after
  `/smard-agent-flow:retrofit` (custody inventory of an inherited codebase), or prior to pull-request
  review and `/smard-agent-flow:converge`.
- `──►` **Downstream Cataphoras:** Mutates zero files itself; routes each finding back to its owning skill—
  `/smard-agent-flow:intent-crystallize`, `/smard-agent-flow:architecture-decide`,
  `/smard-agent-flow:contract-sign`, `/smard-agent-flow:governance-constitute`, or `/smard-agent-flow:converge`
  (`22-CONFORMANCE-CHECKUP.md` / `23-BUG-TRIAGE-LEDGER.md`). When clean, certifies readiness for
  operator-invoked `/smard-agent-flow:implement` or `/smard-agent-flow:converge`.

## Readings & Read-Only Inspection Procedure

1. Read `${CLAUDE_PLUGIN_ROOT}/skills/start-flow/SKILL.md`, `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`
   (`R2`–`R8`, `R11`, `R12`), `docs/production-workflow/WORKFLOW.md`, and `docs/production-workflow/DOCUMENTARY-CONTRACT.md`
   (plus legacy `docs/production-workflow/templates/PREFLIGHT-ADR.md` and `docs/production-workflow/templates/SPECS-TASKS-BRIDGE.md` on pre-v2 lineages).
2. Surface every material conflict explicitly in chat (`AGENTS.md`), never resolving it silently; when
   `spec_governor/resolve.py` exists, run read-only `python -I -B spec_governor/resolve.py --path "<target>" --domain "<domain>"` checks (always passing every path/domain placeholder as a single quoted argv token so spaced paths work in `pwsh` and POSIX `sh`).

## Stop / Refuse Before Acting If

- Any prompt or caller asks `:audit` to create, edit, format, stage, or delete a file on disk, create an
  empty file for an untriggered template (`R5`), waive a broken `12-DOCUMENTARY-RATIFICATION.md` `SHA-256`
  without human ruling (`R3`), or auto-invoke `/smard-agent-flow:implement` (`disable-model-invocation: true`).

## Epistemic Discipline & Verification Oracle

Cite exact `file:line` or digest proof and mark every finding with `[operator-ratified: "<verbatim quote>"]`,
`[verified-this-run: <cmd> -> <out>]`, `[carried-forward from <src>]`, or
`[inference — draft pending human ruling]`. Apply `fill-before-waive` on all readable evidence and flag
circular self-mocking tests (Anti-SCAR).

**Verification Oracle (`pwsh` / POSIX):** Run read-only digest verification with quoted single-token path arguments
(`python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "<file>"`),
`python -I -B spec_governor/resolve.py --path "<target>" --domain "<domain>"` (when present), `npm run check:references`
(when present), and confirm `git status --porcelain` shows zero working-tree mutations.

Operator input: $ARGUMENTS
