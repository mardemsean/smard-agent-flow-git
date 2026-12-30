---
name: architecture-decide
description: Deliberate on rule-level architectural choices after a requirement is ratified, separating risk-proportional preflight scrutiny from single-decision atomic ADRs before contracting specs or tasks.
argument-hint: "[ratified requirement and rule-level architectural fork]"
---

# /smard-agent-flow:architecture-decide — Constitutional Judgment & Preflight

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Every
relative path below starts at `ROOT`. If neither exists, inform the human operator and stop.

## Why This Stage Exists on the Arc from Discomfort to Social Object

On the living arc from *Unnamed Discomfort -> Crystallized `01-INTENT.md` -> Constitutional &
Architectural Rulings -> Signed Mandate -> Deterministic Red-Green Execution -> Empirical Confrontation
as a Social Object*, this chapter opens right after human intent is ratified as a requirement and before
anyone writes behavioral specs or delegates code changes. Here engineering confronts structural forks—
choices of substrate, protocol, state boundary, or upstream engine—that outlive any single pull request.

Under `RULES.md` R11 and R12, a serious engineering archive protects human deliberation through two
distinct acts of architectural reasoning rather than one crowded planning form:

1. **Risk-Proportional Preflight Scrutiny (`docs/production-workflow/templates-v2/13-PREFLIGHT.md`):**
   Before betting the codebase on a rule, co-enunciators test candidate options against real constraints,
   reversibility, and temporal failure horizons (`T+1 week`, `T+6 months`). When a premise lacks evidence,
   preflight routes honestly to an empirical spike or back to requirement revision instead of guesswork.
2. **Single-Decision Atomic Rulings (`docs/production-workflow/templates-v2/14-ADR-MADR.md`):** Each
   constitutional choice lives in its own `ADR-00X-<slug>.md` file and is indexed with `Applies To` file
   globs in `docs/production-workflow/templates-v2/15-ADR-INDEX.md`. Bundling multiple choices into one
   sprawling document hides accountability: when three decisions share one signature, later readers cannot
   tell which premise failed, supersede one rule cleanly without unsettling others, or bind file globs.

An ADR exercises **rule-level, constitutional judgment** ($R \mapsto R'$ governing an entire class of
future artifacts). An ordinary bug, broken link, crooked frame, or local regression that violates an
already-ratified rule is an **instance-level conformance defect**—it never deserves an ADR and belongs in
`/smard-agent-flow:converge` (`docs/production-workflow/templates-v2/22-CONFORMANCE-CHECKUP.md` and
`docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md`). Consult legacy
`docs/production-workflow/templates/PREFLIGHT-ADR.md` only when revising a pre-v2 combined record.

## Position in the Protocol (`◄──` Anaphoras & `──►` Cataphoras)

- `◄──` **Upstream Anaphoras:** Enters strictly from a ratified requirement
  (`docs/production-workflow/templates-v2/10-REQUIREMENT-ZERO.md` or `11-requirement-NNNN.md` sealed by
  `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`) established in
  `/smard-agent-flow:intent-crystallize` or recovered in `/smard-agent-flow:retrofit`, or from an
  `UNDERSPECIFIED` rule-boundary escalation returned by `/smard-agent-flow:converge`. If human intent
  itself remains unsettled, step back to `/smard-agent-flow:explore` or `/smard-agent-flow:intent-crystallize`.
- `──►` **Downstream Cataphoras:** Once the human authority ratifies each atomic `ADR-00X-<slug>.md` as
  `Accepted` and updates `15-ADR-INDEX.md`, advance to `/smard-agent-flow:contract-sign` to bind those
  rulings into verifiable behavioral specs, candid gap disclosure, and a bounded execution bridge.

## Readings & Visible Elaboration Contract

1. Read `${CLAUDE_PLUGIN_ROOT}/skills/start-flow/SKILL.md`, `AGENTS.md` (*Take an architectural decision*),
   `METHODOLOGY.md`, `RULES.md` (`R2`, `R3`, `R5`, `R6`, `R11`, `R12`), and `docs/production-workflow/DOCUMENTARY-CONTRACT.md`.
2. Read the ratified requirement, active ADRs, `docs/production-workflow/templates-v2/08-UPSTREAM-MANIFEST.md`
   (*call > copy > adapt > write new*), `REFERENCIAS.md` (crediting every consulted or rejected upstream at
   first contact), `13-PREFLIGHT.md`, `14-ADR-MADR.md`, and `15-ADR-INDEX.md`.
3. Present each proposed preflight and atomic ADR visibly in chat first (`R2`)—exposing forces, rejected
   options, trade-offs, `Applies To` globs, and reconsider triggers—and persist strictly as `Proposed`
   (`draft`) until human ratification in `12-DOCUMENTARY-RATIFICATION.md` (`R3`).
4. When `spec_governor/indexer.py` (provisioned by `scripts/bootstrap-smard-repo.ps1`) exists in the target
   repository, refresh the SQLite FTS5 governance index after ratification via `python -I -B spec_governor/indexer.py`.
   Advisory drift tools never substitute human `Accepted` ratification (`R3`).

## Stop / Refuse Before Acting If

- No ratified requirement with an intact `12-DOCUMENTARY-RATIFICATION.md` byte `SHA-256` governs the fork,
  or a post-ratification byte edit voided approval without an express human `editorial` ruling (`R3`) —
  stop and route to `/smard-agent-flow:intent-crystallize` or `/smard-agent-flow:retrofit`.
- The proposal bundles two or more distinct choices into one ADR, writes an ADR for an instance defect
  (`R12`), self-marks an ADR `Accepted`, injects `resume`/`approve` (`R3`), or edits product code.
- Upstream `intent_certification_receipt` is still `"pending"` (`F1`); the option matrix omits Persuasion by
  Clarification and Seven-Option Minimum Repertoire (`F2`: `>= 7` viable options or explicit finite-domain
  justification, measured vs. estimated evidence, benefit/cost/risk, `0` pre-selected checkboxes); or an HTML
  decision menu is emitted before `BUS-D` deduplication completes (`F7-b`).

## Epistemic Discipline & Verification Oracle

Tag every material assertion with `[operator-ratified: "<verbatim quote>"]`,
`[verified-this-run: <cmd> -> <out>]`, `[carried-forward from <src>]`, or
`[inference — draft pending human ruling]`. Apply `fill-before-waive` against primary upstream sources
(`08-UPSTREAM-MANIFEST.md`, `REFERENCIAS.md`, Anti-SCAR) and note deferred scope for
`docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`.

**Verification Oracle (`pwsh` / POSIX):** Verify single-decision atomicity, `Proposed` draft state until
exact byte `SHA-256` ratification (`python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" <adr>`),
`python -I -B spec_governor/indexer.py`, `python -I -B spec_governor/v090_guards.py` (and
`python -I -B scripts/check_guardrails.py` if present) exiting `0`,
and `npm run check:references` exiting `0` in a method clone.

Operator input: $ARGUMENTS
