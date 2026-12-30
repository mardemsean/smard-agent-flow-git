---
name: architecture-decide
description: Deliberate on rule-level architectural choices after a requirement is ratified, separating risk-proportional preflight scrutiny from single-decision atomic ADRs before contracting specs or tasks.
argument-hint: "[ratified requirement and rule-level architectural fork]"
---

# /smard-agent-flow:architecture-decide: Constitutional Judgment & Preflight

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

## Adversarial Council Record and Accepted ADR Byte Immutability

High-impact structural forks require an adversarial record on disk beside the ruling, and an accepted
ruling must survive as immutable, byte-verifiable history:

1. **Mandatory Adversarial Council Record (`<adr-slug>.council.md`):** Required before presenting an ADR for
   human `Accepted` ratification whenever the decision changes substrate, runtime, or upstream engine; alters a
   public protocol, API contract, or persistent data schema; crosses a trust, security, or privilege boundary;
   introduces irreversible or costly-to-reverse state migration; or binds multiple modules and `Applies To`
   globs with wide blast radius. Let `<adr-slug>` be the ADR filename stem: for example, ADR
   `docs/decisions/ADR-004-event-store.md` pairs with `docs/decisions/ADR-004-event-store.council.md` in the
   same directory. Persist that file alongside the ADR and record at minimum:
   - Target ADR path, the exact reviewed ADR draft byte `SHA-256`, the date, and the adversarial lenses applied
     (contrarian alternative, security and custody, operations and reversibility, and intent fidelity).
   - The strongest steel-manned rejected alternative, the strongest honest argument for rejecting the ADR
     outright, and concrete failure scenarios at `T+1 week` and `T+6 months`.
   - Numbered objections and minority dissents with explicit disposition per objection (`accepted-change`,
     `mitigated`, `rejected-with-reason`, or `open`), supporting evidence tags, and residual risk. No unresolved
     `P0` or `P1` objection may advance to a ratification request without an explicit human ruling quoted in chat.
   - Cross-references to the ADR `Reconsider When` triggers and to `15-ADR-INDEX.md` (`Applies To` globs).
   Keep the ADR itself `Proposed` (`draft`) while council review and human ratification are pending. The council
   file is adversarial evidence only: it never marks an ADR `Accepted`, never injects `resume` or `approve`
   (`R3`), and never waives `12-DOCUMENTARY-RATIFICATION.md` byte `SHA-256` custody. If the ADR draft changes
   after a council pass, append or update a dated review round in `<adr-slug>.council.md` with the new reviewed
   digest so no review refers to stale bytes. A successor ADR receives its own `<new-adr-slug>.council.md`;
   never overwrite a historical council record.
2. **Byte Immutability of an Accepted ADR:** Once an ADR is ratified `Accepted` with a matching
   `12-DOCUMENTARY-RATIFICATION.md` `SHA-256` receipt, **every raw byte of that file is immutable**. Never edit
   its body, frontmatter, `Status:` line, whitespace, or line endings in place, and never apply a direct typo
   fix, clarification, or deprecation note to it. Any later change, correction, narrowing, extension, or reversal
   must be issued as **a new atomic ADR** (`ADR-NNNN-<new-slug>.md`, exactly one decision under `RULES.md` R12) that:
   - declares the explicit field `Supersedes: ADR-NNNN` (using the exact identifier of the superseded ADR, for
     example `Supersedes: ADR-0004` or `Supersedes: ADR-004`) and fills the `### Supersedes` section of
     `14-ADR-MADR.md` naming the prior ruling and the precise rule replaced;
   - carries its own `<new-adr-slug>.council.md` review and obtains fresh human ratification of its own raw byte
     `SHA-256` in `12-DOCUMENTARY-RATIFICATION.md` before becoming binding;
   - updates `15-ADR-INDEX.md` to record the supersession link and successor reference **without modifying a
     single byte of the superseded ADR file**, so the historical ADR continues to match its sealed ratification
     digest forever (record the old ADR as `Superseded` in the index, never by rewriting the old file).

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
- A high-impact structural ADR is presented for `Accepted` ratification without `<adr-slug>.council.md` matching
  the current ADR draft `SHA-256`, an unresolved `P0`/`P1` council objection is hidden, or an already ratified
  `Accepted` ADR is edited in place instead of superseded by a new atomic ADR carrying `Supersedes: ADR-NNNN`
  and fresh human ratification (`R3`, `R12`).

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
Additionally run read-only `git diff --exit-code -- "<accepted-adr-path>"` for every cited `Accepted` ADR to
prove zero byte drift since its ratified baseline, verify that `<adr-slug>.council.md` cites the current draft
digest, and confirm each superseding ADR contains `Supersedes: ADR-NNNN` while its predecessor's recomputed
`SHA-256` still equals the original ratification receipt.

Operator input: $ARGUMENTS
