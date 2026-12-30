---
name: contract-sign
description: Backward-compatible v0.8.1 alias redirecting new Gate 3 signing workflows to /smard-agent-flow:specs-contract-sign while preserving F1..F7-c contract gates.
argument-hint: "[ratified requirement, active ADRs, and execution scope]"
---

# /smard-agent-flow:contract-sign: Compatibility Alias for specs-contract-sign

> **Compatibility Alias (v0.9.0):** `contract-sign` remains active so existing v0.8.1 prompts and workflows continue to resolve cleanly. For all new flows, invoke `/smard-agent-flow:specs-forge` to draft quarantined specifications (`specs/drafts/<name>-DRAFT.md`) and `/smard-agent-flow:specs-contract-sign` to verify the Mechanism 3A open `SHA-256` receipt and emit the immutable `18-SPECS-TASKS-BRIDGE.md`.

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Every
relative path below starts at `ROOT`. If neither exists, inform the human operator and stop.

## Why This Stage Exists on the Arc from Discomfort to Social Object

On the living arc from *Unnamed Discomfort -> Crystallized `01-INTENT.md` -> Constitutional &
Architectural Rulings -> Signed Mandate -> Deterministic Red-Green Execution -> Empirical Confrontation
as a Social Object*, this stage governs the passage from deliberation to delegated work. Once human intent
is ratified and architectural rules are settled, a familiar illusion tempts software teams: writing a
narrow task list, watching unit checks turn green on a partial slice, and treating those green lights as
proof that the human work is finished.

To preserve authorial honesty and clear enunciative responsibility (`RULES.md` R4, R6, R7, R11),
contracting separates execution into three distinct, non-duplicative instruments:

1. **Verifiable Feature Specifications (`docs/production-workflow/templates-v2/16-SPEC-NATIVE.md`):**
   Behavioral and negative-case acceptance criteria bound explicitly to governing ADRs and anchored in
   **independent primary oracles**—real engines, parsers, schemas, or physical invariants—rather than
   circular self-tests that merely echo an agent's own mocks (Anti-SCAR).
2. **Candid Spec-to-Intent Gap Disclosure (`docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`):**
   Authored as `./REQUIREMENT.md` in the product repository, this human-prose ledger states candidly
   everything that still separates the current approved `SPEC` from the full horizon of
   `docs/production-workflow/templates-v2/01-INTENT.md`, naming explicit `PHASE-DEFERRED` boundaries so
   green checks on an intermediate slice never feign product completion (`R11`).
3. **Execution Bridge & Bounded Autonomy Mandate (`docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`):**
   Maps ratified requirements to the executor's canonical specs and tasks **by reference, never by copying
   prose** (`R6`), exposes uncovered commitments, reserves non-delegable human decisions (merges, remote
   visibility, budget, license, ADR acceptance), and binds the **bounded autonomy mandate** (`R4`:
   authorized paths, retry/cost ceilings, PR slicing, and interrupt triggers), sealed via
   `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`. Use legacy
   `docs/production-workflow/templates/SPECS-TASKS-BRIDGE.md` and
   `docs/production-workflow/templates/DOCUMENTARY-RATIFICATION.md` only on pre-v2 repositories.

## Position in the Protocol (`◄──` Anaphoras & `──►` Cataphoras)

- `◄──` **Upstream Anaphoras:** Enters from ratified requirements in `/smard-agent-flow:intent-crystallize`,
  accepted atomic rulings in `/smard-agent-flow:architecture-decide`, baseline reconstruction in
  `/smard-agent-flow:retrofit`, or `BREACH` / scope-remediation cycles returning from
  `/smard-agent-flow:converge`. If specification surfaces an unruled architectural fork, step back to
  `/smard-agent-flow:architecture-decide` rather than smuggling a hidden rule into a task list.
- `──►` **Downstream Cataphoras:** Route new Gate 3 drafting to `/smard-agent-flow:specs-forge` and receipt-backed signing to `/smard-agent-flow:specs-contract-sign` (preserving `F1` through `F7-c` gates). Once the human co-enunciator ratifies the spec, gap ledger, and bridge
  in `12-DOCUMENTARY-RATIFICATION.md`, route first to `/smard-agent-flow:audit` for read-only pre-execution
  custody verification. Because `/smard-agent-flow:implement` carries `disable-model-invocation: true`,
  never trigger it autonomously; instruct the human operator explicitly how to invoke
  `/smard-agent-flow:implement [bridge path and ratified task slice]`.

## Readings & Visible Elaboration Contract

1. Read `${CLAUDE_PLUGIN_ROOT}/skills/start-flow/SKILL.md`, `AGENTS.md` (*Record Spec-to-Intent gap* and
   *Specify or delegate*), `RULES.md` (`R2`, `R3`, `R4`, `R6`, `R7`, `R11`), `docs/production-workflow/WORKFLOW.md`,
   `docs/production-workflow/DOCUMENTARY-CONTRACT.md`, and `docs/production-workflow/SPECKIT-ADAPTATION.md`.
2. Read active `01-INTENT.md`, ratified `docs/production-workflow/templates-v2/10-REQUIREMENT-ZERO.md` or
   `docs/production-workflow/templates-v2/11-requirement-NNNN.md`, applicable `Accepted` ADRs,
   `docs/production-workflow/templates-v2/08-UPSTREAM-MANIFEST.md`, and `16-SPEC-NATIVE.md` through `18-SPECS-TASKS-BRIDGE.md`.
3. When `spec_governor/` exists (provisioned by `scripts/bootstrap-smard-repo.ps1`), run
   `python -I -B spec_governor/indexer.py` and `python -I -B spec_governor/resolve.py --path "<target>" --domain "<domain>"`
   so every `16-SPEC-NATIVE.md` conflict table reflects live `Accepted` ADRs and `<= 180` LOC adapter limits.
4. Present each draft spec, `./REQUIREMENT.md` gap matrix, and bridge mandate visibly in chat (`R2`),
   persisting as `draft` until byte-exact `SHA-256` ratification in `12-DOCUMENTARY-RATIFICATION.md` (`R3`).

## Stop / Refuse Before Acting If

- Any upstream requirement or governing ADR lacks an intact `12-DOCUMENTARY-RATIFICATION.md` byte `SHA-256`
  (including post-ratification byte edits without an express human `editorial` ruling, `R3`).
- The bridge copies spec or task prose (`R6`), omits `17-REQUIREMENT-GAP.md` while unbuilt intent remains
  (`R11`), relies on circular mocks without an independent oracle (`R7`), runs unimplemented Spec Kit
  automation, edits engine `state.json`/`inputs.json`, injects `resume`/`approve` (`R3`), or auto-invokes
  `/smard-agent-flow:implement` (`disable-model-invocation: true`).
- The spec omits `RULES.md` R7/R11 visual and code invariants (`F3-a/b/c` `data-smaf-audience` commercial neutral
  zero-neon UI, `<= 28` words / `<= 200` chars per cell, sticky `14px..24px` `2px`-step bar; `F6-a/b/c` SOTA human
  comments, `<= 50` effective LOC/function AST ceiling, `0` mutable globals / generic `AppState` / `static mut`).

## Epistemic Discipline & Verification Oracle

Tag every coverage row, gap entry, and mandate limit with `[operator-ratified: "<verbatim quote>"]`,
`[verified-this-run: <cmd> -> <out>]`, `[carried-forward from <src>]`, or
`[inference — draft pending human ruling]`. Apply `fill-before-waive` before deferring any criterion,
recording every deferral explicitly as `PHASE-DEFERRED` in `17-REQUIREMENT-GAP.md`.

**Verification Oracle (`pwsh` / POSIX):** Confirm zero copied spec/task bodies in `18-SPECS-TASKS-BRIDGE.md`
(`R6`), record exact byte digests with quoted single-token path arguments via `python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "<file>"`,
and verify `python -I -B spec_governor/indexer.py` and `python -I -B spec_governor/v090_guards.py` exit `0` when `spec_governor/` is present.

Operator input: $ARGUMENTS
