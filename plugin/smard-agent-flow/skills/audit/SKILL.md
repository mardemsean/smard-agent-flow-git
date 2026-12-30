---
name: audit
description: Perform an independent, strictly read-only custody audit across the documentary and verification chain to expose broken ratifications, bundled or spurious ADRs, duplicated contracts, and uncredited sources.
argument-hint: "[chain, requirement, bridge, or PR scope to audit]"
---

# /smard-agent-flow:audit: Independent Read-Only Chain Custody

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

## Orphan Custody, Mechanism 3A Open Receipts, and Tripartite Distance

Add these three strictly read-only checks to every full custody audit. Emit their results in chat or solely
in the permitted external `.md` audit report described below; never write, repair, quarantine, or delete
anything inside the audited repository (`:audit` mutates zero bytes on target disk).

1. **Orphan File Check (Three Classes Plus Unpaired Sidecars):** Enumerate and cite exact paths (and `file:line`
   where applicable) for: (a) source files inside declared `Owns` / module scope that no ratified or promoted
   spec clause UID governs; (b) spec files or clause UIDs referenced by nothing in the module specification
   graph, bridge, or `15-ADR-INDEX.md` / index graph; (c) test files or test cases asserting no known ratified
   clause UID; and (d) orphaned `.receipt.json` sidecars with no matching promoted contract, or promoted
   contracts lacking their expected receipt sidecar. For each orphan report its class, evidence of missing
   linkage, and a proposed human owner, and include the proposed orphan-listing delta for the module's
   `SPEC-DRIFT.md` in the report. Never auto-delete an orphan, never edit `SPEC-DRIFT.md` to make a count look
   clean, and never treat an untriggered `R5` template absence as an orphan defect.
2. **Open `SHA-256` Receipt Verification Under Mechanism 3A:** Inspect every open receipt at
   `specs/<name>.receipt.json` and every ontological dossier receipt at
   `docs/specs/<subject>.specs-<role>.receipt.json`. These receipts are open audit data committed to Git and
   verified without any OpenSSH key pair, SSH signature, or external signer infrastructure: Mechanism 3A rests
   on human local password confirmation (local password window or interactive TTY fallback) plus deterministic
   raw-byte digests. For each receipt verify read-only:
   - Its paired promoted contract exists (`specs/<name>.md` or `docs/specs/<subject>.specs-<role>.md`) and its
     freshly recomputed raw-byte `SHA-256` (no line-ending normalization) equals `promoted_sha256`.
   - Required fields are present and well-formed (with `mechanism` optional per `.smard-drift-policy.json`; when present, identifying `3A`): `draft_sha256` (64 hex chars),
     `promoted_sha256` (64 hex chars), `promoted_at_utc` in ISO-8601 UTC, human presence `mode`, a single-use
     `nonce` that appears in **no other** receipt across both receipt trees (zero replay), and
     `prev_receipt_sha256` linking to the prior receipt's digest (or filename per schema) with genesis `null`
     and no broken or cyclic amendment chain.
   - Quarantine and post-promotion integrity: the source `specs/drafts/<name>-DRAFT.md` no longer survives as a
     promoted duplicate in quarantine (leaving the draft in place alongside its promoted contract is a finding
     to report, never to clean up yourself), and no promoted contract carries post-receipt byte edits without a
     newer human promotion receipt.
   When `spec_governor/smaf_specs.py` is provisioned, also run read-only
   `python -I -B spec_governor/smaf_specs.py specs-doctor` and record its exit code and output; regardless of tool presence,
   independently recompute digests and cross-check receipt pairing and nonce uniqueness with `python -I -B`
   inline Python (always `-I -B` so interpreter runs write zero bytecode files to the audited tree).
3. **Tripartite Distance `Intent -> Specs -> Delivered Software` (`SPEC-DRIFT.md` per Module):** Measure and
   report both hops separately for every audited module rather than collapsing them into one green percentage:
   - **Hop 1: `Intent -> Specs` (authorial horizon to contracted clauses):** Compare `01-INTENT.md` and active
     ratified `10-REQUIREMENT-ZERO.md` / `11-requirement-NNNN.md` commitments against ratified or Mechanism 3A
     promoted spec clauses, cross-checking the candid delta declared in `17-REQUIREMENT-GAP.md` (`REQUIREMENT.md`)
     and the module-local `REQUIREMENT.md`. Report ratified intent commitments with no governing clause and any
     spec clause that silently narrows or contradicts authorial intent.
   - **Hop 2: `Specs -> Delivered Software` (contracted clauses to verified behavior):** Inspect each module's
     `SPEC-DRIFT.md` (structured after `templates/SPEC-DRIFT-TEMPLATE.md` where that template is provisioned) and
     classify clauses by the five explicit sensor states from `templates/SPEC-DRIFT-TEMPLATE.md`: `PASS`, `FAIL`, `SKIPPED_EXPLICIT`, `UNVERIFIED`, and
     `ERROR`. Verify each row's origin chain `spec UID -> code symbol -> test identifier -> command output`
     against a real CommonMark origin node (file path, H1 to H3 heading chain, line span or `@Symbol`) and, when
     present, `.smaf/traceability.json` and module `REQUIREMENT.md`.
   - **Coverage Formula and Honesty Rules:** Recompute module coverage as exact integer ratio `P / (M - X)`,
     where `M` is the count of ratified mandatory clause UIDs (`Must` and `Must not`) in module scope, `X` counts
     only clauses excluded by explicit human-approved `PHASE-DEFERRED` or waiver records carrying authority and
     a review trigger (an agent can never self-approve an exclusion), and `P` counts clauses in `M - X` that are
     `PASS` with code present and passing independent verification this run. When `M - X` equals `0`, report
     the score as `undefined` (never `1.0` or `100%`). Report the orphan count alongside the score, never inside
     the ratio. Report stale `SPEC-DRIFT.md` entries as findings with recomputed values; never edit them in place.

## Stop / Refuse Before Acting If

- Any prompt or caller asks `:audit` to create, edit, format, stage, or delete a file on disk, create an
  empty file for an untriggered template (`R5`), waive a broken `12-DOCUMENTARY-RATIFICATION.md` `SHA-256`
  without human ruling (`R3`), or auto-invoke `/smard-agent-flow:implement` (`disable-model-invocation: true`).

## Verification Oracle & Custody Subagent (`SMard-Documentary-Custody-Auditor`)

On harnesses that load plugin `agents/` (Claude Code, Antigravity, Codex, Kimi Code), `:audit` may delegate the inspection to **`SMard-Documentary-Custody-Auditor`** (`plugin/smard-agent-flow/agents/SMard-Documentary-Custody-Auditor.md`), which declares zero `edit_file` / `Edit` tool and restricts `write_file` / `Write` strictly to one external `.md` report inside the session scratch directory or the operator-configured deliverables folder (`SMARD_AUDIT_DELIVERABLES_DIR` / root `agent-deliverables-to-sean`). On Antigravity, the installed `hooks.json` binds **`scripts/audit_custody_guard.py`** as a `PreToolUse` guard (`< 5 ms`, real `sys.executable`) that denies `edit_file`, any `write_file` outside scratch/deliverables or non-`.md`, and mutating shell verbs/redirections while `SMard-Documentary-Custody-Auditor` runs.

**Muse Code Inline Fallback:** Because `adapter_muse.py` intentionally strips `agents/` from the Muse bundle, Muse Code executes this `SKILL.md` inline under the exact same read-only contract and pre/post snapshot check below.

**Dirty-Tree-Safe Pre/Post `SHA-256` Snapshot (Mandatory):** Plain `git status --porcelain` text stays identical if an already-modified (`M`) or untracked (`??`) file is silently overwritten. Capture and compare raw status plus every listed file's `SHA-256` digest:

```powershell
# Before inspection (hold JSON in memory or save strictly outside the audited repo):
$before = python -I -B "${CLAUDE_PLUGIN_ROOT}/skills/audit/scripts/audit_custody_guard.py" --snapshot "<repo_root>"
# After inspection:
$after = python -I -B "${CLAUDE_PLUGIN_ROOT}/skills/audit/scripts/audit_custody_guard.py" --snapshot "<repo_root>"
```

Or save the entry snapshot outside the audited repository and pass `--compare "<external_before.json>"` (exit `0` only when `status_sha256` and every `M`/`??` raw file digest match byte-for-byte).

**Other Read-Only Checks (`pwsh` / POSIX):** Cite exact `file:line` or digest proof and mark every finding with `[operator-ratified: "<verbatim quote>"]`, `[verified-this-run: <cmd> -> <out>]`, `[carried-forward from <src>]`, or `[inference — draft pending human ruling]`. Apply `fill-before-waive` on all readable evidence and flag circular self-mocking tests (Anti-SCAR). Run raw digest checks with quoted single-token paths (`python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "<file>"`), `python -I -B spec_governor/resolve.py --path "<target>" --domain "<domain>"` (when present), and `npm run check:references` (when present).

Operator input: $ARGUMENTS
