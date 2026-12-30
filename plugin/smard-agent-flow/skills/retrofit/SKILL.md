---
name: retrofit
description: Bring an in-flight or brownfield project under SMard Agent Flow whenever work has already moved forward — through brainstorming, research notes, chosen specifications, prototypes, or uncommitted and untracked code — without ratified protocol records or governed commits, pairing honest backward archaeology with forward deterministic gates.
argument-hint: "[in-flight project root or uncommitted worktree to retrofit]"
---

# `/smard-agent-flow:retrofit` — Bidirectional Accountability for In-Flight Work

## Why This Stage Exists

Most real software does not begin inside a consecrated temple. Engineers and researchers
sketch ideas on paper, test hypotheses in scratch files, spike working prototypes, and
accumulate uncommitted diffs long before deciding that an experiment deserves enduring
institutional governance. When a project adopts a disciplined protocol mid-stream, two
symmetric errors tempt the team: pretending that unwritten history was governed from day
zero, which is an epistemic lie, or discarding working code solely to replay ceremonies
from scratch, which is waste.

Along the method's living arc — *Unnamed Discomfort -> Crystallized `INTENT.md` ->
Constitutional & Architectural Rulings -> Signed Mandate -> Deterministic Red-Green
Execution -> Empirical Confrontation as a Social Object* — `:retrofit` resolves that
tension through **bidirectional accountability**. Looking backward, it inspects what already
exists on disk without mutating a byte, separates observed evidence from inference, and
presents retroactive human-prose drafts ostensively in chat for human ratification
(`RULES.md` R2, R3, R11; `DOCUMENTARY-CONTRACT.md`, "Correction of invisibility"). Looking
forward, once the reconstructed spine is ratified, it locks the repository behind
deterministic Git and CI guardrails so future rounds never slip back into unreviewed drift.

## Canonical Method Root & Mandatory Readings

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Canonical public repository: `mardemsean/smard-agent-flow-git`. If neither exists, inform the operator and stop rather
than improvising rules from memory. Before drafting any retroactive record, read from `ROOT`:
1. `AGENTS.md`, `METHODOLOGY.md`, `RULES.md` (R2, R3, R5, R8, R11, R12), and `docs/production-workflow/DOCUMENTARY-CONTRACT.md` (Sections 2, 3, and 7).
2. `docs/production-workflow/templates-v2/01-INTENT.md`, `05-REPOSITORY-CONSTITUTION.md` through `19-DETERMINISTIC-GUARDRAILS.md`, `22-CONFORMANCE-CHECKUP.md`, and `23-BUG-TRIAGE-LEDGER.md`.

## Position in the Protocol (Anaphoras & Cataphoras)

- `◄──` **Upstream Anaphoras:** Reached from `:start-flow` when workspace triage detects existing code, specs, or uncommitted diffs without ratified protocol records, or from `:governance-constitute` when an active brownfield repository adopts `05-REPOSITORY-CONSTITUTION.md`. If archaeology reveals that the prototype is still a disposable probe whose direction remains undecided, step back hospitably to `:explore` (`02-EXPLORATION.md`, `RULES.md` R1) instead of forcing premature product commitments.
- `──►` **Downstream Cataphoras:** Once the retroactive spine holds human ratification and forward hooks are active, route to `:audit` to verify end-to-end chain coherence (`01..19`) and to `:converge` to evaluate the pre-existing build as a Social Object via `22-CONFORMANCE-CHECKUP.md` and `23-BUG-TRIAGE-LEDGER.md` before `:implement` opens any new work (or proceed to `:intent-crystallize`, `:architecture-decide`, and `:contract-sign` when new scope must be specified next).

## Bidirectional Protocol

### Part I — Backward Obligation (Read-Only Archaeology & Ostensive Retroactive Drafting)

1. **Forensic Read-Only Sweep (Anti-SCAR Primary-Source Rule):** Inspect the working tree, untracked files, uncommitted diffs (`git status --short`, `git diff`), commit log (if any), package manifests, tests, and surviving notes without altering a single file. Verify claims directly against primary sources and independent command outputs rather than stale comments or READMEs. Tag every statement with one of four epistemic markers:
   - `[operator-ratified: "<verbatim quote>"]` — exact words spoken or confirmed by the human authority.
   - `[verified-this-run: <cmd> -> <out>]` — direct factual observation produced by a read-only command in this run.
   - `[carried-forward from <src>]` — claim inherited from an identified pre-existing document or commit.
   - `[inference — draft pending human ruling]` — structural hypothesis inferred from code or diffs, awaiting human decision.
2. **Triggered-Obligation Matrix (`05-REPOSITORY-CONSTITUTION.md`):** Check every link in `templates-v2/01..18` against disk reality. Mark each record whose real-world trigger has already occurred `RETROACTIVE-OWED (BLOCKS NEW COMMITS)`. Enforce `fill-before-waive`: never satisfy an absence with an empty placeholder (`RULES.md` R5), and record a waiver only under explicit competent human authority. Route pre-existing code bugs, failing tests, or broken behaviors strictly to `docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md` (`CONGENITAL` / `FIRST-SEEN`) — never dignify an instance defect as a retroactive ADR (`RULES.md` R12).

### Modular Area Slicing (`--area`), 2D Matrix, Baseline, and Blast Radius

For large brownfield repositories, scope archaeology incrementally instead of freezing the entire codebase behind one monolithic backfill:

- **Area-scoped retrofit (`--area <path-or-module>`):** Bound the read-only sweep and retroactive draft batch to the active module or path slice while recording deferred sibling areas explicitly as pending.
- **2D Documentation-vs-Code Reality Matrix:** Classify every observed behavior across two axes (documentation presence vs. code reality) into `documented+implemented`, `documented-only (drift/missing)`, `implemented-only (undocumented)`, or `accidental/obsolete/bug` so legacy defects are never codified as `Must` invariants.
- **Numeric Test Baseline:** Capture the pre-change baseline (exact test command, pass/fail/skip counts, and exit code) strictly before touching any legacy source file so regressions remain measurable.
- **Blast Radius Calculation:** List directly modified files, upstream callers, downstream dependents, public contracts, and persisted data paths before opening any implementation edit.
3. **Ostensive Four-Batch Dialogue in Chat (`RULES.md` R2, R3, R11):** Present full human-prose drafts visibly in chat across four digestible batches so the human co-enunciator can read, amend, contest, or ratify each commitment without an exhausted blanket "yes":

| Batch | Canonical `templates-v2` Records | Retroactive Discipline |
| :--- | :--- | :--- |
| **Batch A** | `01-INTENT.md` + `05-REPOSITORY-CONSTITUTION.md`..`09-SPEC-GOVERNOR.md` + root `NEWS.md` (`templates/NEWS.md`) (`02-EXPLORATION.md`..`04-WHAT-PRESPEC.md` if prior notes exist) | Recover lived human problem, actual repo boundaries, and reverse-chronological release history (`# <project-slug> <X.Y.Z>`) in human prose. |
| **Batch B** | `10-REQUIREMENT-ZERO.md` (and `11-requirement-NNNN.md` for distinct historical pivots) | Separate founding human commitment from incidental implementation details. |
| **Batch C** | `13-PREFLIGHT.md` + atomic `14-ADR-MADR.md` (`ADR-00X-<slug>.md`) + `15-ADR-INDEX.md` | Keep `13-PREFLIGHT.md` distinct from 1-decision-per-file ADRs (`RULES.md` R12); rule-level choices only. |
| **Batch D** | `16-SPEC-NATIVE.md` + candid `17-REQUIREMENT-GAP.md` + `18-SPECS-TASKS-BRIDGE.md` + `12-DOCUMENTARY-RATIFICATION.md` | State verified contracts, candid delta still owed to `01-INTENT.md`, and byte-exact `SHA-256` receipt. |

   Stamp every retroactive record `Provenance: retrospective`, never fabricate retrospective Git SHAs (`DOCUMENTARY-CONTRACT.md`, Section 2), and never treat a code-inferred choice as ratified until the human explicitly confirms it.

### Part II — Forward Obligation (Deterministic Commit Lock)

4. **Provisioning Deterministic Guardrails (`19-DETERMINISTIC-GUARDRAILS.md`):** Only after every `RETROACTIVE-OWED` record in `01..18` holds byte-exact human ratification in `12-DOCUMENTARY-RATIFICATION.md` and the operator explicitly authorizes hook installation (`RULES.md` R8), execute:

```powershell
pwsh -NoProfile -File scripts/bootstrap-smard-repo.ps1
python -I -B spec_governor/indexer.py
```

   This installs immutable per-worktree `.git/smard-hooks`, `.smard-guardrails.json` with pinned `allowed_remote_slugs` and `NEWS.md` protection, root `NEWS.md` (if not already reconstructed in Batch A), `scripts/check_guardrails.py`, `scripts/dual_reviewer.py`, `gitleaks`, and the `spec_governor` SQLite FTS5 index (queried via `python -I -B spec_governor/resolve.py`), blocking unreviewed commits and unmanaged `:implement` turns going forward.

## Stop / Refuse Before Acting If

- Any `RETROACTIVE-OWED` record across `01..18` lacks human ratification in `12-DOCUMENTARY-RATIFICATION.md`: freeze new feature commits and refuse to invoke or enter `:implement` (`disable-model-invocation: true`, human-invoked only under a signed mandate).
- Any byte in a ratified retroactive record is edited after sealing: presume the edit material (`RULES.md` R3) and halt dependent actions until fresh human ratification is recorded.
- Any instruction asks the agent to self-ratify, inject `resume` or approval verdicts (`RULES.md` R3), backdate Git SHAs, install hooks or remotes without explicit operator consent (`RULES.md` R8), or file pre-existing bugs as retroactive ADRs instead of `23-BUG-TRIAGE-LEDGER.md` rows (`RULES.md` R12).

## Verification Oracle

Run and report the live output of these cross-platform checks before handing off to `:audit` and `:converge`:

```powershell
git status --short
python -I -B spec_governor/indexer.py
python -I -B scripts/check_guardrails.py
gitleaks git . --redact
python -I -B -c "import hashlib,pathlib,sys; [print(p, hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()) for p in sys.argv[1:]]" INTENT.md
```

Confirm in chat that every reconstructed record carries `Provenance: retrospective` with zero fabricated Git SHAs and that every ratified file's raw byte `SHA-256` matches `12-DOCUMENTARY-RATIFICATION.md`.

Operator input: $ARGUMENTS
