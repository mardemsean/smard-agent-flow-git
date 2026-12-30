Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 08: Brownfield Adoption, Module Requirements, and Spec Drift

Existing repositories rarely start with a clean documentary chain, and pretending otherwise produces fiction. This guide
explains how to adopt SMAF one bounded area at a time with `04b-retrofit --area`, local module records, five-state
sensors, a candid coverage score, orphan detection, and mechanical drift brakes.

## Goal

Bring a live codebase under [RULES.md](../../../../RULES.md) without rewriting history: measure real spec-to-code drift
per module folder, keep human prose accountable for the remaining gap (rule R11), and block new work from widening
unratified divergence.

## Prerequisites

- An existing Git repository with a runnable baseline test command and an isolated worktree for retrofit work.
- Python 3.12+ and PowerShell 7 (`pwsh`) on Windows.
- The v0.9.0 brownfield assets from their respective PRs: `templates/REQUIREMENT-MODULE-TEMPLATE.md`,
  `templates/SPEC-DRIFT-TEMPLATE.md`, `.smard-drift-policy.json` at the repository root, `specs_sensors.py`,
  `specs_traceability.py`, and updated `specs-doctor` command. Refer to them as literals until those PRs merge.
- Familiarity with [17-REQUIREMENT-GAP.md](../../templates-v2/17-REQUIREMENT-GAP.md) and the read-only archaeology protocol
  in plugin/smard-agent-flow/skills/retrofit/SKILL.md.

## Step-by-Step Procedure

### Step 1: Run `04b-retrofit` Scoped by `--area`

Invoke the `retrofit` skill with an explicit area path, for example `04b-retrofit --area src/billing`. It inspects only
that folder's source files, tests, manifests, local docs, `git log`, and uncommitted diffs in read-only mode. Tag every
finding with its epistemic status: `[operator-ratified: "<quote>"]`, `[verified-this-run: <cmd> -> <out>]`,
`[carried-forward from <src>]`, or an explicit inference marker pending human ruling. Run and record the baseline test
suite before proposing any behavior change. Present retroactive records in four visible batches (A through D) and obtain
human ratification; stamp `Provenance: retrospective` and never invent retrospective Git SHAs.

### Step 2: Place Local `REQUIREMENT.md` in Each Module Folder

Create `src/<area>/REQUIREMENT.md` from `REQUIREMENT-MODULE-TEMPLATE.md` next to the code, not buried in a central folder.
Write candid human prose stating the ratified module commitment, what the code already proves, and the exact delta still
separating current behavior from `INTENT.md`. Green intermediate tests never close this file; only verified closure of
the delta does. Cross-link each open delta to a module clause UID.

### Step 3: Build Local `SPEC-DRIFT.md` from the CommonMark Origin Tree

Create `src/<area>/SPEC-DRIFT.md` from `SPEC-DRIFT-TEMPLATE.md`. Every assertion in this file must cite its origin node in
the repository CommonMark tree: file path, heading path (the H1 to H3 chain where the clause lives), and line span or
code symbol (`@Symbol`) and line range. Trace each row through the chain `spec UID -> code symbol -> test identifier ->
command output`. This origin tree prevents unverified summary prose from masquerading as a measured fact.

### Step 4: Interpret the Five Sensor States and Find Orphans

Run `specs_sensors.py` (wired into `specs-doctor`) to classify every tracked clause UID into one of five sensor states:

| Sensor state | Meaning | Required human disposition |
| :--- | :--- | :--- |
| `aligned` | Clause has code implementation and passing deterministic verification | None; keep protected |
| `spec_only` | Clause is specified and ratified, but code or behavior is missing | Schedule task or record authorized deferral |
| `code_only` | Code behavior exists with no ratified clause authorizing it | Authorize via draft spec or remove code |
| `check_stale` | Test asserts behavior that contradicts current ratified clause | Repair test and code in one reviewed PR |
| `unverified` | Code exists for the clause, but no deterministic check ran or passed | Add or run deterministic verification |

Orphan detection runs alongside sensors and flags three classes: source files under `Owns` scope with no governing spec,
spec files or UIDs referenced by nothing in the module graph, and tests that assert no known clause UID. List orphans in
`SPEC-DRIFT.md` with a proposed owner; never auto-delete an orphan file to make a report look clean.

### Step 5: Compute the `P/(M-X)` Coverage Score Honestly

Compute the module coverage score with exact integer inputs:

- `M`: total ratified mandatory clause UIDs (`Must` and `Must not`) in module scope.
- `X`: clauses excluded only by explicit human-approved `PHASE-DEFERRED` or waiver records carrying authority and review
  trigger (rule R5). An agent can never self-approve an exclusion.
- `P`: clauses in `M - X` whose sensor state is `aligned` (code present and passing check verified this run).

The score is `P / (M - X)`. When `M - X` is zero, report `undefined` (never `1.0` or `100%`). Report orphan count next to
the score, never inside it, so adding unowned code cannot inflate coverage.

### Step 6: Enforce Mechanical 1-to-1 Drift Brakes

`.smard-drift-policy.json` separates three commit zones (draft quarantine, promoted contract, and code) and enforces
stable UIDs, protected denial tests, and anti-exfiltration rules. The 1-to-1 brake requires every promoted behavioral
change to bind one clause UID to exactly one authorized task bridge item and one verifying oracle entry in
`traceability.json` (emitted by `specs_traceability.py`). Any sensor state other than `aligned` in touched scope, any
unlisted orphan, or any edit to a protected denial test without its paired spec change exits non-zero in pre-commit and
CI. Agents never override the brake by rewriting the promoted spec to match drifting code.

## Complete Valid Example

Suppose `src/billing/SPEC-DRIFT.md` records five ratified clauses (`M = 5`), one human-deferred export clause (`X = 1`,
waiver `WVR-003` with expiry trigger), three verified clauses, one `code_only` finding, and one orphan file. The script
computes `P = 3`, so `P/(M - X) = 3/(5 - 1) = 0.75` (`75%`), and the 1-to-1 brake still fails on the `code_only` clause
until the human resolves it. First, the local `src/billing/REQUIREMENT.md` states the candid delta in human prose:

```markdown
# REQUIREMENT: src/billing

Ratified commitment: calculate and round invoice totals per BILL-001 and BILL-004.
Verified today: subtotal and tax rounding pass under test_billing.py::test_total.
Delta still owed to INTENT.md: credit-note refunds (BILL-002) are specified but unimplemented; legacy_calc.py duplicates
an unauthorized rounding path (BILL-003, code_only) and awaits the operator decision to remove or formalize it.
```

The companion `src/billing/SPEC-DRIFT.md` holds the machine-checkable sensor and origin table:

```markdown
# SPEC-DRIFT: src/billing

Score: P/(M-X) = 3/(5-1) = 0.75 | Deferred: X=1 (WVR-003) | Orphans: 1 (src/billing/legacy_calc.py)

| UID | Sensor state | Origin (CommonMark tree) | Code symbol | Check | Disposition |
| :--- | :--- | :--- | :--- | :--- | :--- |
| BILL-001 | aligned | specs/billing.md > Rules > Totals L14-L18 | @calcTotal | test_billing.py::test_total | Protected |
| BILL-002 | spec_only | specs/billing.md > Rules > Refunds L20-L26 | Missing | Missing | Draft task T-104 |
| BILL-003 | code_only | specs/billing.md > Non-goals L30 (forbids) | @roundHalfEven | test_billing.py::test_round | Human ruling |
| BILL-004 | check_stale | specs/billing.md > Rules > Rounding L22-L24 | @roundTotal | test_old_round | Pair PR fix |
| BILL-005 | unverified | specs/billing.md > Rules > Audit L28-L31 | @auditTrail | Not run | Run unittest |
```

## Expected Verification Result

- Baseline tests for `--area` pass on the pre-change commit and after retrofit documentation lands.
- Every row in `SPEC-DRIFT.md` cites a resolvable CommonMark heading chain, code symbol, and check identifier.
- Re-running `specs_traceability.py` reproduces the same `P`, `M`, `X`, and score in `traceability.json`.
- The drift brake exits `1` on unowned `code_only` rows or unlisted orphans and exits `0` once every touched clause is
  `aligned` (or carries a valid human `PHASE-DEFERRED` record counted in `X`).

## How to Roll Back

Retrofit records and policy entries are ordinary tracked files: revert the retrofit commit with `git revert` or open a
review PR removing only the module `REQUIREMENT.md` and `SPEC-DRIFT.md` you introduced. Never run `git reset --hard`,
force-push, or delete pre-existing source files to erase a drift finding. If a feature branch drifts mid-flight, pause new
behavior, freeze the affected scope, and route instance defects to
[23-BUG-TRIAGE-LEDGER.md](../../templates-v2/23-BUG-TRIAGE-LEDGER.md) per R12 rather than opening rule-level ADRs.
