Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 09: Gate Traversal from Gate 1 to Gate 7 with Visual Intent, Risks, and Sunset

SMAF v0.9.0 moves from human discomfort to safe operation through seven sequential gates. Each gate ends at a human
decision stop; an agent can prepare evidence and recommendations, but never advances past a gate on silence, green CI, or
its own judgment. This guide uses only rules R1 through R12 of [RULES.md](../../../../RULES.md).

## Goal

Cross Gates 1 to 7 without skipping a human stop, ground interface work in validated SVG intent (`< 40 KB`, text `>= 20 px`)
and interface-first prototyping, keep RAID risks live across gates, and retire a capability safely at Gate 7.

## Prerequisites

- Certified intent (`intent_certification_receipt` distinct from `"pending"`, F1 under R1) and an information-guided
  exploration following plugin/smard-agent-flow/skills/explore/SKILL.md and
  [02-EXPLORATION.md](../../templates-v2/02-EXPLORATION.md).
- Minimum of seven real alternatives for contested choices with zero pre-selected options (F2), disclosed cost, benefit,
  and risk.
- Atomic ADR discipline (`architecture-decide` skill, one decision per file, R12) and template
  [14-ADR-MADR.md](../../templates-v2/14-ADR-MADR.md).
- v0.9.0 Gate 1 to Gate 7 documents from their sibling PRs: `GATE-BASED-INTERFACE-FIRST-SDLC.md`,
  `PHASE-D-INTERFACE-FIRST-PROTOTYPING.md`, `templates-v2/26-RISK-RAID-CONSTRAINTS.md`, and
  `templates-v2/27-SUNSET-MIGRATION.md` (referenced here as code literals until merged).

## Step-by-Step Procedure

### Step 1: Traverse Gates 1 to 7 in Strict Order

Never merge two human stops into one batch "yes". Present the evidence package of each gate in chat, record the explicit
human verdict, and update the short `STATE.md` (at most five lines, no mutable timestamp) and `GLOSSARY.md` terms to avoid.

| Gate | Focus and required evidence | Human stop (only the operator can cross) |
| :--- | :--- | :--- |
| Gate 1 | Scope, charter, certified intent synthesis, baseline inventory, non-goals | Ratify scope and founding commitment in `INTENT.md` (R1, R3) |
| Gate 2 | Requirements commitment, latency/memory budgets, initial RAID log, atomic ADR candidates | Ratify requirements, budgets, and risk acceptance owners |
| Gate 3 | Interfaces, `specs/drafts/*-DRAFT.md`, SVG visual intent, interface prototype, five-lens blind review | Approve Gate 3 package and personally run 3A `specs-promote` |
| Gate 4 | Signed task bridge (`18-SPECS-TASKS-BRIDGE.md`), Micro-PRs in `satisfy`, `preserve`, or `localized-fix` mode | Authorize build order and merge each reviewed PR (R8) |
| Gate 5 | Read-only `:audit` of custody chain, receipts, orphans, scope collisions, and tripartite distance | Accept or reject audit release before further build/release |
| Gate 6 | `:converge` conformance checkup, five-axis triage ledger, four-harness sync and release readiness | Authorize release explicitly (separate from merge and deploy) |
| Gate 7 | Production operation, sunset and migration plan, data export rehearsal, rollback window | Authorize cutover to sunset and final decommissioning |

Gate 4 code obeys Micro-PR ceilings (`<= 20` reviewable files, `<= 800` changed lines), `F6-a` human comments, `F6-b`
50-effective-line functions, and `F6-c` zero mutable global state. Instance defects found at Gate 5 or Gate 6 go to
[22-CONFORMANCE-CHECKUP.md](../../templates-v2/22-CONFORMANCE-CHECKUP.md) and
[23-BUG-TRIAGE-LEDGER.md](../../templates-v2/23-BUG-TRIAGE-LEDGER.md), never to new rule-level ADRs (R12).

### Step 2: Generate and Verify Visual SVG Intent

When intent involves an interface, run `specs-grill` with `--visual-svg` (or draw during `:explore`) to produce an embedded
or standalone `.svg` wireframe. Enforce two hard limits before Gate 3 review: file size strictly below `40 KB` (`40960`
bytes) and every text font size `>= 20 px` (`font-size` attribute or style, never tiny labels hidden in CSS). Tag audience
semantics per `F3-a` (`data-smaf-audience` on the HTML wrapper or report container). An SVG is a visual aid: the human
confirms the flow in chat and the binding rules still live in promoted specs, never in drawing text alone.

### Step 3: Prototype Interface First Before Backend Code

Follow `PHASE-D-INTERFACE-FIRST-PROTOTYPING.md` at Gate 3. Build the interactive screen prototype from the confirmed SVG
and [specs-ui-component](../specs-ui-component.md) contracts using mock adapters behind `Depends on` interfaces, with zero
production persistence writes. Multi-user commercial prototypes must declare `data-smaf-audience="commercial-product"`
and use a sober neutral light or dark palette with zero neon (F3-a). Have the human click through the real user journeys,
record corrections on the prototype, and promote `ui-component` specs through Mechanism 3A before starting production
front-end or back-end code.

### Step 4: Track RAID Across Every Gate Stop

Maintain `26-RISK-RAID-CONSTRAINTS.md` with four record kinds: Risks (uncertain future loss), Assumptions (unverified
premises), Issues (problems already occurring), and Dependencies (external work or decisions you rely on). Give each row a
stable ID (`RISK-01`, `A-01`, `I-01`, `D-01`), owner, trigger, impact, mitigation, and state (`open`, `mitigating`, `accepted`,
`closed`). Assumptions stay marked non-promotable until verified by command output. Review open items at every gate stop;
an expired assumption that invalidates a ratified premise triggers a return to the owning gate, never a silent edit.

### Step 5: Plan and Execute Safe Gate 7 Sunset and Migration

Start `27-SUNSET-MIGRATION.md` before decommissioning anything. Inventory consumers, webhooks, scheduled jobs, stored data,
and credentials that depend on the capability. Schedule a deprecation window and announce it to affected humans. Run a
reversible rehearsal in order: freeze schema changes, export data, verify row counts and a SHA-256 manifest against the
source, prove restore into an isolated staging store, and verify rollback within the agreed window. Only after the human
go decision at Gate 7 do you redirect traffic to the successor, drain queues, disable schedulers and webhooks, revoke
obsolete tokens, and revoke external access. Retain read-only archives for the legally required retention period, then
decommission infrastructure under a separate human authorization (R8).

## Complete Valid Example

A Gate 2 RAID extract before Gate 3 entry, showing owner, trigger, and non-promotable assumption marking:

```markdown
| ID | Kind | Description | Owner | Trigger / mitigation | State |
| :--- | :--- | :--- | :--- | :--- | :--- |
| RISK-01 | Risk | Payment provider latency exceeds 2 s budget | @backend-lead | p95 alert above 2 s; enable circuit breaker | mitigating |
| ASM-01 | Assumption | [unverified] All legacy export rows fit 64 MB buffer | @data-lead | Verify by export benchmark before Gate 3 | open |
| ISS-01 | Issue | Session cookie drops on Safari ITP redirect | @frontend-lead | Reproduced on staging; SameSite fix in Micro-PR | open |
| DEP-01 | Dependency | Sandbox API key rotation requires operator action | @operator | Human confirms rotated key in local vault | open |
```

`ASM-01` cannot be promoted into a spec `Must` until its export benchmark runs and verifies the premise. Below is a minimal
compliant visual intent fragment and the stdlib check that proves both SVG budgets:

```xml
<svg xmlns="http://www.w3.org/2000/svg" width="640" height="180" viewBox="0 0 640 180" role="img" aria-label="Checkout flow">
  <rect x="10" y="20" width="180" height="60" fill="#ffffff" stroke="#111111"/>
  <text x="24" y="58" font-family="sans-serif" font-size="20" fill="#111111">Review cart</text>
  <text x="240" y="58" font-family="sans-serif" font-size="22" fill="#111111">Confirm order</text>
</svg>
```

```powershell
python -I -B -c "import sys,xml.etree.ElementTree as ET; from pathlib import Path; p=Path(sys.argv[1]); b=p.read_bytes(); assert len(b)<40960, len(b); r=ET.fromstring(b); sizes=[float(e.attrib.get('font-size',20)) for e in r.iter() if e.tag.endswith('text')]; assert sizes and min(sizes)>=20, sizes; print('SVG_OK', len(b), min(sizes))" intent.svg
```

## Expected Verification Result

- The SVG check prints `SVG_OK` with byte count `< 40960` and minimum font size `>= 20`.
- Every gate folder or status ledger records a named human decision and revision digest; zero gates are marked complete
  from agent assertion alone.
- Prototype walkthrough issues are resolved before Gate 4 Micro-PRs open; open RAID items all carry an owner and next
  trigger.
- Gate 7 rehearsal restores exported data with matching row counts and SHA-256 manifest before any production cutover.

## How to Roll Back

Before a gate ratifies, revise drafts freely. After ratification, rule R3 treats edits as material: re-present in chat and
obtain fresh approval; an accepted ADR is immutable by bytes and changes only via a new ADR with `Supersedes`. A failed
Gate 5 audit or Gate 6 convergence returns work to Gate 4 on a dedicated fix branch without merging. If Gate 7 cutover
fails inside the rollback window, halt traffic switching, re-enable prior consumers from preserved configuration,
restore the verified pre-cutover backup, and record the incident in
[23-BUG-TRIAGE-LEDGER.md](../../templates-v2/23-BUG-TRIAGE-LEDGER.md) before scheduling a new sunset attempt.
