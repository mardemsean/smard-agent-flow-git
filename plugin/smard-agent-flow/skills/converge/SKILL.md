---
name: converge
description: Confronts a delivered round artifact, Pull Request, or live release against ratified commitments and human intent through empirical delivery records, synchronous conformance checkups, and the five-axis append-only triage ledger.
argument-hint: "[round artifact, PR, bridge, or live release to evaluate]"
---

# /smard-agent-flow:converge — Empirical Confrontation & Software as a Social Object

`:converge` crowns the protocol's living narrative: *Unnamed Discomfort -> Crystallized `INTENT.md` ->
Constitutional & Architectural Rulings -> Signed Mandate -> Deterministic Red-Green Execution ->
**Empirical Confrontation as a Social Object***.

To an automated pipeline, a green CI badge or a merged Pull Request resembles a finish line. In
accountable software engineering, it never is (`RULES.md` R3, R8, R9). Passing unit or integration
suites proves only that an intermediate slice satisfies the formal assertions we remembered to write
(`docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`). Opening a Pull Request, completing
technical review, merging a branch, building a package, and deploying a release are distinct
technical events — none of them is generic human agreement (`R3`), and no agent simulation or
optimistic opinion equals empirical observation (`R9`). Software fulfills its reason for existing
only when it enters real human hands, withstands sensory and operational contact, answers to the
original lived discomfort inscribed in `docs/production-workflow/templates-v2/01-INTENT.md`, and
crystallizes as a **Social Object**: an accountable artifact in shared reality whose utility,
friction, and unintended consequences can be judged openly by human co-enunciators.

## Method Root & Canonical Readings

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. If neither exists, report the missing method root and stop. Read:

1. `METHODOLOGY.md`, `RULES.md` (`R2`, `R3`, `R8`, `R9`, `R11`, `R12`), `AGENTS.md` (rows *Evaluate a round deliverable or triage complaints* and *Open a PR, integrate or release*), and `docs/production-workflow/DOCUMENTARY-CONTRACT.md`.
2. The target project's active `01-INTENT.md`, `17-REQUIREMENT-GAP.md` (`REQUIREMENT.md`), `18-SPECS-TASKS-BRIDGE.md`, `12-DOCUMENTARY-RATIFICATION.md`, and ratified single-decision `ADR-00X-<slug>.md` rulings (`14-ADR-MADR.md`).
3. The three `v2` convergence records under `docs/production-workflow/templates-v2/`: `21-LEARNING-DELIVERY.md`, `22-CONFORMANCE-CHECKUP.md` (paired with `assets/conformance-checkup-tick-form.html`), and `23-BUG-TRIAGE-LEDGER.md`.

## Programmatic Gate (Stop / Refuse before acting if)

- **Conflated lifecycle events or fabricated observation (`RULES.md` R3, R8, R9):** The assessment treats a green CI run, a technical PR review, or a merge as product ratification or observed benefit; substitutes agent conjecture or simulation for empirical post-release signals; or initiates a PR, merge, deploy, or visibility change without explicit human authorization in force (`resume`/`approve` verdicts remain exclusive to the human operator).
- **Unanchored artifact or silent contract mutation (`RULES.md` R2, R3):** No concrete round deliverable, revision, or exact byte `SHA-256` is identified for inspection, or the agent attempts to alter `18-SPECS-TASKS-BRIDGE.md`, `17-REQUIREMENT-GAP.md`, or `12-DOCUMENTARY-RATIFICATION.md` silently (any post-ratification byte edit invalidates ratification unless the human expressly declares it editorial).
- **ADR pollution or ledger tampering (`RULES.md` R12):** An instance-level defect is drafted as an `ADR-00X-<slug>.md` file, historical rows in `BUG-TRIAGE-LEDGER.md` are overwritten or deleted, or a `CARRYOVER`, `REOPENED`, or `REGRESSION` defect transitions to `CLOSED` without depositing a reusable verification oracle.
- **Visual checkup or hook-hygiene breach (`RULES.md` R10, R11):** A delivered visual artifact violates `F3-a/b/c` (`data-smaf-audience` commercial neutral zero-neon UI, `<= 28` words / `<= 200` chars per cell, sticky `14px..24px` `2px`-step bar) or visible hook banners leak `handoff` vocabulary (`F7-a`).

## The Three Convergence Instruments (`RULES.md` R8, R11, R12)

1. **Contractual & Empirical Confrontation (`docs/production-workflow/templates-v2/21-LEARNING-DELIVERY.md` + root `NEWS.md`):** Pin the inspected round deliverable by exact path, branch/commit, and byte `SHA-256`. Confront every commitment in `18-SPECS-TASKS-BRIDGE.md` and the remaining horizon in `17-REQUIREMENT-GAP.md` (`REQUIREMENT.md`) against observed evidence, presenting every proposed delta visibly in chat (`R2`). Draft or update `DEL-NNNN` — and, whenever sealing a versioned release milestone, present the reverse-chronological `# <project-slug> <X.Y.Z>` entry for root `NEWS.md` (`templates/NEWS.md`, covering applicable sections such as `Breaking changes`, `API changes`, `New features`, `Major changes`, `Minor changes and fixes`, `Bug fixes`, `Documentation`, `Performance and code quality improvements`, `Dependency related changes`, `Infrastructure`, `CI`, `Testing`, `Internals`, and `Ecosystem integration and adoption`, without multi-author acknowledgment blocks) — while keeping Pull Request, review, merge, build, deploy, and observed social benefit strictly distinct (`R8`); record uncollected post-release metrics candidly as `not_yet_observed`.
2. **Synchronous Benthamian Round Checkup (`docs/production-workflow/templates-v2/22-CONFORMANCE-CHECKUP.md` + `docs/production-workflow/templates-v2/assets/conformance-checkup-tick-form.html`):** Filter evaluation scope by current phase maturity — separating active commitments from `PHASE-DEFERRED` boundaries in `REQUIREMENT.md` — and present pre-carved tick-boxes and quick complaint lines in `CONFORMANCE-CHECKUP-R0X.md`. Pair the checkup with the offline `>= 18px` zero-CDN HTML tick-form (`assets/conformance-checkup-tick-form.html`, zero external network fetches) whenever interactive inspection helps the human co-enunciator evaluate the round without bureaucratic friction.
3. **Five-Axis Append-Only Triage Ledger (`docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md`, `RULES.md` R12):** Route every non-conformance chronologically as an immutable `EV-XXXX` row in `BUG-TRIAGE-LEDGER.md` without turning instance defects into ADRs or overwriting prior rows:

| Axis | Allowed Values & Accountability Rule |
| :--- | :--- |
| **Axis 1 — Variance** | `BREACH` · `UNDERSPECIFIED` (rule silent or vague; zero execution blame) · `PHASE-DEFERRED` |
| **Axis 2 — Genealogy** | `UNIMPLEMENTED/MISSED` · `CONGENITAL` · `REGRESSION` · `EMERGENT` |
| **Axis 3 — Persistence** | `FIRST-SEEN` · `CARRYOVER` · `REOPENED` |
| **Axis 4 — Domain** | *Agent-filled:* `FUNCTIONAL-DEFECT` · `KINEMATIC-TEMPORAL` · `OPTICAL-GEOMETRIC` · `CHROMATIC-SEMIOTIC` · `RUNTIME-BUDGET` |
| **Axis 5 — Causal Locus** | *Anti-Witch-Hunt Economic Gate:* defaults to `SKIP:DIRECT-FIX-CHEAPER` when direct repair + verification is cheaper than investigation; escalates to `CAUSE:NORM` · `CAUSE:HANDOFF-SCOPE` · `CAUSE:ALGORITHM-MATH` · `CAUSE:COUPLING` · `CAUSE:BLIND-ORACLE` · `CAUSE:SUBSTRATE` **only** on `CARRYOVER`, `REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` rule gaps. Deposit a reusable verification oracle before closing any `CARRYOVER`, `REOPENED`, or `REGRESSION` defect. |

## Intertextual Links in the Protocol

| Direction | Connected Protocol Chapters & Canonical Records |
| :--- | :--- |
| **Upstream Anaphoras (`◄──`)** | Confronts verified task slices and micro-PRs from **`:implement`**, brownfield reconstructions from **`:retrofit`**, and chain checks from **`:audit`**, measured against `18-SPECS-TASKS-BRIDGE.md` (**`:contract-sign`**) and `01-INTENT.md` (**`:intent-crystallize`**). |
| **Downstream Cataphoras (`──►`)** | Completes and renews the living cycle: routes `BREACH` items and their new verification oracles back to **`:contract-sign`** / **`:implement`**; escalates `UNDERSPECIFIED` rule boundaries to **`:architecture-decide`** for an atomic `ADR-00X-<slug>.md`; and returns fresh human discomfort born from real social use to **`:intent-crystallize`** or **`:explore`** (preserving multi-session state via **`:handoff-ledger`** or **`:coordinate`**). |

## Epistemic Discipline

Tag every material statement in `DEL-NNNN`, `CONFORMANCE-CHECKUP-R0X.md`, and chat proposals:
- `[operator-ratified: "<verbatim quote>"]` — human checkup complaints, reservations, and release or outcome rulings.
- `[verified-this-run: <cmd> -> <out>]` — exact `SHA-256` artifact digests, executed probes, guardrail checks, and live empirical measurements from this session.
- `[carried-forward from <src>]` — baseline clauses from `01-INTENT.md`, `17-REQUIREMENT-GAP.md`, `18-SPECS-TASKS-BRIDGE.md`, or earlier `EV-XXXX` ledger rows.
- `[inference — draft pending human ruling]` — proposed `REQUIREMENT.md` gap updates, Axis 4–5 attributions, or `DEL` verdict proposals awaiting ratification.

Apply primary-source / independent-oracle verification (Anti-SCAR) and `fill-before-waive`: inspect
the delivered artifact directly before proposing any waiver, and update the proposed `17-REQUIREMENT-GAP.md`
delta candidly so passing round checks never feign full realization of `01-INTENT.md`.

## Verification Oracle

Run cross-platform verification in Win32 `pwsh` or POSIX `sh` before presenting the dossier (quoting every path placeholder as a single argv token so spaced paths never split):

```text
python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "<artifact>"
python -I -B scripts/check_guardrails.py --ci                 # when provisioned: enforces append-only ledger & micro-PR bounds
python -I -B spec_governor/indexer.py                         # when provisioned: validates spec and atomic ADR index integrity
python -I -B spec_governor/v090_guards.py                      # validates F3-a/b/c visual checks and F1-F7-c contract gates
```

Present visibly in chat: (1) commitment-by-commitment confrontation against `18-SPECS-TASKS-BRIDGE.md`
and `17-REQUIREMENT-GAP.md`, (2) `CONFORMANCE-CHECKUP-R0X.md` and 5-axis `BUG-TRIAGE-LEDGER.md` entries
with graduated closure oracles, and (3) `DEL-NNNN` lifecycle state and proposed next route (`maintain`,
`fix`, `revert`, `amend_requirement`, or `re_explore`).

Operator input: $ARGUMENTS
