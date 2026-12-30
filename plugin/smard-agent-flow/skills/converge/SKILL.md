---
name: converge
description: Confronts a delivered round artifact, Pull Request, or live release against ratified commitments and human intent through empirical delivery records, synchronous conformance checkups, and the five-axis append-only triage ledger.
argument-hint: "[round artifact, PR, bridge, or live release to evaluate]"
---

# /smard-agent-flow:converge: Empirical Confrontation & Software as a Social Object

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
- **Gate 6, Gate 7, or review-lineage breach (`RULES.md` R3, R8, R9):** Declaring Gate 6 ready with any failing or skipped harness among the four v0.9.0 targets or with open blocking review findings; executing traffic cutover, credential revocation, or decommissioning from a `:converge` recommendation without a human-ratified `27-SUNSET-MIGRATION.md` and explicit Gate 7 operator go decision; or restarting, reusing, or renumbering `R-NN` review-finding identifiers across rounds.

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

## Gate 6 and Gate 7 Continuity: Release, Operations, Sunset, and Review Lineage

Connect round convergence (`21-LEARNING-DELIVERY.md`, `22-CONFORMANCE-CHECKUP.md`, and `23-BUG-TRIAGE-LEDGER.md`)
to the formal lifecycle gates in `docs/production-workflow/GATE-BASED-INTERFACE-FIRST-SDLC.md`. Only the human
operator crosses a gate; `:converge` assembles empirical proof, exposes unresolved variance, and proposes a
route without self-approving promotion, release, merge, deploy, or decommissioning (`R3`, `R8`).

1. **Gate 6 (`G6`): Release Readiness and Four-Harness Verification:**
   - **Release Readiness Evidence:** Before proposing Gate 6 `APPROVED`, verify version parity across package
     manifests and documentation, the reverse-chronological root `NEWS.md` entry, a raw-byte `SHA-256` checksum
     manifest attesting release artifacts, and an executed rollback check. Confirm `0` open unresolved blocking
     review findings, `0` unresolved `P0` defects, `0` overdue `CONDITIONALLY_APPROVED` remediation tasks, and
     every `Done when` check in the round passing with fresh evidence. Keep release authorization explicitly
     distinct from pull-request merge and production deployment (`R8`).
   - **Verification Across All Four Harnesses:** Verify the v0.9.0 four-harness bundle targets `antigravity`,
     `codex`, `kimi`, and `muse` (Antigravity, OpenAI Codex, Kimi Code, and Muse Code) without touching real
     operator profiles unless separately authorized:
     1. Run bundle and repository parity checks (`python -I -B scripts/check_guardrails.py --mode pre-commit --json`
        and `pwsh -NoProfile -File plugin/sync-method.ps1 -Check` when present) exiting `0`.
     2. Run the non-mutating install plan `python -I -B plugin/install_harnesses.py --dry-run --harnesses all --json`
        and confirm exit `0` with `"ok": true`.
     3. Run a sandboxed installation into four temporary roots passed via `--antigravity-root`, `--codex-home`,
        `--kimi-home`, and `--muse-config-dir`, then re-run the same roots with `--verify-only --json` and confirm
        top-level `"ok": true` plus `ok: true` on `verify.antigravity`, `verify.codex`, `verify.kimi`, and
        `verify.muse`, with `skills_verified == skills_expected` and `templates_v2_verified == templates_v2_expected`
        for every harness.
     4. Record the fresh-session router smoke result (`start-flow` or `:method` resolving method root read-only
        and listing `specs-help` when installed) for all four harnesses as an explicit 4-of-4 pass note; a 3-of-4
        result blocks Gate 6 readiness.
2. **Gate 7 (`G7`): Operations, Review Signals, and Safe Sunset (`27-SUNSET-MIGRATION.md`):**
   - **Operations and Observed Signals:** After release, confront live runtime probes, SLO health, support or
     defect signals, and real human usage outcomes (`R9`) in `21-LEARNING-DELIVERY.md` (`DEL-NNNN`) and root
     `NEWS.md` when applicable, leaving uncollected metrics explicitly `not_yet_observed`. Never substitute
     simulated telemetry or agent opinion for observed operation.
   - **Review Signals and ADR Revisit Routing:** Map each operational or review signal to its owning loop:
     an instance-level regression or non-conformance enters `23-BUG-TRIAGE-LEDGER.md` on the five-axis append-only
     ledger and returns to bounded `:implement`; a triggered ADR `Reconsider When` condition, repeated systemic
     `REGRESSION` on the same rule boundary, or `UNDERSPECIFIED` structural gap reopens Gate 2 or Gate 3 through
     `/smard-agent-flow:architecture-decide` (drafting a **new** atomic ADR that supersedes the prior ruling rather
     than editing an `Accepted` ADR); and fresh human discomfort from real use returns to `:intent-crystallize` or
     `:explore`. Record the signal evidence and proposed route in `DEL-NNNN` for human disposition.
   - **Safe Sunset and Decommissioning via `27-SUNSET-MIGRATION.md`:** Never retire a capability from a chat
     verdict. Open `docs/production-workflow/templates-v2/27-SUNSET-MIGRATION.md` (`TPL-27`) and present it
     visibly for human ratification **before** any decommissioning step. Require its full sequence: inventory
     consumers, webhooks, scheduled jobs, stored data, and credentials; set read-only freeze and cutover timestamps
     plus advance consumer notice; run a reversible dry-run rehearsal (freeze schema writes, export data, verify
     row counts and raw `SHA-256` parity against the frozen source, restore into an isolated staging store, and
     verify rollback within the agreed window before the point of no return); and obtain an explicit Gate 7
     human go decision (3A promotion receipt recorded in the template). Only under that separate human
     authorization do you redirect traffic to the successor, drain queues, disable schedulers and webhooks, and
     revoke obsolete tokens and external access in the planned order. Archive non-destructively (move, never
     silently delete), retain read-only history (`01-INTENT.md`, ADRs, `12-DOCUMENTARY-RATIFICATION.md`,
     `NEWS.md`, `BUG-TRIAGE-LEDGER.md`) for the legal retention schedule and holds, and require a separate human
     authorization for final infrastructure decommissioning (`R8`).
3. **Review Finding Numeric Continuity (`R-01` to `R-NN`):**
   - Maintain one monotonically increasing review-finding sequence `R-01`, `R-02`, ... `R-NN` for the reviewed
     subject (bridge, feature, or release scope) across all review and convergence rounds, in both round review
     dossiers and `CONFORMANCE-CHECKUP-R0X.md` findings lists.
   - **Never restart numbering at `R-01` in a later round.** Before allocating a new finding ID, scan prior
     checkups, review reports, and `BUG-TRIAGE-LEDGER.md` cross-references for the highest existing `R-NN` and
     assign `NN + 1` (two-digit zero padding minimum, continuing naturally from `R-99` to `R-100`).
   - A finding that persists or recurs keeps its original `R-NN` identifier and is cross-referenced from its
     new chronological `EV-XXXX` row with Axis 3 `CARRYOVER` or `REOPENED`; never open a duplicate `R-NN` for the
     same unresolved finding and never reuse a closed or retired `R-NN` for a different defect.
   - Keep namespaces distinct and linked: `R-NN` identifies the review finding across rounds while `EV-XXXX`
     identifies each immutable five-axis ledger event (`R12`). Cross-link them bidirectionally, and never
     overwrite or delete prior `R-NN` or `EV-XXXX` history.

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
