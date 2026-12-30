---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
state: "proposed"
canonical_repo_path: "docs/production-workflow/GATE-BASED-INTERFACE-FIRST-SDLC.md"
---

# SMAF Gate-Based Interface-First Lifecycle: Gate 1 (G1) to Gate 7 (G7)

> **Scope and Provenance:** Original clean-room specification for SMard Agent Flow (`SMAF`) licensed under `MIT` (`CITATION.cff`). Conceptually compared against `Coderrob/ddd-kit` (`GPL-3.0`, commit `4f3891026bb9b28d0207efc481ebc026a8baa023`) with zero copied prose, tables, templates, or diagrams. Enforces `RULES.md` R1 through R12 (note: only `R1..R12` exist; earlier draft notes referring to a thirteenth rule map to `R2` and `R11`).

## 1. Five Structural Laws of the Gate-Based Lifecycle

1. **Quarantined Drafting (`specs/drafts/*-DRAFT.*`):** Foundational specs, architecture records, and interface contracts begin inside `specs/drafts/` carrying `-DRAFT` until empirical checks and adversarial review finish.
2. **Operator-Exclusive Promotion (`R3`):** Automated checks and adversarial lenses assist judgment without replacing it. Only the human operator may strip `-DRAFT` and rule on Gate 1 (G1) through Gate 7 (G7).
3. **Bounded Prototyping Before Lock (`Phase d`):** Uncertain physical, OS, latency, storage, or third-party behaviors are measured first inside `specs/drafts/prototypes/` and never imported directly into production code.
4. **Four-Surface Interface-First Lock Before `:implement` (Gate 3 / G3):** Production implementation stays blocked until API/Protocol, Data Model, External/OS Adapter, and Human UI surfaces, plus Security/Policy budgets, are promoted and sealed with open `SHA-256` receipts.
5. **Social-Object Visual Separation (`R11`, `F3-a`):** Multi-user commercial products must ship sober, neutral light and dark interfaces independent of private operator report palettes (`data-smaf-audience="commercial-product"`, zero personal neon styling).

## 2. End-to-End Lifecycle Phases and Gates

```mermaid
flowchart TD
    P1["Phase a: Exploration & Charter"] --> G1{"Gate 1 (G1): Charter & Scope"}
    G1 -->|"APPROVED / CONDITIONAL"| P2["Phase b: Requirements & RAID"]
    G1 -->|"DEFERRED / REJECTED"| P1
    P2 --> G2{"Gate 2 (G2): Req & Risk Baseline"}
    G2 -->|"APPROVED / CONDITIONAL"| P3["Phase c/d: Prototypes & 4 Surfaces"]
    G2 -->|"DEFERRED / REJECTED"| P2
    P3 --> G3{"Gate 3 (G3): Interface Lock"}
    G3 -->|"5 Lenses + 3A Receipt"| P4["Phase e: Micro-PR Implementation"]
    G3 -->|"DEFERRED / REJECTED"| P3
    P4 --> G4{"Gate 4 (G4): Guardrails & Review"}
    G4 -->|"Pass"| P5["Phase f: Custody Audit & QA"]
    G4 -->|"Fail"| P4
    P5 --> G5{"Gate 5 (G5): Conformance & Triage"}
    G5 -->|"Green"| P6["Phase g: Packaging & Release"]
    G5 -->|"Defect"| P4
    P6 --> G6{"Gate 6 (G6): Release Readiness"}
    G6 -->|"Approved"| P7["Phase h: Operations & Sunset"]
    P7 --> G7{"Gate 7 (G7): Revisit or Archive"}
    G7 -->|"Revisit"| P2
    G7 -->|"Retire"| P8["Safe Migration & Archival"]
```

## 3. Five Blind Adversarial Lenses and Sovereign Rulings

Before presenting any gate for decision, `SMAF` compiles a Gate Dossier evaluated independently across **five blind adversarial lenses** (no lens sees peer verdicts prior to submission) plus deterministic checks (`scripts/check_guardrails.py`, `spec_governor/v090_guards.py`, and `gitleaks`):

1. **Intent and Value Alignment (`R1`, `R11`):** Verifies fidelity to `INTENT.md`, explicit non-goals, and candid gap disclosure in `REQUIREMENT.md` without speculative gold-plating.
2. **Architecture and Technical Soundness (`R6`, `R12`):** Verifies acyclic module walls, `.sdd` `Owns` / `Can modify` clarity, atomic ADRs, and prototype measurements.
3. **Security, Privacy, and Provenance (`R7`, `R9`):** Verifies threat boundaries, least-privilege controls, zero leaked secrets, license hygiene, and supply-chain integrity.
4. **Quality and Empirical Verification (`R7`):** Verifies Red-to-Green deterministic tests, error-translation coverage, `F6-a/b/c` code invariants, and zero silent fallbacks.
5. **Operational Liveness and Ergonomics (`R11`, `F3-a/b/c`):** Verifies bounded timeouts, rollback safety, handle cleanup, sober commercial UI separation, and `14px..24px` sticky readability controls where human UI applies.

### 3.1. Human Promotion 3A Receipt (Local Password Window + Open SHA-256)

Gate 3 (`G3`) promotion of `-DRAFT` artifacts and every sovereign ruling uses the **3A auditable promotion receipt**: the human operator confirms the decision in a dedicated **local password window** (never inside an agent shell or automated prompt), producing an open, verifiable **`SHA-256` manifest receipt** recorded in `12-DOCUMENTARY-RATIFICATION.md`. This flow intentionally omits external SSH key pairs and relies exclusively on local interactive confirmation plus deterministic content digests.

### 3.2. Four Formal Gate Rulings

| Ruling | Execution Effect | Follow-Up Contract |
| :--- | :--- | :--- |
| `APPROVED` | Advances to the next phase immediately. | Authorizes 3A human promotion (`-DRAFT` stripped, `SHA-256` receipt recorded). |
| `CONDITIONALLY_APPROVED` | Advances alongside dated remediation tasks in the active mandate. | Blocks closing the next gate until conditions pass; forbidden with open `P0` defects. |
| `DEFERRED` | Pauses progression pending missing measurements or dependency checks. | Artifact stays in `specs/drafts/` and triggers a bounded investigation spike. |
| `REJECTED` | Blocks progression and returns the artifact to draft rework. | Logs failed criteria so agents cannot retry blind variations. |

For live production incidents, an explicit `EMERGENCY_EXPEDITE` ruling may unblock a scoped patch with `gitleaks` and deterministic regression coverage, opening mandatory retrospective Gate 4 through Gate 6 debt in `BUG-TRIAGE-LEDGER.md` within `48h`.

## 4. Detailed Gate Definitions: Gate 1 (G1) to Gate 7 (G7)

| Gate | Stage and Skill | Draft / Input Artifacts | Mandatory Exit Criteria | Oracle and Authority |
| :--- | :--- | :--- | :--- | :--- |
| **Gate 1 (G1): Charter and Root Scope** | `Phase a` (`:explore`, `:governance-constitute`, `:retrofit`) | `INTENT-DRAFT.md`, `REPOSITORY-CONSTITUTION-DRAFT.md`, root `.sdd` | Problem framing, intent certification (`R1`, `F1`), boundaries, and `R2` clarification options recorded; pre-existing code inventoried on `:retrofit`. | Root `.sdd` check + Operator |
| **Gate 2 (G2): Requirements and RAID Baseline** | `Phase b` (`:intent-crystallize`) | `REQUIREMENT-ZERO-DRAFT.md`, `REQUIREMENT-DRAFT.md`, `26-RISK-RAID-CONSTRAINTS.md` | Testable functional/NFR budgets, candid `INTENT.md` gap, measured vs. estimated RAID entries, and uncertain assumptions routed to prototyping. | Guard checks + Operator |
| **Gate 3 (G3): Interface-First Lock** *(Hard Stop)* | `Phase c/d` (`:architecture-decide`, `:contract-sign`) | `specs/drafts/prototypes/`, `ARCHITECTURE-DRAFT.md`, 4-surface specs, atomic ADRs, `PHASE-D-INTERFACE-FIRST-PROTOTYPING.md` | Prototype evidence logged; API/Model/Adapter/UI contracts locked; `0` unresolved `P0-P2` findings across 5 blind adversarial lenses; `R2` minimum 7-option repertoire (or finite-domain justification). | 5-lens dossier + 3A local password & `SHA-256` receipt |
| **Gate 4 (G4): Mandate Code and Guardrails** | `Phase e` (`:implement`) | Micro-PR inside promoted `Owns` / `Can modify` | `<= 20` reviewable files and `<= 800` changed lines; `gitleaks` clean; Red-Green tests passing; `F6-a/b/c` invariants green; zero silent fallbacks. | `check_guardrails.py` + dual review `PASS` |
| **Gate 5 (G5): Custody Audit and Conformance QA** | `Phase f` (`:audit`, `:converge`) | `CONFORMANCE-CHECKUP-R0X.md`, `BUG-TRIAGE-LEDGER.md` | Read-only custody audit verifies intact `SHA-256` chain; `100%` `Done when` checks pass; defects triaged on the 5-axis append-only ledger (`R12`). | Read-only `:audit` + `:converge` + Operator |
| **Gate 6 (G6): Release Readiness** | `Phase g` (Release & Packaging) | `NEWS.md`, `SHA256SUMS.txt`, rollback check | Version parity across manifests/docs; multi-harness smoke install green; rollback verified; artifacts attested with `SHA-256`. | Installer tests + Operator |
| **Gate 7 (G7): Operations, Revisit, and Sunset** | `Phase h` (`:start-flow`, `:handoff-ledger`) | Runtime telemetry, `27-SUNSET-MIGRATION.md` (when retiring) | Live SLO health verified; triggered ADR revisit signals reopen Gate 2 or Gate 3; retirement executes non-destructive migration and archival. | Runtime probes + Operator |

## 5. Gate Telemetry and Calibration

Track four factual metrics in the project ledger so gates remain rigorous without stalling delivery:

1. **First-Pass Readiness Rate:** Share of gate submissions passing deterministic checks and the five blind lenses on the first submission.
2. **Gate Turnaround Latency:** Elapsed wall-clock time from ready draft to compiled dossier and operator ruling.
3. **Conditional Debt Closure:** Count of overdue remediation tasks from `CONDITIONALLY_APPROVED` rulings (must be `0` before the next gate closes).
4. **Escaped Interface Defects:** Defects found in Gate 4 or Gate 5 traced back to underspecified Gate 3 surfaces or unmeasured assumptions.
