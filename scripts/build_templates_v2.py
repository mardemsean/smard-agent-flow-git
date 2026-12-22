"""Deterministic generator for the 25 SMard-Agent-Flow v0.7.0 chained templates and interactive conformance tick-form."""

from __future__ import annotations

import errno
import os
import secrets
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "production-workflow" / "templates-v2"


def _fm(
    doc_id: str,
    doc_type: str,
    title_suffix: str,
    prev_doc: str,
    next_doc: str,
    phase_tag: str,
    applies_to: str = '["**"]',
) -> str:
    return f"""---
doc_id: "{doc_id}"
doc_type: "{doc_type}"
record_id: "{{{{RECORD_ID}}}}"
title: "{{{{PROJECT_NAME}}}} — {title_suffix}"
project: "{{{{PROJECT_SLUG}}}}"
state: "draft"
version: "0.7.0"
git_repo: "{{{{GIT_REMOTE_OR_LOCAL_ROOT}}}}"
git_branch: "{{{{GIT_BRANCH}}}}"
git_commit_sha: "{{{{GIT_HEAD_SHA}}}}"
created_at: "{{{{YYYY-MM-DDTHH:MM:SS-03:00}}}}"
updated_at: "{{{{YYYY-MM-DDTHH:MM:SS-03:00}}}}"
human_authority: "Professor Sean Mardem, PhD"
agent_collaborator: "{{{{HARNESS_AND_MODEL}}}}"
ratification_receipt: "pending"
applies_to: {applies_to}
upstream_refs: []
prev_doc: "{prev_doc}"
next_doc: "{next_doc}"
refresh_cadence: "on_trigger"
tags: ["smard-agent-flow", "v0.7.0", "{phase_tag}"]
---"""


def _footer(doc_id: str, filename: str, prev_doc: str, prev_label: str, next_doc: str, next_label: str) -> str:
    return f"""
---

<!-- smard-doc-chain:start -->
**Documentary Chain Navigation (`SMard-Agent-Flow v0.7.0`):**
- **Previous Document (`prev_doc`):** [<- {prev_label}]({prev_doc})
- **Current Template (`doc_id`):** `{doc_id}` — `{filename}`
- **Next Document (`next_doc`):** [{next_label} ->]({next_doc})
<!-- smard-doc-chain:end -->
"""


TEMPLATES: list[tuple[str, str, str, str, str, str, str, str, str]] = [
    (
        "01-INTENT.md",
        "TPL-01",
        "intent-ledger",
        "Clinical Append-Only Intent Ledger",
        "25-PASSAGE-HANDOFF.md",
        "TPL-25 Passage & Handoff",
        "02-EXPLORATION.md",
        "TPL-02 Exploration",
        """# INTENT — Clinical Append-Only Ledger of Human Intent

> Software is a social and institutional construction born from concrete human discomfort before it ever crystallizes into specs or code.

## 1. Ledger Invariants, Human Co-Enunciator Voice & Demarcation

1. **Human Co-Enunciator Prose (`R11`):** Every natural-language document in the repository is written as a human writes for a human co-enunciator/reader — with lucid reasoning, sobriety, and zero mechanical "for-agents-only" boilerplate.
2. **Append-Only Immutability:** Prior entries (`INTENT-001`, `INTENT-002`, ...) are never rewritten or deleted; pivots or scope expansions are appended chronologically with explicit provenance.
3. **Tripartite Demarcation:** Every entry separates *(a) Human Discomfort & Originating Voice*, *(b) Empirical Trigger*, and *(c) Contractual Acceptance Boundary*, while `REQUIREMENT.md` (`17-REQUIREMENT-GAP.md`) tracks what still separates the latest approved `SPEC.md` from this ledger.
4. **Downstream Precedence:** `REQUIREMENT-ZERO`, `SPECS`, atomic `ADRs`, and PRs derive legitimacy from this ledger and may never silently contradict an active entry.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Human Discomfort"] --> N2["2. Append Intent"]
    N2 --> N3["3. Trace to ZERO"]
    N3 --> N4["4. Ratify & Spec"]
    N4 --> N5["5. Audit Delivery"]
    N5 -- "New Signal" --> N2
```

## 2. Chronological Intent Entries

| Entry ID | Date (`UTC-03:00`) | Provenance | Originating Discomfort | Empirical Trigger | Contractual Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `INTENT-001` | `YYYY-MM-DD` | `[live-session / retrospective]` | `[Preserve verbatim human words]` | `[Concrete incident, defect, or operational friction]` | `[Observable criterion that must hold]` |

## 3. Elaboration and Chat Disclosure

- **Presented in chat:** `[Revision, exact byte SHA-256, and open points]`
- **Agent interpretations separated from human words:** `[Explicit list or None]`""",
    ),
    (
        "02-EXPLORATION.md",
        "TPL-02",
        "exploration",
        "Accompanied Exploration & Bounded Spike",
        "01-INTENT.md",
        "TPL-01 Intent Ledger",
        "03-WHY-AND-MISSION.md",
        "TPL-03 Why & Mission",
        """# Exploration — `{{TOPIC_OR_PROVISIONAL_ID}}`

> Exploration welcomes discomfort without demanding a product name, repository, or premature specification (`R1`).

## 1. What Is Alive and Companionship Mode

- **Human Discomfort / Question:** `[Preserve human framing; label agent inferences separately]`
- **Agreed Mode:** `[listening | ideation | research | grill_me | simulation | prototyping]`
- **Intensity, Limits & Stop Condition:** `[Agreed provocation depth and explicit stop signal]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Listen Openly"] --> N2{"2. Need Confront?"}
    N2 -- "Yes" --> N3["3. Grill / Spike"]
    N2 -- "No" --> N4["4. Synthesize"]
    N3 --> N4
    N4 --> N5{"5. Direction?"}
    N5 -- "Pause" --> N6["6. Incubate"]
    N5 -- "Advance" --> N7["7. Move to WHY"]
```

## 2. Emergent Possibilities & Non-Build Alternative

| Possibility | Why It Matters | Key Uncertainty | Current Destination |
| :--- | :--- | :--- | :--- |
| `[Alternative or existing OSS tool]` | `[...]` | `[...]` | `[explore | keep | discard]` |

- **Alternative of Not Building / Reusing Existing Code:** `[Named upstream or manual workflow]`
- **Preserved Divergences:** `[Do not collapse disagreement into false consensus]`

## 3. Bounded Experiments and Prototypes

- **Hypothesis & Environment:** `[Question, isolation sandbox, cost/time cap]`
- **Observed Result vs. Undemonstrated:** `[Empirical evidence only; prototypes never prove production readiness]`
- **Artifact Destination:** `[discard | quarantine | promote after review]`

## 4. Synthesis Without Forced Closure

- **Human-Recognized Direction:** `[...]`
- **Next Move Chosen:** `[continue | incubate | experiment | formalize ZERO | close without building]`""",
    ),
    (
        "03-WHY-AND-MISSION.md",
        "TPL-03",
        "rationale-mission",
        "Developer Rationale & Institutional Mission",
        "02-EXPLORATION.md",
        "TPL-02 Exploration",
        "04-WHAT-PRESPEC.md",
        "TPL-04 What Pre-Spec",
        """# Why & Mission — `{{PROJECT_NAME}}`

> Consolidates internal architectural rationale (`WHY`) and external institutional clarity (`MISSION`) without duplicating policy.

## 1. Internal Developer Rationale (`WHY`)

- **Problem Root:** `[Why existing tools or workflows fail the operator]`
- **Architectural Thesis:** `[Core structural bet and why simpler alternatives fell short]`
- **Epistemic Limits:** `[Assumptions that remain empirical hypotheses until production observation]`

## 2. Public / Institutional Mission (`MISSION`)

- **Who Benefits:** `[Operator, maintainers, researchers, or target audience]`
- **Value Delivered in Plain Language:** `[Concrete operational transformation]`
- **Success Signals:** `[Observable outcomes in daily use, never vanity activity counts]`

## 3. Non-Goals & Boundary Table

| Dimension | Inside Mission | Explicit Non-Goal | Reason |
| :--- | :--- | :--- | :--- |
| Scope | `[Core capability]` | `[Excluded feature]` | `[Focus / risk / cost]` |
| Governance | `[Human authority]` | `[Autonomous unratified merge]` | `[R3 & Law 05]` |""",
    ),
    (
        "04-WHAT-PRESPEC.md",
        "TPL-04",
        "pre-specification",
        "Pre-Specification Scope & System Context",
        "03-WHY-AND-MISSION.md",
        "TPL-03 Why & Mission",
        "05-REPOSITORY-CONSTITUTION.md",
        "TPL-05 Repository Constitution",
        """# What — Pre-Specification Scope (`{{PROJECT_NAME}}`)

> Defines actors, capability slices, and external boundaries before locking technology or executor tasks.

## 1. System Context & Actors

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["Operator / User"] --> N2["Core System"]
    N3["External Harnesses"] --> N2
    N2 --> N4["Local Store / DB"]
    N2 --> N5["Upstream Engines"]
    N2 --> N6["Verified Outputs"]
```

- **Primary Actors:** `[Human principal, agent harnesses, scheduled/CLI entrypoints]`
- **System Boundary:** `[Inputs accepted and observable outputs guaranteed]`

## 2. Capability Slices

| Slice ID | Capability Description | Input | Observable Output | Priority |
| :--- | :--- | :--- | :--- | :--- |
| `CAP-01` | `[Core slice]` | `[...]` | `[...]` | `P0` |
| `CAP-02` | `[Secondary slice]` | `[...]` | `[...]` | `P1` |

## 3. Explicit Exclusions & Open Forks

- **Out of Scope in This Cycle:** `[Named deferrals]`
- **Open Architectural Forks:** `[Choices deferred to Preflight / ADR]`""",
    ),
    (
        "05-REPOSITORY-CONSTITUTION.md",
        "TPL-05",
        "constitution",
        "Repository Constitution & Applicability Inventory",
        "04-WHAT-PRESPEC.md",
        "TPL-04 What Pre-Spec",
        "06-AGENTS-GOVERNANCE.md",
        "TPL-06 Agents Governance",
        """# Repository Constitution & Inventory — `{{PROJECT_NAME}}`

> Governs repository birth, principle derivation, authority separation, and trigger-driven obligations.

## 1. Need for Repository & Destination

- **Concrete Need:** `[Versioning, secret gate, collaborative review, or reproducible packaging]`
- **Destination & Status:** `[Existing path or proposed repo; pending human branch/visibility ratification]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Need Git Now?"] --> N2{"2. Repo Exists?"}
    N2 -- "Yes" --> N3["3. Audit Gaps"]
    N2 -- "No" --> N4["4. Propose Repo"]
    N4 --> N5{"5. Owner OK?"}
    N5 -- "Yes" --> N6["6. Init Baseline"]
    N3 --> N6
    N5 -- "No" --> N7["7. Stay Local"]
```

## 2. Principle Origin Map (Explicit Derivation)

| Principle in Project | Practical Consequence | Canonical Origin |
| :--- | :--- | :--- |
| `P1. Intent Precedes Spec` | `[INTENT.md append-only ledger]` | `[SMard-Agent-Flow IDD]` |
| `P2. Self-Contained Tree` | `[Relative paths only; zero external worktrees]` | `[House Law 07]` |
| `P3. Zero-Secret Hygiene` | `[gitleaks 0 leaks; DPAPI/env isolation]` | `[House Law 05]` |

## 3. Operations & Authority Matrix

| Operation | Destination | Competent Authority | State |
| :--- | :--- | :--- | :--- |
| `git init` / branch creation | `[Local repo]` | `[Human operator]` | `[pending | in_force]` |
| Remote creation / visibility | `[GitHub private/public]` | `[Human owner]` | `[not_triggered | in_force]` |

## 4. Applicability Inventory

| Obligation | Trigger | Canonical Record | State | Owner |
| :--- | :--- | :--- | :--- | :--- |
| Constitution & Spec-Kit Pointer | Repo adoption | `.specify/memory/constitution.md` | `[draft | in_force]` | `[Maintainer]` |
| Upstream Manifest & AST Gate | Production code | `upstream_manifest.json` | `[not_triggered | in_force]` | `[Maintainer]` |
| License / Notice | External distribution | `LICENSE` | `[not_applicable | in_force]` | `[Rights holder]` |""",
    ),
    (
        "06-AGENTS-GOVERNANCE.md",
        "TPL-06",
        "agent-contract",
        "Agent Governance & Harness Routing Contract",
        "05-REPOSITORY-CONSTITUTION.md",
        "TPL-05 Repository Constitution",
        "07-CAPABILITIES-INTEGRATIONS.md",
        "TPL-07 Capabilities",
        """# AGENTS.md — Operational Governance & Deterministic Routing

> Single-source operational contract for all AI harnesses; routes to canonical docs without inventing divergent rules.

## 1. Operator Authority, Voice & Read Order

- **Human Principal & Voice Standard:** Preserve `<Operator_Writing_Own_Voice>` directives and house epistemic rigor (`NEVER simulate knowledge`).
- **Mandatory Read Order Before Coding:** `INTENT.md` -> `REPOSITORY-CONSTITUTION.md` -> `docs/decisions/INDEX.md` -> `upstream_manifest.json` -> active `specs/`.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'sequence':{'actorFontSize':26,'messageFontSize':26,'noteFontSize':26}}}%%
sequenceDiagram
    participant A as Agent
    participant I as INDEX.md
    participant G as SpecGovernor
    participant C as Codebase
    participant H as PreCommit
    A->>I: 1. Read canonical map
    A->>G: 2. Resolve ADRs and upstreams
    G-->>A: 3. Inject constraints and winner
    A->>C: 4. Edit within adapter ceiling
    A->>H: 5. Run AST and gitleaks gate
```

## 2. Mandatory Context Injection & Thin-Adapter Rules

1. Run `python spec_governor/resolve.py --path <target>` (deployed by `scripts/bootstrap-smard-repo.ps1`) before modifying source modules; if `spec_governor/` is not yet deployed in an unbootstrapped checkout, run `scripts/bootstrap-smard-repo.ps1` from the `SMard-Agent-Flow` distribution or inspect `docs/decisions/` directly.
2. Adapters must stay within `<= 180` effective LOC and import declared upstreams from `upstream_manifest.json`.
3. Never create new `.txt` documentation files (strict `.md` standard).

## 3. Harness Adapter Routing

| Harness | Discovery File | Points To | Divergent Rules Permitted? |
| :--- | :--- | :--- | :--- |
| Claude / Codex / Antigravity | `AGENTS.md` / `CLAUDE.md` | Canonical method & ADRs | `No` |
| Spec-Kit | `.specify/memory/constitution.md` | `INTENT.md` + `REQUIREMENT-ZERO.md` | `No` |""",
    ),
    (
        "07-CAPABILITIES-INTEGRATIONS.md",
        "TPL-07",
        "capabilities-inventory",
        "Capabilities, Skills, Plugins & MCP Inventory",
        "06-AGENTS-GOVERNANCE.md",
        "TPL-06 Agents Governance",
        "08-UPSTREAM-MANIFEST.md",
        "TPL-08 Upstream Manifest",
        """# Capabilities & Integrations Inventory — `{{PROJECT_NAME}}`

> Distinguishes **available**, **installed**, and **authorized** across skills, plugins, MCP servers, and executors.

## 1. Contextual Capability Catalog

| ID / Type | Purpose & Trigger | Origin / Version | Scope | Real State & Verification | Owner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `[skill / mcp / plugin / cli]` | `[...]` | `[repo@tag]` | `[project | user]` | `[proposed | verified | enabled]` | `[...]` |

## 2. Execution, Secret & Removal Contract

- **Inputs / Outputs / Side Effects:** `[Explicit tools and state mutations]`
- **Secret Mechanism:** `[DPAPI / env ref only; NEVER literal values]`
- **Reversibility & Uninstall:** `[Exact cleanup steps]`

## 3. Adoption Decision & Reassessment

- **Alternatives & Risks:** `[...]`
- **Authorizing Decision & Date:** `[Pending or ADR-NNN]`""",
    ),
    (
        "08-UPSTREAM-MANIFEST.md",
        "TPL-08",
        "upstream-manifest-contract",
        "Upstream-First Manifest & Anti-NIH Contract",
        "07-CAPABILITIES-INTEGRATIONS.md",
        "TPL-07 Capabilities",
        "09-SPEC-GOVERNOR.md",
        "TPL-09 Spec Governor",
        """# Upstream Manifest Contract (`upstream_manifest.json`)

> Enforces **call > copy > adapt > write new** by freezing approved open-source upstreams and adapter LOC ceilings.

## 1. Anti-NIH Priority Hierarchy

1. **Call** an already-installed CLI/HTTP/library upstream directly.
2. **Copy/Vendor** pinned reference logic with attribution and license compliance.
3. **Adapt** via a thin glue module (`<= 180` effective LOC) importing the declared upstream.
4. **Write New** only when no audited upstream satisfies the requirement (record the provenance justification in this manifest; an atomic `ADR` is required only when the choice creates, modifies, or revokes a governing rule per `R12`).

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Need Capability"] --> N2{"2. In Manifest?"}
    N2 -- "No" --> N3["3. Audit & Propose"]
    N2 -- "Yes" --> N4["4. Write Thin Glue"]
    N4 --> N5{"5. Max 180 LOC?"}
    N5 -- "No" --> N6["6. Split / Reject"]
    N5 -- "Yes" --> N7["7. AST Gate Pass"]
```

## 2. Registered Upstreams & Adapter Contract

| Adapter Stem | Upstream Repo | License | Mode | `required_import` | Max LOC |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `[adapter_name]` | `[https://github.com/...]` | `[MIT | Apache-2.0]` | `[python-pkg | http | cli]` | `[pkg]` | `180` |

## 3. Protected & Forbidden Paths

- **Protected (Deletion Blocked):** `REFERENCES/`, `docs/decisions/ADR-`, `upstream_manifest.json`, `INTENT.md`, `REPOSITORY-CONSTITUTION.md`
- **Forbidden in Git:** `raw/`, `secrets-vault/`, `.venv/`, `models/`, `.spec-governor/`""",
    ),
    (
        "09-SPEC-GOVERNOR.md",
        "TPL-09",
        "reference-knowledge-injector",
        "Deterministic Reference-Knowledge Injector (Spec Governor)",
        "08-UPSTREAM-MANIFEST.md",
        "TPL-08 Upstream Manifest",
        "10-REQUIREMENT-ZERO.md",
        "TPL-10 REQUIREMENT-ZERO",
        """# Spec Governor — Deterministic Context & ADR Injector

> Replaces fragile prompt memory with an embedded **SQLite FTS5** resolver (`spec_governor/`) injecting active ADRs and winning engines on demand.

## 1. Knowledge Schema (`spec_governor/index.db`)

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'er':{'fontSize':26}}}%%
erDiagram
    ADRS ||--o{ TARGET_FILES : governs_via_glob
    ENGINES ||--|| ENGINES_FTS : indexed_by
    ENGINES {
        text id PK
        text layer
        text pkg
        int deterministic
        int needs_gpu
        int min_ram_mb
        json forbidden
    }
    ADRS {
        text id PK
        text status
        json scopes
        text decision
    }
```

## 2. Deterministic Resolution Contract

- **Inputs:** `--path <relative-file>`, `--domain <tag>`, `--deterministic-only`, `--ram <MB>`, `--q <fts-query>`.
- **Output (`RESOLVED` vs `UNSATISFIABLE`):** Returns exact `winner`, ranked `alternatives`, `rejected` with reasons, `forbidden` anti-patterns, and matching `Accepted` ADRs.

| Resolution Field | Source | Fail-Closed Behavior |
| :--- | :--- | :--- |
| `applicable_adrs` | `docs/decisions/ADR-*.md` (`Applies To`) | Blocks edits violating accepted constraints |
| `winner.forbidden` | `spec_governor/catalog.json` | Prevents banned imports/patterns |

## 3. CLI & MCP Invocation Before Coding

- **CLI:** `python spec_governor/resolve.py --path <target> --domain <domain>`
- **MCP Tool:** Expose `resolve_reference_knowledge` inside the project's `.mcp.json` server.""",
    ),
    (
        "10-REQUIREMENT-ZERO.md",
        "TPL-10",
        "founding-requirement",
        "REQUIREMENT-ZERO (Founding Product Commitment)",
        "09-SPEC-GOVERNOR.md",
        "TPL-09 Spec Governor",
        "11-requirement-NNNN.md",
        "TPL-11 requirement-NNNN",
        """# REQUIREMENT-ZERO — `{{PROJECT_NAME}}`

> Bridge between lived discomfort/exploration (`INTENT.md`) and formal commitments (`SPECS` / `ADRs`), without becoming a premature architecture dump.

## 1. Discomfort & Who This Matters To

- **Originating Discomfort:** `[Preserve human words and lived trigger]`
- **Beneficiaries, Operators & Harm Analysis:** `[Who uses, maintains, or bears side effects]`
- **Current Alternative (Including Doing Nothing):** `[...]`

## 2. Desired Transformation

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["Today Pain"] --> N2["Desired Outcome"]
    N2 --> N3["Identity Guard"]
    N3 --> N4["First Thin Cut"]
    N4 --> N5["Observable Signal"]
```

- **Today -> Desired State:** `[Concrete operational shift without forcing stack choices]`
- **How Improvement Is Observed:** `[Real signals, not activity counts]`

## 3. Explored Paths & Epistemic Ledger

| Statement / Possibility | Nature | Source & Date | Limitation | Effect on Decision |
| :--- | :--- | :--- | :--- | :--- |
| `[...]` | `[observation | inference | simulation]` | `[...]` | `[...]` | `[...]` |

- **Most Dangerous Hypothesis & Proportional Test:** `[...]`

## 4. Founding Intent & Boundaries of First Commitment

- **This Product Exists To:** `[Plain-language commitment]`
- **Included Now / Outside Now / Real Constraints:** `[Tight learnable cut + explicit exclusions]`
- **Identity Commitments:** `[Qualities whose loss breaks the product]`

## 5. Human-Agent Mandate, Horizon & Passage

- **Delegated vs. Reserved Decisions:** `[Human keeps ratification, budget, security, visibility]`
- **Signals Reopening Intent:** `[What ages badly and triggers requirement-NNNN]`""",
    ),
    (
        "11-requirement-NNNN.md",
        "TPL-11",
        "requirement-amendment",
        "Requirement Amendment & Scope Delta",
        "10-REQUIREMENT-ZERO.md",
        "TPL-10 REQUIREMENT-ZERO",
        "12-DOCUMENTARY-RATIFICATION.md",
        "TPL-12 Ratification Receipt",
        """# `requirement-{{NNNN}}` — `{{CHANGE_TITLE}}`

> Grounds a post-ZERO change or scope expansion and traces its effects on ADRs, specs, and tests.

## 1. Motivating Signal & Origin

- **Signal:** `[Production observation, incident, operator correction, or new capability]`
- **Parent Reference:** `REQUIREMENT-ZERO` (revision `{{ZERO_REV}}`) & `INTENT-NNN`

## 2. Delta Against `REQUIREMENT-ZERO`

| Dimension | Previous Baseline | Proposed Change | Alters Foundation? |
| :--- | :--- | :--- | :---: |
| Scope / Actors | `[...]` | `[...]` | `[Yes / No]` |
| Constraints / Risks | `[...]` | `[...]` | `[Yes / No]` |

## 3. Downstream Impact on ADRs, Specs & Contracts

- **Affected ADRs:** `[ADR-NNN or None]`
- **Affected Specs & Acceptance Criteria:** `[specs/NNN-.../spec.md]`

## 4. Ratification Status & Chat Disclosure

- **Presented in chat:** `[Summary of material delta + exact SHA-256]`
- **Ratification Receipt:** `[Link to 12-DOCUMENTARY-RATIFICATION or pending]`""",
    ),
    (
        "12-DOCUMENTARY-RATIFICATION.md",
        "TPL-12",
        "ratification-receipt",
        "Documentary Ratification Receipt (Exact Bytes SHA-256)",
        "11-requirement-NNNN.md",
        "TPL-11 requirement-NNNN",
        "13-PREFLIGHT.md",
        "TPL-13 Preflight",
        """# Ratification Receipt — `{{INITIATIVE_AND_REVISION}}`

> Proves byte-exact identity, chat disclosure, and explicit human consent (`R3`). The agent is strictly forbidden to self-ratify.

## 1. Candidate Content & Exact Byte `SHA-256`

| Document | Snapshot / Path | Exact `SHA-256` (No EOL Normalization) | Encoding / EOL | Provenance |
| :--- | :--- | :--- | :--- | :--- |
| `[...]` | `[...]` | `[64-hex-digest]` | `UTF-8 / LF` | `[...]` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'state':{'fontSize':26}}}%%
stateDiagram-v2
    [*] --> Proposal
    Proposal --> Presented : SHA256 + Chat Review
    Presented --> AwaitingResponse : Decision Request
    AwaitingResponse --> Ratified : Human Approval (R3)
    AwaitingResponse --> Rejected : Human Rejection
    AwaitingResponse --> Paused : Human Pause
    Ratified --> Superseded : New Material Edit
```

## 2. Chat Presentation Record

- **Channel & Recoverable Reference:** `[Session ID / date / exposed sections]`
- **Added Agent Interpretations & Open Divergences:** `[Explicitly separated]`

## 3. Verifiable Human Manifestation

- **Response State:** `[not_yet_received | received]`
- **Verifiable Response Reference:** `[Recoverable session/commit/PR locator — reference private evidence without copying private transcripts into public docs]`
- **Effective Human Decision:** `[pending | approved | approved_with_reservations | returned | rejected]`
- **Recorded Reservations & Scope Limits:** `[Explicit conditions or None; transition to Ratified requires received + approved/approved_with_reservations]`
- **Who Executed `resume` / Approval:** `[Exclusively the human operator]`
- **Post-Ratification Edit Rule:** Every subsequent byte change is `material` by default unless expressly declared `editorial` by the human.

## 4. Engine Binding & Assurance Check

- **Workflow `run_id` / `step_id` / `verdict_input`:** `[...]`
- **Assurance Level:** `[assisted | independent_control]`""",
    ),
    (
        "13-PREFLIGHT.md",
        "TPL-13",
        "preflight-simulation",
        "Preflight Risk Analysis & Temporal Simulation",
        "12-DOCUMENTARY-RATIFICATION.md",
        "TPL-12 Ratification Receipt",
        "14-ADR-MADR.md",
        "TPL-14 MADR ADR",
        """# Preflight — `{{DECISION_UNDER_EXAMINATION}}`

> Examines competing options, real forces, and failure horizons before freezing an architectural commitment (`ADR`).

## 1. Candidate Options & Real Constraints

| Option | Benefit | Cost & Drawback | Evidence / Gap | Reversibility |
| :--- | :--- | :--- | :--- | :---: |
| Option A (Recommended) | `[...]` | `[...]` | `[...]` | `[High / Med / Low]` |
| Option B (Status Quo / Delay) | `[...]` | `[...]` | `[...]` | `[High]` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Candidate Options"] --> N2["2. Premortem Horizons"]
    N2 --> N3{"3. Evidence Solid?"}
    N3 -- "Yes" --> N4["4. Draft Atomic ADR"]
    N3 -- "Gap" --> N5["5. Empirical Spike"]
```

## 2. Premortem & Temporal Failure Horizons

| Horizon / Scenario | Premises & Procedure | Foreseen Failure | Mitigation / Invalidation Signal |
| :--- | :--- | :--- | :--- |
| `T+1 week` / Load spike | `[...]` | `[...]` | `[...]` |
| `T+6 months` / Upstream drift | `[...]` | `[...]` | `[...]` |

## 3. Routing Verdict

- **Routing:** `[decide_adr | run_empirical_spike | revise_requirement | return_to_exploration]`
- **Blocking Gaps & Residual Risk Acceptance:** `[Explicit owner or pending]`""",
    ),
    (
        "14-ADR-MADR.md",
        "TPL-14",
        "architectural-decision",
        "Atomic MADR Architectural Decision Record (`Mneme` + `SpecGovernor` Compatible)",
        "13-PREFLIGHT.md",
        "TPL-13 Preflight",
        "15-ADR-INDEX.md",
        "TPL-15 ADR Index",
        """# ADR-`{{NNNN}}`: `{{SHORT_DECISION_TITLE}}`

Status: Proposed | Accepted | Superseded | Deprecated
Date: `{{YYYY-MM-DD}}`
Owner: Professor Sean Mardem, PhD
Related work: `{{INTENT_REQ_SPEC_IDS}}`

## 1. Jurisdictional Gate (Rule vs. Case) & Context

- **Strict Decision Atomicity (`R12`):** Exactly **one** distinct architectural or directorial decision per `ADR-00X-<slug>.md` file. Bundling two different decisions into one ADR is forbidden.
- **Normative-Level Axiom (Mined ASR):** An ADR is valid **only** for a *Rule-Level / Constitutional Judgment* (creating, revoking, or replacing a governing rule $R \\mapsto R'$ for an entire class of future instances). An *Instance-Level Conformance Failure* (e.g., a crooked vector, broken link, or defective frame violating an already-ratified rule) belongs strictly in `CONFORMANCE-CHECKUP-R0X.md` -> `BUG-TRIAGE-LEDGER.md` and **never** generates an ADR.
- **Forces & Evaluated Options:**

| Option | Upstream / Mechanism | Key Gain | Key Trade-Off | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| Option A | `[...]` | `[...]` | `[...]` | `Selected` |
| Option B | `[...]` | `[...]` | `[...]` | `Rejected` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'state':{'fontSize':26}}}%%
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Proposed : Mneme Advisory Check
    Proposed --> Accepted : Human Ratifies (R3)
    Proposed --> Rejected : Human Reject
    Accepted --> Superseded : New ADR Supersedes
    Accepted --> Deprecated : Retired
```

- **Human-Only Acceptance (`R3`):** Automated tools (including `Mneme`) provide advisory drift checks only and may never transition a decision to `Accepted`; acceptance requires an identified human decider and ratification receipt.

## 2. Decision

`[Clear imperative statement in authentic human prose of the single rule chosen and why.]`

## 3. Consequences and Reconsider Triggers

- **Positive & Negative Consequences:** `[Operational, data, and maintenance impacts]`
- **Reconsider When:** `[Explicit falsifiable trigger conditions]`

## 4. `Applies To` Globs & Supersession Chain

### Applies To
- `src/**`

### Supersedes
None""",
    ),
    (
        "15-ADR-INDEX.md",
        "TPL-15",
        "decision-index",
        "Architectural Decision Index (`Applies To` Registry)",
        "14-ADR-MADR.md",
        "TPL-14 MADR ADR",
        "16-SPEC-NATIVE.md",
        "TPL-16 Feature Spec",
        """# Architectural Decisions Index — `{{PROJECT_NAME}}`

> Canonical map parsed by `spec_governor/indexer.py` (provisioned by `scripts/bootstrap-smard-repo.ps1`) and optional advisory tools (`MnemeHQ/mneme`). Accepted ADRs are immutable in place (`scripts/check_guardrails.py`, provisioned by bootstrap and wired into `.githooks/` and CI, blocks deletion when active).

## 1. Active Decision & Scope Registry

| ADR | Title | Status | Date | `Applies To` Globs | Supersedes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [ADR-001](14-ADR-MADR.md) | `[Short single-decision title]` | `Accepted` | `YYYY-MM-DD` | `**` | `None` |

## 2. Supersession & `Mneme` Synchronization Ledger

- **Project Memory File:** `.mneme/project_memory.json` (`mneme check` status)
- **Last `spec_governor/indexer.py` Rebuild:** `[Timestamp and {adrs, engines} counts]`""",
    ),
    (
        "16-SPEC-NATIVE.md",
        "TPL-16",
        "feature-specification",
        "Feature Specification (Spec-Kit + ADR Bound)",
        "15-ADR-INDEX.md",
        "TPL-15 ADR Index",
        "17-REQUIREMENT-GAP.md",
        "TPL-17 Spec-to-Intent Gap",
        """# Spec `{{NNN}}`: `{{FEATURE_NAME}}`

Status: Draft | Approved | Implemented
Related work: `{{INTENT_AND_REQ_IDS}}`

## 1. What and Why (Technology-Free Acceptance Criteria)

- **Problem & Outcome:** `[For whom and why]`
- **Acceptance Criteria:** `[Testable behavioral assertions without premature stack lock]`

## 2. Applicable Decisions & Conflict Check

| ADR | Constraint Imposed on This Feature | Conflict? |
| :--- | :--- | :---: |
| `ADR-NNN` | `[Constraint verified via spec_governor/resolve.py]` | `None` |

## 3. Technical Plan & Pipeline Architecture

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Input Source"] --> N2["2. Thin Adapter"]
    N2 --> N3["3. Core Transform"]
    N3 --> N4["4. Local Store"]
    N4 --> N5["5. Oracle Check"]
```

- **Target Modules & Upstream Manifest Compliance:** `[Exact files; <= 180 effective LOC per adapter]`

## 4. Tasks & Candidate ADRs

- [ ] `T001`: `[Executable task linked to criterion]`
- [ ] `ADR Candidate`: `[Any irreversible choice surfaced during planning]`

## 5. Verification Oracle & Append-Only Changelog

- **Executable Verification Commands:** `[Exact commands and expected outputs]`

| Date | Change | Why | PR / Commit | ADR |
| :--- | :--- | :--- | :--- | :--- |
| `YYYY-MM-DD` | `[Initial spec]` | `[Baseline]` | `[branch]` | `ADR-NNN` |""",
    ),
    (
        "17-REQUIREMENT-GAP.md",
        "TPL-17",
        "spec-to-intent-gap",
        "REQUIREMENT.md — Explicit Gap Between Approved SPEC and Human INTENT",
        "16-SPEC-NATIVE.md",
        "TPL-16 Feature Spec",
        "18-SPECS-TASKS-BRIDGE.md",
        "TPL-18 Specs-Tasks Bridge",
        """# REQUIREMENT.md — What Remains Between Approved `SPEC` and Human `INTENT`

> Prevents teams and agents from mistaking green partial checks for completion by stating, in plain human prose, the exact distance still separating the latest approved `SPEC` from the deliverable envisioned in `INTENT.md`.

## 1. Epistemic Purpose & Baseline Anchors

- **Departure Baseline (`As-Specified`):** `[Latest approved SPEC.md revision and commit SHA]`
- **Arrival Horizon (`As-Intended`):** `[Active entries in INTENT.md]`
- **Anti-Illusion Principle:** Passing unit/E2E checks on an intermediate slice proves slice stability, never fulfillment of the full human work.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Ratified INTENT"] --> N3["3. Measure Delta"]
    N2["2. Approved SPEC"] --> N3
    N3 --> N4["4. REQUIREMENT.md"]
    N4 --> N5["5. Next Spec / PR"]
```

## 2. Unbridged Workfronts (`SPEC` -> `INTENT` Delta Matrix)

| Workfront | State in Latest Approved `SPEC` | Progress Reached in Latest Round | What Still Remains Until `INTENT.md` |
| :--- | :--- | :--- | :--- |
| `[Core Runtime / Interactive Route]` | `[...]` | `[...]` | `[Concrete unbuilt or unported capability]` |
| `[Architecture / Sensory Quality]` | `[...]` | `[...]` | `[Prototype or production gap]` |

## 3. Phase-Deferred Commitments (`PHASE-DEFERRED`)

- **Explicitly Deferred to Later Phase:** `[Items intentionally excluded from current round checkups so reviewers focus on phase-relevant criteria]`

## 4. Closure Criteria & Ratification Trail

- **Condition to Shrink Each Row:** `[Verifiable runtime/artifact proof + human ratification]`
- **Chat Disclosure & Ratification Stamp:** `[Date UTC-03:00, revision SHA, and human authority]`""",
    ),
    (
        "18-SPECS-TASKS-BRIDGE.md",
        "TPL-18",
        "execution-bridge",
        "Specs-Tasks Execution Bridge & Bounded Mandate",
        "17-REQUIREMENT-GAP.md",
        "TPL-17 Spec-to-Intent Gap",
        "19-DETERMINISTIC-GUARDRAILS.md",
        "TPL-19 Deterministic Gates",
        """# Execution Bridge — `{{INITIATIVE_NAME}}`

> Maps ratified requirements to executor specs/tasks without duplicating specs, and binds a bounded autonomy mandate.

## 1. Intent-to-Criterion Coverage Map

| Requirement / Boundary | Spec & Criterion | Verification Method | Canonical Task |
| :--- | :--- | :--- | :--- |
| `REQ-001` | `Spec NNN` | `[Offline unittest / AST / live probe]` | `T001` |

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["Ratified Req"] --> N2["Spec Criterion"]
    N2 --> N3["Task Slice"]
    N3 --> N4{"Within Mandate?"}
    N4 -- "Yes" --> N5["Execute & Verify"]
    N4 -- "No" --> N6["Escalate Human"]
```

## 2. Bounded Autonomy Mandate

- **Authorized Code/Data Scope & Limits:** `[Paths, cost, timeout, attempt limit]`
- **Delegated Local Choices vs. Reserved Human Decisions:** `[Human owns merge, remote visibility, budget, ADR acceptance]`
- **Interrupt Triggers:** `[Conflict with intent, failing oracle twice, scope widening]`

## 3. PR Slicing & Review Organization

- **PR Slices, Required Checks & Reviewers:** `[Logical PR boundaries]`

## 4. Mid-Execution Discovery Routing

- **Discovery -> Impact -> Treatment:** `[local_fix | spec_revision | new_ADR | reopen_ZERO]`""",
    ),
    (
        "19-DETERMINISTIC-GUARDRAILS.md",
        "TPL-19",
        "deterministic-gates",
        "Deterministic Pre-Commit & PR Gate Contract",
        "18-SPECS-TASKS-BRIDGE.md",
        "TPL-18 Specs-Tasks Bridge",
        "20-PULL-REQUEST-TEMPLATE.md",
        "TPL-20 Pull Request Template",
        """# Deterministic Guardrails & PR Automation Contract

> Eliminates manual babysitting across 100+ sessions by enforcing fail-closed AST, path, format, and secret gates locally and in GitHub CI.

## 1. Local Pre-Commit & CI Gate Pipeline

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Git Stage"] --> N2["2. AST Max 180 LOC"]
    N2 --> N3["3. Upstream Import"]
    N3 --> N4["4. No .txt / Paths"]
    N4 --> N5["5. Gitleaks 0"]
    N5 --> N6["6. PR CI Green"]
```

- **Local Hooks (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.githooks/pre-commit` and `.githooks/pre-push` -> `scripts/run_git_hook.py` -> `scripts/check_guardrails.py` + optional operator-local `dual_reviewer.py` (`reviewer_gate`, `effort="max"`, enforced fail-closed when `SMARD_REQUIRE_REVIEWER=1`), chaining any pre-existing repository hooks.
- **CI Workflow (provisioned by `scripts/bootstrap-smard-repo.ps1`):** `.github/workflows/pr-deterministic-gate.yml` runs `scripts/check_guardrails.py --ci` (enforcing `<= 20` reviewable files and `<= 800` changed lines per micro-PR), `spec_governor/indexer.py`, `tests/verify_templates_v2.py`, `unittest`, and `gitleaks`.

## 2. Deterministic Exit-Code Contract

| Check | Tool / Script | Failure Condition | Exit Code |
| :--- | :--- | :--- | :---: |
| Micro-PR, Thin-Adapter & Import AST | `scripts/check_guardrails.py` | `> 20` reviewable files, `> 800` changed lines, `> 180` adapter LOC, missing `required_import` | `1` |
| Protected Deletions, Append-Only & `.txt` Ban | `scripts/check_guardrails.py` | Deleting ADR/`REFERENCES/`/ledger rows or adding `.txt` doc | `1` |
| Dual Automated Review (`pre-commit` & `pre-push`) | `dual_reviewer.py` (`operator-local-env`) | `BLOCK` or any `P0`/`P1`/`P2` finding from parallel code + security reviewers (`effort="max"`) | `1` |
| Secret Scan | `gitleaks git . --redact` | Any credential or secret leak detected | `1` |

## 3. Zero-Bypass Rule

- Agents are strictly forbidden from disabling hooks (`--no-verify`), mutating hook scripts to pass a check, or relaxing test assertions.""",
    ),
    (
        "20-PULL-REQUEST-TEMPLATE.md",
        "TPL-20",
        "pull-request-gate",
        "GitHub Pull Request Template (`DEL`, Round Versioning & Traceability Block)",
        "19-DETERMINISTIC-GUARDRAILS.md",
        "TPL-19 Deterministic Gates",
        "21-LEARNING-DELIVERY.md",
        "TPL-21 Learning & Delivery",
        """# Pull Request — `{{PR_TITLE}}`

## 1. Traceability Chain (`INTENT -> REQUIREMENT -> ADR -> SPEC`)

- **Intent & Gap Record:** `INTENT-NNN` (`INTENT.md`) · `REQUIREMENT.md` (Spec-to-Intent delta)
- **Specification:** `specs/NNN-.../spec.md`
- **Applicable Atomic ADRs:** `docs/decisions/ADR-00X-*.md` (1 decision per file)
- **Immediate Working-Round Versioning Policy:** Working rounds (including imperfect iterations and instructive errors) are committed on dedicated feature branches and pushed to remote PRs immediately upon round completion (`0` production asset mutations, `0` secret leaks, no force-push), preserving evolutionary engineering memory.

## 2. Deterministic Gate Checklist (Mandatory Before Merge)

| Gate | Command | Expected | Status |
| :--- | :--- | :--- | :---: |
| Micro-PR, AST & Upstream Guardrails | `python -B scripts/check_guardrails.py --ci` | Exit `0` | `[ ]` |
| Dual Automated Branch Review (`effort="max"`) | `python -B .git/smard-hooks/runtime/dual_reviewer.py --stage pre-push` | `PASS` or non-blocking `WARN` receipt | `[ ]` |
| Spec Governor Indexer | `python -B spec_governor/indexer.py` | Valid `index.db` | `[ ]` |
| Template Chain Verification (`templates-v2`) | `python -B tests/verify_templates_v2.py` | `0` failures | `[ ]` |
| Offline Python Unit Suite | `python -B -m unittest discover -s tests -p "test_*.py" -v` | `0` failures | `[ ]` |
| Zero-Leak Scan | `gitleaks git . --redact` | `no leaks found` | `[ ]` |

## 3. Delivery (`DEL`) Summary & Residual Risks

- **Effective Behavioral Change & Limits:** `[Human prose; do not equate task checklist with verified criteria]`
- **Chat Disclosure Reference:** `[Exact link/date where full delta was presented]`
- **What Merge Does Not Authorize:** `[Production deploy / visibility change / unratified scope]`""",
    ),
    (
        "21-LEARNING-DELIVERY.md",
        "TPL-21",
        "delivery-learning",
        "Delivery, Controlled Release & Empirical Learning (`DEL`)",
        "20-PULL-REQUEST-TEMPLATE.md",
        "TPL-20 Pull Request Template",
        "22-CONFORMANCE-CHECKUP.md",
        "TPL-22 Conformance Checkup",
        """# `DEL-{{NNNN}}` — Delivery & Empirical Learning

> Separates integration (`merge`), `release`, and `observed outcome` (`R8`). A green merge never proves production benefit.

## 1. Integration & Release Record

- **PR / Merge SHA / Artifact Revision:** `[...]`
- **Release Authority & Rollback Limitations:** `[What reverting code does NOT automatically undo]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'},'sequence':{'actorFontSize':26,'messageFontSize':26,'noteFontSize':26}}}%%
sequenceDiagram
    participant PR as PullRequest
    participant Rel as Release
    participant Obs as Observation
    participant Int as IntentLedger
    PR->>Rel: 1. Approved merge and checks
    Rel->>Obs: 2. Deploy and collect real signals
    Obs-->>Int: 3. Hold premise or reopen INTENT
```

## 2. Pre-Agreed Observation Signals

| Question | Signal / Source | Baseline vs. Target | Window | Owner | Deviation Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Operational health | `[Logs / latency / errors]` | `[...]` | `[...]` | `[...]` | `[Rollback / fix]` |
| User / Operator benefit | `[Measured time / accuracy]` | `[...]` | `[...]` | `[...]` | `[Reopen requirement]` |

## 3. Empirical Post-Release Outcomes

- **Observed Results & Period:** `[Or explicitly not_yet_observed]`
- **Expectation vs. Reality Delta:** `[Distinguish missing data from positive signal]`

## 4. Feedback Loop to `INTENT` / `ZERO`

- **Hypotheses Confirmed or Weakened:** `[...]`
- **Outcome Verdict & Authority:** `[maintain | fix | revert | amend_requirement | re_explore]`

## 5. Next Observation Trigger

- **Scheduled Review Trigger / Owner:** `[Date or event]`""",
    ),
    (
        "22-CONFORMANCE-CHECKUP.md",
        "TPL-22",
        "conformance-checkup",
        "Synchronous Round Conformance Checkup & Pre-Carved Tick-Form",
        "21-LEARNING-DELIVERY.md",
        "TPL-21 Learning & Delivery",
        "23-BUG-TRIAGE-LEDGER.md",
        "TPL-23 Bug-Triage Ledger",
        """# Conformance Checkup — Round `{{R0X}}` (`{{DELIVERABLE_ARTIFACT}}`)

> Synchronous per-round evaluation sheet returning execution complaints directly to the production line (`BUG-TRIAGE-LEDGER.md`) without polluting architectural ADRs (`R12`). Paired with the interactive `19px` HTML tick-form `assets/conformance-checkup-tick-form.html`.

## 1. Inspected Artifact & Phase Maturity Scope

- **Deliverable & Exact `SHA-256`:** `{{ARTIFACT_PATH}}` (`{{SHA256}}` · Branch/Commit: `{{GIT_BRANCH}}@{{GIT_HEAD_SHA}}`)
- **In Full Judgment This Round:** `[Components/scenes actively evaluated at current maturity]`
- **Explicitly Deferred (`PHASE-DEFERRED` in `REQUIREMENT.md`):** `[Components excluded from nitpicking in this round]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Round Artifact"] --> N2["2. Human Tick-Form"]
    N2 --> N3{"3. Rule or Case?"}
    N3 -- "Case Defect" --> N4["4. Append Ledger"]
    N4 --> N6["6. Production Fix"]
    N3 -- "Flawed Rule" --> N5["5. New Atomic ADR"]
```

## 2. Five-Axis Ontology Guide (3 Optional Human Axes + 2 Agentic Axes)

- **Axis 1 — Contractual Variance (Oracle Fairness):** `BREACH` (violated explicit rule) · `UNDERSPECIFIED` (prior rule vague/silent; no execution blame) · `PHASE-DEFERRED` (scheduled for later phase)
- **Axis 2 — Genealogy:** `UNIMPLEMENTED/MISSED` · `CONGENITAL` (first delivery born defective) · `REGRESSION` (worked previously, broken now) · `EMERGENT` (only perceptible once materialized)
- **Axis 3 — Persistence:** `FIRST-SEEN` · `CARRYOVER` (persisted across round boundary) · `REOPENED` (recurred after prior closure)
- **Axis 4 — Phenomenal Domain *(Agent-Filled)*:** `FUNCTIONAL-DEFECT` · `KINEMATIC-TEMPORAL` · `OPTICAL-GEOMETRIC` · `CHROMATIC-SEMIOTIC` · `RUNTIME-BUDGET`
- **Axis 5 — Causal Locus *(Agent-Filled under Economic Trigger)*:** `SKIP:DIRECT-FIX-CHEAPER` by default for simple `FIRST-SEEN` items; forensic attribution (`CAUSE:NORM` | `CAUSE:HANDOFF-SCOPE` | `CAUSE:ALGORITHM-MATH` | `CAUSE:COUPLING` | `CAUSE:BLIND-ORACLE` | `CAUSE:SUBSTRATE`) mandatory only on `CARRYOVER`/`REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` ADR boundaries.

## 3. Pre-Carved Evaluation Form (Single Choice Per Axis & Quick Complaint Line)

### Unit / Scene `{{UNIT_01}}` — `{{UNIT_DESCRIPTION}}`
- [ ] **Non-conformance observed** — **Quick complaint:** ``
  - **Axis 1 (Variance):** - [ ] `BREACH` · - [ ] `UNDERSPECIFIED` · - [ ] `PHASE-DEFERRED`
  - **Axis 2 (Genealogy):** - [ ] `UNIMPLEMENTED/MISSED` · - [ ] `CONGENITAL` · - [ ] `REGRESSION` · - [ ] `EMERGENT`
  - **Axis 3 (Persistence):** - [ ] `FIRST-SEEN` · - [ ] `CARRYOVER` · - [ ] `REOPENED`
  - *Agentic triage:* `Axis 4: —` · `Axis 5: —` · `Ledger ID: —`

## 4. Global Rhythm, Integration & Authorial Notes

- **Free-form author notes:** ``""",
    ),
    (
        "23-BUG-TRIAGE-LEDGER.md",
        "TPL-23",
        "bug-triage-ledger",
        "Centralized Append-Only Bug-Triage & Continuous Evaluation Ledger",
        "22-CONFORMANCE-CHECKUP.md",
        "TPL-22 Conformance Checkup",
        "24-COORDINATE-SITUATION.md",
        "TPL-24 Coordinate Situation",
        """# Bug-Triage & Continuous Evaluation Ledger (*Append-Only*)

> Benthamian diachronic book-keeping + Red Hat Real-World Conformance Ledger: immutable chronological events exposing carryover/recidivism while turning every significant fix into a permanent evaluation oracle.

## 1. Ledger Invariants & Anti-Witch-Hunt Economic Law

1. **Strict Append-Only Immutability:** Historical rows (`EV-0001`, `EV-0002`, ...) are never deleted or overwritten; state transitions append as new chronological events under the same `DEF-NNN` (eliminating any noisy separate "age" column).
2. **Economic Proportionality on Axis 5 (`SKIP:DIRECT-FIX-CHEAPER`):** Forensic root-cause hunting is prohibited when direct repair + verification costs less than investigation. Full causal attribution (`CAUSE:*`) triggers **only** on `CARRYOVER`, `REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` rules candidate for a new `ADR-00X`.
3. **Continuous Evaluation Closure Clause:** No `CARRYOVER`, `REOPENED`, or `REGRESSION` defect may transition to `CLOSED` without depositing an executable probe, assertion, or inspection rubric.

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Round Checkup"] --> N2["2. 5-Axis Triage"]
    N2 --> N3["3. Append Event"]
    N3 --> N4["4. Economic Gate"]
    N4 --> N5["5. Fix + Oracle"]
    N5 --> N6["6. Closed Event"]
```

## 2. Five-Axis Reference Vocabulary

| Axis | Allowed Categorical Values | Filled By |
| :--- | :--- | :--- |
| **1. Variance** | `BREACH` · `UNDERSPECIFIED` · `PHASE-DEFERRED` | Human or Agent |
| **2. Genealogy** | `UNIMPLEMENTED/MISSED` · `CONGENITAL` · `REGRESSION` · `EMERGENT` | Human or Agent |
| **3. Persistence** | `FIRST-SEEN` · `CARRYOVER` · `REOPENED` | Human or Agent |
| **4. Domain** | `FUNCTIONAL-DEFECT` · `KINEMATIC-TEMPORAL` · `OPTICAL-GEOMETRIC` · `CHROMATIC-SEMIOTIC` · `RUNTIME-BUDGET` | Agent Only |
| **5. Causal Locus** | `SKIP:DIRECT-FIX-CHEAPER` · `CAUSE:NORM` · `CAUSE:HANDOFF-SCOPE` · `CAUSE:ALGORITHM-MATH` · `CAUSE:COUPLING` · `CAUSE:BLIND-ORACLE` · `CAUSE:SUBSTRATE` | Agent (Gated) |

## 3. Chronological Event Ledger (*Append-Only*)

| Event / Date (`UTC-03:00`) | Defect ID | Round / Target | Non-Conformance Summary | Axis 1 | Axis 2 | Axis 3 | Axis 4 (Agent) | Axis 5 (Gated) | State & Continuous Evaluation Oracle |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

<!-- Example row format (never seed fabricated rows into a repository's live ledger):
| `EV-XXXX` · `YYYY-MM-DD` | `DEF-XXX` | `R01` (`target`) | `[Concise factual summary]` | `BREACH` | `CONGENITAL` | `FIRST-SEEN` | `FUNCTIONAL-DEFECT` | `SKIP:DIRECT-FIX-CHEAPER` | `OPEN` -> `[probe required on close]` |
-->

## 4. Active Continuous Evaluation Oracles Graduated From Past Defects

- *(Append graduated evaluation oracles here as `ORACLE-001`, ... when closing `CARRYOVER`, `REOPENED`, or `REGRESSION` defects; start empty with zero fabricated history.)*""",
    ),
    (
        "24-COORDINATE-SITUATION.md",
        "TPL-24",
        "multi-session-coordination",
        "Multi-Session Coordination & Adversarial Retake Gate",
        "23-BUG-TRIAGE-LEDGER.md",
        "TPL-23 Bug-Triage Ledger",
        "25-PASSAGE-HANDOFF.md",
        "TPL-25 Passage & Handoff",
        """# Coordinate Situation Report & Retake Plan — `{{PROJECT_NAME}}`

> Prevents multi-session drift and documentation stalls across concurrent harnesses by surveying live git/board state before acting.

## 1. Multi-Session Live State Survey

- **Sessions / Branches / Worktrees Surveyed:** `[Live git worktree list, kanban cards, and handoff chain]`
- **Elected Coordinator & Authority:** `[Single coordinating session]`

```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. Survey Sessions"] --> N2["2. Situation JSON"]
    N2 --> N3["3. Draft Retake"]
    N3 --> N4["4. Adversarial Check"]
    N4 --> N5["5. Operator Gate"]
```

## 2. Executed vs. Owed Commitments

| Commitment / Workfront | State in Live Workspace | Owed By | Next Verifiable Action |
| :--- | :--- | :--- | :--- |
| `[...]` | `[executed | partial | stalled]` | `[agent | operator]` | `[...]` |

## 3. Adversarial Retake Review (4 Fixed Classes)

- **Scope Creep:** `[Any unratified expansion?]`
- **Reserved Operator Decisions:** `[Does plan decide anything owned by operator?]`
- **Checkability:** `[Does every step have an executable oracle?]`
- **Cost Containment:** `[Quota % used vs week % elapsed + USD cap]`

## 4. Operator Gate & Verdict

- **Retake Verdict:** `[approve | revise | split | halt]`""",
    ),
    (
        "25-PASSAGE-HANDOFF.md",
        "TPL-25",
        "session-handoff",
        "Session Continuity Handoff & Verify Block",
        "24-COORDINATE-SITUATION.md",
        "TPL-24 Coordinate Situation",
        "01-INTENT.md",
        "TPL-01 Intent Ledger (Cycle Origin)",
        """# Handoff & Continuity Record — `{{PROJECT_SLUG}}`

> Portable continuity package (`<project-root>/HANDOFF.<slug>.md` and `<project-root>/handoff-archive/handoff_<YYYY-MM-DD>_<slug>.md`, excluded locally by appending `/HANDOFF.*.md`, `/handoff-archive/`, and `/handoff-chain.*.log` to the exclude file resolved via `git rev-parse --git-path info/exclude`). Keeps `PASSAGE-RECORD`, `SESSION-CHECKPOINT`, and the two recognized persistent session-memory records (`sledge-handoff.md` and `DIAMOND.md`) distinct per `SESSION-MEMORY.md`; external mirror destinations are optional and governed solely by authorized operator configuration.

## 1. Cold Start, Live Basis & Recognized Memory Inventory

- **STATE / TRIED / FILES / FIRST COMMAND / DONE-WHEN / SESSION:** `[6-field cold-start header; every number backed by a Verify row]`
- **Verified Live Git Basis (`HEAD`, branch, checkout, dirty count, latest validation):** `[Collected by read-only commands at WRITE time]`
- **Package Readiness & Lineage Selection:** `[Declared completeness, git-exclude verification, and Stale-if conditions]`

| Recognized Record (`SESSION-MEMORY.md`) | Real State | Revision / Origin & Location | Verification / Explicit Gap |
| :--- | :--- | :--- | :--- |
| `sledge-handoff.md` | `[present / absent / inaccessible]` | `[revision/origin and path, or —]` | `[verified digest or explicit gap; never fabricate empty files]` |
| `DIAMOND.md` | `[present / absent / inaccessible]` | `[revision/origin and path, or —]` | `[verified digest or explicit gap; never fabricate empty files]` |

## 2. Executable Verify Oracle Block

| Claim | Exact Check Command (Reference Only — Reader Re-Derives) | Expected Output |
| :--- | :--- | :--- |
| `[Build / test / runtime claim]` | `[read-only git, python, or pwsh command]` | `[Exact measurable result]` |

## 3. What-Not-To-Retry & Failure Ledger

- **AVOID / DO NOT / REVIVE ONLY IF:** `[Recorded root causes and error classes E0-E7]`
- **Retracted Prior Claims:** `[Any earlier hypothesis disproven during session]`

## 4. Open Chain Items & Optional Configured Delivery

- **OWED Items & Standing Chain Rules (`handoff-chain.<tag>.log`):** `[Pending operator decisions and active constraints]`
- **Authorized External Mirrors (Optional):** `[Project-local F1/F2 are canonical; external deliverables folder, HTML twin, or board sync run only when configured and authorized for the environment]`

## 5. Successor Recovery Receipt (Filled Only Upon Recovery)

- **Recovering Session & Timestamp (`UTC-03:00`):** `[Fill on READ]`
- **Files Read & Observed Workspace Drift:** `[Explicit reconciliation against current HEAD and status]`
- **Authorizations Requiring Reconfirmation & Routing:** `[continue_within_mandate | reconcile | await_human_decision]`""",
    ),
]


HTML_TICK_FORM = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CONFORMANCE CHECKUP · SMARD-AGENT-FLOW v0.7.0</title>
<style>
  :root {
    --bg: #020e31; --panel: #07090e; --card: #0d1321; --bg-elevated: #0e162a;
    --text: #2cd00b; --text-strong: #b2b517; --muted: #f52e7d; --muted-strong: #09aed7;
    --accent: #0aaeab; --accent-hover: #d36cf9; --ring: #5bfb66; --border-strong: #3f3f46;
  }
  * { box-sizing: border-box; }
  body { background: var(--bg); color: var(--text); font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 19px; line-height: 1.55; margin: 0; padding: 1.5rem 2rem 5rem; }
  main { max-width: 76rem; margin: 0 auto; }
  h1, h2 { color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 2px solid var(--muted); padding-bottom: 0.3rem; }
  h2 { color: var(--muted-strong); border-color: var(--muted-strong); font-size: 1.2rem; }
  .hud, .scene-card { background: var(--panel); border: 2px solid var(--border-strong); padding: 1rem 1.2rem; margin-bottom: 1rem; }
  .scene-card.active { border-color: var(--muted); background: var(--card); }
  .legend { background: var(--card); border: 1px solid var(--border-strong); padding: 0.9rem 1.1rem; margin-bottom: 1.2rem; font-size: 18px; }
  .scene-head { display: flex; flex-wrap: wrap; align-items: center; gap: 0.8rem 1.2rem; margin-bottom: 0.65rem; }
  .scene-head label { display: flex; align-items: center; gap: 0.6rem; cursor: pointer; font-weight: 700; color: var(--text-strong); font-size: 20px; }
  input[type="checkbox"], input[type="radio"] { width: 22px; height: 22px; accent-color: var(--muted); cursor: pointer; }
  .complaint-input, textarea, .meta-input, .saved-select { width: 100%; background: #040711; color: #5bfb66; border: 2px solid var(--border-strong); padding: 0.6rem 0.8rem; font-family: inherit; font-size: 19px; margin-bottom: 0.65rem; }
  .saved-select { width: auto; min-width: min(20rem, 100%); max-width: 100%; margin-bottom: 0; font-size: 18px; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.65rem; }
  .complaint-input:focus, textarea:focus, .meta-input:focus, .saved-select:focus { outline: 2px solid var(--ring); border-color: var(--ring); }
  .axes-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 0.65rem; }
  .axis-box { background: var(--bg-elevated); border: 1px solid var(--border-strong); padding: 0.55rem 0.75rem; }
  .axis-title { color: var(--muted-strong); font-size: 18px; font-weight: 700; display: block; margin-bottom: 0.35rem; }
  .tick-row { display: flex; flex-wrap: wrap; gap: 0.45rem 0.9rem; }
  .tick-opt { display: inline-flex; align-items: center; gap: 0.35rem; cursor: pointer; font-size: 18px; }
  .alert-banner { display: none; background: #2b0616; color: #ff8ab5; border: 2px solid var(--muted); padding: 0.75rem 1rem; margin-bottom: 1rem; font-size: 18px; font-weight: 700; }
  .alert-banner.visible { display: block; }
  .toolbar { position: sticky; bottom: 0; background: var(--panel); border: 2px solid var(--muted); padding: 0.85rem 1.2rem; display: flex; flex-wrap: wrap; align-items: center; gap: 1rem; margin-top: 1.5rem; }
  button { background: var(--card); color: var(--text-strong); border: 2px solid var(--accent); padding: 0.6rem 1.1rem; font-family: inherit; font-size: 18px; font-weight: 700; cursor: pointer; text-transform: uppercase; }
  button:hover { border-color: var(--accent-hover); color: #fff; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-primary { border-color: var(--ring); color: var(--ring); }
</style>
</head>
<body>
<main>
  <h1>CONFORMANCE CHECKUP · ROUND EVALUATION FORM</h1>
  <div id="storage-error" class="alert-banner" role="alert"></div>
  <div class="hud">
    <div class="meta-grid">
      <input id="round-id" class="meta-input" placeholder="Round ID (required, e.g., R01)">
      <input id="target-path" class="meta-input" placeholder="Artifact path (required, e.g., outputs/app.html)">
      <input id="target-sha256" class="meta-input" placeholder="Artifact SHA-256 or Git ref (required)">
    </div>
    <div class="meta-grid">
      <input id="evaluated-scope" class="meta-input" placeholder="Evaluated scope this round (required)">
      <input id="deferred-scope" class="meta-input" placeholder="PHASE-DEFERRED scope (or 'None', required)">
    </div>
    <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:0.8rem; font-size:18px; margin-top:0.25rem">
      <div><strong>DESTINATION:</strong> BUG-TRIAGE-LEDGER.md (append-only; zero ADR for instance defects)</div>
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:0.6rem">
        <select id="saved-select" class="saved-select" aria-label="Saved checkup snapshots in browser storage"></select>
        <button type="button" id="btn-save-snapshot">SAVE SNAPSHOT</button>
        <button type="button" id="btn-load-saved">LOAD SELECTED</button>
        <button type="button" id="btn-delete-saved">DELETE SELECTED</button>
        <button type="button" id="btn-new-checkup">NEW / RESET CHECKUP</button>
      </div>
    </div>
  </div>
  <div class="legend">
    <div><strong style="color:var(--muted-strong)">AXIS 1 (VARIANCE):</strong> BREACH · UNDERSPECIFIED · PHASE-DEFERRED</div>
    <div><strong style="color:var(--muted-strong)">AXIS 2 (GENEALOGY):</strong> UNIMPLEMENTED/MISSED · CONGENITAL · REGRESSION · EMERGENT</div>
    <div><strong style="color:var(--muted-strong)">AXIS 3 (PERSISTENCE):</strong> FIRST-SEEN · CARRYOVER · REOPENED</div>
    <div style="color:var(--accent)">Axis 4 (Phenomenal Domain) & Axis 5 (Causal Locus under SKIP:DIRECT-FIX-CHEAPER economic gate) are filled by the agent during triage.</div>
  </div>
  <div id="units-root"></div>
  <button type="button" id="btn-add-unit" style="margin-bottom:1.2rem">+ ADD SCENE / COMPONENT ROW</button>
  <h2>GLOBAL OBSERVATIONS</h2>
  <textarea id="general-notes" rows="3" placeholder="Free-form authorial notes..."></textarea>
  <div class="toolbar">
    <button type="button" class="btn-primary" id="btn-copy">COPY CHECKUP MARKDOWN</button>
    <button type="button" id="btn-download">DOWNLOAD CONFORMANCE-CHECKUP-&lt;ROUND&gt;.md</button>
    <span id="status-msg" style="color:var(--text-strong)">Initializing...</span>
  </div>
</main>
<script>
const E1 = ["BREACH", "UNDERSPECIFIED", "PHASE-DEFERRED"];
const E2 = ["UNIMPLEMENTED/MISSED", "CONGENITAL", "REGRESSION", "EMERGENT"];
const E3 = ["FIRST-SEEN", "CARRYOVER", "REOPENED"];
const RAW_SCOPE_PATH = (() => {
  try {
    return (typeof location !== "undefined" && location && typeof location.pathname === "string" && location.pathname) ? location.pathname : "/";
  } catch (_) {
    return "/";
  }
})();
// Percent-encode RAW_SCOPE_PATH so colons in pathnames never collide with `::` key delimiters.
const ENCODED_SCOPE = encodeURIComponent(RAW_SCOPE_PATH);
const TAB_SS_KEY = "smard_flow_v070_tab_draft::" + ENCODED_SCOPE;
const SAVED_LS_PREFIX = "smard_flow_v070_saved::" + ENCODED_SCOPE + "::";
const LEGACY_GLOBAL_LS_KEY = "smard_flow_v070_conformance_form";
const MAX_REV = 9000000000000000;
const ALLOWED_STATE_KEYS = new Set(["sessionId", "writeNonce", "rev", "savedAtMs", "tabId", "roundId", "targetPath", "sha256", "evaluatedScope", "deferredScope", "general", "items"]);
const LEGACY_ALLOWED_STATE_KEYS = new Set(["sessionId", "writeNonce", "reloadTicket", "rev", "savedAtMs", "tabId", "roundId", "targetPath", "sha256", "evaluatedScope", "deferredScope", "general", "meta", "items"]);
const ALLOWED_ITEM_KEYS = new Set(["unit", "flagged", "note", "e1", "e2", "e3"]);

function getWebStorage(kind) {
  try {
    if (typeof window === "undefined" || !window) return null;
    const store = window[kind];
    if (!store || typeof store.getItem !== "function" || typeof store.setItem !== "function" || typeof store.removeItem !== "function") return null;
    void store.length;
    return store;
  } catch (_) {
    return null;
  }
}

function randomHex128() {
  try {
    if (typeof crypto !== "undefined" && crypto && typeof crypto.getRandomValues === "function") {
      const buf = new Uint8Array(16);
      crypto.getRandomValues(buf);
      return Array.from(buf, b => b.toString(16).padStart(2, "0")).join("");
    }
  } catch (_) {}
  return Math.random().toString(36).slice(2, 12) + Math.random().toString(36).slice(2, 12) + Math.random().toString(36).slice(2, 12);
}

function newToken(prefix) { return prefix + "_" + randomHex128() + "_" + Date.now(); }

function allocSnapshotId(ls) {
  for (let attempt = 0; attempt < 16; attempt++) {
    const cand = newToken("snap");
    if (!ls) return cand;
    try {
      if (ls.getItem(SAVED_LS_PREFIX + cand) === null) return cand;
    } catch (_) {
      return cand;
    }
  }
  return newToken("snap") + "_" + randomHex128();
}

function defaultItems() {
  return [{ unit: "ITEM-01", flagged: false, note: "", e1: "", e2: "", e3: "" }];
}

function freshState() {
  return {
    sessionId: newToken("chk"),
    writeNonce: newToken("wn"),
    rev: 0,
    savedAtMs: 0,
    tabId: newToken("tab"),
    roundId: "",
    targetPath: "",
    sha256: "",
    evaluatedScope: "",
    deferredScope: "None",
    general: "",
    items: defaultItems()
  };
}

function showStorageError(msg) {
  const el = document.getElementById("storage-error");
  if (msg) { el.textContent = "STORAGE PERSISTENCE ERROR: " + msg; el.classList.add("visible"); }
  else { el.textContent = ""; el.classList.remove("visible"); }
}

function canonicalContentJson(s) {
  return JSON.stringify({
    roundId: s.roundId,
    targetPath: s.targetPath,
    sha256: s.sha256,
    evaluatedScope: s.evaluatedScope,
    deferredScope: s.deferredScope,
    general: s.general,
    items: s.items
  });
}

const BLANK_CONTENT_CANON = canonicalContentJson(freshState());
let st = freshState();
let baselineCanonJson = BLANK_CONTENT_CANON;
let activeSnapshotKey = "";
let draftUnpersisted = false;
let activeExportBlockMsg = "";
let confirmDiscardToken = "";
let copyOpSeq = 0;

function setStatusMsg(msg, nextConfirmToken = "") {
  copyOpSeq += 1;
  confirmDiscardToken = nextConfirmToken;
  document.getElementById("status-msg").textContent = msg;
}

function safeRev(v) {
  if (typeof v !== "number") return 0;
  return (Number.isFinite(v) && v >= 0 && v <= MAX_REV) ? Math.floor(v) : 0;
}

function stripLineBreaks(raw) {
  return String(raw || "").replace(/[\r\n]+/g, "");
}

function singleLineTrim(raw) {
  return stripLineBreaks(raw).trim();
}

function isValidArtifactRef(raw) {
  const s = String(raw || "");
  if (!s || /[\x00-\x20\x7f]/.test(s)) return false;
  if (/^sha256:/i.test(s)) {
    return /^sha256:[0-9a-fA-F]{64}$/i.test(s);
  }
  if (/^[0-9a-fA-F]{7,64}$/.test(s)) return true;
  if (/[~^:?*\[\\]/.test(s)) return false;
  if (s === "@" || s.startsWith("-") || s.startsWith("/") || s.endsWith("/") || s.endsWith(".")) return false;
  if (s.includes("..") || s.includes("//") || s.includes("@{")) return false;
  const segs = s.split("/");
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (!seg || seg.startsWith(".") || seg.endsWith(".lock")) return false;
  }
  return true;
}

function mdCode(raw) {
  const s = stripLineBreaks(raw);
  const runs = s.match(/`+/g);
  let maxTicks = 0;
  if (runs) {
    for (let i = 0; i < runs.length; i++) {
      if (runs[i].length > maxTicks) maxTicks = runs[i].length;
    }
  }
  const fence = "`".repeat(maxTicks + 1);
  const pad = (s.startsWith("`") || s.endsWith("`") || s.startsWith(" ") || s.endsWith(" ")) ? " " : "";
  return fence + pad + s + pad + fence;
}

function mdFenceBlock(raw) {
  const lines = String(raw || "").replace(/\r\n?/g, "\n").split("\n");
  let start = 0;
  while (start < lines.length && lines[start] === "") start += 1;
  let end = lines.length;
  while (end > start && /^[ \t]*$/.test(lines[end - 1])) end -= 1;
  const s = lines.slice(start, end).join("\n");
  const runs = s.match(/`+/g);
  let maxTicks = 2;
  if (runs) {
    for (let i = 0; i < runs.length; i++) {
      if (runs[i].length > maxTicks) maxTicks = runs[i].length;
    }
  }
  const fence = "`".repeat(maxTicks + 1);
  return fence + "text\n" + s + "\n" + fence;
}

function validateStrictDraftPayload(parsed, label, requirePositiveRev = false) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(label + " is not a JSON object.");
  }
  for (const k of Object.getOwnPropertyNames(parsed)) {
    if (!ALLOWED_STATE_KEYS.has(k)) {
      throw new Error(label + " has unrecognized top-level field '" + k + "'.");
    }
  }
  if (typeof parsed.sessionId !== "string" || !parsed.sessionId.trim() || /[\r\n:]/.test(parsed.sessionId)) throw new Error(label + " missing valid 'sessionId'.");
  if (typeof parsed.writeNonce !== "string" || !parsed.writeNonce.trim() || /[\r\n]/.test(parsed.writeNonce)) throw new Error(label + " missing valid 'writeNonce'.");
  if (typeof parsed.tabId !== "string" || !parsed.tabId.trim() || /[\r\n:]/.test(parsed.tabId)) throw new Error(label + " missing valid 'tabId'.");
  const minRev = requirePositiveRev ? 1 : 0;
  if (typeof parsed.rev !== "number" || !Number.isInteger(parsed.rev) || parsed.rev < minRev || parsed.rev > MAX_REV) {
    throw new Error(label + " 'rev' must be an integer in [" + minRev + ", " + MAX_REV + "].");
  }
  if (typeof parsed.savedAtMs !== "number" || !Number.isFinite(parsed.savedAtMs) || parsed.savedAtMs < 0) {
    throw new Error(label + " field 'savedAtMs' must be a finite non-negative number.");
  }
  for (const reqStr of ["roundId", "targetPath", "sha256", "evaluatedScope", "deferredScope", "general"]) {
    if (typeof parsed[reqStr] !== "string") throw new Error(label + " missing string field '" + reqStr + "'.");
    if (reqStr !== "general" && /[\r\n]/.test(parsed[reqStr])) throw new Error(label + " single-line field '" + reqStr + "' contains line break.");
  }
  if (!Array.isArray(parsed.items) || parsed.items.length === 0) {
    throw new Error(label + " 'items' must be a non-empty array.");
  }
  for (const ak of Object.getOwnPropertyNames(parsed.items)) {
    if (ak === "length") continue;
    const numIdx = Number(ak);
    if (!Number.isInteger(numIdx) || numIdx < 0 || numIdx >= parsed.items.length || String(numIdx) !== ak) {
      throw new Error(label + " items array has unexpected property '" + ak + "'.");
    }
  }
  for (let idx = 0; idx < parsed.items.length; idx++) {
    if (!Object.prototype.hasOwnProperty.call(parsed.items, idx)) {
      throw new Error(label + " items[" + idx + "] is a sparse array hole.");
    }
    const it = parsed.items[idx];
    if (!it || typeof it !== "object" || Array.isArray(it)) {
      throw new Error(label + " items[" + idx + "] must be an object.");
    }
    for (const ik of Object.getOwnPropertyNames(it)) {
      if (!ALLOWED_ITEM_KEYS.has(ik)) {
        throw new Error(label + " items[" + idx + "] has unrecognized field '" + ik + "'.");
      }
    }
    if (typeof it.unit !== "string" || typeof it.note !== "string" || typeof it.flagged !== "boolean") {
      throw new Error(label + " items[" + idx + "] missing required unit/note/flagged fields.");
    }
    if (/[\r\n]/.test(it.unit) || /[\r\n]/.test(it.note)) {
      throw new Error(label + " items[" + idx + "] unit/note must be single-line strings.");
    }
    if (typeof it.e1 !== "string" || (it.e1 !== "" && !E1.includes(it.e1))) throw new Error(label + " items[" + idx + "].e1 is invalid.");
    if (typeof it.e2 !== "string" || (it.e2 !== "" && !E2.includes(it.e2))) throw new Error(label + " items[" + idx + "].e2 is invalid.");
    if (typeof it.e3 !== "string" || (it.e3 !== "" && !E3.includes(it.e3))) throw new Error(label + " items[" + idx + "].e3 is invalid.");
  }
}

function safeTimestampMs(val) {
  if (typeof val !== "number" || !Number.isFinite(val) || val < 0) return 0;
  return val;
}

function normalizeLoaded(parsed, requirePositiveRev = false) {
  validateStrictDraftPayload(parsed, requirePositiveRev ? "Stored snapshot payload" : "Tab draft payload", requirePositiveRev);
  return {
    sessionId: parsed.sessionId,
    writeNonce: parsed.writeNonce,
    rev: safeRev(parsed.rev),
    savedAtMs: safeTimestampMs(parsed.savedAtMs),
    tabId: parsed.tabId,
    roundId: parsed.roundId,
    targetPath: parsed.targetPath,
    sha256: parsed.sha256,
    evaluatedScope: parsed.evaluatedScope,
    deferredScope: parsed.deferredScope,
    general: parsed.general,
    items: parsed.items.map(it => ({
      unit: it.unit,
      flagged: !!it.flagged,
      note: it.note,
      e1: it.e1,
      e2: it.e2,
      e3: it.e3
    }))
  };
}

function extractSingleAxis(rawVal, axisLabel, allowedOpts, extrasOut) {
  const candidates = Array.isArray(rawVal)
    ? rawVal.filter(x => typeof x === "string").map(x => x.trim()).filter(Boolean)
    : (typeof rawVal === "string" && rawVal.trim() ? [rawVal.trim()] : []);
  let chosen = "";
  const rejected = [];
  candidates.forEach(tok => {
    if (!chosen && allowedOpts.includes(tok)) {
      chosen = tok;
    } else {
      rejected.push(tok);
    }
  });
  if (rejected.length) {
    extrasOut.push(axisLabel + "=" + rejected.join("|"));
  }
  return chosen;
}

function normalizeLegacyDraft(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Legacy checkup draft is not a JSON object.");
  }
  for (const k of Object.getOwnPropertyNames(parsed)) {
    if (!LEGACY_ALLOWED_STATE_KEYS.has(k)) {
      throw new Error("Legacy checkup draft has unrecognized field '" + k + "'.");
    }
  }
  const strFields = ["sessionId", "writeNonce", "reloadTicket", "tabId", "roundId", "targetPath", "sha256", "evaluatedScope", "deferredScope", "general", "meta"];
  for (const sf of strFields) {
    if (parsed[sf] !== undefined && typeof parsed[sf] !== "string") {
      throw new Error("Legacy checkup draft field '" + sf + "' must be a string.");
    }
  }
  if (parsed.rev !== undefined && (typeof parsed.rev !== "number" || !Number.isFinite(parsed.rev) || parsed.rev < 0 || parsed.rev > MAX_REV)) {
    throw new Error("Legacy checkup draft field 'rev' is invalid.");
  }
  const hasRecognizable = ["roundId", "targetPath", "sha256", "evaluatedScope", "deferredScope", "general", "meta", "items"].some(k => parsed[k] !== undefined);
  if (!hasRecognizable) {
    throw new Error("Legacy checkup draft has no recognizable fields.");
  }
  let anyDeferred = false;
  let items = defaultItems();
  if (parsed.items !== undefined) {
    if (!Array.isArray(parsed.items)) throw new Error("Legacy checkup draft 'items' must be an array.");
    for (const ak of Object.getOwnPropertyNames(parsed.items)) {
      if (ak === "length") continue;
      const numIdx = Number(ak);
      if (!Number.isInteger(numIdx) || numIdx < 0 || numIdx >= parsed.items.length || String(numIdx) !== ak) {
        throw new Error("Legacy checkup draft items array has unexpected property '" + ak + "'.");
      }
    }
    if (parsed.items.length > 0) {
      items = [];
      for (let idx = 0; idx < parsed.items.length; idx++) {
        if (!Object.prototype.hasOwnProperty.call(parsed.items, idx)) {
          throw new Error("Legacy checkup draft items[" + idx + "] is a sparse array hole.");
        }
        const it = parsed.items[idx];
        if (!it || typeof it !== "object" || Array.isArray(it)) {
          throw new Error("Legacy checkup draft items[" + idx + "] must be an object.");
        }
        for (const ik of Object.getOwnPropertyNames(it)) {
          if (!ALLOWED_ITEM_KEYS.has(ik)) {
            throw new Error("Legacy checkup draft items[" + idx + "] has unrecognized field '" + ik + "'.");
          }
        }
        if (it.unit !== undefined && typeof it.unit !== "string") throw new Error("Legacy items[" + idx + "].unit must be a string.");
        if (it.note !== undefined && typeof it.note !== "string") throw new Error("Legacy items[" + idx + "].note must be a string.");
        if (it.flagged !== undefined && typeof it.flagged !== "boolean") throw new Error("Legacy items[" + idx + "].flagged must be a boolean.");
        for (const ax of ["e1", "e2", "e3"]) {
          const av = it[ax];
          if (av !== undefined && typeof av !== "string") {
            if (!Array.isArray(av)) throw new Error("Legacy items[" + idx + "]." + ax + " must be a string or string array.");
            for (const elemKey of Object.getOwnPropertyNames(av)) {
              if (elemKey === "length") continue;
              const elemIdx = Number(elemKey);
              if (!Number.isInteger(elemIdx) || elemIdx < 0 || elemIdx >= av.length || String(elemIdx) !== elemKey) {
                throw new Error("Legacy items[" + idx + "]." + ax + " has unexpected array property.");
              }
            }
            for (let ai = 0; ai < av.length; ai++) {
              if (!Object.prototype.hasOwnProperty.call(av, ai) || typeof av[ai] !== "string") {
                throw new Error("Legacy items[" + idx + "]." + ax + " must be a dense string array.");
              }
            }
          }
        }
        const rawE1 = Array.isArray(it.e1) ? it.e1 : (typeof it.e1 === "string" ? [it.e1] : []);
        const rawHasDef = rawE1.some(x => x.trim() === "PHASE-DEFERRED");
        const extras = [];
        const e1 = extractSingleAxis(it.e1, "Axis1", E1, extras);
        const e2 = extractSingleAxis(it.e2, "Axis2", E2, extras);
        const e3 = extractSingleAxis(it.e3, "Axis3", E3, extras);
        let note = typeof it.note === "string" ? stripLineBreaks(it.note) : "";
        const hadNote = note.trim().length > 0;
        if (extras.length) {
          const suffix = "[Migrated extra tags: " + stripLineBreaks(extras.join("; ")) + "]";
          if (!note.includes(suffix)) note = note ? (note + " " + suffix) : suffix;
        }
        const flagged = (typeof it.flagged === "boolean") ? it.flagged : !!(hadNote || e1 || e2 || e3 || extras.length);
        if (flagged && (e1 === "PHASE-DEFERRED" || rawHasDef)) anyDeferred = true;
        items.push({
          unit: typeof it.unit === "string" ? stripLineBreaks(it.unit) : ("ITEM-" + String(idx + 1).padStart(2, "0")),
          flagged,
          note,
          e1,
          e2,
          e3
        });
      }
    }
  }
  let general = typeof parsed.general === "string" ? parsed.general : "";
  if (typeof parsed.meta === "string" && parsed.meta.trim()) {
    const legMeta = "[Migrated legacy metadata: " + parsed.meta.trim() + "]";
    if (!general.includes(legMeta)) general = general ? (legMeta + "\n" + general) : legMeta;
  }
  const cleanSid = (typeof parsed.sessionId === "string" && stripLineBreaks(parsed.sessionId).trim().replace(/[^A-Za-z0-9._-]+/g, "_")) || newToken("chk");
  return {
    sessionId: cleanSid,
    writeNonce: newToken("wn"),
    rev: safeRev(parsed.rev),
    savedAtMs: safeTimestampMs(parsed.savedAtMs),
    tabId: newToken("tab"),
    roundId: typeof parsed.roundId === "string" ? stripLineBreaks(parsed.roundId) : "",
    targetPath: typeof parsed.targetPath === "string" ? stripLineBreaks(parsed.targetPath) : "",
    sha256: typeof parsed.sha256 === "string" ? stripLineBreaks(parsed.sha256) : "",
    evaluatedScope: typeof parsed.evaluatedScope === "string" ? stripLineBreaks(parsed.evaluatedScope) : "",
    deferredScope: typeof parsed.deferredScope === "string" ? stripLineBreaks(parsed.deferredScope) : (anyDeferred ? "" : "None"),
    general,
    items
  };
}

function removeSessionTabCache() {
  const ss = getWebStorage("sessionStorage");
  if (!ss) {
    return { ok: false, error: "Browser sessionStorage is unavailable or blocked." };
  }
  try {
    ss.removeItem(TAB_SS_KEY);
    if (ss.getItem(TAB_SS_KEY) !== null) {
      return { ok: false, error: "Unable to clear tab sessionStorage cache." };
    }
    return { ok: true, error: "" };
  } catch (err) {
    return { ok: false, error: (err && err.message) ? err.message : "Unable to clear tab sessionStorage cache." };
  }
}

function writeSessionTabCache(purgeStaleOnFailure = false) {
  const ss = getWebStorage("sessionStorage");
  if (!ss) {
    return { ok: false, error: "Browser sessionStorage is unavailable or blocked." };
  }
  const payload = JSON.stringify({
    schema: "smard_tab_v070",
    isCleanBaseline: canonicalContentJson(st) === baselineCanonJson,
    activeSnapshotKey: activeSnapshotKey,
    state: st
  });
  try {
    ss.setItem(TAB_SS_KEY, payload);
    return { ok: true, error: "" };
  } catch (err1) {
    if (!purgeStaleOnFailure) {
      // Leave the previous successful draft untouched in sessionStorage per Web Storage failure atomicity.
      return { ok: false, error: (err1 && err1.message) ? err1.message : "Browser sessionStorage write failed." };
    }
    try { ss.removeItem(TAB_SS_KEY); } catch (_) {}
    try {
      ss.setItem(TAB_SS_KEY, payload);
      return { ok: true, error: "" };
    } catch (err2) {
      return { ok: false, error: (err2 && err2.message) ? err2.message : "Browser sessionStorage write failed." };
    }
  }
}

function readSessionTabCache() {
  const ss = getWebStorage("sessionStorage");
  if (!ss) return { status: "unavailable", state: null, isCleanBaseline: true, activeSnapshotKey: "", error: "" };
  let raw;
  try {
    raw = ss.getItem(TAB_SS_KEY);
  } catch (err) {
    return { status: "unavailable", state: null, isCleanBaseline: true, activeSnapshotKey: "", error: (err && err.message) ? err.message : "Unable to read sessionStorage." };
  }
  if (raw === null) return { status: "empty", state: null, isCleanBaseline: true, activeSnapshotKey: "", error: "" };
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || parsed.schema !== "smard_tab_v070") {
      throw new Error("Unrecognized tab sessionStorage envelope.");
    }
    if (parsed.state === null) {
      return { status: "blank", state: null, isCleanBaseline: true, activeSnapshotKey: "", error: "" };
    }
    const norm = normalizeLoaded(parsed.state, false);
    const snapKey = (typeof parsed.activeSnapshotKey === "string" && parsed.activeSnapshotKey.startsWith(SAVED_LS_PREFIX))
      ? parsed.activeSnapshotKey
      : "";
    return { status: "ok", state: norm, isCleanBaseline: parsed.isCleanBaseline === true, activeSnapshotKey: snapKey, error: "" };
  } catch (err) {
    return { status: "corrupt", state: null, isCleanBaseline: true, activeSnapshotKey: "", error: (err && err.message) ? err.message : "Corrupted tab sessionStorage draft." };
  }
}

function listSavedSnapshots() {
  const ls = getWebStorage("localStorage");
  if (!ls) return { entries: [], corruptCount: 0, available: false };
  const entries = [];
  let corruptCount = 0;
  try {
    const total = ls.length;
    for (let i = 0; i < total; i++) {
      const k = ls.key(i);
      if (typeof k !== "string" || !k.startsWith(SAVED_LS_PREFIX)) continue;
      const suffix = k.slice(SAVED_LS_PREFIX.length);
      if (!suffix || suffix.includes("::")) continue;
      const raw = ls.getItem(k);
      if (raw === null) continue;
      try {
        const norm = normalizeLoaded(JSON.parse(raw), true);
        entries.push({ storageKey: k, isLegacy: false, isCorrupt: false, state: norm, savedAtMs: norm.savedAtMs, rev: norm.rev });
      } catch (_) {
        corruptCount += 1;
        entries.push({ storageKey: k, isLegacy: false, isCorrupt: true, state: null, savedAtMs: 0, rev: 0 });
      }
    }
    const legRaw = ls.getItem(LEGACY_GLOBAL_LS_KEY);
    if (legRaw !== null) {
      try {
        const normLeg = normalizeLegacyDraft(JSON.parse(legRaw));
        entries.push({ storageKey: LEGACY_GLOBAL_LS_KEY, isLegacy: true, isCorrupt: false, state: normLeg, savedAtMs: 0, rev: normLeg.rev });
      } catch (_) {
        corruptCount += 1;
        entries.push({ storageKey: LEGACY_GLOBAL_LS_KEY, isLegacy: true, isCorrupt: true, state: null, savedAtMs: 0, rev: 0 });
      }
    }
  } catch (_) {
    return { entries: [], corruptCount, available: false };
  }
  entries.sort((a, b) => {
    if (a.isCorrupt !== b.isCorrupt) return a.isCorrupt ? 1 : -1;
    if (a.isLegacy !== b.isLegacy) return a.isLegacy ? 1 : -1;
    if (b.savedAtMs !== a.savedAtMs) return b.savedAtMs - a.savedAtMs;
    if (b.rev !== a.rev) return b.rev - a.rev;
    return a.storageKey < b.storageKey ? 1 : (a.storageKey > b.storageKey ? -1 : 0);
  });
  return { entries, corruptCount, available: true };
}

function formatPickerTimestamp(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) return "no-time";
  try {
    return new Date(ms).toISOString().replace("T", " ").replace("Z", " UTC");
  } catch (_) {
    return String(ms);
  }
}

function summarizeDraftPreview(stateObj) {
  const flaggedNotes = stateObj.items
    .filter(x => x.flagged && singleLineTrim(x.note))
    .map(x => singleLineTrim(x.note));
  const rawPreview = flaggedNotes.length > 0
    ? flaggedNotes[0]
    : singleLineTrim(stateObj.general);
  if (!rawPreview) return "";
  const cps = Array.from(rawPreview);
  return cps.length > 28 ? (cps.slice(0, 25).join("") + "...") : rawPreview;
}

function refreshSavedPicker(preferredKey = "") {
  const sel = document.getElementById("saved-select");
  const wantVal = preferredKey || sel.value;
  sel.innerHTML = "";
  const scan = listSavedSnapshots();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  if (!scan.available) {
    placeholder.textContent = "— Saved snapshots unavailable (localStorage blocked) —";
  } else if (scan.entries.length === 0) {
    placeholder.textContent = "— No saved snapshots in browser —";
  } else {
    placeholder.textContent = "— Saved snapshots (" + scan.entries.length + ") —";
  }
  sel.appendChild(placeholder);
  const shortCounts = new Map();
  for (const entry of scan.entries) {
    if (!entry.isLegacy) {
      const rawSlot = entry.storageKey.slice(SAVED_LS_PREFIX.length);
      const shortId = rawSlot.slice(-8);
      shortCounts.set(shortId, (shortCounts.get(shortId) || 0) + 1);
    }
  }
  for (const entry of scan.entries) {
    const opt = document.createElement("option");
    opt.value = entry.storageKey;
    if (entry.isCorrupt) {
      if (entry.isLegacy) {
        opt.textContent = "[CORRUPTED LEGACY] Pre-upgrade checkup draft (select & click DELETE SELECTED to purge)";
      } else {
        const rawSlot = entry.storageKey.slice(SAVED_LS_PREFIX.length);
        const shortId = rawSlot.slice(-8);
        const slotLbl = "#" + ((shortCounts.get(shortId) || 0) > 1 ? rawSlot : shortId);
        opt.textContent = "[CORRUPTED] Saved snapshot " + slotLbl + " (select & click DELETE SELECTED to purge)";
      }
    } else if (entry.isLegacy) {
      opt.textContent = "[LEGACY] Pre-upgrade checkup draft (select to load or delete)";
    } else {
      const flaggedCount = entry.state.items.filter(x => x.flagged).length;
      const rLbl = singleLineTrim(entry.state.roundId) || "(no round)";
      const pLbl = singleLineTrim(entry.state.targetPath) || "(no artifact)";
      const rawSlot = entry.storageKey.slice(SAVED_LS_PREFIX.length);
      const shortId = rawSlot.slice(-8);
      const slotLbl = "#" + ((shortCounts.get(shortId) || 0) > 1 ? rawSlot : shortId);
      const timeLbl = " · " + formatPickerTimestamp(entry.savedAtMs);
      const preview = summarizeDraftPreview(entry.state);
      const previewLbl = preview ? (" · \"" + preview + "\"") : "";
      const curTag = (activeSnapshotKey && entry.storageKey === activeSnapshotKey) ? " [current]" : "";
      opt.textContent = rLbl + " · " + pLbl + " · rev " + entry.rev + " (" + flaggedCount + " flagged)" + timeLbl + " · " + slotLbl + previewLbl + curTag;
    }
    sel.appendChild(opt);
  }
  if (wantVal && Array.from(sel.options).some(o => o.value === wantVal)) {
    sel.value = wantVal;
  }
  return scan;
}

function hasUnsavedChanges() {
  const curCanon = canonicalContentJson(st);
  if (!activeSnapshotKey && curCanon === BLANK_CONTENT_CANON) return false;
  if (activeSnapshotKey && curCanon === baselineCanonJson) return false;
  if (draftUnpersisted) return true;
  return curCanon !== baselineCanonJson;
}

function saveTabDraft() {
  activeExportBlockMsg = "";
  st.savedAtMs = Date.now();
  st.writeNonce = newToken("wn");
  const ssRes = writeSessionTabCache();
  if (!ssRes.ok) {
    draftUnpersisted = true;
    showStorageError(ssRes.error + " Use SAVE SNAPSHOT, or complete required fields to export via COPY / DOWNLOAD before closing this tab.");
    setStatusMsg("ERROR: tab draft could not be saved to sessionStorage!");
    return false;
  }
  draftUnpersisted = false;
  showStorageError("");
  setStatusMsg("Draft cached in isolated tab sessionStorage (click SAVE SNAPSHOT to persist across sessions).");
  return true;
}

function saveSnapshot() {
  const ls = getWebStorage("localStorage");
  if (!ls) {
    const ssRes = writeSessionTabCache();
    draftUnpersisted = !ssRes.ok;
    const ssNote = ssRes.ok
      ? " (draft remains cached in tab sessionStorage only)."
      : (" (sessionStorage cache also failed: " + ssRes.error + ").");
    showStorageError("Browser localStorage is unavailable or blocked" + ssNote);
    setStatusMsg("ERROR: snapshot not saved to localStorage!");
    return false;
  }
  const baseRev = safeRev(st.rev);
  if (baseRev >= MAX_REV) {
    showStorageError("Revision counter ceiling reached; export and click NEW / RESET CHECKUP.");
    setStatusMsg("ERROR: snapshot not saved!");
    return false;
  }
  const snap = JSON.parse(JSON.stringify(st));
  const snapId = allocSnapshotId(ls);
  const snapKey = SAVED_LS_PREFIX + snapId;
  snap.rev = baseRev + 1;
  snap.tabId = snapId;
  snap.writeNonce = newToken("wn");
  snap.savedAtMs = Date.now();
  const rawSnap = JSON.stringify(snap);
  try {
    ls.setItem(snapKey, rawSnap);
    if (ls.getItem(snapKey) !== rawSnap) {
      throw new Error("Unable to verify immutable snapshot write in localStorage.");
    }
  } catch (writeErr) {
    const ssRes = writeSessionTabCache();
    draftUnpersisted = !ssRes.ok;
    const baseMsg = (writeErr && writeErr.message) ? writeErr.message : "Quota exhausted or browser localStorage write blocked.";
    const ssNote = ssRes.ok
      ? " (draft remains cached in tab sessionStorage only)."
      : (" (sessionStorage cache also failed: " + ssRes.error + ").");
    showStorageError(baseMsg + ssNote);
    setStatusMsg("ERROR: snapshot not saved!");
    return false;
  }
  st.rev = snap.rev;
  st.tabId = snap.tabId;
  st.writeNonce = snap.writeNonce;
  st.savedAtMs = snap.savedAtMs;
  baselineCanonJson = canonicalContentJson(st);
  activeSnapshotKey = snapKey;
  const ssRes = writeSessionTabCache();
  draftUnpersisted = false;
  if (!ssRes.ok) {
    showStorageError(ssRes.error + " Immutable snapshot saved to localStorage (use LOAD SELECTED after reload).");
  } else {
    showStorageError("");
  }
  refreshSavedPicker(snapKey);
  const snapMsg = "Saved immutable snapshot #" + snapId.slice(-8) + " (rev " + snap.rev + ").";
  setStatusMsg(activeExportBlockMsg ? (activeExportBlockMsg + " (" + snapMsg + ")") : snapMsg);
  return true;
}

window.addEventListener("storage", (ev) => {
  let area = null;
  try { area = ev ? ev.storageArea : null; } catch (_) { area = null; }
  const ls = getWebStorage("localStorage");
  const ss = getWebStorage("sessionStorage");
  const key = ev ? ev.key : null;
  const newVal = ev ? ev.newValue : null;
  if (ls && area === ls) {
    if (confirmDiscardToken && (key === null || confirmDiscardToken === ("load:" + key) || confirmDiscardToken.startsWith("delete:" + key + "::"))) {
      confirmDiscardToken = "";
    }
    const isRemoval = (key === null || newVal === null);
    if (isRemoval && activeSnapshotKey && (key === null || key === activeSnapshotKey)) {
      let activeStillExists = false;
      try {
        activeStillExists = (ls.getItem(activeSnapshotKey) !== null);
      } catch (_) {
        activeStillExists = true;
      }
      if (!activeStillExists) {
        if (!hasUnsavedChanges()) {
          const ssClr = removeSessionTabCache();
          st = freshState();
          baselineCanonJson = BLANK_CONTENT_CANON;
          activeSnapshotKey = "";
          draftUnpersisted = false;
          activeExportBlockMsg = "";
          render();
          showStorageError(ssClr.ok ? "" : ssClr.error);
          setStatusMsg(ssClr.ok
            ? "Viewed snapshot was deleted in another tab — cleared session cache and reset workspace."
            : "Viewed snapshot was deleted in another tab — reset in-memory workspace, but sessionStorage cleanup failed (close this tab to purge cache).");
        } else {
          activeSnapshotKey = "";
          baselineCanonJson = BLANK_CONTENT_CANON;
          const ssUpd = writeSessionTabCache();
          draftUnpersisted = !ssUpd.ok;
          showStorageError(ssUpd.ok ? "" : ssUpd.error);
          setStatusMsg("Previous base snapshot was deleted in another tab — unsaved edits remain in this tab.");
        }
      }
    }
    refreshSavedPicker();
  } else if (ss && area === ss && (key === null || key === TAB_SS_KEY)) {
    draftUnpersisted = true;
    showStorageError("Tab sessionStorage cache changed externally — use SAVE SNAPSHOT, or complete required fields to export via COPY / DOWNLOAD.");
  }
});

window.addEventListener("beforeunload", (ev) => {
  if (hasUnsavedChanges()) {
    ev.preventDefault();
    ev.returnValue = "";
  }
});

function mkAxis(title, groupName, opts, currentVal, onSelect) {
  const b = document.createElement("div"); b.className = "axis-box";
  const t = document.createElement("span"); t.className = "axis-title"; t.textContent = title; b.appendChild(t);
  const r = document.createElement("div"); r.className = "tick-row";
  opts.forEach(o => {
    const l = document.createElement("label"); l.className = "tick-opt";
    const c = document.createElement("input"); c.type = "radio"; c.name = groupName; c.value = o; c.checked = (currentVal === o);
    c.onchange = () => { if (c.checked) { onSelect(o); saveTabDraft(); } };
    l.append(c, document.createTextNode(o)); r.appendChild(l);
  });
  const clrLbl = document.createElement("label"); clrLbl.className = "tick-opt";
  const clr = document.createElement("input"); clr.type = "radio"; clr.name = groupName; clr.value = ""; clr.checked = !currentVal;
  clr.onchange = () => { if (clr.checked) { onSelect(""); saveTabDraft(); } };
  clrLbl.append(clr, document.createTextNode("—")); r.appendChild(clrLbl);
  b.appendChild(r); return b;
}

function bindMetaInput(id, field) {
  const el = document.getElementById(id);
  el.value = st[field] || "";
  el.oninput = e => { st[field] = e.target.value; saveTabDraft(); };
}

function render() {
  bindMetaInput("round-id", "roundId");
  bindMetaInput("target-path", "targetPath");
  bindMetaInput("target-sha256", "sha256");
  bindMetaInput("evaluated-scope", "evaluatedScope");
  bindMetaInput("deferred-scope", "deferredScope");
  const gn = document.getElementById("general-notes");
  gn.value = st.general || "";
  gn.oninput = e => { st.general = e.target.value; saveTabDraft(); };
  const root = document.getElementById("units-root"); root.innerHTML = "";
  st.items.forEach((it, idx) => {
    const card = document.createElement("div"); card.className = "scene-card" + (it.flagged ? " active" : "");
    const head = document.createElement("div"); head.className = "scene-head";
    const lbl = document.createElement("label"); const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = !!it.flagged;
    const uInp = document.createElement("input"); uInp.type = "text"; uInp.value = it.unit; uInp.className = "meta-input"; uInp.style.width = "260px"; uInp.style.marginBottom = "0";
    uInp.oninput = () => { it.unit = uInp.value; saveTabDraft(); };
    lbl.append(cb, uInp); head.appendChild(lbl); card.appendChild(head);
    const inp = document.createElement("input"); inp.type = "text"; inp.className = "complaint-input"; inp.placeholder = "Quick 1-line complaint description..."; inp.value = it.note || "";
    const activate = () => { if (!it.flagged) { it.flagged = true; cb.checked = true; } card.classList.add("active"); };
    cb.onchange = () => { it.flagged = cb.checked; card.classList.toggle("active", !!it.flagged); saveTabDraft(); };
    inp.oninput = () => { it.note = inp.value; if (it.note.trim()) activate(); saveTabDraft(); };
    card.appendChild(inp);
    const g = document.createElement("div"); g.className = "axes-grid";
    g.append(
      mkAxis("AXIS 1 · VARIANCE", "u" + idx + "_e1", E1, it.e1, v => { it.e1 = v; if (v) activate(); }),
      mkAxis("AXIS 2 · GENEALOGY", "u" + idx + "_e2", E2, it.e2, v => { it.e2 = v; if (v) activate(); }),
      mkAxis("AXIS 3 · PERSISTENCE", "u" + idx + "_e3", E3, it.e3, v => { it.e3 = v; if (v) activate(); })
    );
    card.appendChild(g); root.appendChild(card);
  });
}

function validateMetadata() {
  const missing = [];
  if (!singleLineTrim(st.roundId)) missing.push("Round ID");
  if (!singleLineTrim(st.targetPath)) missing.push("Artifact path");
  if (!singleLineTrim(st.sha256)) {
    missing.push("Artifact SHA-256 / Git ref");
  } else if (!isValidArtifactRef(st.sha256)) {
    missing.push("Valid 64-hex SHA-256 digest or Git ref");
  }
  if (!singleLineTrim(st.evaluatedScope)) missing.push("Evaluated scope");
  const defTrim = singleLineTrim(st.deferredScope);
  if (!defTrim) {
    missing.push("PHASE-DEFERRED scope");
  } else if (/^(?:none|n\/a|nil|-|—)$/i.test(defTrim) && st.items.some(i => i.flagged && i.e1 === "PHASE-DEFERRED")) {
    missing.push("Non-'None' PHASE-DEFERRED scope (row classified as PHASE-DEFERRED)");
  }
  const blankIdx = st.items.findIndex(i => !singleLineTrim(i.unit));
  if (blankIdx !== -1) missing.push("Row #" + (blankIdx + 1) + " unit ID");
  const seenUnits = new Set();
  for (const it of st.items) {
    const u = singleLineTrim(it.unit);
    if (u && seenUnits.has(u)) {
      missing.push("Unique unit ID (" + u + " duplicated)");
      break;
    }
    if (u) seenUnits.add(u);
  }
  if (missing.length) {
    activeExportBlockMsg = "EXPORT BLOCKED — fill required fields: " + missing.join(", ");
    setStatusMsg(activeExportBlockMsg);
    return false;
  }
  activeExportBlockMsg = "";
  return true;
}

function toMd() {
  const out = [
    "# Conformance Checkup Report — Round " + mdCode(st.roundId),
    "",
    "- **Target Artifact:** " + mdCode(st.targetPath) + " (" + mdCode(st.sha256) + ")",
    "- **Evaluated Scope This Round:** " + mdCode(st.evaluatedScope),
    "- **Explicitly Deferred (`PHASE-DEFERRED`):** " + mdCode(st.deferredScope),
    "- **Destination:** `BUG-TRIAGE-LEDGER.md` (*append-only*)",
    "",
    "## Non-Conformances",
    ""
  ];
  const flaggedItems = st.items.filter(i => i.flagged);
  const unflaggedEntries = st.items.filter(i => !i.flagged && (singleLineTrim(i.note) || i.e1 || i.e2 || i.e3));
  if (flaggedItems.length === 0) {
    if (unflaggedEntries.length > 0) {
      out.push("- No checked (`flagged`) non-conformances; see `Unchecked Row Entries` below (" + unflaggedEntries.length + " row(s) carry notes or axis selections while unchecked).", "");
    } else {
      out.push("- None recorded in this round.", "");
    }
  } else {
    flaggedItems.forEach(i => {
      out.push("### " + mdCode(i.unit), "- **Quick complaint:** " + (singleLineTrim(i.note) ? mdCode(i.note) : "(flagged)"),
        "- **Axis 1 (Variance):** " + (i.e1 ? "`" + i.e1 + "`" : "*(agent triage)*"),
        "- **Axis 2 (Genealogy):** " + (i.e2 ? "`" + i.e2 + "`" : "*(agent triage)*"),
        "- **Axis 3 (Persistence):** " + (i.e3 ? "`" + i.e3 + "`" : "*(agent triage)*"),
        "- **Axis 4 (Domain — Agent):** `[pending]`", "- **Axis 5 (Causal Locus — Gated):** `[SKIP:DIRECT-FIX-CHEAPER unless CARRYOVER/REOPENED/REGRESSION/ADR]`", "");
    });
  }
  if (unflaggedEntries.length > 0) {
    out.push("## Unchecked Row Entries (Unflagged Notes / Axes)", "");
    unflaggedEntries.forEach(i => {
      out.push(
        "### " + mdCode(i.unit) + " *(unchecked)*",
        "- **Recorded note:** " + (singleLineTrim(i.note) ? mdCode(i.note) : "(none)"),
        "- **Axis 1 (Variance):** " + (i.e1 ? "`" + i.e1 + "`" : "*(unset)*"),
        "- **Axis 2 (Genealogy):** " + (i.e2 ? "`" + i.e2 + "`" : "*(unset)*"),
        "- **Axis 3 (Persistence):** " + (i.e3 ? "`" + i.e3 + "`" : "*(unset)*"),
        ""
      );
    });
  }
  if (st.general.trim()) out.push("## Global Observations", "", mdFenceBlock(st.general), "");
  return out.join("\n");
}

document.getElementById("saved-select").onchange = () => {
  confirmDiscardToken = "";
};

document.getElementById("btn-save-snapshot").onclick = () => {
  saveSnapshot();
};

document.getElementById("btn-load-saved").onclick = () => {
  const selKey = document.getElementById("saved-select").value;
  const isLegacyKey = (selKey === LEGACY_GLOBAL_LS_KEY);
  if (!selKey || (!isLegacyKey && !selKey.startsWith(SAVED_LS_PREFIX))) {
    setStatusMsg("Select a saved snapshot from the dropdown first.");
    return;
  }
  if (hasUnsavedChanges() && confirmDiscardToken !== ("load:" + selKey)) {
    setStatusMsg("Unsaved edits exist in this tab — click LOAD SELECTED again to replace them with the selected snapshot.", "load:" + selKey);
    return;
  }
  confirmDiscardToken = "";
  const ls = getWebStorage("localStorage");
  if (!ls) {
    showStorageError("Browser localStorage is unavailable or blocked.");
    setStatusMsg("Load aborted: localStorage unavailable.");
    return;
  }
  let raw;
  try {
    raw = ls.getItem(selKey);
  } catch (err) {
    showStorageError((err && err.message) ? err.message : "Unable to read selected snapshot.");
    setStatusMsg("Load aborted: storage read failed.");
    return;
  }
  if (raw === null) {
    refreshSavedPicker();
    setStatusMsg("Selected snapshot no longer exists in browser storage.");
    return;
  }
  try {
    const parsedObj = JSON.parse(raw);
    const loaded = isLegacyKey ? normalizeLegacyDraft(parsedObj) : normalizeLoaded(parsedObj, true);
    st = loaded;
    baselineCanonJson = isLegacyKey ? "" : canonicalContentJson(st);
    activeSnapshotKey = isLegacyKey ? "" : selKey;
    activeExportBlockMsg = "";
    render();
    // Purge any discarded prior sessionStorage draft if the newly loaded snapshot exceeds sessionStorage quota.
    const ssRes = writeSessionTabCache(true);
    draftUnpersisted = !ssRes.ok;
    if (!ssRes.ok) {
      showStorageError(ssRes.error + " Loaded into memory only — use SAVE SNAPSHOT, or complete required fields to export via COPY / DOWNLOAD before reloading.");
      setStatusMsg(isLegacyKey
        ? "Loaded legacy draft in memory (click SAVE SNAPSHOT to persist)."
        : ("Loaded snapshot (rev " + st.rev + ") — sessionStorage cache unavailable."));
    } else {
      showStorageError("");
      setStatusMsg(isLegacyKey
        ? "Loaded legacy pre-upgrade draft into this tab (click SAVE SNAPSHOT to save a scoped snapshot)."
        : ("Loaded snapshot (rev " + st.rev + ") into isolated tab workspace."));
    }
    refreshSavedPicker(isLegacyKey ? "" : selKey);
  } catch (err) {
    showStorageError((err && err.message) ? err.message : "Selected snapshot payload is invalid.");
    setStatusMsg("Load aborted: selected snapshot is corrupted.");
  }
};

document.getElementById("btn-delete-saved").onclick = () => {
  const selKey = document.getElementById("saved-select").value;
  const isLegacyKey = (selKey === LEGACY_GLOBAL_LS_KEY);
  if (!selKey || (!isLegacyKey && !selKey.startsWith(SAVED_LS_PREFIX))) {
    setStatusMsg("Select a saved snapshot from the dropdown first.");
    return;
  }
  const ls = getWebStorage("localStorage");
  if (!ls) {
    showStorageError("Browser localStorage is unavailable or blocked.");
    setStatusMsg("Delete aborted: localStorage unavailable.");
    return;
  }
  let curRaw;
  try {
    curRaw = ls.getItem(selKey);
  } catch (err) {
    showStorageError((err && err.message) ? err.message : "Unable to inspect selected snapshot.");
    setStatusMsg("Delete aborted: storage read failed.");
    return;
  }
  if (curRaw === null) {
    refreshSavedPicker();
    setStatusMsg("Selected snapshot no longer exists in browser storage.");
    return;
  }
  const expectedDelToken = "delete:" + selKey + "::" + curRaw;
  const deletingViewed = (selKey === activeSnapshotKey);
  if (confirmDiscardToken !== expectedDelToken) {
    const warnMsg = (deletingViewed && !hasUnsavedChanges())
      ? "Click DELETE SELECTED again to permanently remove this snapshot from browser storage and clear the form."
      : "Click DELETE SELECTED again to permanently remove the selected immutable snapshot from browser storage.";
    setStatusMsg(warnMsg, expectedDelToken);
    return;
  }
  confirmDiscardToken = "";
  try {
    ls.removeItem(selKey);
  } catch (err) {
    showStorageError((err && err.message) ? err.message : "Unable to delete selected snapshot.");
    setStatusMsg("Delete aborted: storage removal failed.");
    return;
  }
  if (deletingViewed) {
    if (!hasUnsavedChanges()) {
      const ssClr = removeSessionTabCache();
      st = freshState();
      baselineCanonJson = BLANK_CONTENT_CANON;
      activeSnapshotKey = "";
      draftUnpersisted = false;
      activeExportBlockMsg = "";
      render();
      refreshSavedPicker();
      if (!ssClr.ok) {
        showStorageError(ssClr.error);
        setStatusMsg("Deleted snapshot from localStorage, but sessionStorage cleanup failed — close this tab to purge session cache.");
      } else {
        showStorageError("");
        setStatusMsg("Deleted snapshot from browser storage and cleared form workspace.");
      }
      return;
    }
    activeSnapshotKey = "";
    baselineCanonJson = BLANK_CONTENT_CANON;
    const ssUpd = writeSessionTabCache();
    draftUnpersisted = !ssUpd.ok;
    if (!ssUpd.ok) {
      showStorageError(ssUpd.error);
    }
  }
  refreshSavedPicker();
  setStatusMsg("Deleted selected snapshot from browser storage.");
};

document.getElementById("btn-new-checkup").onclick = () => {
  if (hasUnsavedChanges() && confirmDiscardToken !== "new") {
    setStatusMsg("Unsaved edits exist in this tab — click NEW / RESET CHECKUP again to clear them and start fresh.", "new");
    return;
  }
  confirmDiscardToken = "";
  st = freshState();
  baselineCanonJson = BLANK_CONTENT_CANON;
  activeSnapshotKey = "";
  draftUnpersisted = false;
  activeExportBlockMsg = "";
  const ssRes = removeSessionTabCache();
  const ss = getWebStorage("sessionStorage");
  if (!ss) {
    showStorageError("Browser sessionStorage is unavailable or blocked; use SAVE SNAPSHOT, or complete required fields to export via COPY / DOWNLOAD.");
  } else if (!ssRes.ok) {
    showStorageError(ssRes.error);
  } else {
    showStorageError("");
  }
  refreshSavedPicker();
  render();
  setStatusMsg("Started fresh checkup in isolated tab workspace (saved snapshots preserved in picker).");
};

document.getElementById("btn-add-unit").onclick = () => {
  const used = new Set(st.items.map(i => singleLineTrim(i.unit)));
  let nextNum = st.items.length + 1;
  while (used.has("ITEM-" + String(nextNum).padStart(2, "0"))) nextNum += 1;
  st.items.push({ unit: "ITEM-" + String(nextNum).padStart(2, "0"), flagged: true, note: "", e1: "", e2: "", e3: "" });
  render();
  saveTabDraft();
};

document.getElementById("btn-copy").onclick = async () => {
  confirmDiscardToken = "";
  if (!validateMetadata()) return;
  const myCopySeq = ++copyOpSeq;
  const mdPayload = toMd();
  try {
    await navigator.clipboard.writeText(mdPayload);
    if (myCopySeq !== copyOpSeq) return;
    confirmDiscardToken = "";
    activeExportBlockMsg = "";
    document.getElementById("status-msg").textContent = "Copied Markdown to clipboard!";
  } catch (err) {
    if (myCopySeq !== copyOpSeq) return;
    confirmDiscardToken = "";
    activeExportBlockMsg = "Clipboard unavailable: " + ((err && err.message) || "use DOWNLOAD instead.");
    document.getElementById("status-msg").textContent = activeExportBlockMsg;
  }
};

document.getElementById("btn-download").onclick = () => {
  confirmDiscardToken = "";
  if (!validateMetadata()) return;
  copyOpSeq += 1;
  activeExportBlockMsg = "";
  const rawSlug = singleLineTrim(st.roundId).replace(/[^\p{L}\p{N}._-]+/gu, "_");
  const enc = (typeof TextEncoder === "function") ? new TextEncoder() : null;
  let clipped = "";
  let usedBytes = 0;
  for (const ch of Array.from(rawSlug)) {
    const chBytes = enc ? enc.encode(ch).length : (ch.length * 4);
    if (clipped.length + ch.length > 80 || usedBytes + chBytes > 180) break;
    clipped += ch;
    usedBytes += chBytes;
  }
  let safeRound = clipped.replace(/^\.+|\.+$/g, "") || "ROUND";
  if (/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$/i.test(safeRound)) safeRound = "_" + safeRound;
  const outName = "CONFORMANCE-CHECKUP-" + safeRound + ".md";
  const url = URL.createObjectURL(new Blob([toMd()], { type: "text/markdown" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = outName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  setStatusMsg("Initiated browser download for " + outName + " (confirm save dialog if prompted).");
};

(function init() {
  render();
  const ls = getWebStorage("localStorage");
  const ss = getWebStorage("sessionStorage");
  const tabCache = readSessionTabCache();
  if (tabCache.status === "ok" && tabCache.state) {
    let snapDeletedWhileAway = false;
    let snapLookupFailed = false;
    let snapCorruptOrDiverged = false;
    let snapLookupErr = "";
    let snapBaselineCanon = "";
    if (tabCache.activeSnapshotKey && !ls) {
      snapLookupErr = "Browser localStorage is unavailable — detached base snapshot association from restored tab draft.";
    } else if (tabCache.activeSnapshotKey && ls) {
      try {
        const rawSnap = ls.getItem(tabCache.activeSnapshotKey);
        if (rawSnap === null) {
          snapDeletedWhileAway = true;
          snapLookupErr = "Previously viewed base snapshot was deleted from localStorage — unsaved edits remain in this tab (click SAVE SNAPSHOT to persist).";
        } else {
          try {
            const normSnap = normalizeLoaded(JSON.parse(rawSnap), true);
            snapBaselineCanon = canonicalContentJson(normSnap);
          } catch (_) {
            snapCorruptOrDiverged = true;
            snapLookupErr = "Base snapshot in localStorage is corrupted — detached tab draft (click SAVE SNAPSHOT to persist a clean copy).";
          }
        }
      } catch (err) {
        snapLookupFailed = true;
        snapLookupErr = (err && err.message) ? err.message : "Unable to verify base snapshot in localStorage.";
      }
    }
    if (snapDeletedWhileAway && tabCache.isCleanBaseline) {
      const clrRes = removeSessionTabCache();
      refreshSavedPicker();
      showStorageError(clrRes.ok ? "" : clrRes.error);
      setStatusMsg("Previously viewed snapshot was deleted — started fresh checkup.");
      return;
    }
    st = tabCache.state;
    const restoredCanon = canonicalContentJson(st);
    if (
      tabCache.activeSnapshotKey
      && ls
      && !snapDeletedWhileAway
      && !snapLookupFailed
      && !snapCorruptOrDiverged
      && tabCache.isCleanBaseline
      && snapBaselineCanon !== restoredCanon
    ) {
      snapCorruptOrDiverged = true;
      snapLookupErr = "Base snapshot in localStorage differed from cached baseline — detached tab draft (click SAVE SNAPSHOT to persist).";
    }
    activeSnapshotKey = tabCache.activeSnapshotKey;
    let initDetachErr = snapLookupErr;
    if (activeSnapshotKey && (!ls || snapDeletedWhileAway || snapLookupFailed || snapCorruptOrDiverged)) {
      activeSnapshotKey = "";
      baselineCanonJson = "";
      const updRes = writeSessionTabCache(false);
      draftUnpersisted = !updRes.ok;
      if (!updRes.ok) initDetachErr = initDetachErr ? (initDetachErr + " " + updRes.error) : updRes.error;
    } else {
      baselineCanonJson = activeSnapshotKey ? snapBaselineCanon : (tabCache.isCleanBaseline ? restoredCanon : "");
      draftUnpersisted = false;
    }
    if (!initDetachErr && !ls) {
      initDetachErr = "Browser localStorage is unavailable; drafts persist only in this tab's sessionStorage (complete required fields to export via COPY / DOWNLOAD).";
    }
    render();
    const restoredScan = refreshSavedPicker(activeSnapshotKey);
    if (!initDetachErr && restoredScan.corruptCount > 0) {
      initDetachErr = restoredScan.corruptCount + " corrupted saved snapshot entry(ies) detected in localStorage (select in picker and click DELETE SELECTED to purge).";
    }
    showStorageError(initDetachErr);
    setStatusMsg("Restored isolated tab draft from sessionStorage.");
    return;
  }
  const scan = refreshSavedPicker();
  if (tabCache.status === "corrupt") {
    showStorageError(tabCache.error || "Corrupted tab sessionStorage draft.");
    setStatusMsg("Tab cache corrupted — started fresh workspace (use picker to load saved snapshots).");
    return;
  }
  if (!ss && !ls) {
    showStorageError("Browser sessionStorage and localStorage are unavailable or blocked; complete required fields to export via COPY / DOWNLOAD.");
    setStatusMsg("Persistence unavailable — complete required fields to export via COPY / DOWNLOAD.");
    return;
  }
  if (!ss) {
    showStorageError("Browser sessionStorage is unavailable; per-tab autosave disabled (use SAVE SNAPSHOT, or complete required fields to export via COPY / DOWNLOAD).");
  } else if (!ls) {
    showStorageError("Browser localStorage is unavailable; drafts persist only in this tab's sessionStorage (complete required fields to export via COPY / DOWNLOAD).");
  } else if (scan.corruptCount > 0) {
    showStorageError(scan.corruptCount + " corrupted saved snapshot entry(ies) detected in localStorage (select in picker and click DELETE SELECTED to purge).");
  } else {
    showStorageError("");
  }
  if (scan.entries.length > 0) {
    setStatusMsg("Ready — fresh checkup (" + scan.entries.length + " saved snapshot(s) available in picker).");
  } else {
    setStatusMsg("Ready");
  }
})();
</script>
</body>
</html>
"""


def _utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def _fs_path(path: Path) -> str:
    s = str(path)
    if os.name != "nt" or s.startswith(("\\\\?\\", "\\\\.\\")):
        return s
    abs_s = os.path.abspath(s)
    if abs_s.startswith(("\\\\?\\", "\\\\.\\")) or _utf16_units(abs_s) < 240:
        return s
    if abs_s.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_s[2:]
    return "\\\\?\\" + abs_s


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(_fs_path(path))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) in {2, 3, 267}:
            return None
        raise


def _is_reparse_or_symlink(path: Path, st: os.stat_result | None = None) -> bool:
    st_cur = _lstat_or_none(path) if st is None else st
    if st_cur is None:
        return False
    if stat.S_ISLNK(st_cur.st_mode):
        return True
    if os.name == "nt":
        if getattr(st_cur, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
            return True
    is_junc = getattr(Path, "is_junction", None)
    if os.name == "nt" and callable(is_junc):
        try:
            if Path(_fs_path(path)).is_junction():
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as j_exc:
            if getattr(j_exc, "winerror", None) in {2, 3, 267}:
                return False
            raise
    return False


def _is_darwin_system_root_alias(cur: Path) -> bool:
    if sys.platform != "darwin":
        return False
    if cur.parent != Path("/") or cur.name not in {"var", "tmp", "etc"}:
        return False
    try:
        target = os.readlink(_fs_path(cur))
    except OSError:
        return False
    return target in {f"private/{cur.name}", f"/private/{cur.name}"}


def _assert_no_symlink_ancestors(target: Path | str) -> Path:
    if isinstance(target, str):
        if not target or not target.strip() or "\x00" in target:
            raise ValueError("Output directory path must not be empty or contain NUL")
        raw_input = target
        target = Path(target)
    elif isinstance(target, Path):
        raw_input = str(target)
        if not raw_input or "\x00" in raw_input:
            raise ValueError("Output directory path must not be empty or contain NUL")
    else:
        raise TypeError(f"Expected Path or str, got {type(target).__name__}")

    if os.name == "nt":
        tail_check = raw_input
        if tail_check.startswith(("\\\\?\\UNC\\", "\\\\.\\UNC\\")):
            tail_check = tail_check[8:]
        elif tail_check.startswith(("\\\\?\\", "\\\\.\\")):
            tail_check = tail_check[4:]
        if len(tail_check) >= 2 and tail_check[0].isalpha() and tail_check[1] == ":":
            tail_check = tail_check[2:]
        if ":" in tail_check:
            raise ValueError(f"Embedded drive or stream designator rejected in output path: {raw_input}")

    rel_parts = target.parts[1:] if (target.drive or target.root) else target.parts
    for seg in rel_parts:
        if "\x00" in seg or "/" in seg:
            raise ValueError(f"Invalid path segment {seg!r} in output path: {raw_input}")
        if os.name == "nt" and ("\\" in seg or ":" in seg):
            raise ValueError(f"Embedded drive, separator, or stream designator {seg!r} rejected in output path: {raw_input}")

    if target.is_absolute():
        base = target
    elif os.name == "nt" and target.drive:
        base = Path(os.path.abspath(target.drive)).joinpath(*target.parts[1:])
    elif os.name == "nt" and target.root:
        base = Path(os.path.abspath("\\")).joinpath(*target.parts[1:])
    else:
        base = Path(os.getcwd()).joinpath(*target.parts)

    parts = base.parts
    if not parts:
        raise ValueError(f"Invalid output directory path: {target}")
    cur_lex = Path(parts[0])

    for seg in parts[1:]:
        if "\x00" in seg or "/" in seg:
            raise ValueError(f"Invalid path segment {seg!r} in output path: {target}")
        if os.name == "nt" and ("\\" in seg or ":" in seg):
            raise ValueError(f"Embedded drive, separator, or stream designator {seg!r} rejected in output path: {target}")
        if seg in {"", "."}:
            st_cur = _lstat_or_none(cur_lex)
            if st_cur is not None:
                if _is_reparse_or_symlink(cur_lex, st_cur) and not _is_darwin_system_root_alias(cur_lex):
                    raise ValueError(f"Output directory has symlink/junction ancestor: {cur_lex}")
                if not stat.S_ISDIR(st_cur.st_mode):
                    raise NotADirectoryError(f"Output path traverses non-directory component: {cur_lex}")
            continue

        if seg == "..":
            st_cur = _lstat_or_none(cur_lex)
            if st_cur is None:
                raise FileNotFoundError(f"Output path traverses missing component before '..': {cur_lex}")
            if _is_reparse_or_symlink(cur_lex, st_cur) and not _is_darwin_system_root_alias(cur_lex):
                raise ValueError(f"Output path traverses symlink/junction before '..': {cur_lex}")
            if not stat.S_ISDIR(st_cur.st_mode):
                raise NotADirectoryError(f"Output path traverses non-directory component before '..': {cur_lex}")
            cur_lex = cur_lex.parent
            continue

        st_parent = _lstat_or_none(cur_lex)
        if st_parent is not None:
            if _is_reparse_or_symlink(cur_lex, st_parent) and not _is_darwin_system_root_alias(cur_lex):
                raise ValueError(f"Output directory has symlink/junction ancestor: {cur_lex}")
            if not stat.S_ISDIR(st_parent.st_mode):
                raise NotADirectoryError(f"Output path ancestor is not a directory: {cur_lex}")

        cand_next = cur_lex / seg
        if _is_darwin_system_root_alias(cand_next):
            cur_lex = Path("/private") / cand_next.name
            continue
        cur_lex = cand_next
        st_next = _lstat_or_none(cur_lex)
        if st_next is not None and _is_reparse_or_symlink(cur_lex, st_next):
            raise ValueError(f"Output directory has symlink/junction component: {cur_lex}")

    st_leaf = _lstat_or_none(cur_lex)
    if st_leaf is not None:
        if _is_reparse_or_symlink(cur_lex, st_leaf) and not _is_darwin_system_root_alias(cur_lex):
            raise ValueError(f"Output path must not be a symlink/junction: {cur_lex}")
        if not stat.S_ISDIR(st_leaf.st_mode):
            raise NotADirectoryError(f"Output path exists and is not a directory: {cur_lex}")

    for anc in (cur_lex, *cur_lex.parents):
        if anc.parent == anc:
            break
        if _is_darwin_system_root_alias(anc):
            continue
        st_anc = _lstat_or_none(anc)
        if st_anc is not None:
            if _is_reparse_or_symlink(anc, st_anc):
                raise ValueError(f"Output directory has symlink/junction ancestor: {anc}")
            if not stat.S_ISDIR(st_anc.st_mode):
                raise NotADirectoryError(f"Output directory ancestor is not a directory: {anc}")
    return cur_lex


def _safe_stdout_line(msg: str) -> None:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        print(msg, flush=True)
    except UnicodeEncodeError:
        sys.stdout.flush()
        safe_text = msg.encode(enc, errors="backslashreplace").decode(enc, errors="replace")
        print(safe_text, flush=True)


def _same_file_identity(st_a: os.stat_result, st_b: os.stat_result) -> bool:
    if not st_a.st_ino or not st_b.st_ino:
        return False
    return (st_a.st_dev, st_a.st_ino) == (st_b.st_dev, st_b.st_ino)


def _stage_exclusive_temp_file(
    parent_dir: Path,
    target_name: str,
    payload: bytes,
    existing_mode: int | None,
) -> tuple[Path, os.stat_result]:
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    init_mode = 0o600 if (os.name != "nt" and existing_mode is not None) else 0o666
    win_rep = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

    for _ in range(16):
        tmp_name = f".{target_name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
        tmp_path = parent_dir / tmp_name
        tmp_fs = _fs_path(tmp_path)
        try:
            fd = os.open(tmp_fs, open_flags, init_mode)
        except FileExistsError:
            continue

        closed = False
        st_open: os.stat_result | None = None
        can_unlink_created = False
        try:
            st_open = os.fstat(fd)
            is_rep = os.name == "nt" and bool(getattr(st_open, "st_file_attributes", 0) & win_rep)
            if not stat.S_ISREG(st_open.st_mode) or st_open.st_nlink > 1 or is_rep:
                raise ValueError(f"Unexpected non-regular, reparse, or hard-linked temporary file: {tmp_path}")
            can_unlink_created = True

            view = memoryview(payload)
            written = 0
            total = len(payload)
            while written < total:
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, f"Short write while staging template file: {tmp_path}")
                written += n

            if os.name != "nt" and existing_mode is not None and hasattr(os, "fchmod"):
                os.fchmod(fd, existing_mode & 0o0777)

            os.fsync(fd)
            st_final = os.fstat(fd)
            os.close(fd)
            closed = True
            return tmp_path, st_final
        except BaseException:
            if not closed:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if can_unlink_created and st_open is not None:
                try:
                    st_cleanup = _lstat_or_none(tmp_path)
                    if (
                        st_cleanup is not None
                        and stat.S_ISREG(st_cleanup.st_mode)
                        and st_cleanup.st_nlink == 1
                        and not _is_reparse_or_symlink(tmp_path, st_cleanup)
                        and (not st_open.st_ino or not st_cleanup.st_ino or _same_file_identity(st_open, st_cleanup))
                    ):
                        os.unlink(tmp_fs)
                except OSError:
                    pass
            raise

    raise FileExistsError(f"Unable to allocate exclusive staging file for {target_name} in {parent_dir}")


def _fsync_dir_best_effort(dir_path: Path) -> None:
    if os.name == "nt" or not hasattr(os, "O_RDONLY"):
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dfd = os.open(_fs_path(dir_path), flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass


def main(out_dir: Path | str = OUT_DIR) -> None:
    """Generate the 25 v0.7.0 Markdown templates and HTML tick-form via staged per-file atomic os.replace, preserving unrelated files."""
    if isinstance(out_dir, str) and (not out_dir or not out_dir.strip()):
        raise ValueError("Output directory path must not be empty")
    target_dir = Path(out_dir)
    safe_out = _assert_no_symlink_ancestors(target_dir)
    os.makedirs(_fs_path(safe_out), exist_ok=True)
    safe_out = _assert_no_symlink_ancestors(safe_out)

    assets_dir = _assert_no_symlink_ancestors(safe_out / "assets")
    os.makedirs(_fs_path(assets_dir), exist_ok=True)
    assets_dir = _assert_no_symlink_ancestors(assets_dir)

    content_items: list[tuple[Path, bytes]] = []
    seen_targets: set[Path] = set()
    for fname, doc_id, doc_type, title_suffix, prev_doc, prev_lbl, next_doc, next_lbl, body in TEMPLATES:
        if not fname or "/" in fname or "\\" in fname or fname in {".", ".."} or Path(fname).name != fname:
            raise ValueError(f"Invalid template filename: {fname!r}")
        dst_md = safe_out / fname
        if dst_md in seen_targets:
            raise ValueError(f"Duplicate template destination: {dst_md}")
        seen_targets.add(dst_md)
        fm = _fm(doc_id, doc_type, title_suffix, prev_doc, next_doc, doc_type)
        ftr = _footer(doc_id, fname, prev_doc, prev_lbl, next_doc, next_lbl)
        raw_tpl = f"{fm}\n\n{body.strip()}\n{ftr}".encode("utf-8")
        content_items.append((dst_md, raw_tpl))

    html_dst = assets_dir / "conformance-checkup-tick-form.html"
    seen_targets.add(html_dst)
    raw_html = HTML_TICK_FORM.replace("\r\n", "\n").encode("utf-8")
    content_items.append((html_dst, raw_html))

    existing_modes: dict[Path, int | None] = {}
    for dst_p, _ in content_items:
        st_dst = _lstat_or_none(dst_p)
        if st_dst is None:
            existing_modes[dst_p] = None
            continue
        if _is_reparse_or_symlink(dst_p, st_dst) or not stat.S_ISREG(st_dst.st_mode):
            raise ValueError(f"Refusing to overwrite non-regular or symlink destination: {dst_p}")
        if st_dst.st_nlink > 1:
            raise ValueError(f"Refusing to overwrite hard-linked destination file: {dst_p}")
        if os.name == "nt" and not (st_dst.st_mode & stat.S_IWRITE):
            raise PermissionError(f"Destination template file is read-only: {dst_p}")
        existing_modes[dst_p] = stat.S_IMODE(st_dst.st_mode) & 0o0777

    pending_temps: dict[int, tuple[Path, os.stat_result]] = {}
    primary_exc: BaseException | None = None
    try:
        for idx, (dst_p, raw_bytes) in enumerate(content_items):
            tmp_p, st_tmp = _stage_exclusive_temp_file(
                dst_p.parent,
                dst_p.name,
                raw_bytes,
                existing_modes[dst_p],
            )
            pending_temps[idx] = (tmp_p, st_tmp)

        for idx, (dst_p, raw_bytes) in enumerate(content_items):
            tmp_p, st_tmp = pending_temps[idx]
            st_tmp_now = _lstat_or_none(tmp_p)
            if (
                st_tmp_now is None
                or not stat.S_ISREG(st_tmp_now.st_mode)
                or _is_reparse_or_symlink(tmp_p, st_tmp_now)
                or st_tmp_now.st_nlink > 1
                or st_tmp_now.st_size != len(raw_bytes)
                or (st_tmp.st_ino and st_tmp_now.st_ino and not _same_file_identity(st_tmp, st_tmp_now))
            ):
                raise RuntimeError(f"Staged template file changed unexpectedly before publish: {tmp_p}")

            st_dst_now = _lstat_or_none(dst_p)
            if st_dst_now is not None:
                if _is_reparse_or_symlink(dst_p, st_dst_now) or not stat.S_ISREG(st_dst_now.st_mode):
                    raise ValueError(f"Refusing to overwrite non-regular or symlink destination: {dst_p}")
                if st_dst_now.st_nlink > 1:
                    raise ValueError(f"Refusing to overwrite hard-linked destination file: {dst_p}")
                if os.name == "nt" and not (st_dst_now.st_mode & stat.S_IWRITE):
                    raise PermissionError(f"Destination template file is read-only: {dst_p}")

            os.replace(_fs_path(tmp_p), _fs_path(dst_p))
            pending_temps.pop(idx, None)

        _fsync_dir_best_effort(assets_dir)
        _fsync_dir_best_effort(safe_out)
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        cleanup_errors: list[str] = []
        for tmp_p, st_tmp in list(pending_temps.values()):
            try:
                st_rem = _lstat_or_none(tmp_p)
                if st_rem is None:
                    continue
                if (
                    not stat.S_ISREG(st_rem.st_mode)
                    or _is_reparse_or_symlink(tmp_p, st_rem)
                    or (st_tmp.st_ino and st_rem.st_ino and not _same_file_identity(st_tmp, st_rem))
                ):
                    cleanup_errors.append(f"staging file identity changed before cleanup: {tmp_p}")
                    continue
                os.unlink(_fs_path(tmp_p))
            except FileNotFoundError:
                pass
            except OSError as ul_err:
                cleanup_errors.append(f"{tmp_p}: {ul_err}")

        if cleanup_errors:
            note = f"Temporary staging cleanup encountered errors: {'; '.join(cleanup_errors)}"
            if primary_exc is None:
                raise RuntimeError(note)
            if hasattr(primary_exc, "add_note"):
                primary_exc.add_note(note)
            else:
                print(f"[build_templates_v2] WARNING: {note}", file=sys.stderr)

    _safe_stdout_line(f"Generated {len(TEMPLATES)} v0.7.0 templates + HTML tick-form in {safe_out}")


if __name__ == "__main__":
    main()
