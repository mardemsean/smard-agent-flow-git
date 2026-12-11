"""Deterministic generator for the 25 SMard-Agent-Flow v0.7.0 chained templates and interactive conformance tick-form."""

from __future__ import annotations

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
file_sha256: "{{{{EXACT_BYTES_SHA256}}}}"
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

| Entry ID | Date (`UTC-03:00`) | Provenance | Originating Discomfort | Contractual Boundary |
| :--- | :--- | :--- | :--- | :--- |
| `INTENT-001` | `YYYY-MM-DD` | `[live-session / retrospective]` | `[Preserve verbatim human trigger]` | `[Observable criterion that must hold]` |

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

1. Run `python spec_governor/resolve.py --path <target>` before modifying source modules.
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
4. **Write New** only when no audited upstream satisfies the requirement (`ADR` required).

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
stateDiagram-v2
    [*] --> Proposal
    Proposal --> Presented : SHA256 + Chat Exposition
    Presented --> AwaitingResponse : Decision Request
    AwaitingResponse --> Ratified : Human Consent
    AwaitingResponse --> Rejected : Human Rejection
    AwaitingResponse --> Paused : Human Pause
    Ratified --> Superseded : New Material Edit
```

## 2. Chat Presentation Record

- **Channel & Recoverable Reference:** `[Session ID / date / exposed sections]`
- **Added Agent Interpretations & Open Divergences:** `[Explicitly separated]`

## 3. Verifiable Human Manifestation

- **Response State:** `[not_yet_received | received]`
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
xychart-beta
    title "Preflight Option Fit vs Reversibility (0-10)"
    x-axis ["Option A", "Option B", "Option C"]
    y-axis "Score (0-10)" 0 --> 10
    bar [9, 5, 4]
    line [8, 9, 3]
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
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Accepted : Human / Mneme Accept
    Proposed --> Rejected : Human Reject
    Accepted --> Superseded : New ADR Supersedes
    Accepted --> Deprecated : Retired
```

## 2. Decision

`[Clear imperative statement in authentic human prose of the single rule chosen and why.]`

## 3. Consequences and Reconsider Triggers

- **Positive & Negative Consequences:** `[Operational, data, and maintenance impacts]`
- **Reconsider When:** `[Explicit falsifiable trigger conditions]`

## 4. `Applies To` Globs & Supersession Chain

## Applies To
- `src/**`

## Supersedes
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

> Canonical map parsed by `spec_governor/indexer.py`, `MnemeHQ/mneme`, and `adr-manager-apps`. Accepted ADRs are immutable in place (`check_guardrails.py` blocks deletion).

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

- **Local Hook:** `.githooks/pre-commit` (`git config core.hooksPath .githooks`) -> `scripts/check_guardrails.py`.
- **CI Workflow:** `.github/workflows/pr-deterministic-gate.yml` runs `--ci`, `spec_governor/indexer.py`, `unittest`, and `gitleaks`.

## 2. Deterministic Exit-Code Contract

| Check | Tool / Script | Failure Condition | Exit Code |
| :--- | :--- | :--- | :---: |
| Thin-Adapter & Import AST | `scripts/check_guardrails.py` | `> 180` LOC, missing `required_import`, banned pkg | `1` |
| Protected Deletions & `.txt` Ban | `scripts/check_guardrails.py` | Deleting ADR/`REFERENCES/` or adding `.txt` doc | `1` |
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
| AST & Upstream Guardrails | `python scripts/check_guardrails.py --ci` | Exit `0` | `[ ]` |
| Spec Governor Indexer | `python spec_governor/indexer.py` | Valid `index.db` | `[ ]` |
| Offline Test Suite | `python -m unittest discover -s tests -v` | `0` failures | `[ ]` |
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
- **Axis 5 — Causal Locus *(Agent-Filled under Economic Trigger)*:** `SKIP:DIRECT-FIX-CHEAPER` by default for simple `FIRST-SEEN` items; forensic attribution (`CAUSE:NORM` | `HANDOFF-SCOPE` | `ALGORITHM-MATH` | `COUPLING` | `BLIND-ORACLE` | `SUBSTRATE`) mandatory only on `CARRYOVER`/`REOPENED`, systemic `REGRESSION`, or `UNDERSPECIFIED` ADR boundaries.

## 3. Pre-Carved Evaluation Form (Tick Boxes & Quick Complaint Line)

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
| `EV-0001` · `YYYY-MM-DD` | `DEF-001` | `R01` (`target`) | `[Concise factual summary]` | `BREACH` | `CONGENITAL` | `FIRST-SEEN` | `FUNCTIONAL-DEFECT` | `SKIP:DIRECT-FIX-CHEAPER` | `OPEN` -> `[probe required on close]` |

## 4. Active Continuous Evaluation Oracles Graduated From Past Defects

- `ORACLE-001` (from `DEF-001`): `[Exact script, assertion, or deterministic rubric enforced in future rounds]`""",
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

> Unifies `PASSAGE-RECORD`, `SESSION-CHECKPOINT`, and `smard-ledger-handoff` into one portable, untrusted-until-verified continuity contract. Delivered to `C:\\Users\\CODEMASTER\\Desktop\\agent-deliverables\\handoff_<YYYY-MM-DD>_<slug>.md`.

## 1. Cold Start & Live Basis Snapshot

- **STATE / TRIED / FILES / FIRST COMMAND / DONE-WHEN:** `[5-line terse cold-start header]`
- **Verified Live Git Basis (`HEAD`, branch, worktree, dirty count):** `[Commands run at WRITE time]`
- **Sledge / Diamond / `nmem` Memory Pointers:** `[Locations only; never fabricate missing files]`

## 2. Executable Verify Oracle Block

| Claim | Exact Check Command | Expected Output |
| :--- | :--- | :--- |
| `[Build / test / runtime claim]` | `[powershell or python command]` | `[Exact measurable result]` |

## 3. What-Not-To-Retry & Failure Ledger

- **AVOID / DO NOT / REVIVE ONLY IF:** `[Recorded root causes and error signatures]`
- **Retracted Prior Claims:** `[Any earlier hypothesis disproven during session]`

## 4. Open Chain Items & JSON Continuity Ledger

- **OWED Items & Active Session Rules:** `[Pending operator decisions and hard session constraints]`
- **Dual Delivery & Kanban Sync:** `[Canonical MD + HTML twin in agent-deliverables & B:\\ + kanban card status]`

```json
{
  "schema": 1,
  "session": "{{SESSION_SLUG}}",
  "goal": "{{GOAL}}",
  "phase": "{{PHASE}}",
  "next": "{{NEXT_STEP}}",
  "verified_at": "{{YYYY-MM-DDTHH:MM:SS-03:00}}"
}
```""",
    ),
]


HTML_TICK_FORM = """<!DOCTYPE html>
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
  input[type="checkbox"] { width: 22px; height: 22px; accent-color: var(--muted); cursor: pointer; }
  .complaint-input, textarea, .meta-input { width: 100%; background: #040711; color: #5bfb66; border: 2px solid var(--border-strong); padding: 0.6rem 0.8rem; font-family: inherit; font-size: 19px; margin-bottom: 0.65rem; }
  .complaint-input:focus, textarea:focus, .meta-input:focus { outline: 2px solid var(--ring); border-color: var(--ring); }
  .axes-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 0.65rem; }
  .axis-box { background: var(--bg-elevated); border: 1px solid var(--border-strong); padding: 0.55rem 0.75rem; }
  .axis-title { color: var(--muted-strong); font-size: 17px; font-weight: 700; display: block; margin-bottom: 0.35rem; }
  .tick-row { display: flex; flex-wrap: wrap; gap: 0.45rem 0.9rem; }
  .tick-opt { display: inline-flex; align-items: center; gap: 0.35rem; cursor: pointer; font-size: 18px; }
  .toolbar { position: sticky; bottom: 0; background: var(--panel); border: 2px solid var(--muted); padding: 0.85rem 1.2rem; display: flex; flex-wrap: wrap; align-items: center; gap: 1rem; margin-top: 1.5rem; }
  button { background: var(--card); color: var(--text-strong); border: 2px solid var(--accent); padding: 0.6rem 1.1rem; font-family: inherit; font-size: 18px; font-weight: 700; cursor: pointer; text-transform: uppercase; }
  button:hover { border-color: var(--accent-hover); color: #fff; }
  .btn-primary { border-color: var(--ring); color: var(--ring); }
</style>
</head>
<body>
<main>
  <h1>CONFORMANCE CHECKUP · ROUND EVALUATION FORM</h1>
  <div class="hud">
    <input id="target-meta" class="meta-input" placeholder="Deliverable path, Round ID & SHA-256 (e.g., R02 · outputs/artifact.mp4 · sha256=...)">
    <div style="font-size:18px"><strong>DESTINATION:</strong> BUG-TRIAGE-LEDGER.md (append-only; zero ADR for instance defects)</div>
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
    <button type="button" id="btn-download">DOWNLOAD CONFORMANCE-CHECKUP.md</button>
    <span id="status-msg" style="color:var(--text-strong)">Ready</span>
  </div>
</main>
<script>
const E1 = ["BREACH", "UNDERSPECIFIED", "PHASE-DEFERRED"];
const E2 = ["UNIMPLEMENTED/MISSED", "CONGENITAL", "REGRESSION", "EMERGENT"];
const E3 = ["FIRST-SEEN", "CARRYOVER", "REOPENED"];
const KEY = "smard_flow_v070_conformance_form";
let st = { meta: "", general: "", items: [{ unit: "ITEM-01", flagged: false, note: "", e1: [], e2: [], e3: [] }] };
try { const r = localStorage.getItem(KEY); if (r) st = JSON.parse(r); } catch (_) {}
function save() { try { localStorage.setItem(KEY, JSON.stringify(st)); } catch (_) {} }
function mkAxis(title, opts, arr, onMod) {
  const b = document.createElement("div"); b.className = "axis-box";
  const t = document.createElement("span"); t.className = "axis-title"; t.textContent = title; b.appendChild(t);
  const r = document.createElement("div"); r.className = "tick-row";
  opts.forEach(o => {
    const l = document.createElement("label"); l.className = "tick-opt";
    const c = document.createElement("input"); c.type = "checkbox"; c.checked = arr.includes(o);
    c.onchange = () => { const i = arr.indexOf(o); if (c.checked && i < 0) arr.push(o); if (!c.checked && i >= 0) arr.splice(i, 1); onMod(); save(); };
    l.append(c, document.createTextNode(o)); r.appendChild(l);
  });
  b.appendChild(r); return b;
}
function render() {
  document.getElementById("target-meta").value = st.meta || "";
  document.getElementById("target-meta").oninput = e => { st.meta = e.target.value; save(); };
  document.getElementById("general-notes").value = st.general || "";
  document.getElementById("general-notes").oninput = e => { st.general = e.target.value; save(); };
  const root = document.getElementById("units-root"); root.innerHTML = "";
  st.items.forEach((it) => {
    const card = document.createElement("div"); card.className = "scene-card" + (it.flagged || it.note.trim() ? " active" : "");
    const head = document.createElement("div"); head.className = "scene-head";
    const lbl = document.createElement("label"); const cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = !!it.flagged;
    const uInp = document.createElement("input"); uInp.type = "text"; uInp.value = it.unit; uInp.className = "meta-input"; uInp.style.width = "260px"; uInp.style.marginBottom = "0";
    uInp.oninput = () => { it.unit = uInp.value; save(); };
    lbl.append(cb, uInp); head.appendChild(lbl); card.appendChild(head);
    const inp = document.createElement("input"); inp.type = "text"; inp.className = "complaint-input"; inp.placeholder = "Quick 1-line complaint description..."; inp.value = it.note || "";
    const activate = () => { if (!it.flagged) { it.flagged = true; cb.checked = true; } card.classList.add("active"); };
    cb.onchange = () => { it.flagged = cb.checked; card.classList.toggle("active", !!(it.flagged || it.note.trim())); save(); };
    inp.oninput = () => { it.note = inp.value; if (it.note.trim()) activate(); save(); };
    card.appendChild(inp);
    const g = document.createElement("div"); g.className = "axes-grid";
    g.append(mkAxis("AXIS 1 · VARIANCE", E1, it.e1, activate), mkAxis("AXIS 2 · GENEALOGY", E2, it.e2, activate), mkAxis("AXIS 3 · PERSISTENCE", E3, it.e3, activate));
    card.appendChild(g); root.appendChild(card);
  });
}
function toMd() {
  const out = ["# Conformance Checkup Report", "", "- **Target:** " + (st.meta || "(unspecified)"), "- **Destination:** `BUG-TRIAGE-LEDGER.md` (*append-only*)", "", "## Non-Conformances", ""];
  st.items.filter(i => i.flagged || i.note.trim() || i.e1.length || i.e2.length || i.e3.length).forEach(i => {
    out.push("### `" + i.unit + "`", "- **Quick complaint:** " + (i.note.trim() || "(flagged)"),
      "- **Axis 1 (Variance):** " + (i.e1.length ? i.e1.map(x => "`" + x + "`").join(", ") : "*(agent triage)*"),
      "- **Axis 2 (Genealogy):** " + (i.e2.length ? i.e2.map(x => "`" + x + "`").join(", ") : "*(agent triage)*"),
      "- **Axis 3 (Persistence):** " + (i.e3.length ? i.e3.map(x => "`" + x + "`").join(", ") : "*(agent triage)*"),
      "- **Axis 4 (Domain — Agent):** `[pending]`", "- **Axis 5 (Causal Locus — Gated):** `[SKIP:DIRECT-FIX-CHEAPER unless CARRYOVER/REOPENED/REGRESSION/ADR]`", "");
  });
  if (st.general.trim()) out.push("## Global Observations", "", st.general.trim(), "");
  return out.join("\\n");
}
document.getElementById("btn-add-unit").onclick = () => { st.items.push({ unit: "ITEM-" + String(st.items.length + 1).padStart(2, "0"), flagged: true, note: "", e1: [], e2: [], e3: [] }); save(); render(); };
document.getElementById("btn-copy").onclick = async () => { await navigator.clipboard.writeText(toMd()); document.getElementById("status-msg").textContent = "Copied Markdown to clipboard!"; };
document.getElementById("btn-download").onclick = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([toMd()], { type: "text/markdown" })); a.download = "CONFORMANCE-CHECKUP.md"; a.click(); };
render();
</script>
</body>
</html>
"""


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old_md in OUT_DIR.glob("*.md"):
        old_md.unlink()
    for fname, doc_id, doc_type, title_suffix, prev_doc, prev_lbl, next_doc, next_lbl, body in TEMPLATES:
        fm = _fm(doc_id, doc_type, title_suffix, prev_doc, next_doc, doc_type)
        ftr = _footer(doc_id, fname, prev_doc, prev_lbl, next_doc, next_lbl)
        full = f"{fm}\n\n{body.strip()}\n{ftr}"
        (OUT_DIR / fname).write_text(full, encoding="utf-8", newline="\n")
    assets_dir = OUT_DIR / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (assets_dir / "conformance-checkup-tick-form.html").write_text(
        HTML_TICK_FORM, encoding="utf-8", newline="\n"
    )
    print(f"Generated {len(TEMPLATES)} v0.7.0 templates + HTML tick-form in {OUT_DIR}")


if __name__ == "__main__":
    main()
