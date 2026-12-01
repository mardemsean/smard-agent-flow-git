"""Deterministic generator for the 22 SMard-Agent-Flow v0.7.0 chained templates."""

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
        "22-PASSAGE-HANDOFF.md",
        "TPL-22 Passage & Handoff",
        "02-EXPLORATION.md",
        "TPL-02 Exploration",
        """# INTENT — Clinical Append-Only Ledger of Human Intent

> Software is a social and institutional construction born from concrete human discomfort before it ever crystallizes into specs or code.

## 1. Ledger Invariants and Voice Demarcation

1. **Append-Only Immutability:** Prior entries (`INTENT-001`, `INTENT-002`, ...) are never rewritten or deleted; pivots or scope expansions are appended chronologically with explicit provenance.
2. **Tripartite Demarcation:** Every entry separates *(a) Human Discomfort & Originating Voice*, *(b) Empirical Trigger*, and *(c) Contractual Acceptance Boundary* for `converge` and `analyze` audits.
3. **Downstream Precedence:** `REQUIREMENT-ZERO`, `SPECS`, `ADRs`, and PRs derive legitimacy from this ledger and may never silently contradict an active entry.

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
        "MADR Architectural Decision Record (`Mneme` + `SpecGovernor` Compatible)",
        "13-PREFLIGHT.md",
        "TPL-13 Preflight",
        "15-ADR-INDEX.md",
        "TPL-15 ADR Index",
        """# ADR-`{{NNNN}}`: `{{SHORT_DECISION_TITLE}}`

Status: Proposed | Accepted | Superseded | Deprecated
Date: `{{YYYY-MM-DD}}`
Owner: Professor Sean Mardem, PhD
Related work: `{{INTENT_REQ_SPEC_IDS}}`

## 1. Context and Evaluated Options

- **Forces & Constraints:** `[Technical, cost, hardware, and epistemic boundaries]`
- **Option A / Option B Comparison:**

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

`[Clear imperative statement of what was chosen and why.]`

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
| [ADR-001](ADR-001.md) | `[Short title]` | `Accepted` | `YYYY-MM-DD` | `**` | `None` |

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
        "17-SPECS-TASKS-BRIDGE.md",
        "TPL-17 Specs-Tasks Bridge",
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
        "17-SPECS-TASKS-BRIDGE.md",
        "TPL-17",
        "execution-bridge",
        "Specs-Tasks Execution Bridge & Bounded Mandate",
        "16-SPEC-NATIVE.md",
        "TPL-16 Feature Spec",
        "18-DETERMINISTIC-GUARDRAILS.md",
        "TPL-18 Deterministic Gates",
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
        "18-DETERMINISTIC-GUARDRAILS.md",
        "TPL-18",
        "deterministic-gates",
        "Deterministic Pre-Commit & PR Gate Contract",
        "17-SPECS-TASKS-BRIDGE.md",
        "TPL-17 Specs-Tasks Bridge",
        "19-PULL-REQUEST-TEMPLATE.md",
        "TPL-19 Pull Request Template",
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
        "19-PULL-REQUEST-TEMPLATE.md",
        "TPL-19",
        "pull-request-gate",
        "GitHub Pull Request Template (`DEL` & Traceability Block)",
        "18-DETERMINISTIC-GUARDRAILS.md",
        "TPL-18 Deterministic Gates",
        "20-LEARNING-DELIVERY.md",
        "TPL-20 Learning & Delivery",
        """# Pull Request — `{{PR_TITLE}}`

## 1. Traceability Chain (`INTENT -> REQ -> ADR -> SPEC`)

- **Intent Entry:** `INTENT-NNN` (`INTENT.md`)
- **Requirement:** `requirement-NNNN` (`requirements/`)
- **Specification:** `specs/NNN-.../spec.md`
- **Applicable ADRs:** `docs/decisions/ADR-NNN` (verified via `spec_governor/resolve.py`)

## 2. Deterministic Gate Checklist (Mandatory Before Merge)

| Gate | Command | Expected | Status |
| :--- | :--- | :--- | :---: |
| AST & Upstream Guardrails | `python scripts/check_guardrails.py --ci` | Exit `0` | `[ ]` |
| Spec Governor Indexer | `python spec_governor/indexer.py` | Valid `index.db` | `[ ]` |
| Offline Test Suite | `python -m unittest discover -s tests -v` | `0` failures | `[ ]` |
| Zero-Leak Scan | `gitleaks git . --redact` | `no leaks found` | `[ ]` |

## 3. Delivery (`DEL`) Summary & Residual Risks

- **Effective Behavioral Change & Limits:** `[Plain words; do not equate task checklist with verified criteria]`
- **Chat Disclosure Reference:** `[Exact link/date where full delta was presented]`
- **What Merge Does Not Authorize:** `[Production deploy / visibility change / unratified scope]`""",
    ),
    (
        "20-LEARNING-DELIVERY.md",
        "TPL-20",
        "delivery-learning",
        "Delivery, Controlled Release & Empirical Learning (`DEL`)",
        "19-PULL-REQUEST-TEMPLATE.md",
        "TPL-19 Pull Request Template",
        "21-COORDINATE-SITUATION.md",
        "TPL-21 Coordinate Situation",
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
        "21-COORDINATE-SITUATION.md",
        "TPL-21",
        "multi-session-coordination",
        "Multi-Session Coordination & Adversarial Retake Gate",
        "20-LEARNING-DELIVERY.md",
        "TPL-20 Learning & Delivery",
        "22-PASSAGE-HANDOFF.md",
        "TPL-22 Passage & Handoff",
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
        "22-PASSAGE-HANDOFF.md",
        "TPL-22",
        "session-handoff",
        "Session Continuity Handoff & Verify Block",
        "21-COORDINATE-SITUATION.md",
        "TPL-21 Coordinate Situation",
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


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for fname, doc_id, doc_type, title_suffix, prev_doc, prev_lbl, next_doc, next_lbl, body in TEMPLATES:
        fm = _fm(doc_id, doc_type, title_suffix, prev_doc, next_doc, doc_type)
        ftr = _footer(doc_id, fname, prev_doc, prev_lbl, next_doc, next_lbl)
        full = f"{fm}\n\n{body.strip()}\n{ftr}"
        (OUT_DIR / fname).write_text(full, encoding="utf-8", newline="\n")
    print(f"Generated {len(TEMPLATES)} v0.7.0 templates in {OUT_DIR}")


if __name__ == "__main__":
    main()
