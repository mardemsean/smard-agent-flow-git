<!--
Version: 0.9.0-dev
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Expanded taxonomy from 15 to 16 roles (added specs-event), replaced legacy wording with Tensorize / Anti-Tensorization Law, updated decision menu to Seven-Option Minimum Repertoire, pinned SpecDD commit 7f7fe774
Copyright: 2026 Sean Mardem and SMard Labs®️
-->

# Ontological Specification Taxonomy & Authoring Standard (`SMAF` + `SpecDD`)

Every specification in a repository governed by **SMard Agent Flow** is a binding, source-adjacent engineering contract rather than passive prose. To eliminate flat, ticket-shaped, or ambiguous specifications, the protocol classifies specifications across **sixteen ontological levels**, pairing source-adjacent `.sdd` contracts with durable Markdown specification dossiers (`docs/specs/<subject>.specs-<role>.md` or `specs-<role>.md`) whenever narrative design reasoning accompanies local rules. Quick command and roster summary: [HELPER.md](./HELPER.md).

## Information-Guided Ontological `Grill-Me` Protocol: Zero Premature Background Work and Anti-Tensorization Law (`RULES.md` R2, R11)

Whenever an Operator expresses intent to create a software system or major capability (for example, *"build a messaging application similar to WhatsApp"*), agents **MUST NOT** launch background metaplans, silent web/codebase sweeps, autonomous technology picks, specification drafts, or code implementation.

As soon as core human intent (purpose, core functions, and desired look-and-feel) is clear — and **strictly before** drafting any `.sdd` or `docs/specs/` sketch — the agent **MUST** engage the Operator directly through an adapted, one-axis-at-a-time **Ontological `Grill-Me`**: first resolving the cross-cutting **Platform & Languages** axis, and then sweeping every applicable role among the sixteen specification roles in the table below (`root-project`, `repository`, `package`, `library`, `module`, `feature`, `service`, `api` & transport, `adapter` for DB/storage/OS/network, `ui-component`, `model`, `job`, `event`, `policy` for security/auth/crypto, `plugin`, and `mcp` servers/types).

**Never *Tensorize* the Human Engineer (`Anti-Tensorization Law`):** No human software engineer with 15+ years of foundational training can or should memorize the constantly shifting catalog of crates, libraries, transports, storage engines, security primitives, and MCP servers embedded in recent LLM weights. Asking open-ended technical questions in a vacuum (*"Which transport or storage crate do you want?"*) treats a human consciousness like a static tensor bank. Every question **MUST** apply **Persuasion by Clarification and Seven-Option Minimum Repertoire** (`RULES.md` R2):
1. **`1` justified primary proposal + `>= 6` viable alternatives** (or an explicit finite-domain justification when fewer than seven genuine options exist; zero strawmen and zero pre-selected checkboxes);
2. **Concrete trade-offs separating measured facts from estimates** (latency, memory/disk footprint, maturity, security posture, license, hardware fit, benefit, cost, and risk);
3. **Downstream architectural impact** on neighboring ontological specs.

## Pre-Creation Visible Deliberation Gate for Definitive Root Documents

Before creating or sealing any definitive foundational document in a repository — specifically `INTENT.md`, `WHY.md`, `MISSION.md`, `SPECS.md`, `REQUIREMENTS.md` (or `REQUIREMENT.md`), `ARCHITECTURE.md`, `BACK-END-DESIGN.md`, `FRONT-END-DESIGN.md`, `REPOSITORY-CONSTITUTION.md`, or `NEWS.md` — agents **MUST** execute three steps in order (`RULES.md` R1, R2, R3):
1. **Empirical & Primary-Source Preflight:** Inspect live repository reality, existing architectural rulings, and primary technical sources rather than generating generic boilerplate.
2. **Born-in-View Complete Draft Presentation (`draft != presented != ratified`):** Present the complete proposed document revision visibly (`state: "draft"`) along with its candidate raw byte `SHA-256` digest so the Operator inspects every binding clause.
3. **Byte-Bound Human Ratification (`HOMUS-FIATIVUM`):** Obtain explicit human approval for that exact presented revision, verify that the bytes being sealed match the approved revision's `SHA-256` digest (requesting fresh approval whenever any byte changes), and record the verified `SHA-256` in `12-DOCUMENTARY-RATIFICATION.md`.

## The Sixteen Ontological Specification Roles

| Ontological Guide | Default Source-Adjacent `.sdd` Placement *(role-suffixed stems differing from source basename require explicit incoming `References`)* | Markdown Dossier Counterpart | Bounded Subject & Authority |
| :--- | :--- | :--- | :--- |
| [specs-root-project](./specs-root-project.md) | `/<canonical-root-slug>.sdd` | `SPECS.md` / `docs/specs/specs-root-project.md` | Inherited project purpose, top-level directories, global invariants, and project-wide non-goals. |
| [specs-repository](./specs-repository.md) | `/<canonical-repo-slug>.sdd` | `docs/specs/specs-repository.md` | Multi-package or monorepo topology, cross-package dependency walls, and automation boundaries. |
| [specs-package](./specs-package.md) | `packages/<pkg>/<pkg>.sdd` | `docs/specs/<pkg>.specs-package.md` | Deliverable package boundary, exported `@Symbols`, cross-package `Forbids`, and release readiness. |
| [specs-library](./specs-library.md) | `<lib>.sdd` *(or `<lib>.library.sdd` via `References`)* | `docs/specs/<lib>.specs-library.md` | Reusable internal or public API surface (`Exposes`), compatibility guarantees, and zero caller leakage. |
| [specs-module](./specs-module.md) | `src/<area>/<area>.sdd` *(inside `src/<area>/`)* | `docs/specs/<area>.specs-module.md` | Bounded domain/subsystem directory map, immediate child roles, and inherited local constraints. |
| [specs-feature](./specs-feature.md) | `<capability>.feature.sdd` *(linked via `References`)* | `docs/specs/<capability>.specs-feature.md` | One observable user, operational, or business capability with testable `Scenario` and `Done when`. |
| [specs-service](./specs-service.md) | `<unit>-service.sdd` *(matching `<unit>-service.<ext>`)* | `docs/specs/<unit>.specs-service.md` | Application or domain orchestration coordinating models and adapters without owning storage internals. |
| [specs-api](./specs-api.md) | `<endpoint>.api.sdd` *(matching `<endpoint>.api.<ext>` or via `References`)* | `docs/specs/<endpoint>.specs-api.md` | Inbound HTTP, RPC, GraphQL, CLI, or webhook entry contract (`Exposes`, `Accepts`, `Returns`, `Raises`). |
| [specs-adapter](./specs-adapter.md) | `<target>.adapter.sdd` *(matching `<target>.adapter.<ext>` or via `References`)* | `docs/specs/<target>.specs-adapter.md` | Translation boundary to external storage, OS, network, or vendor SDKs with zero business decisions. |
| [specs-ui-component](./specs-ui-component.md) | `<widget>.sdd` *(or `<widget>.component.sdd` via `References`)* | `docs/specs/<widget>.specs-ui-component.md` | Single UI component or tight local family: accepted props/state, rendered output, and interaction callbacks. |
| [specs-model](./specs-model.md) | `<entity>.sdd` *(or `<entity>.model.sdd` via `References`)* | `docs/specs/<entity>.specs-model.md` | Domain entity, value object, or state shape invariants kept free of persistence and rendering logic. |
| [specs-job](./specs-job.md) | `<worker>.job.sdd` *(matching `<worker>.job.<ext>` or via `References`)* | `docs/specs/<worker>.specs-job.md` | Scheduled, queued, or background batch execution: triggers, idempotency, retries, and blast-radius limits. |
| [specs-event](./specs-event.md) | `<event>.event.sdd` *(or `<event>.sdd` via `References`)* | `docs/specs/<event>.specs-event.md` | Asynchronous event, queue, webhook, or pub/sub contract: producer, consumers, schema versioning, ordering, idempotency, retries/DLQ, and PII boundary. |
| [specs-policy](./specs-policy.md) | `<decision>.policy.sdd` *(matching `<decision>.policy.<ext>` or via `References`)* | `docs/specs/<decision>.specs-policy.md` | Pure authorization, eligibility, routing, or governance decision rules isolated from side effects. |
| [specs-plugin](./specs-plugin.md) | `<ext>.sdd` *(or `<ext>.plugin.sdd` via `References`)* | `docs/specs/<ext>.specs-plugin.md` | Multi-harness agent/app plugin manifest, skills/hooks surface, `SHA-256` digest integrity, and host isolation. |
| [specs-mcp](./specs-mcp.md) | `<server>.sdd` *(or `<server>.mcp.sdd` via `References`)* | `docs/specs/<server>.specs-mcp.md` | Model Context Protocol server contract: eager/lazy tools, schemas, resources, transport, and read/write safety. |

## Four Editorial Invariants Across Every Level

1. **Durable Subject Over Ticket Prose:** Describe the resulting subject that endures in the codebase (`Purpose` and `Must` state invariants and outcomes, never task verbs such as `"implement"`, `"migrate"`, or `"adopt"`).
2. **Relevance Gate & Counterfactual Prohibitions:** Keep an entry only when removing it would change a reasonable implementation, authority check, or verification test. Retain a `Must not` clause only when an implementer could satisfy every `Must` and still commit that plausible local boundary error.
3. **Strict `.sdd` Syntax Hygiene:** Never list `.sdd` files in `Owns` or `Can modify` (use `References`), prefix every code symbol with `@Symbol`, wrap only minimal exact literals or inline expressions in backticks, and start explicit paths with `./`, `../`, or `/` (`~/` is invalid).
4. **Provenance Credit (`AGENTS.md` and `REFERENCIAS.md`, with executable hygiene under `RULES.md` R6, R7):** Levels `root-project` through `policy` (including `event`) adapt and tighten the open-source **SpecDD** authoring guides (`https://github.com/specdd/specdd`, commit `7f7fe774d5942d08fa149c31cd0da5626bf33055`, SPDX `Apache-2.0`), extended clean-room with `specs-plugin`, `specs-mcp`, pre-operation write-authority snapshots, and `HOMUS-FIATIVUM` ratification custody for **SMard Agent Flow** (`RULES.md` R1–R12).
