<!-- doc-audience: ai -->

# Instructions for agents in this laboratory

![Visual overview (08-org-chart): AGENTS](docs/assets/v2-agents.png)

Read [METHODOLOGY.md](METHODOLOGY.md) and [RULES.md](RULES.md) when starting
work on the method. Use [INDEX.md](INDEX.md) to locate canonical sources.
Respect instructions of narrower scope and the policies of the environment; a
material conflict must be made explicit, not resolved silently.

Before editing documentation, read the audience marker and apply
[Write for the intended reader](docs/production-workflow/DOCUMENTARY-CONTRACT.md#write-for-the-intended-reader).
Preserve the author's terminology,
attribution and reservations in human prose. For agent instructions, retain the
exact fields and evidence needed to act. Present proposed changes in readable
context, with the affected revision and the scope of any decision requested.

## Before acting, read the pertinent contract

| Action | Mandatory readings within the method's scope | Expected evidence |
| --- | --- | --- |
| Explore an intent | Workflow, rules and the existing exploration if any | Companionship and a visible synthesis, without forcing formalization |
| Create or alter a document | Visible elaboration protocol in the documentary contract and the current document | Proposal in the chat, substantive delta and open points per document |
| Found or change an intent | Current ZERO or requirement, pertinent exploration, and the corresponding v2 template (`docs/production-workflow/templates-v2/01-INTENT.md`, `10-REQUIREMENT-ZERO.md`, `11-requirement-NNNN.md`; legacy `templates/REQUIREMENT-ZERO.MD` & `requirement-NNNN.md` when revising legacy files) | Traceable proposal; ratification before executing a new commitment |
| Constitute a repo or baseline | Baseline, documentary contract and existing policies | Contextual inventory and the external authorizations required |
| Take an architectural decision | Requirement, earlier decisions and the pertinent preflight/ADR template (`docs/production-workflow/templates-v2/13-PREFLIGHT.md` & `14-ADR-MADR.md`, or legacy `templates/PREFLIGHT-ADR.md` on legacy records; `RULES.md` R12: 1 decision = 1 atomic `ADR-00X-<slug>.md`, rule-level judgment only) | Alternatives, consequences and a single identifiable decision |
| Record Spec-to-Intent gap | `INTENT.md`, latest approved `SPEC`, and `docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md` | Candid human-prose `REQUIREMENT.md` delta and `PHASE-DEFERRED` boundaries |
| Evaluate a round deliverable or triage complaints | `docs/production-workflow/templates-v2/22-CONFORMANCE-CHECKUP.md`, `docs/production-workflow/templates-v2/23-BUG-TRIAGE-LEDGER.md`, and `RULES.md` R12 | Synchronous tick-form checkup -> *append-only* 5-axis ledger event + continuous evaluation oracle on closure (zero ADR for instance defects) |
| Specify or delegate | Ratified requirement, applicable ADRs and the execution bridge | Coverage, canonical tasks and a bounded mandate |
| Resume or coordinate a multi-session project | SESSION-MEMORY, DOCUMENTARY-RATIFICATION, CAPABILITIES-INTEGRATIONS and the project's coordination configuration | Tagged situation report, approved retake plan, election record with the operator's words quoted |
| Rewrite a reply in plain technical language (operator says Esclareça!) | The plugin skill `dont-speak-alien`; reading: `reference/ste-rules.md` (inside the skill) | A Simplified Technical English rewrite and a literal Portuguese version, checked by the script |
| Alter a prompt, skill, MCP or adapter | Baseline, pertinent inventory and the contracts of the adopted tool | Provenance, permissions, install/removal and compatibility verified |
| Alter deterministic execution | Technical contract, configuration and the area's existing tests | Positive and negative coverage; regression test for a bug |
| Open a PR, integrate or release | Existing review/release rules and the pertinent DEL record | Evidence and authorizations of the current revision |
| Prepare compaction or a session handoff | SESSION-MEMORY and the lineage's available local records | Verifiable checkpoint of the two names, without inventing their functions |
| Resume as successor | SESSION-MEMORY, the envelope and the two available records | Explicit recovery, gaps and reconciliation with the current state |

The memory contract is in
[SESSION-MEMORY.md](docs/production-workflow/SESSION-MEMORY.md).
The precompact hook and automatic recovery are not yet implemented.

## Credit sources when they enter the work

At first consultation, suggestion, use, comparison, criticism or rejection,
record who made the work, where it can be identified, what was done with it
and where the evidence survives. For borrowed material, credit the source at
the passage of use. At review and handoff reconcile the working notes with
[the continuing register](REFERENCIAS.md#continuing-register). Record an
unresolved attribution if the source is still uncertain. In a method clone run
`npm run check:references` and correct an unregistered reference before delivery.

## Execution in the repository

There is no single build or test command for all components. Discover and read
the manifests and instructions of the area you changed; run the smallest
pertinent validation. For the method's documentation, check local links and the
consistency of references. Do not install dependencies or run unrelated suites.

## Boundaries

Do not fill in human approval, generate silent documentation or treat a merge as
generic ratification. Do not create a repo, publish, grant access, install
skills or MCPs, or enable CI on the basis of a template alone. Specific adapters
must reference these sources, not redefine policy in parallel.

The technical readings the user cited about Specify are requirements for
investigating a future integration, not evidence that it was implemented. Before
modifying the executor, verify version, original documentation, extension
architecture and applicable tests.