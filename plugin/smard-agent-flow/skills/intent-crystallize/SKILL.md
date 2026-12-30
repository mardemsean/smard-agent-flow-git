---
name: intent-crystallize
description: Crystallize lived human discomfort and matured perception into the append-only authorial ledger (01-INTENT.md) and a founding or amending commitment (10-REQUIREMENT-ZERO.md or 11-requirement-NNNN.md) before technical specification or delegated execution. Invoke whenever the human co-enunciator is ready to state or amend what the work must become and why.
argument-hint: "[human intent in natural language, or requirement-NNNN to propose]"
---

# `/smard-agent-flow:intent-crystallize`: Authorial Intent & Product Commitment

## Why This Stage Exists

Software begins as a human judgment about a reality that does not yet work well enough,
long before it becomes endpoints, schemas, or unit tests. Along the method's living arc —
*Unnamed Discomfort -> Crystallized `INTENT.md` -> Constitutional & Architectural Rulings ->
Signed Mandate -> Deterministic Red-Green Execution -> Empirical Confrontation as a Social
Object* — `:intent-crystallize` governs the threshold where open reflection turns into an
explicit authorial commitment without surrendering human voice to mechanical forms.

A visitor reading the repository on GitHub must understand immediately why `01-INTENT.md` is
never overwritten or replaced by technical specifications (`RULES.md` R11). Specifications
describe only the bounded slice a given round currently verifies; `01-INTENT.md` preserves
the full human horizon so partial green tests can never impersonate a finished product:

| Record | Role in Human Deliberation | Mutability & Authority |
| :--- | :--- | :--- |
| `01-INTENT.md` | Clinical ledger of originating human discomfort, trigger, and horizon. | Strictly *append-only* (`INTENT-001`, `INTENT-002`, ...); human prose (`RULES.md` R11). |
| `10-REQUIREMENT-ZERO.md` / `11-requirement-NNNN.md` | Founding product commitment or subsequent amendment to scope and purpose. | Draft proposes; binds only via `12-DOCUMENTARY-RATIFICATION.md` (`RULES.md` R3). |
| `16-SPEC-NATIVE.md` (downstream) | Verifiable behavioral contract stabilized for an execution cut. | Subordinate to `01-INTENT.md`; never silently narrows authorial horizon. |
| `17-REQUIREMENT-GAP.md` (`REQUIREMENT.md`) | Candid human-prose delta still separating approved `SPEC` from `01-INTENT.md`. | Shrinks only through verified delivery + human ratification. |

## Canonical Method Root & Mandatory Readings

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`.
If neither exists, inform the operator and stop. Before drafting, read from `ROOT`:
1. `AGENTS.md` (row "Found or change an intent"), `METHODOLOGY.md`, `RULES.md` (R1–R3, R5, R11, R12), `docs/production-workflow/DOCUMENTARY-CONTRACT.md`, and `docs/production-workflow/WORKFLOW.md`.
2. `docs/production-workflow/templates-v2/01-INTENT.md`, `10-REQUIREMENT-ZERO.md`, `11-requirement-NNNN.md`, and `12-DOCUMENTARY-RATIFICATION.md`, plus any active `INTENT.md`, `REQUIREMENT-ZERO`, or `02-EXPLORATION.md` in the target workspace.
3. *Legacy compatibility pointer:* Consult `docs/production-workflow/templates/REQUIREMENT-ZERO.MD` and `docs/production-workflow/templates/requirement-NNNN.md` strictly when revising pre-v2 repositories that retain the legacy layout.

## Position in the Protocol (Anaphoras & Cataphoras)

- `◄──` **Upstream Anaphoras:** Reached from an `:explore` synthesis (`02-EXPLORATION.md`, `03-WHY-AND-MISSION.md`, `04-WHAT-PRESPEC.md`), from `:governance-constitute` (`05-REPOSITORY-CONSTITUTION.md`), from `:retrofit` Batch A/B archaeology, or from `:converge` (`21-LEARNING-DELIVERY.md`) when real-world confrontation surfaces a new discomfort requiring `11-requirement-NNNN.md`. If the human's perception is still fluid or premature, do not force formalization — step back hospitably to `:explore` (`RULES.md` R1, R5). Restoring an already-ratified contract broken by an instance defect requires no `11-requirement-NNNN.md`; route defects to `:converge` (`22-CONFORMANCE-CHECKUP.md` / `23-BUG-TRIAGE-LEDGER.md`).
- `──►` **Downstream Cataphoras:** Once sealed in `12-DOCUMENTARY-RATIFICATION.md`, advance to `:architecture-decide` (`13-PREFLIGHT.md` and single-decision atomic `14-ADR-MADR.md` per `RULES.md` R12) whenever rule-level technical trade-offs remain open, or directly to `:contract-sign` (`16-SPEC-NATIVE.md`, candid `17-REQUIREMENT-GAP.md`, and `18-SPECS-TASKS-BRIDGE.md`) when architectural rulings are already settled (keeping `:rewrite-clear` ready whenever plain-language clarification is requested).

## Ostensive Elaboration & Epistemic Discipline

1. **Choose the Exact Speech Act (Founding vs. Amending):** Draft `10-REQUIREMENT-ZERO.md` only when establishing the product's first ratified commitment (whether before or after repository creation, without inventing retrospective Git SHAs). Once a ratified `REQUIREMENT-ZERO` exists, record scope changes or pivots as a numbered `11-requirement-NNNN.md` stating explicitly whether the amendment alters the founding baseline, while appending the new motivating entry chronologically to `01-INTENT.md`.
2. **Visible Elaboration in Chat (`RULES.md` R2):** Present the target path, trigger, and full human-prose proposal or substantive delta directly in chat before treating any file on disk as proposed. Preserve the human co-enunciator's verbatim expressions, examples, and reservations (`DOCUMENTARY-CONTRACT.md`, "Write for the intended reader").
3. **Four-Tier Provenance & Anti-SCAR Primary-Source Rule:** Verify existing baseline records, explorations, and repository facts directly from primary sources rather than memory. Tag every substantive claim cleanly:
   - `[operator-ratified: "<verbatim quote>"]` — exact words spoken or confirmed by the human authority.
   - `[verified-this-run: <cmd> -> <out>]` — direct observation from a primary-source read or command in this run.
   - `[carried-forward from <src>]` — statement inherited from an identified exploration or prior requirement.
   - `[inference — draft pending human ruling]` — agent synthesis or boundary proposal awaiting human decision.
4. **`Fill-Before-Waive` & Governance Indexing:** Never create empty template shells to feign maturity (`RULES.md` R5); surface open doubts candidly for human judgment. Where `spec_governor` is present, update the FTS5 index after ratification via `python -I -B spec_governor/indexer.py` (inspectable with `python -I -B spec_governor/resolve.py`).

## Four-Plane Specification Control: Intent, Architecture, Behavioral Contract, Verification

Judge every draft commitment across four distinct specification planes rather than one polished prose
artifact, and show explicitly where each plane is proven or still open before requesting ratification:

| Plane | Canonical Carrier and Question Answered | Required Evidence and Non-Substitution Rule |
| :--- | :--- | :--- |
| **Intent** | `01-INTENT.md` and `10-REQUIREMENT-ZERO.md` / `11-requirement-NNNN.md`: which lived discomfort, horizon, and non-goals justify this commitment? | Authentic authorial prose and human ratification bound to raw byte `SHA-256` in `12-DOCUMENTARY-RATIFICATION.md` (`R3`); never inferred from code, mockups, or green tests. |
| **Architecture** | `13-PREFLIGHT.md` and atomic `14-ADR-MADR.md` rulings (`ADR-00X-<slug>.md`): which rule-level boundaries, substrates, and trade-offs govern the solution? | Accepted ADR digest, `Applies To` globs, and `spec_governor/resolve.py` lookup when provisioned; never settled by UI labels or inline comments. |
| **Behavioral contract** | `16-SPEC-NATIVE.md` (or a Mechanism 3A promoted contract) plus candid `17-REQUIREMENT-GAP.md`: which observable `Must` / `Must not` behaviors are promised in this cut, and which delta remains? | Stable clause UIDs, independent primary oracles (Anti-SCAR), and open `SHA-256` promotion receipt when promoted; never padded with unratified scope. |
| **Verification** | `18-SPECS-TASKS-BRIDGE.md` and bound test/oracle entries: how will each clause be falsified and empirically proven? | Traceable chain `spec UID -> code symbol -> test identifier -> command output` with positive and negative checks (`R7`) actually executed, never self-mocked. |

Enforce bidirectional traceability `Intent -> Architecture -> Behavioral Contract -> Verification` and
back: every behavioral clause traces to a ratified intent entry and applicable architectural ruling, and
every verification oracle tests a declared clause rather than its own fixture. Surface any cross-plane
contradiction or missing link visibly in chat (`R2`) and carry it as a candid delta in `17-REQUIREMENT-GAP.md`
or an open row in `docs/production-workflow/templates-v2/26-RISK-RAID-CONSTRAINTS.md`, never by silently
narrowing `01-INTENT.md`.

**Non-Promotable Assumption Quarantine (`[ASSUMPTION]`):** Every supposition tagged `[ASSUMPTION]`, marked
unverified, untested, or provisional, or carried only as `[inference — draft pending human ruling]` is
**strictly non-promotable**. Until discharged, it must never be stated as ratified fact, have a `-DRAFT`
quarantine suffix stripped, enter `specs/` or `docs/specs/` under Mechanism 3A, or count as satisfying a
Gate 1, Gate 2, or Gate 3 exit criterion. An assumption is discharged only by **either** (a) direct empirical
confirmation executed and observed in this run, recorded as `[verified-this-run: <cmd> -> <out>]` with a
reproducible command and captured output, **or** (b) explicit human ratification
`[operator-ratified: "<verbatim quote>"]` bound to the exact byte `SHA-256` sealed in
`12-DOCUMENTARY-RATIFICATION.md`. Track each open assumption in `26-RISK-RAID-CONSTRAINTS.md` with a stable
`ASM-NN` identifier, owner, falsification trigger, and verification probe. An agent can never discharge its
own assumption by restating it confidently, citing another unverified note, or passing a self-authored mock.

## Stop / Refuse Before Acting If

- Any edit would rewrite, delete, or overwrite earlier entries in `01-INTENT.md`, or replace direct human prose with robotic "for-agents-only" boilerplate (`RULES.md` R11).
- The proposal lacks explicit human approval bound to its raw byte `SHA-256` in `12-DOCUMENTARY-RATIFICATION.md`: never infer ratification from silence, file creation, green CI, or PR merges, and never self-inject an approval or `resume` verdict (`RULES.md` R3).
- Any byte in a ratified `01-INTENT.md`, `10-REQUIREMENT-ZERO.md`, or `11-requirement-NNNN.md` changes after sealing: treat the edit as material by default (`RULES.md` R3) and require fresh ratification unless the human explicitly declares it editorial.
- The draft smuggles rule-level stack or architectural rulings into `10-REQUIREMENT-ZERO.md` instead of routing them to `:architecture-decide` (`13-PREFLIGHT.md` + atomic `14-ADR-MADR.md`, `RULES.md` R12), or tries to invoke `:implement` (`disable-model-invocation: true`, human-invoked only after `:contract-sign`).
- Any `[ASSUMPTION]` or otherwise unverified premise is promoted into a binding contract or gate exit claim before empirical confirmation or explicit human ratification, a pending `intent_certification_receipt` under `F1` is bypassed, or a contradiction across the intent, architecture, behavioral contract, and verification planes is hidden rather than disclosed.

## Verification Oracle

Run and report the real output of these cross-platform checks before advancing to `:architecture-decide` or `:contract-sign`:

```powershell
git diff -- INTENT.md
python -I -B -c "import hashlib,pathlib,sys; [print(p, hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()) for p in sys.argv[1:]]" INTENT.md
python -I -B spec_governor/indexer.py
python -I -B scripts/check_guardrails.py
```

Confirm that prior `INTENT-NNN` entries remain untouched (append-only diff) and that `12-DOCUMENTARY-RATIFICATION.md` records the exact byte `SHA-256` and verifiable human manifestation (or stays explicitly `pending` while in `draft`).

Operator input: $ARGUMENTS
