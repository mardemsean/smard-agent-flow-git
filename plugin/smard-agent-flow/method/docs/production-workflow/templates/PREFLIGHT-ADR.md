# Preflight — [Requirement and decision under examination]

**Elaboration in the chat:** [origin, content/revision presented and open points;
follow the protocol of the documentary contract, without presuming awareness or agreement]

**Requirement and revision:** [...]
**State:** [investigation | ready for decision | return to exploration]
**Responsible / deciding authority:** [...]

The preflight precedes the architectural commitment. The ADR part is filled in
only when there is a relevant decision to record. If there are several
independent decisions, create separate records, with references to the common
preflight.

## 1. Candidate decisions and constraints

**Decision under examination and why it must happen now:** [...]
**Real forces and constraints, with origin:** [...]
**Provisional choices inherited from prototypes:** [...]
**What may stay open or reversible:** [...]

| Option | Benefit | Cost and drawback | Evidence / gap | Reversibility |
| --- | --- | --- | --- | --- |
| [include postponing or not changing, if plausible] | [...] | [...] | [...] | [...] |

## 2. Anticipation of failures and the passage of time

**Risk that justifies this analysis:** [...]
**Method:** [premortem, experiment, model, narrative scenario or a combination]

| Horizon / scenario | Premises and procedure | Foreseen consequences | Available evidence | Invalidation signal / response |
| --- | --- | --- | --- | --- |
| [horizon chosen for an explicit reason] | [...] | [...] | [...] | [...] |

**What the method does not demonstrate:** [...]
**Empirical test needed before the commitment:** [or justification for waiving it]
**Residual risk and acceptance by an identified authority:** [...]
**Trigger, responsible person and moment of reassessment:** [...]

Do not describe predictions as future facts. Agents' opinions share possible
biases; agreement among them does not prove independence of the evidence.

## 3. Result of the preflight

**Routing:** [decide | experiment | review the requirement | return to exploration]
**Gaps that block the decision:** [...]
**Reason and authorization to advance:** [recoverable reference or pending]

---

# ADR-[NNNN] — [Decision, when applicable]

**Discussion of this decision in the chat:** [options and consequences presented,
disagreements and effective response; presentation of the preflight is not acceptance of the ADR]

**State:** [proposed | accepted | rejected | superseded | deprecated]
**Date / revision:** [...]
**Deciders and acceptance record:** [or pending]
**Requirement, revision and preflight:** [...]
**Supersedes / superseded by:** [...]

### Retrieval metadata (optional)

When a decision needs to be discoverable, copy this YAML to the front matter
at the start of its canonical Markdown file. In a combined preflight and ADR,
the fields describe the decision named by `id`. Leave the preflight alone
while the choice is still open. The fenced example below is part of the template.

```yaml
id: "ADR-[NNNN]"
title: "[Decision title]"
status: proposed
date: null
format: null
topics: []
aliases: []
components: []
symbols: []
context_scope: selective
related: []
supersedes: []
superseded_by: null
```

Keep the project's exact ID, including leading zeros, and its existing path.
Use the title, lifecycle state, date and relations recorded in the decision.
Set `format` to the profile actually used, or leave it null if unassigned.
Use `related` for other pertinent decisions and `supersedes` for replacements.
Name any narrower amendment and its affected clause in the decision text.

Use `topics` for subject terms, `aliases` for the words people actually search
for, `components` for the affected parts and `symbols` for literal identifiers
or paths. Preserve case, accents, underscores and angle brackets. Use
`context_scope: selective` for task-specific retrieval. Reserve `global` for
a decision whose established scope covers the whole project. A search result
points the reader to the original passage and revision. Ratification and any
execution mandate have their own records.

## Context

[Relevant forces and references to the evidence; do not duplicate the whole preflight.]

## Decision and alternatives

[What was chosen, alternatives considered and why the trade-offs were accepted.
Identify the reasoning and any reservation that qualifies the choice.
Do not justify a choice merely because it is already in the prototype.]

## Decision Contract

Tie each operative clause to the decision above at the same revision. Identify
the obligation, any applicable exception and how the result can be verified.

### Must

[Who must do what, under which condition, and what observable result counts.]

### Must Not

[Prohibited action or outcome, the actor concerned and the applicable scope.]

### Exceptions

[Permitted deviation, competent authority, scope and expiry or review trigger.
Record “none declared” when applicable. Link any retained objection.]

### Verification

| Clause | Check and expected observation | Revision actually checked | Observed result and evidence |
| --- | --- | --- | --- |
| [Reference a clause above] | [Procedure or existing check] | [Pending until performed] | [Pending, or outcome and recoverable locator] |

Reference the canonical evidence for each executed check. Record partial
coverage, failure or a pending check explicitly. Acceptance of the decision
and authorization to act are recorded separately from the check result.

## Consequences

**What improves / what becomes harder:** [...]
**Effects on data, operation, cost and evolution:** [...]
**Reversal, migration and limitations:** [...]
**Reassessment conditions and responsible person:** [...]

## Continuity

**Specs and criteria affected:** [...]
**Implementation and verification actions:** [references, not a second divergent list]

Altering an accepted decision requires an explicit record of revision or
supersession, without erasing the historical reason for the earlier choice.