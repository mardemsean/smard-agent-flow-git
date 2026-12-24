# How to Write a Policy Spec (`specs-policy`)

A policy spec encapsulates pure decision logic — authorization, permission, quota, routing, gatekeeping, or business eligibility — mapping explicit inputs to deterministic allow/deny/route verdicts with **zero side effects**.

## When to Use `specs-policy`
- Auditing security permissions, guardrail rules, role checks, or eligibility gates.
- Separating pure decision verdicts from HTTP enforcement, database writes, or notifications.

## Authoring Steps
1. **Target One Decision Boundary Without Stem Collisions:** Prefer `Spec: Trip Access Policy` (`./trip-access.policy.sdd` beside `./trip-access.policy.ts`, or an unused `.sdd` stem verified against adjacent source files and linked via `References` from the governing directory spec) over a monolithic `Spec: Security`.
2. **List Complete Decision Inputs in `Accepts` and Verdicts in `Returns`:** Every variable influencing the decision must appear in `Accepts`.
3. **Write Both Allow and Deny Rules in `Must`:** Pair positive grants with explicit denials and verify both via `Scenario`.
4. **Forbid Side Effects in `Must not`:** Policies compute decisions; callers enforce, log, or persist.

## Canonical `.sdd` Example

```text
Spec: Trip Access Policy

Purpose:
  Decide whether a principal may view or mutate a trip resource.

Owns:
  ./trip-access.policy.ts
  ./trip-access.policy.test.ts
  @evaluateTripAccess

Accepts:
  actor user ID
  trip owner ID
  shared grant level (`none`, `read`, `write`)
  requested action (`view`, `edit`)

Returns:
  `allow` or `deny` decision record

Must:
  Allow trip owners both `view` and `edit` actions regardless of shared grant level.
  Allow non-owner principals with `write` grant both `view` and `edit` actions.
  Allow non-owner principals with `read` grant to `view` while denying `edit`.
  Deny all actions when a non-owner actor holds shared grant `none`.

Must not:
  Mutate access grants in storage.
  Fetch database records or send user notifications.

Done when:
  Owner allow (including when paired with a `read` shared grant), non-owner `write`-grant allow, non-owner `read`-grant view/deny-edit, and non-owner `none`-grant deny scenarios pass unit checks with zero I/O side effects.

Scenario: trip owner can edit even with read grant
  Given the actor user ID matches the trip owner ID
  And the actor holds shared grant `read`
  When `@evaluateTripAccess` evaluates action `edit`
  Then the returned verdict is `allow`

Scenario: read-only non-owner collaborator cannot edit
  Given the actor user ID differs from the trip owner ID
  And the actor holds shared grant `read`
  When `@evaluateTripAccess` evaluates action `edit`
  Then the returned verdict is `deny`
```

## Verification Checklist
- Decision is pure and deterministic; both allowed and denied paths have explicit scenarios; zero I/O or mutation occurs inside the policy.
