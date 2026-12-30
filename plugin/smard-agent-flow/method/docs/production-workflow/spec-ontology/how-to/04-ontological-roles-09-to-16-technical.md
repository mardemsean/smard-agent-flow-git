Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 04: Ontological Roles 09 to 16 (Technical Support)

## Goal
Select and author minimal valid contracts for roles 9 through 16 (`adapter`, `ui-component`, `model`, `job`, `policy`, `plugin`, `mcp`, `event`), including neutral commercial UI rules for multi-user software.

## Prerequisites
- Read [INDEX.md](../INDEX.md), `R9` and `R11` in [RULES.md](../../../../RULES.md), and the secret and PII rules in [AGENTS.md](../../../../AGENTS.md).
- Apply Guide 01 section syntax and Guide 02 naming rules before mixing technical roles inside one subsystem.
- Provenance and upstream licensing are recorded in [REFERENCIAS.md](../../../../REFERENCIAS.md) and [INDEX.md](../INDEX.md).
- **Merge-order dependency:** requires PR v090-02 for `specs-event.md` and PRs v090-10..v090-16 for `specs-promote` / 3A tooling; referenced as code literals until merged.

## Step-by-Step Procedure
1. **Classify by technical mechanism:** Choose the boundary mechanism that dominates the unit. A cron worker is a `job`, even when its payload also involves an `event` or a `policy`.
2. **Use the selection table below** to pick one primary technical role and delegate neighboring concerns through `Depends on`, `Handles`, or `References`.

| # | Role | Choose when governing | Primary contract focus |
| :--- | :--- | :--- | :--- |
| 9 | `adapter` | Translating storage, OS, network, or vendor SDK boundaries | Atomic I/O and failure mapping (`Handles` to `Raises`) |
| 10 | `ui-component` | Rendering one widget or tight local family | Props, visible state, callbacks, accessibility, neutral palette |
| 11 | `model` | Defining an entity, value object, or state shape | Construction invariants and domain errors |
| 12 | `job` | Running scheduled, queued, or batch work | Idempotency under retry, blast radius, failure reporting |
| 13 | `policy` | Deciding pure allow/deny, eligibility, or routing | Complete `Accepts` inputs and deterministic verdicts |
| 14 | `plugin` | Packaging skills, hooks, agents, or host extensions | Manifest, `SHA-256` integrity, atomic non-destructive install |
| 15 | `mcp` | Exposing tools, resources, or schemas over MCP | Transport, root-object JSON Schemas, deadlines, read safety |
| 16 | `event` | Publishing or consuming one message contract | Event name, producer, consumers, payload version, replay |

3. **Apply the minimal pattern for each technical role:**

### Minimal Patterns for Roles 9 to 16
- **`adapter`:** Place `<target>.adapter.sdd` beside `<target>.adapter.<ext>` or link via `References`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Depends on`, `Handles`, `Raises`, `Must`, `Must not`. Never decide business eligibility inside the adapter. Guide: [specs-adapter.md](../specs-adapter.md).
- **`ui-component`:** Place `<widget>.sdd` beside `<widget>.<ext>` (or `<widget>.component.sdd` linked via `References`). Minimum sections: `Spec`, `Purpose`, `Owns`, `Accepts`, `Returns`, `Must`, `Must not`, `Scenario`. Emit intent callbacks instead of calling storage. Guide: [specs-ui-component.md](../specs-ui-component.md).
- **`model`:** Place `<entity>.sdd` beside `<entity>.<ext>`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Accepts`, `Returns`, `Raises`, `Must`, `Example`. Keep construction pure and free of persistence or markup. Guide: [specs-model.md](../specs-model.md).
- **`job`:** Place `<worker>.job.sdd` beside `<worker>.job.<ext>` or link via `References`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Accepts`, `Handles`, `Raises`, `Must`, `Must not`, `Done when`. State duplicate-run behavior explicitly. Guide: [specs-job.md](../specs-job.md).
- **`policy`:** Place `<decision>.policy.sdd` beside `<decision>.policy.<ext>` or link via `References`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Accepts`, `Returns`, `Must`, `Must not`, `Scenario`. Pair every allow path with a deny scenario and forbid all I/O. Guide: [specs-policy.md](../specs-policy.md).
- **`plugin`:** Place `<ext>.sdd` beside the plugin entry or `<ext>.plugin.sdd` linked via `References`. Minimum sections: `Spec`, `Purpose`, `Structure`, `Owns`, `Exposes`, `Must`, `Must not`. Verify `SHA-256` digests before host mutation. Guide: [specs-plugin.md](../specs-plugin.md).
- **`mcp`:** Place `<server>.sdd` beside `<server>.<ext>` or `<server>.mcp.sdd` linked via `References`. Minimum sections: `Spec`, `Platform`, `Purpose`, `Owns`, `Exposes`, `Accepts`, `Returns`, `Raises`, `Must`, `Must not`, `Forbids`. Name root-object schemas and per-call deadlines. Guide: [specs-mcp.md](../specs-mcp.md).
- **`event`:** Place `<name>.event.sdd` beside `<name>.event.<ext>` or link via `References` from the governing module spec, paired with dossier `docs/specs/<name>.specs-event.md` and role guide `specs-event.md`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Exposes` (or `Handles` for a consumer contract), `Accepts`, `Must`, `Must not`, `Scenario`. State the exact topic name, producer, payload version (`schema_version`), unique `event_id`, ordering/replay semantics, and consumer idempotency expectation. Keep personal data fields out of event payloads (`Must not`) and preserve existing fields across minor versions (`Must`).

4. **Apply neutral commercial UI policy for multi-user software (`Software as Social Object`):**
   - Software used by a community of users is a social object: the interface coordinates shared human decisions, trust, and accountability, so legibility and fairness outrank a single operator's aesthetic preference.
   - Classify every multi-user product surface with `data-smaf-audience="commercial-product"` rather than `personal-operator-report`.
   - Support sober neutral `light` and `dark` themes via `prefers-color-scheme` or `data-theme` tokens. Keep personal report palettes and high-glow accents out of commercial product views.
   - Keep shared status labels unambiguous across users. Never rely on color alone to convey sensor or access state.
   - On HTML views, provide a persistent top font-size bar with minus and plus controls spanning `14px` to `24px` in `2px` steps. Keep table cells at `<= 28` words and `<= 200` characters (`F3-a`, `F3-b`, `F3-c`).

   Minimal `event` producer contract shape (linked from `telemetry.sdd` via `References`):

   ```sdd
   Spec: Sensor Reading Created Event

   Purpose:
     Announce committed sensor readings to downstream consumers with a stable payload version.

   Exposes:
     `telemetry.reading.created` event

   Accepts:
     `event_id` UUID string
     `schema_version` integer literal `1`
     `sensor_id` opaque identifier string
     `recorded_at` ISO-8601 UTC timestamp string

   Must:
     Include a fresh `event_id` and `schema_version` `1` on every emitted event.
     Emit `telemetry.reading.created` only after the reading transaction commits.

   Must not:
     Include user email addresses, personal names, or precise home coordinates in the payload.
     Change the meaning of existing version `1` fields without a new `schema_version`.
   ```

5. **Wire technical roles without collapsing their boundaries:**
   - A typical inbound write path chains `api` -> `service` -> `adapter`, with `policy` consulted by the service and `model` validating state shapes.
   - A typical asynchronous path chains an `event` producer -> queue -> `job` consumer -> `policy` check -> `adapter`, with idempotency scoped to `event_id`.
   - Connect cross-role collaborators with `Depends on` for runtime calls and `References` for contracts read during implementation. Never connect them by duplicating `Owns` paths.
   - Keep MCP and plugin surfaces narrow:
     - In `mcp`, mark read-only tools explicitly in `Must` and keep mutating tools separate with explicit confirmation and deadline rules.
     - In `plugin`, require clean installation rollback when a mid-install write fails so a host is never left with half a bundle.
   - Keep secret and PII restrictions consistent across roles 9 to 16 by applying Guide 05 (`05-security-authz-privacy-and-idempotency.md`, in the same `how-to/` directory) before sealing Gate 3 drafts.
   - Run Gate 3 five-lens blind review (format, security, contracts, interface, tests) on every role bundle before asking the Operator for 3A promotion.

## Complete Valid Example
Source-adjacent `ui-component` contract in `./reading-card.component.sdd` linked from the directory spec via `References`:

```sdd
Spec: Reading Card Component

Purpose:
  Render one sensor reading summary for multi-user dashboards and emit filter intent callbacks.

Owns:
  ./reading-card.tsx
  ./reading-card.test.tsx
  @ReadingCard

Accepts:
  @ReadingCardProps (`sensorLabel` string, `temperatureC` number, `status` enum, `@onInspect` callback)

Returns:
  rendered accessible card element

Must:
  Render `data-smaf-audience="commercial-product"` on the card root element.
  Support neutral `light` and `dark` themes through `data-theme` and `prefers-color-scheme`.
  Display `sensorLabel`, formatted `temperatureC`, and a text status label in every theme.
  Invoke `@onInspect` once with the reading identifier when the user activates the details button.

Must not:
  Fetch readings or persist preferences directly from inside the component.
  Use glow or private personal-report color tokens to encode alarm state.

Scenario: user activates details button once
  Given `@ReadingCard` renders reading `r-42` with status `nominal`
  When the user activates the details button
  Then `@onInspect` is called once with `r-42`
  And zero network or storage calls are made

Done when:
  Component tests verify rendered text fields, both `light` and `dark` themes under `data-theme`, single `@onInspect` dispatch, and zero direct fetch or storage calls.
```

## Expected Verification Result
- Every role 9 to 16 has a distinct decision boundary, valid placement, incoming `References` when role-suffixed off-stem, and zero cross-layer `Owns` claims.
- `policy` specs perform zero I/O; `job` specs state duplicate-run outcomes; `event` specs name `schema_version`, `event_id`, and PII exclusions; `mcp` specs state schema and deadline checks.
- Commercial UI clauses require `commercial-product` audience marking, neutral `light` and `dark` themes, and zero private palette tokens.

## How to Roll Back
- For unpromoted technical specs, remove or revise the draft inside `specs/drafts/` and detach draft-only `References` links.
- After promotion, never relax `Must not` security, PII, or integrity clauses to unblock a failing build. Prepare a superseding spec with fresh human review and 3A promotion, and roll back code and dossier together if a theme or callback contract must be withdrawn.
