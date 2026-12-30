<!--
Version: 0.9.0-dev
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Added 16th ontological role specs-event adapted clean-room from SpecDD (Apache-2.0)
Copyright: 2026 Sean Mardem and SMard Labs®️
-->

# How to Write an Event Spec (`specs-event`)

An event spec governs an asynchronous event or message contract (domain event, integration event, pub/sub topic, queue message, webhook payload, or local event-bus entry), fixing schema compatibility, ordering, idempotency, retry limits, and privacy rules across producers and consumers.

## When to Use `specs-event`
- Sharing an event payload across modules, services, or external integrations.
- Stabilizing webhook, queue, or event-bus contracts so agents do not drift message shapes silently.
- Protecting compatibility, ordering, idempotency, and privacy boundaries during rollouts.

## Authoring Steps
1. **Isolate One Event or Tight Family:** Place `<event>.event.sdd` (or `<event>.sdd`) beside the event definition or schema module, linking consumers and producers through `References` without granting cross-boundary write authority.
2. **Declare Surface and Payload Direction:** Use `Exposes` for an emitted event contract and `Handles` for a consumer contract; declare payload fields and schema version in `Accepts` or `Returns`.
3. **Contract Delivery Semantics in `Must`:** Specify required identifiers (`eventId`, entity ID, `schemaVersion`), ordering guarantees (partition key or sequence), idempotency key handling, retry ceiling with dead-letter queue (`DLQ`) routing, and PII minimization or redaction.
4. **Block Unsafe Coupling in `Must not`:** Forbid breaking payload removal without a reviewed compatibility step, consumer mutation of producer files, and leaking sensitive or billing data into event payloads.

## Canonical `.sdd` Example

```text
Spec: Trip Created Event

Purpose:
  Notify downstream consumers when a trip record is persisted without coupling consumers to producer storage.

Owns:
  ./trip-created.event.ts
  ./trip-created.event.test.ts

Exposes:
  `trip.created.v1` event (emitted by `@TripCreationService`; consumed via `References` only)

Accepts:
  `eventId`, `schemaVersion` (`1`), `tripId`, `destinationCode`, `occurredAt`, `idempotencyKey`

Handles:
  duplicate delivery sharing `idempotencyKey`
  out-of-order replay on the same `tripId`
  consumer retry exhaustion routed to `@TripEventsDLQ`

Must:
  Emit `eventId`, `schemaVersion`, `tripId`, `occurredAt`, and `idempotencyKey` in every payload.
  Preserve existing fields across `v1` revisions; introduce breaking changes only under a new version (`trip.created.v2`).
  Maintain per-`tripId` ordering via partition key `tripId` and process duplicate `idempotencyKey` deliveries once.
  Cap consumer retries at 3 exponential attempts before forwarding the envelope and error metadata to `@TripEventsDLQ`.
  Omit PII, credentials, and raw payment data from event payloads and DLQ diagnostics.

Must not:
  Treat a consumer `References` link as write permission over `@TripCreationService`.
  Drop existing `v1` payload fields in place without a reviewed compatibility migration.

Depends on:
  @TripCreationService

References:
  ../notifications/trip-notification.sdd

Done when:
  Payload schema and version checks pass, duplicate `idempotencyKey` deliveries remain idempotent, out-of-order `tripId` replay preserves state invariants, exhausted retries route to `@TripEventsDLQ` without PII leaks, and consumers show zero writes to producer paths.
```

## Verification Checklist
- Event name, version, producer, consumers, payload fields, ordering key, idempotency guarantee, retry/DLQ ceiling, PII boundary, and forbidden edits are all explicit and testable.
