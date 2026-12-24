# How to Write a Service Spec (`specs-service`)

A service spec defines local application or domain orchestration: how a service coordinates models, policies, and storage/network adapters without absorbing persistence internals or UI rendering.

## When to Use `specs-service`
- A unit coordinates two or more collaborators (`@Model`, `@Policy`, `@Adapter`).
- Code reviews repeatedly flag domain logic leaking into controllers, UI components, or storage adapters.
- Orchestration workflows require explicit dependency direction and falsifiable `Scenario` blocks.

## Authoring Steps
1. **Name One Clear Orchestration Responsibility:** Use `Spec: Itinerary Service` rather than vague catch-alls like `Spec: Trip Helpers`.
2. **Scope `Owns` and `Depends on` Tightly:** Own only the service implementation and its tests; list direct collaborators (`@TripStoragePort`, `@DestinationLookupPort`) in `Depends on` — never claim `Owns` over collaborator files.
3. **Express Outcomes in `Must` and Layer Walls in `Must not` / `Forbids`:** State observable coordination invariants and forbid direct infrastructure shortcuts (such as raw `@localStorage` writes bypassing `@TripStoragePort`).
4. **Verify Critical Branches with `Scenario` and `Done when`:** Cover validation rejections and collaborator failures.

## Canonical `.sdd` Example

```text
Spec: Itinerary Service

Purpose:
  Coordinate adding, reordering, and day-grouping itinerary places across domain validation and storage ports.

Owns:
  ./itinerary-service.ts
  ./itinerary-service.test.ts
  @ItineraryService

Must:
  Reject empty place names before invoking @TripStoragePort.
  Persist valid itinerary updates exclusively through @TripStoragePort.
  Keep items grouped by trip day after every mutation.
  Propagate @TripStorageSaveFailedError from @TripStoragePort without altering in-memory itinerary items.

Must not:
  Alter destination search ranking behavior.
  Execute external booking purchases.

Forbids:
  @localStorage

Depends on:
  @TripStoragePort
  @ItineraryItem

Done when:
  Validation rejection, exclusive `@TripStoragePort` persistence, immediate day-grouping assertions after `@ItineraryService.addPlace` and separately after `@ItineraryService.reorder`, `@TripStorageSaveFailedError` rollback, and zero `@localStorage`, search-ranking, or external-booking side effects pass unit checks.

Scenario: empty place name is rejected
  Given the submitted place name is `""`
  When `@ItineraryService.addPlace` is invoked
  Then validation fails with @ItineraryPlaceRequiredError
  And no @TripStoragePort method is called

Scenario: storage failure preserves current itinerary
  Given the submitted place name is `Louvre Museum` for `2026-06-12`
  And `@TripStoragePort.save` fails with @TripStorageSaveFailedError
  When `@ItineraryService.addPlace` is invoked
  Then @TripStorageSaveFailedError is surfaced to the caller
  And existing itinerary items remain unchanged

Scenario: items remain grouped by trip day immediately after adding
  Given day `2026-06-12` holds `Louvre Museum` and day `2026-06-13` holds `Versailles`
  When `@ItineraryService.addPlace` adds `Orsay Museum` to `2026-06-12`
  Then day `2026-06-12` lists `Louvre Museum` followed by `Orsay Museum` and day `2026-06-13` still lists `Versailles`
  And search ranking and external booking remain untouched

Scenario: items remain grouped by trip day immediately after reordering
  Given day `2026-06-12` holds `Louvre Museum` followed by `Orsay Museum` and day `2026-06-13` holds `Versailles`
  When `@ItineraryService.reorder` moves `Orsay Museum` ahead of `Louvre Museum` on `2026-06-12`
  Then day `2026-06-12` lists `Orsay Museum` followed by `Louvre Museum` and day `2026-06-13` still lists `Versailles`
  And search ranking and external booking remain untouched
```

## Verification Checklist
- Service owns orchestration only; direct collaborators appear in `Depends on` without transitive clutter; layer-bypassing globals are blocked in `Forbids`.
