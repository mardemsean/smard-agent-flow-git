# How to Write a Feature Spec (`specs-feature`)

A feature spec captures **one observable user, operational, or business capability** that spans multiple local components or services, anchoring required outcomes, plausible non-goals, and falsifiable `Scenario` blocks.

## When to Use `specs-feature`
- Reviewing and ratifying a user-visible capability before writing production code (`:contract-sign`).
- Coordinating behavior across a UI trigger, domain service, and storage boundary within a bounded area.
- Tracing acceptance tests directly to human-readable `Given / When / Then` scenarios.

## Authoring Steps
1. **Scope to One Verifiable Capability:** Choose `Add Place To Itinerary` rather than a vague product umbrella like `Travel Planning`.
2. **Ensure Collision-Free Path Discoverability:** Place `<capability>.feature.sdd` in the governing area directory after verifying that no adjacent source file shares the `<capability>.feature.<ext>` stem (choosing a distinct unused stem when one exists), and link that exact filename via `References` from the governing directory/module or same-basename `.sdd` spec so upward resolution discovers it deterministically.
3. **State Observable `Must` Outcomes and Plausible `Must not` Non-Goals:** Focus on externally verifiable results and block adjacent scope creep (such as auto-creating trips or purchasing tickets).
4. **Pair Concrete `Scenario` Blocks with `Done when`:** Make every scenario directly translatable into an automated Red-Green check.

## Canonical `.sdd` Example

Companion incoming link in `./itinerary.sdd` (so upward resolution from `./itinerary.ts` discovers the feature contract):

```text
Spec: Itinerary Area

References:
  ./add-place-to-itinerary.feature.sdd
```

Feature contract in `./add-place-to-itinerary.feature.sdd`:

```text
Spec: Add Place To Itinerary

Purpose:
  Allow a traveler to add a named place onto a selected day of an existing trip itinerary.

References:
  ./itinerary.sdd

Must:
  Require an existing target trip and a non-whitespace place name.
  Append valid places to the selected trip day while keeping the active trip selected.

Must not:
  Create a new trip implicitly when none is selected.
  Trigger external ticket purchases or alter search result ordering.

Tasks:
  [ ] #1 Reject whitespace-only place names before calling @ItineraryService.addPlace.

Done when:
  Automated acceptance checks verify valid addition, empty/whitespace-only rejection before `@ItineraryService.addPlace`, no-selected-trip rejection without implicit trip creation, and stale/non-existent selected trip ID rejection without creating a trip or writing an itinerary item — asserting zero external ticket purchases and unchanged search result ordering across every acceptance and rejection path.

Scenario: add place to existing trip
  Given `Paris` is the active selected trip and includes day `2026-06-12`
  When the traveler adds `Louvre Museum` to `2026-06-12`
  Then `Louvre Museum` appears under `2026-06-12`
  And `Paris` remains the active selected trip
  And no external ticket purchase is initiated and search result ordering stays unchanged

Scenario: non-existent selected trip ID is rejected
  Given selected trip ID `trip-999` resolves to no existing trip
  When the traveler submits `Louvre Museum` for `2026-06-12`
  Then the action is rejected without creating a trip or writing an itinerary item
  And search result ordering and external ticket purchases remain untouched

Scenario: whitespace-only place name is rejected
  Given `Paris` is the active selected trip and includes day `2026-06-12`
  When the traveler submits `"   "` to `2026-06-12`
  Then validation rejects the input before `@ItineraryService.addPlace` is called
  And the `2026-06-12` itinerary remains unchanged
```

## Verification Checklist
- Capability is singular and testable; feature spec is linked via `References` if not basename-matched; scenarios use concrete literals in minimal backticks.
