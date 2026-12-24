# How to Write a UI Component Spec (`specs-ui-component`)

A UI component spec contracts one visual component or tight local widget family: accepted props/state, rendered output, user interaction callbacks, accessibility/DPI invariants, and strict separation from data-fetching or persistence.

## When to Use `specs-ui-component`
- Designing stateful or interactive widgets (cards, docking panels, meters, editors, dialogs).
- Preventing data-fetching, storage writes, or global service orchestration from leaking into UI views.
- Anchoring UI tests to user-observable interactions (`Scenario`).

## Authoring Steps
1. **Bound One Component Unit:** Prefer same-basename `<widget>.sdd` beside `<widget>.tsx` for automatic basename resolution; when using a separate role-suffixed `.sdd` filename alongside `<widget>.tsx`, verify the stem is unused by every adjacent source file and link it explicitly via `References` from the governing directory or same-basename spec.
2. **Specify Inputs and Rendered State (`Accepts`, `Returns`):** Name props, selection flags, and action callbacks using `@Symbol` where typed contracts exist.
3. **Keep `Must` Visually & Behaviorally Observable:** State what the user/accessibility tree observes and when callbacks fire — avoid brittle CSS pixel micromanagement unless enforcing a DPI/contrast invariant.
4. **Exclude Service & Storage Work in `Must not`:** Components render state and emit intent callbacks; services and adapters fetch and persist.

## Canonical `.sdd` Example

```text
Spec: Itinerary Card Component

Purpose:
  Render a single itinerary entry and emit user-requested day-move actions.

Owns:
  ./itinerary-card.tsx
  ./itinerary-card.test.tsx
  @ItineraryCard

Accepts:
  @ItineraryCardProps
  selected flag
  `@onMoveDay` callback

Returns:
  rendered itinerary card element

Must:
  Display the item place name and assigned trip day visibly.
  Invoke `@onMoveDay` with the newly chosen date when the user moves the item.

Must not:
  Persist itinerary mutations directly to storage.
  Fetch remote destination search results.

Scenario: user moves item to another day
  Given `@ItineraryCard` displays `Louvre Museum` on `2026-06-12`
  When the user selects `2026-06-13`
  Then `@onMoveDay` receives `2026-06-13`

Done when:
  Rendered field checks, `@onMoveDay` interaction scenarios, and zero direct storage/network invocation assertions pass component tests.
```

## Verification Checklist
- Props, visible states, and interaction callbacks are clear; zero direct network/storage calls exist inside the component.
