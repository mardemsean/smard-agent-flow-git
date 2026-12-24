# How to Write a Model Spec (`specs-model`)

A model spec protects a domain entity, value object, or state structure: defining valid state shapes, construction preconditions, deterministic invariants, and rejection errors while remaining 100% independent of storage and UI layers.

## When to Use `specs-model`
- Centralizing domain invariants that would otherwise scatter across handlers, services, and UI forms.
- Keeping core entities and value objects pure, serializable-agnostic, and persistence-free.

## Authoring Steps
1. **Own the Entity/Value File and Tests:** Prefer same-basename `<entity>.sdd` beside `<entity>.ts` (or choose an unused `.sdd` stem verified against every adjacent source file and link it via `References` from the governing directory spec).
2. **State Domain Invariants in `Must`:** Specify concrete validity rules (non-empty identifiers, monotonic ordering, conservation laws) rather than vague statements like `"state is valid"`.
3. **Define Construction Shapes (`Accepts`, `Returns`, `Raises`):** Name exact typed errors raised on invariant violations.
4. **Block Infrastructure & UI in `Must not`:** Models never persist themselves, open network sockets, or render markup.

## Canonical `.sdd` Example

```text
Spec: Itinerary Item Model

Purpose:
  Represent one validated planned activity assigned to a calendar trip day.

Owns:
  ./itinerary-item.ts
  ./itinerary-item.test.ts
  @ItineraryItem

Exposes:
  @ItineraryItem
  @renameItineraryItem

Accepts:
  non-empty `itemId`
  non-empty place name
  ISO date `YYYY-MM-DD`

Returns:
  immutable @ItineraryItem storing trimmed `itemId`, trimmed place name, and `YYYY-MM-DD` trip day

Raises:
  @ItineraryIdRequiredError
  @ItineraryPlaceRequiredError
  @ItineraryDateInvalidError

Must:
  Trim `itemId` at construction and require the trimmed result to be non-empty, raising @ItineraryIdRequiredError on blank or whitespace-only identifiers.
  Trim place name at construction and in `@renameItineraryItem`, requiring the trimmed result to be non-empty and raising @ItineraryPlaceRequiredError on blank or whitespace-only names.
  Require a valid proleptic Gregorian `YYYY-MM-DD` calendar date without silent rollover, raising @ItineraryDateInvalidError on malformed strings or impossible dates such as `2026-02-30`.
  Preserve the stored normalized `itemId` and trip day unchanged when `@renameItineraryItem` returns a renamed copy.

Must not:
  Persist itself to storage adapters or manage multi-item collection ordering.
  Render UI elements or trigger network requests.

Example: valid construction trims surrounding identifier whitespace
  item ID: `" item-1 "`
  place name: `Louvre Museum`
  trip day: `2026-06-12`
  result: valid `@ItineraryItem` with `itemId` `"item-1"`

Example: blank place name rejected
  item ID: `item-1`
  place name: `"   "`
  trip day: `2026-06-12`
  raises: @ItineraryPlaceRequiredError

Done when:
  Valid construction, `@renameItineraryItem` preserving `itemId` and trip day, @ItineraryIdRequiredError blank-ID rejection, @ItineraryPlaceRequiredError blank-name rejection, @ItineraryDateInvalidError rejection on malformed and impossible dates (`2026-02-30`), and zero storage/UI/network dependency checks pass.
```

## Verification Checklist
- Valid vs invalid states are unambiguous and testable; persistence and UI concerns remain excluded.
