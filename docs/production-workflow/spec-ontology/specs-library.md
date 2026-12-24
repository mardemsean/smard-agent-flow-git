# How to Write a Library Spec (`specs-library`)

A library spec protects a reusable code contract consumed programmatically by internal callers or external developers: its public `@Symbol` surface, deterministic input/output semantics, typed failure modes, and zero implementation leakage.

## When to Use `specs-library`
- Designing or refactoring a reusable utility, DSP kernel, parser, or SDK module with callers depending on stable signatures.
- Documenting exact `Accepts`, `Returns`, `Raises`, and `Example` transformations close to the code.
- Preventing internal state, storage handles, or UI assumptions from leaking into public callers.

## Authoring Steps
1. **Place Next to the Library Entry:** Prefer same-basename `<lib>.sdd` beside `<lib>.ts` for automatic basename resolution; when choosing a separate role-suffixed `.sdd` filename, verify the proposed stem against every adjacent source file so no `<stem>.<ext>` collision exists, and link it explicitly via `References` from the governing directory or same-basename spec.
2. **Enumerate Only Public `@Symbols` in `Exposes`:** Keep private parser tables, caches, and helper functions out of `Exposes`.
3. **Specify Contract Shapes (`Accepts`, `Returns`, `Raises`):** State supported formats, determinism guarantees in `Must`, and named error types in `Raises`.
4. **Add Crisp Edge-Case `Example` Entries:** Use minimal inline backticks for exact literal inputs and outputs.

## Canonical `.sdd` Example

```text
Spec: Trip Date Library

Purpose:
  Parse and format calendar trip dates deterministically across time-zone boundaries.

Owns:
  ./trip-date.ts
  ./trip-date.test.ts

Exposes:
  @TripDate
  @parseTripDate
  @formatTripDate

Accepts:
  ISO-8601 calendar string `YYYY-MM-DD`
  @TripDate

Returns:
  normalized @TripDate instance
  canonical `YYYY-MM-DD` string

Raises:
  @TripDateInvalidError

Must:
  Preserve public function signatures unless a ratified compatibility change is recorded.
  Parse and format proleptic Gregorian ISO-8601 `YYYY-MM-DD` dates identically regardless of host OS calendar/locale (`en-US`, `th-TH`) or UTC offset (`UTC`, `America/Los_Angeles`, `Asia/Tokyo`).
  Raise @TripDateInvalidError without silent month/day rollover whenever `@parseTripDate` receives malformed strings or impossible Gregorian calendar dates (such as `2026-02-30`).

Must not:
  Expose mutable internal parser buffers to callers.
  Depend on storage adapters or UI state.

Example: parse valid ISO date
  input: `2026-06-12`
  output: `@TripDate` representing `2026-06-12`

Example: reject impossible calendar date without rollover
  input: `2026-02-30`
  raises: @TripDateInvalidError

Done when:
  Unit tests run across `en-US` and `th-TH` locales and `UTC`, `America/Los_Angeles`, and `Asia/Tokyo` offsets and pass for `@parseTripDate`, `@formatTripDate`, and `@TripDateInvalidError` rejection on malformed strings and `2026-02-30` (confirming zero rollover to `2026-03-02`), without exposing internal parser buffers or depending on storage/UI modules.
```

## Verification Checklist
- Every public symbol carries `@`; error contracts are named in `Raises`; examples match real test assertions; zero frontmatter or build commands pollute the `.sdd` file.
