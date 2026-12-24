# How to Write a Module Spec (`specs-module`)

A module spec governs a bounded subsystem or directory (`src/trips/`, `src/dsp/`), supplying shared architectural context and immediate structural orientation to child specs without absorbing file-level details.

## When to Use `specs-module`
- Several files in a directory share domain boundaries, allowed collaborators, and forbidden dependencies.
- Agents repeatedly drift into sibling folders or duplicate subsystem rules across leaf specs.
- You want a clean local map (`Structure`) pointing readers to child files and policy/feature specs.

## Authoring Steps
1. **Place the Module Spec Inside the Module Directory Without Basename Collisions:** Place `src/trips/trips.sdd` inside `src/trips/` whenever `Structure` maps that directory's immediate children (such as `./index.ts` and `./itinerary.ts`); a parent-held `src/trips.sdd` resolves `./` relative to `src/` (so its immediate `Structure` entry is `./trips`, not `./index.ts`). If a source file inside `src/trips/` shares the `trips.<ext>` stem, reserve `src/trips/trips.sdd` for that file and give the directory spec an unused `.sdd` stem inside `src/trips/` (verified against every adjacent source file in `src/trips/`) linked via `References` from the parent spec.
2. **Map Immediate Children Only in `Structure`:** Name immediate files/subdirectories and their roles — never turn `Structure` into a recursive file dump.
3. **Keep Write Authority Deliberate:** Use conceptual `Owns` (or narrow module-entry files such as `./index.ts`) so leaf implementation authority stays with nearest child `.sdd` specs. **Never** list `.sdd` paths inside `Owns` or `Can modify` (use `References` to link specs).
4. **State Subsystem-Wide `Must`, `Must not`, and `Depends on`:** Delegate algorithm, validation, and UI details to child specs.

## Canonical `.sdd` Example

```text
Spec: Trips Module

Purpose:
  Coordinate trip creation and day-level itinerary planning within a bounded domain module.

Structure:
  ./index.ts: Public module barrel exports
  ./itinerary.ts: Day-grouped itinerary behavior
  ./trip-storage.ts: Persistence adapter boundary
  ./Destination: Child destination lookup area

Owns:
  ./index.ts
  Trip planning subsystem boundary.

References:
  ./trip-access.policy.sdd

Must:
  Keep trip planning state isolated from destination search ranking.
  Route all trip persistence exclusively through @TripStoragePort.

Must not:
  Execute booking payments.
  Mutate destination ranking weights.

Depends on:
  @TripStoragePort
```

## Verification Checklist
- `Structure` lists immediate children only; `.sdd` files appear only in `Structure` or `References` (never in `Owns` or `Can modify`); leaf behavioral rules live in child same-basename or referenced role-suffixed specs.
