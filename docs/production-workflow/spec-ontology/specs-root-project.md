# How to Write a Root Project Spec (`specs-root-project`)

A root project spec is the top-most `.sdd` contract from which every child spec in a content root inherits context. It establishes project purpose, top-level directory roles, and broad architectural boundaries without turning into a monolithic backlog or build manual.

## When to Use `specs-root-project`
- Initializing source-adjacent contracts in a new or retrofitted repository.
- Providing shared architectural invariants across all subdirectories.
- Preventing agents from guessing global non-goals or crossing top-level storage/runtime boundaries.

## Authoring Steps
1. **Match the Canonical Content-Root Slug:** Name the file `<canonical-root-slug>.sdd` matching the canonical repository/root directory name (e.g., `smard-audio-studio.sdd`), regardless of display titles or code identifiers. In linked Git worktrees or CI checkouts whose local folder name differs from the canonical repository slug, resolve the root spec from the canonical slug declared in `REPOSITORY-CONSTITUTION.md` (never from transient local directory names or fork mirror URLs) rather than renaming the tracked `.sdd` file.
2. **Declare `Platform` Only When Inheritable:** Use concise `/`-separated stack tokens (`Platform: Rust/Windows11/GPUI`) without mixing role or behavioral prose.
3. **State Durable `Purpose` and Top-Level `Structure`:** Name why the system exists and the immediate roles of top-level directories (`./src`, `./tests`, `./docs`) — never list deep leaf files.
4. **Keep `Must` and `Must not` Project-Wide:** Include only outcomes and prohibitions that hold across every descendant module. Keep CLI build/lint commands and review ceremonies in `AGENTS.project.md` / `REPOSITORY-CONSTITUTION.md`, not in the root `.sdd`.

## Canonical `.sdd` Example

```text
Spec: Travel Planner
Platform: TypeScript/ES2024

Purpose:
  Organize personal trips and day-by-day itineraries with deterministic local validation.

Structure:
  ./src: Application modules and source-adjacent specs
  ./tests: Automated verification suites
  ./docs: Architectural decisions and human guides

Must:
  Trips can be created, inspected, and updated by day.
  Itinerary items remain grouped chronologically per trip day.

Must not:
  Execute external booking purchases or payment capture.
  Persist trip state outside dedicated storage adapters.
```

## Verification Checklist
- Basename matches the canonical repository/content-root slug across primary checkouts and linked worktrees; top-level `Structure` lists immediate directories only; zero CLI boilerplate or single-module implementation details leak into the root contract.
