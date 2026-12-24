# How to Write a Package Spec (`specs-package`)

A package spec defines the contract of an individually packaged unit (workspace crate, npm package, Python distribution) inside a repository: its owned source/test tree, public exports, allowed dependencies, and release readiness criteria.

## When to Use `specs-package`
- Isolating a workspace crate or monorepo package so agents do not edit sibling packages uninvited.
- Auditing cross-package dependencies and public export stability (`Exposes`).
- Defining package-local completion gates (`Done when`) aligned with `NEWS.md` and semantic versioning.

## Authoring Steps
1. **Confirm Root vs Child Status Without Basename Collisions:** Always keep the package spec inside the package root (`packages/<pkg>/`) so relative paths such as `./src` and `./tests` resolve inside that package. Place `packages/<pkg>/<pkg>.sdd` (or `crates/<crate>/<crate>.sdd`) when entry source files live under `./src/` (so no sibling `packages/<pkg>/<pkg>.<ext>` file shares the stem); if a package-root source file shares `<pkg>.<ext>`, reserve `<pkg>.sdd` for that file and choose a collision-free `.sdd` basename inside `packages/<pkg>/` verified against every adjacent source file and linked via `References` from the parent spec.
2. **Scope `Structure` and `Owns` to the Package Tree:** Own `./src` and `./tests` locally; never include sibling packages (`../other-pkg/*`).
3. **Declare Exported Symbols in `Exposes`:** Prefix public types and functions with `@Symbol`, omitting internal helpers.
4. **Fence Dependencies with `Depends on` and `Forbids`:** Explicitly forbid upward or environment-coupled imports (such as DOM/browser APIs inside a pure core package).

## Canonical `.sdd` Example

```text
Spec: Trip Core Package

Purpose:
  Provide portable trip and itinerary domain primitives shared across workspace applications.

Structure:
  ./src: Package implementation and child module specs
  ./tests: Package unit and property checks
  ./README.md: Consumer usage overview

Owns:
  ./src
  ./tests
  ./README.md

Exposes:
  @Trip
  @ItineraryItem
  @createTrip

Must:
  Exported symbol signatures remain backward-compatible unless an approved breaking release is ratified.
  Automated package tests exercise every exported domain primitive.

Must not:
  Import application UI packages or host-specific window globals.

Forbids:
  ../web-app/*
  @window

Done when:
  Automated package tests exercise and pass for every symbol in `Exposes` (@Trip, @ItineraryItem, @createTrip), `./README.md` documents those exact exports, zero imports from any workspace application UI package (whether via relative paths such as `../web-app/*` or workspace package specifiers) exist, and zero direct or indirect references to @window exist.
```

## Verification Checklist
- Only public exports appear in `Exposes`; sibling packages remain outside `Owns`/`Can modify`; disallowed host or app dependencies are blocked in `Forbids`.
