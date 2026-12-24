# How to Write a Repository Spec (`specs-repository`)

A repository spec governs a multi-package repository or monorepo content root where deployable applications, shared libraries, documentation trees, and repository tooling coexist under strict directional boundaries.

## When to Use `specs-repository`
- Governing a monorepo (`./apps`, `./packages`, `./crates`, `./tools`) under a unified root.
- Enforcing one-way dependency walls so shared packages never import application UI or deployment wiring.
- Separating repository-maintenance automation from runtime product behavior.

## Authoring Steps
1. **Anchor at the Monorepo Root:** Place `<canonical-repo-slug>.sdd` at the repository root (resolved via the canonical repository slug in `REPOSITORY-CONSTITUTION.md` never from transient worktree directory names or fork mirror remote URLs so linked Git worktrees with custom folder names share the single tracked root `.sdd`).
2. **Map Top-Level Partitions in `Structure`:** Clarify the distinct roles of `./apps`, `./packages`, `./docs`, and `./scripts` so agents route changes to local child specs rather than hoarding rules at the root.
3. **Enforce Cross-Tree Boundaries with `Must not` and `Forbids`:** Block upward dependency inversions (e.g., `./packages/*` importing `./apps/*`) and avoid broad root `Owns` globs that would make the whole monorepo writable by default.
4. **Keep Process Rules in Project Bootstrap:** Leave commit hooks, formatter flags, and PR size gates in `REPOSITORY-CONSTITUTION.md`, `AGENTS.project.md`, and `.smard-guardrails.json`.

## Canonical `.sdd` Example

```text
Spec: Travel Platform

Purpose:
  Host deployable travel applications, reusable domain packages, and deterministic repository tooling.

Structure:
  ./apps: Product applications and runtime entrywiring
  ./packages: Reusable domain and protocol packages
  ./docs: Constitutional records, ADRs, and ontological specs
  ./scripts: Repository verification and release automation

Must:
  Shared packages remain independent of application deployment targets.
  Applications own environment-specific composition and UI wiring.

Must not:
  Allow `./packages/*` to import or depend on `./apps/*`.
  Mutate runtime application state from `./scripts/*` maintenance automation.
```

*(Note: place path `Forbids` such as `../apps/*` in `./packages/packages.sdd` or state directional rules clearly so child package specs inherit them cleanly.)*

## Verification Checklist
- Top-level partitions are distinct; root `Owns` is omitted or minimal so write authority stays delegated to child specs; cross-layer inversions are explicitly blocked.
