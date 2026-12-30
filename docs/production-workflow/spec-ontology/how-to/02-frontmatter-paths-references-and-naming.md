Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 02: Frontmatter, Paths, References, and Naming

## Goal
Author specification metadata, relative paths, `References` links, stable identifiers, and collision-free file names that survive quarantine and 3A promotion without broken links or authority leaks.

## Prerequisites
- Read [INDEX.md](../INDEX.md), [specs-module.md](../specs-module.md), [specs-feature.md](../specs-feature.md), and `R6` in [RULES.md](../../../../RULES.md).
- Understand the two file formats: source-adjacent `.sdd` contracts and Markdown specification dossiers under `docs/specs/`.
- Provenance and upstream licensing are recorded in [REFERENCIAS.md](../../../../REFERENCIAS.md) and [INDEX.md](../INDEX.md).
- **Merge-order dependency:** requires PR v090-02 for `specs-event.md` and PRs v090-10..v090-16 for `specs-promote` / 3A tooling; referenced as code literals until merged.

## Step-by-Step Procedure
1. **Apply frontmatter only to Markdown dossiers:**
   - Open the Markdown file with YAML frontmatter between `---` delimiters at byte zero.
   - Never place YAML frontmatter inside `.sdd` files. `.sdd` files start with `Spec:` and keep metadata in supported sections.
2. **Use the canonical frontmatter keys:**
   - `uid` (required, quoted string): immutable machine identifier such as `"smaf:spec:feature:ingest-reading"`. Never change it on rename, edit, or promotion.
   - `title` (required): human-readable subject name matching the dossier heading.
   - `role` (required): one of the sixteen role names, such as `feature`, `service`, or `policy`.
   - `domain` (required): lowercase domain tag used for domain-filtered lookup.
   - `status` (required): `draft` while inside `specs/drafts/` and `promoted` after a valid 3A promotion.
   - `aliases` (required): YAML list of short alternate names, each globally unique across all `uid` and `alias` values.
   - `applies_when` (required): nonempty prose string stating the semantic applicability condition.
   - `references` (optional): list of target UIDs or repository-relative dossier paths. Keep `references` consistent with `.sdd` `References` where both cite the same contract.
3. **Enforce relative path hygiene everywhere:**
   - Use POSIX forward slashes `/` only. Never write Windows backslashes, drive-letter paths, personal user-directory paths, or `~/` prefixes.
   - Zero absolute host paths are permitted in tracked specs, frontmatter, tests, or examples.
   - In `.sdd` path-bearing sections, start explicit paths with `./` (beside the `.sdd` file), `../` (upward, never escaping repository root), or `/` (relative to the repository content root, never the operating-system root).
   - Bare names such as `storage.ts` or `src/storage.ts` without a prefix are prose tokens, not explicit paths.
   - In Markdown links and frontmatter `references`, write paths relative to the Markdown file (or content-root paths consistently declared by the project).
4. **Build a non-authorizing `References` graph:**
   - Format `.sdd` `References` as a body-only section with two-space indented entries and no inline text after `:`.
   - Treat `References` and `Can read` as context only. Write authority comes solely from `Owns` or `Can modify`.
   - Never point promoted specs or promoted dossiers into `specs/drafts/` (the quarantine wall). Never use `References` to link `Exposes` surfaces into automatic context expansion.
   - Prefer exact file paths over globs. Non-glob directory entries never recurse; use an explicit glob only when a bounded set is intentional.
   - Keep `Owns` non-overlapping across all active drafts and promoted specs; cross-reference any neighboring spec whose write area touches yours.
   Review path-bearing sections against this authority table before sealing a draft:

| Section | Grants write access | Primary meaning | Plain directory entry behavior |
| :--- | :---: | :--- | :--- |
| `Owns` | Yes (fallback) | Default write and ownership scope | Owns that directory subtree |
| `Can modify` | Yes (overrides `Owns`) | Explicit effective write boundary | Applies to matched entries only |
| `Can read` | No | Read-only context | Does not auto-expand descendants |
| `References` | No | Horizontal spec or symbol context | Links directory itself, no recursion |
| `Depends on` | No | Runtime collaborator | Cannot override `Forbids` |
| `Forbids` | No (blocks access) | Denied path, dependency, or tool | Denies matched entries and globs |

5. **Keep UIDs and aliases stable:**
   - Indexers record `uid` in `ARTIFACTS` and alternate names in `ALIASES`. Audit lookups may cite either a `uid` or an `alias`, but `References` inside `.sdd` should cite explicit relative paths.
   - Never reuse a retired alias for a different subject. Deprecating an alias means removing it from lookup targets, never silently pointing it elsewhere.
   - Use predictable alias syntax: lowercase ASCII words separated by single hyphens, prefixed by role when short names could collide (`feature-ingest-reading` rather than `ingest`).
   - Valid cross-contract reference audit forms:
     - By immutable identifier: `uid: "smaf:spec:feature:ingest-reading"`.
     - By alias: `alias: "feature-ingest-reading"` resolving to one and only one `ARTIFACTS` row.
     - By explicit `.sdd` reference: `./ingest-reading.feature.sdd` in `References` with two-space indentation.
   - Invalid form: citing `uid` of a draft in a promoted `.sdd` `References` path entry or pointing a path entry to `specs/drafts/`. Use promoted relative paths in `.sdd` and reserve `uid` cross-references for dossier metadata and traceability records.
6. **Choose collision-free names and promote atomically:**
   - Prefer `<stem>.sdd` beside `<stem>.<ext>` for automatic basename discovery.
   - For role-suffixed contracts such as `ingest-reading.feature.sdd`, verify that `<stem>.feature` is not also the stem of an adjacent source file (such as `ingest-reading.feature.ts`). If it collides, choose a fresh unused `.sdd` stem and link it via `References` from the governing same-basename or module spec.
   - Draft Markdown lives at `specs/drafts/<name>-DRAFT.md` (role variant `specs/drafts/<name>.<role>-DRAFT.md`), with companion `.sdd` drafts kept inside quarantine. Never write a promoted spec directly outside quarantine.
   - Only the human Operator runs `specs-promote` under Mechanism 3A (local password dialog with interactive terminal fallback and an open SHA-256 JSON receipt), moving `specs/drafts/<name>-DRAFT.md` atomically (removing `-DRAFT.md` from quarantine) to `specs/<name>.md` (with open receipt `specs/<name>.receipt.json`) or to the ontological dossier `docs/specs/<subject>.specs-<role>.md` (with receipt `docs/specs/<subject>.specs-<role>.receipt.json`).
   - In the same atomic promotion step, change `status` to `promoted`, preserve `uid` and `aliases`, move companion `.sdd` files to their role placements, and rewrite every incoming `References` or link that pointed at the quarantine path.
   - Reject these naming anti-patterns during review:
     - Two `.sdd` files claiming the same resolved source path in `Owns` (cross-spec collision).
     - A role-suffixed `.sdd` whose `<stem>.<role>` also names an adjacent source file (ambiguous basename resolution).
     - Two Markdown dossiers sharing an `alias` or an alias colliding with another contract's `uid` (ambiguous `ALIASES` lookup).
     - Moving a promoted spec to a new folder without updating `uid`-preserving dossier paths and incoming relative links.
   - When citing another contract from prose or frontmatter `references`, prefer its immutable `uid` plus a relative path so a reviewer can resolve it even after a file move.

## Complete Valid Example
Draft dossier `specs/drafts/ingest-reading-DRAFT.md` before Operator promotion:

```yaml
---
uid: "smaf:spec:feature:ingest-reading"
title: Ingest Sensor Reading
role: feature
domain: telemetry
status: draft
aliases: ["ingest-reading", "feature-ingest-reading"]
applies_when: A gateway submits a validated sensor reading for persistence.
references:
  - "smaf:spec:model:sensor-reading"
  - "../../docs/specs/telemetry.specs-module.md"
---
```

Companion draft `.sdd` inside quarantine and its governing module incoming link (written as relative `.sdd` references once promoted):

```sdd
References:
  ../telemetry/telemetry.sdd
  @SensorReading
```

```sdd
# Inside the governing telemetry.sdd after promotion:
References:
  ./ingest-reading.feature.sdd
```

Promotion mapping executed only by `specs-promote` with a verified receipt:

```text
specs/drafts/ingest-reading-DRAFT.md  ->  docs/specs/ingest-reading.specs-feature.md
status: draft                         ->  status: promoted
uid and aliases                       ->  unchanged
```

## Expected Verification Result
- Frontmatter parses with all required keys; `uid` is immutable and every entry in `aliases` is globally unique.
- `status` is `draft` exclusively inside `specs/drafts/` and `promoted` exclusively outside it.
- Every path uses forward slashes and explicit `./`, `../`, or content-root `/` prefixes, with zero host-specific or home-directory paths.
- No `.sdd` path appears in `Owns` or `Can modify`, no promoted `References` points into `specs/drafts/`, and every role-suffixed `.sdd` has an incoming `References` link.
- The open JSON promotion receipt records matching pre- and post-promotion `SHA-256` digests and all links resolve after the move.

## How to Roll Back
- For an unpromoted draft, edit or delete files freely inside `specs/drafts/` as long as their aliases do not collide with promoted contracts.
- For a promoted file, never rename it back to `-DRAFT` by hand or edit `uid`. Ask the Operator to run an authorized superseding promotion or Git revert that restores the receipt-matching bytes and simultaneously restores prior `References` paths.
