Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 01: Sections and Contract Grammar Reference

## Goal
Write a complete source-adjacent `.sdd` contract and its paired Markdown dossier with mandatory sections, valid line grammar, and the five normative clause fields (`Domain`, `Applies when`, `Must`, `Must not`, `Verify`).

## Prerequisites
- Read the taxonomy and placement rules in [INDEX.md](../INDEX.md), the working rules `R1` through `R12` in [RULES.md](../../../../RULES.md), and [AGENTS.md](../../../../AGENTS.md).
- Read the audience and ratification rules in [DOCUMENTARY-CONTRACT.md](../../DOCUMENTARY-CONTRACT.md). Drafting never authorizes execution (`R2`, `R3`).
- Complete intent certification and the one-axis-at-a-time ontological interview before drafting any `.sdd` sketch.
- Provenance and upstream licensing are already recorded in [REFERENCIAS.md](../../../../REFERENCIAS.md) and [INDEX.md](../INDEX.md).
- **Merge-order dependency:** requires PR v090-02 for `specs-event.md` and PRs v090-10..v090-16 for `specs-promote` / 3A tooling; referenced as code literals until merged.

## Step-by-Step Procedure
1. **Place the `.sdd` contract:** Use the default placement for the role in `INDEX.md`. Prefer same-basename `<stem>.sdd` beside `<stem>.<ext>`; a role-suffixed file such as `add-reading.feature.sdd` needs an incoming `References` link from the governing same-basename or directory spec.
2. **Open with `Spec`:** Write `Spec: <Subject Name>` as the first non-blank, non-`#` line. Use UTF-8 without BOM and LF endings. Never put YAML frontmatter (`---`) or `Owner:` or `Status:` labels inside `.sdd`.
3. **Format body sections exactly:** Inline-only sections (`Spec`, `Platform`) carry one nonempty inline value and zero body lines. Body-only sections (`Purpose`, `Owns`, `Can modify`, `Can read`, `References`, `Must`, `Must not`, `Forbids`, `Depends on`, `Exposes`, `Accepts`, `Returns`, `Raises`, `Handles`, `Done when`) carry nothing after `:` and use exact two-space indented entries.
4. **Keep comments and literals clean:** Use `#` only for whole-line comments; an inline `#` is literal clause text. Prefix code symbols with `@Symbol` (for example `@clampTempo`), wrap minimal exact literals in single backticks, and keep `Purpose` free of task verbs (`implement`, `migrate`, `fix`).
5. **Apply the five normative contract fields:** Use them as the rule grammar of the Markdown dossier and map them into `.sdd` without inventing unsupported `.sdd` labels.

| Field | Contract meaning | Canonical `.sdd` realization |
| :--- | :--- | :--- |
| `Domain` | Bounded subject area and ownership boundary | `Spec` subject, `Purpose` scope, and domain tag |
| `Applies when` | Semantic condition beyond path globs | Paired dossier field indexed alongside `Owns` paths |
| `Must` | Durable positive invariant or outcome | `Must:` two-space entries stating observable rules |
| `Must not` | Plausible local boundary error to block | `Must not:` behavior bans; `Forbids:` import/path bans |
| `Verify` | Executable positive and negative evidence | `Done when:` evidence plus `Scenario:` checks |

   Additional body section shapes you will use with the core five:
   - `Scenario: <unique title>`: requires an inline title and body steps starting with `Given`, `When`, `Then`, `And`, or `But` (every scenario needs at least one `Then`).
   - `Example: <inline label>`: holds small illustrative `input:` / `output:` / `raises:` lines with minimal backticks; keep large payloads in a referenced fixture path.
   - `Tasks:`: accept checkbox markers such as `[ ]` before promotion. Freeze task lists at promotion and keep live progress ticks in the signed task bridge.
   - `Exposes`, `Accepts`, `Returns`, `Raises`, `Handles`: state the interface contract. `Exposes` is a public surface declaration, never a context-import directive.

6. **Separate write authority from context:**
   - Put owned source and test files in `Owns`; when `Can modify` is present, it overrides `Owns` as the effective write set.
   - Put read-only context in `Can read` or `References`. Neither grants write permission.
   - Never list `.sdd` paths in `Owns` or `Can modify`. List `.sdd` files only in `Structure` or `References`.
   - Keep `Forbids` stronger than `Depends on`, `Must`, and `Tasks`: a collaborator banned by `Forbids` cannot be made legal by listing it as a dependency.
   - Use `Structure` to describe immediate directory children only; non-glob directory entries do not recursively include descendants.
7. **Pair the Markdown dossier:** Place narrative reasoning at `docs/specs/<subject>.specs-<role>.md` (or `SPECS.md` for `root-project`). Keep `.sdd` authoritative for local clauses and write scope (`R6`); cite its relative path rather than pasting a diverging second `Must` list. Live task checkboxes belong in the signed task bridge, not in mutable post-promotion `.sdd` churn.
8. **Quarantine then promote:** Draft under `specs/drafts/` with `-DRAFT.md` naming, pass Gate 3 review in five lenses (format, security, contracts, interface, tests), and leave promotion to the human Operator through `specs-promote` under Mechanism 3A, which moves `specs/drafts/<name>-DRAFT.md` atomically (removing `-DRAFT.md` from quarantine) to `specs/<name>.md` (with open receipt `specs/<name>.receipt.json`) or to the ontological dossier `docs/specs/<subject>.specs-<role>.md` (with receipt `docs/specs/<subject>.specs-<role>.receipt.json`).

## Complete Valid Example
Paired Markdown dossier excerpt (`docs/specs/metronome.specs-library.md`):

```markdown
---
uid: "smaf:spec:library:metronome-tempo"
title: Metronome Tempo Library
role: library
domain: audio
status: promoted
aliases: [metronome-tempo-lib]
applies_when: Any caller clamps a requested tempo before tick scheduling.
---

## Domain
Portable audio timing utilities with no device access.

## Applies when
Any module converts a requested BPM into a bounded playback tempo.

## Must
Follow `./metronome.sdd` for the authoritative clamping bounds and types.

## Must not
Perform audio device I/O or depend on host locale inside `@clampTempo`.

## Verify
Run `node --test ./metronome.test.ts` and confirm both bound checks and zero audio device calls pass.
```

Source-adjacent `.sdd` (`./metronome.sdd`):

```sdd
Spec: Metronome Tempo Library

Purpose:
  Clamp requested metronome tempo values deterministically without touching audio hardware.

Owns:
  ./metronome.ts
  ./metronome.test.ts
  @clampTempo

Exposes:
  @clampTempo

Accepts:
  integer tempo in beats per minute

Returns:
  integer clamped to the inclusive range `20` through `300`

Must:
  Return the input unchanged when it lies between `20` and `300` inclusive.
  Return `20` when the input is below `20` and `300` when above `300`.

Must not:
  Open an audio device handle or start audio playback.
  Read host locale or wall-clock time during `@clampTempo`.

Scenario: tempo below minimum clamps to lower bound
  Given the input tempo `10`
  When `@clampTempo` is called
  Then the returned tempo is `20`

Done when:
  Unit tests pass for inputs `20`, `60`, `300`, `10`, and `400` with zero audio device calls.
```

## Expected Verification Result
- `.sdd` starts with `Spec:`, contains zero YAML frontmatter or invented labels, and uses exact two-space indentation.
- Every explicit path starts with `./`, `../`, or `/` (content-root relative); `Owns` and `Can modify` contain zero `.sdd` entries.
- `Must` states testable outcomes, `Must not` blocks non-duplicate plausible errors, and `Verify` maps to passing positive and negative tests.
- Every `Scenario` has a unique inline title, uses `Given/When/Then` keywords, and includes concrete observable outcomes rather than internal implementation flags.
- All relative Markdown links resolve to tracked repository files, and no promoted reference points into `specs/drafts/`.
- Before implementation, the Operator's 3A receipt matches the promoted file bytes and `:contract-sign` has been run on the promoted contract.

## How to Roll Back
- Before promotion, delete the quarantined draft and its paired `.sdd` draft, or revise them inside `specs/drafts/` without touching promoted paths.
- After 3A promotion, never edit or rename promoted bytes silently because SHA-256 receipt checks will fail. Have the Operator approve a superseding draft and fresh promotion, or authorize a normal Git revert, and update or remove paired `References` entries in the same atomic change.
