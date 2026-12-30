---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
state: "proposed"
canonical_repo_path: "docs/production-workflow/PHASE-D-INTERFACE-FIRST-PROTOTYPING.md"
---

# Phase d: Interface-First Architecture and Bounded Visual Prototyping

> **Scope and Alignment:** Companion guide to [GATE-BASED-INTERFACE-FIRST-SDLC.md](GATE-BASED-INTERFACE-FIRST-SDLC.md) and `RULES.md` (`R2`, `R3`, `R7`, `R11`, `R12`). Replaces any earlier references to a non-existent thirteenth rule with `R2` (transparent clarification and minimum seven-option repertoire) and `R11` (human co-enunciator writing and visual audience separation).

## 1. Purpose and Entry Preconditions

Phase `d` bridges ratified requirements (Gate 2 / `G2`) and mandate-scoped implementation (Gate 4 / `G4`). It prevents two expensive errors: writing production code before boundary interfaces are locked, and locking interfaces on paper before risky assumptions or usability flaws are tested.

Enter Phase `d` only when:

- **Intent Certification (`R1`, `F1`):** `intent_certification_receipt` is recorded and distinct from `"pending"`.
- **Gate 1 and Gate 2 Baseline:** `INTENT.md`, `REQUIREMENT.md`, and `26-RISK-RAID-CONSTRAINTS.md` identify measurable functional/NFR targets and technical unknowns.
- **Comparative Options (`R2`, `F2`):** Cross-cutting stack and interface choices expose at least seven real, viable options (one justified primary proposal plus six alternatives), or record a transparent finite-domain justification, with zero pre-selected boxes.
- **Production Tree Locked:** Writes stay restricted to `specs/drafts/` and `specs/drafts/prototypes/`; production source directories remain read-only until Gate 3 (`G3`) clears.

## 2. Visual Prototype Tracks Before Production Code

Every user-facing surface builds lightweight visual evidence before touching production frameworks:

1. **Low-Overhead SVG Wireframe Board (`>= 20px`, `< 40KB`):**
   - Author standalone inline or local relative SVG boards depicting navigation flows, panel hierarchy, empty/error states, and control groupings.
   - Maintain a **minimum font size of `20px`** across labels and annotations so layouts stay readable during visual inspection and severe-presbyopia review.
   - Keep each SVG wireframe **strictly under `40KB`**, self-contained (zero external fonts, scripts, or CDN URLs), and free of clipped labels.
2. **Navigable Prototype Verified in Headless Browser:**
   - Build a self-contained HTML/CSS/JS prototype inside `specs/drafts/prototypes/<slug>/` exercising primary journeys, loading states, empty states, validation errors, and responsive resizing.
   - Run automated **headless browser verification** (zero console errors, zero uncaught page errors, zero external HTTP requests, zero horizontal overflow across desktop and narrow viewports) and capture screenshots for direct visual inspection **before** displaying any window to the operator.
   - Prototype files are disposable learning artifacts and **must never** be imported directly by production packages.

## 3. Four-Surface Interface-First Contracts

Before advancing to Gate 3 (`G3`), lock all applicable boundary surfaces as drafts inside `specs/drafts/`:

- **APIs, CLI, and Protocols (`specs-api`, `specs-mcp`):** Request/response schemas, bounds, pagination cursors, timeouts, exit codes, and typed error envelopes.
- **Domain Models (`specs-model`):** Canonical fields, normalization rules, invariants, serialization formats, and deterministic rejection errors free of storage or UI coupling.
- **External and OS Adapters (`specs-adapter`):** Filesystem, database, queue, driver, and SDK boundaries with explicit retry, atomic write/rollback, and fault-translation contracts.
- **Human UI Surfaces (`specs-ui-component`):** Props/state contract, keyboard navigation, focus states, accessible contrast, and pure intent callbacks isolated from direct I/O.
- **Policies and Jobs (`specs-policy`, `specs-job`):** Side-effect-free allow/deny rules, secret hygiene, `SHA-256` digest checks, idempotency, and resource ceilings grounded in measured spike outputs.

## 4. Visual Acceptance Criteria and Audience Separation (`R11`, `F3-a/b/c`)

| Audience Classification (`data-smaf-audience`) | Visual Acceptance Criteria | Hard Reject Condition |
| :--- | :--- | :--- |
| `commercial-product` | Sober neutral light and dark themes, clean enterprise contrast, zero neon accents, responsive layout, legible `>= 14px..24px` scaling controls. | Any leakage of private operator neon palette, decorative glow, or unrequested personal typography scale. |
| `personal-operator-report` | High-contrast private report theme (zero brown/beige), sticky top toolbar (`position: sticky; top: 0`) with `−`/`+` controls in `2px` steps across `14px..24px` (up to `34px` on personal menus), table cells `<= 28` words and `<= 200` characters. | Missing sticky font toolbar, running prose paragraphs inside table cells, pre-checked decision boxes, or horizontal overflow. |
| `headless-cli` | Deterministic structured stdout/stderr, plain-text error messages free of inline `U+0060` backticks, non-zero exit codes on invalid input. | Interactive prompts blocking unattended pipes or silent fallback hiding failure. |

Headless pre-flight checklist before Gate 3 submission:

- [ ] SVG wireframe board uses `font-size >= 20px` and file size `< 40KB`.
- [ ] Navigable prototype renders cleanly in headless Chromium with `0` console/page errors and `0` external network requests.
- [ ] Desktop and narrow-viewport screenshots inspected directly with zero clipped text, broken glyphs, or horizontal overflow.
- [ ] Audience classification matches `data-smaf-audience` with strict palette separation.
- [ ] Measured spike numbers (`p50/p99` latency, memory, error codes) separated explicitly from estimates.

## 5. Linkage to Gate 3 (G3) and Human Promotion 3A

When Phase `d` drafts and prototype evidence are complete:

1. **Five Blind Adversarial Lenses:** Evaluate `ARCHITECTURE-DRAFT.md`, all four surface specs, atomic ADRs, SVG wireframes, and headless screenshots independently across the five lenses defined in [GATE-BASED-INTERFACE-FIRST-SDLC.md](GATE-BASED-INTERFACE-FIRST-SDLC.md). Require `0` unresolved `P0-P2` findings.
2. **Sovereign Gate Ruling:** Present remaining trade-offs and Spec-to-Intent gaps in a clear decision menu (`R2`, zero pre-checked boxes) for one of the four formal rulings (`APPROVED`, `CONDITIONALLY_APPROVED`, `DEFERRED`, `REJECTED`).
3. **Human Promotion 3A:** On `APPROVED`, the operator confirms promotion in a **local password window** generating an open **`SHA-256` receipt** recorded in `12-DOCUMENTARY-RATIFICATION.md`. Only after that receipt lands may `-DRAFT` suffixes be stripped and `:implement` begin (Gate 4 / `G4`).
