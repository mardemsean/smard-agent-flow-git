---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
module_scope: "{{MODULE_SCOPE}}"
owning_specs:
  - "{{MODULE_SCOPE}}/{{SPEC_NAME}}.sdd"
---

# Module Requirement and Distance Ledger: `{{MODULE_SCOPE}}`

> Copy this file to `<module>/REQUIREMENT.md` and replace every `{{PLACEHOLDER}}`
> with the module concrete value. Keep prose short, human, and verifiable.
> Normative keywords follow RFC 2119 / RFC 8174.

## 1. Module Boundary: Scope In and Out

- **Module scope:** `{{MODULE_SCOPE}}` (single directory that owns its specs).
- **Governing specs:** list every `.sdd` file that binds this module.
- **Owned paths:** directories and files this module alone may write.
- **Explicit non-owners:** sibling modules this file MUST NOT authorize.
- **Read-only dependencies:** upstream specs or code this module may read.

## 2. Distance A: `INTENT` to `SPECS` (Intent Not Yet Specified or Deferred)

| Intent / Clause ID | Epistemic Tag | Status (`SPECIFIED` \| `PHASE-DEFERRED` \| `GAP`) | Governing `.sdd` or Deferral Rationale |
| :--- | :--- | :--- | :--- |
| `INTENT-{{NNNN}}` ({{intent clause}}) | `[verified-this-run]` | `SPECIFIED` | `{{MODULE_SCOPE}}/{{SPEC_NAME}}.sdd` |
| `INTENT-{{NNNN}}` ({{intent clause}}) | `[assumption]` | `PHASE-DEFERRED` | Deferred to `{{VERSION}}` per `ADR-{{NNN}}`. |
| `INTENT-{{NNNN}}` ({{intent clause}}) | `[assumption]` | `GAP` | No governing spec yet; draft required in `specs/drafts/`. |

Rules:

- Every `INTENT` clause touching this module MUST appear above.
- `[assumption]` stays visible after human confirmation; never relabel it
  as measured evidence.
- `PHASE-DEFERRED` requires a rationale plus the ADR or version that owns it.

## 3. Distance B: `SPECS` to Delivered Software and Reached Through Proof

| Spec Clause / Symbol | Reached Through (Mandatory Non-Orphan Consumer Surface) | Verification Oracle | Delivery Status |
| :--- | :--- | :--- | :--- |
| `@{{Symbol}}::{{member}}` | CLI `{{cli}}` and UI `{{Panel}}` (`{{UI_SPEC}}.sdd`) | `verify:{{check-id}}` | `DELIVERED` |
| `@{{Symbol}}::{{member}}` | API `{{endpoint}}` consumed by `{{CALLER}}` | `verify:{{check-id}}` | `PENDING` |

Rules:

- Every normative clause MUST name at least one real consumer surface.
- A clause with no consumer is an orphan and MUST stay `PENDING`.
- The oracle column MUST reference an executable check, never a chat claim.

## 4. Verifiable Acceptance Checks

- [ ] `AC-01` ({{behavior}}): Given {{context}}, when {{action}}, then {{outcome}}.
- [ ] `AC-02` ({{behavior}}): Given {{context}}, when {{action}}, then {{outcome}}.
- [ ] `AC-03` (negative): Given {{invalid input}}, the module MUST reject it
  with `@{{ErrorSymbol}}` and MUST NOT fall back silently.

Rules:

- Each check MUST be observable by a named test or sensor.
- Silent fallbacks are forbidden; rejection MUST be explicit and typed.

## 5. Explicit Non-Goals

- `NG-01`: {{out-of-scope behavior}} is out of scope for this module.
- `NG-02`: {{adjacent module duty}} stays with `{{OTHER_MODULE}}`.
- Deferred ideas MUST NOT be implemented here to keep a demo green.

## 6. Ledger Hygiene

- Append rows; never rewrite a delivered row into silence.
- Status values are `SPECIFIED`, `PHASE-DEFERRED`, `GAP`, `DELIVERED`,
  `PENDING`, each written explicitly (never implied by color or position).
- Keep this file focused on the gap; history belongs in `NEWS.md`,
  rationale belongs in `ADR-NNN`, defects belong in `BUG-TRIAGE-LEDGER.md`.
