---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
module_scope: "{{MODULE_SCOPE}}"
paired_brake_coverage: "{{P}}/({{M}} - {{X}})"
---

# Stochastic Agentic Drift Shield: `{{MODULE_SCOPE}}`

> Copy this file to `<module>/SPEC-DRIFT.md`. It maps every anticipated
> stochastic agent drift vector 1-to-1 to a mechanical deterministic brake.
> Normative keywords follow RFC 2119 / RFC 8174.

## 1. Anticipated Drift Vectors and Deterministic Brakes: Gate Lock

| Vector ID | Severity (`LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL`) | Anticipated Stochastic Agent Drift | `pairing:` (Executable Coercive Brake) | Status (`PAIRED` \| `EXEMPT_SIGNED` \| `UNPAIRED`) |
| :--- | :---: | :--- | :--- | :---: |
| `DRIFT-{{MOD}}-01` | `HIGH` | Agent replaces real hardware read with a synthetic mock to force CI green. | `pairing: check_guardrails.py::forbid_patterns({{MODULE_SCOPE}}/**, ["MockClock", "FakeWasapi"]) + verification.yaml::{{check-id}}` | `PAIRED` |
| `DRIFT-{{MOD}}-02` | `HIGH` | Agent bypasses the module barrel facade with a deep private import. | `pairing: check_guardrails.py::ast_barrel_encapsulation("{{MODULE_SCOPE}}/mod.rs")` | `PAIRED` |
| `DRIFT-{{MOD}}-03` | `HIGH` | Agent adds a silent fallback instead of raising `@{{ErrorSymbol}}`. | `pairing: sdd_forbids("{{MODULE_SCOPE}}/{{SPEC}}.sdd#Must-not-2") + test::denial_{{topic}}_protected` | `PAIRED` |

Rules:

- Every vector MUST carry exactly one executable `pairing:` brake.
- A brake is a guard script, AST rule, or named test, never prose advice.
- `HIGH` and `CRITICAL` vectors admit zero unsigned exemptions.

## 2. Observed Drift and Installed Brakes: Forensic Ledger

| Date (UTC) | Classification (`possible-intent-change` \| `unowned-behavior` \| `engineering-violation`) | Observed Divergence (`file:line`) | Coercive Brake Installed |
| :--- | :--- | :--- | :--- |
| *(empty at baseline)* | -- | -- | -- |

Rules:

- Append one row per observed divergence; never edit a prior row in place.
- `possible-intent-change` routes to the human for intent review first.
- `engineering-violation` MUST add a regression test before closing.

## 3. Sensor Table: Five Explicit States

| Sensor / Claim ID | Sensor Kind (`claim-source` \| `traceability` \| `drift-pairing` \| `glossary-avoid` \| `ref-audit`) | Result (`PASS` \| `FAIL` \| `SKIPPED_EXPLICIT` \| `UNVERIFIED` \| `ERROR`) | Evidence (Command plus Artifact Path) |
| :--- | :--- | :--- | :--- |
| `{{SENSOR-01}}` | `claim-source` | `PASS` | `specs-check {{MODULE_SCOPE}}` plus `.smaf/traceability.json` |
| `{{SENSOR-02}}` | `drift-pairing` | `UNVERIFIED` | pending run of `verify:{{check-id}}` |

Rules:

- States are always written explicitly, never conveyed by color alone.
- `SKIPPED_EXPLICIT` requires a named rationale plus operator approval.
- `UNVERIFIED` means the sensor has not run; it is not a pass.

## 4. Claim Provenance: CommonMark AST Source

- Each `SPEC-DRIFT.md` claim MUST resolve to a CommonMark AST node
  (heading, table cell, or list item) in a cited draft or promoted spec.
- Provenance records the source path, the AST node type, and the exact
  quoted text; line numbers alone are not provenance.
- Claims without AST provenance MUST stay `UNVERIFIED`.

## 5. Coverage Score: `P / (M - X)` and Promotion Gate

- Formula: `Paired Brake Coverage = P / (M - X)` where `M` is the total
  identified vectors, `X` is operator-signed exemptions (`0` allowed on
  `HIGH` or `CRITICAL` severity), and `P` is vectors bound via `pairing:`
  to an active executable brake.
- Promotion requires `100%` coverage on `HIGH` and `CRITICAL` vectors.
- Report the score in the front matter on every revision.
