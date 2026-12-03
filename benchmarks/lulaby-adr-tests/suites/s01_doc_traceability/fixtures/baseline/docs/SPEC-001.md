---
id: spec-001
title: Polyglot Governance Enforcement Specification
layer: production
authority: derived
derives_from:
  - ref: adr-001
    seen: b8c1664564782d1e82aa956a8e9720e4
  - ref: adr-001#decision
    seen: 4dc7ccaeb4ae1d9b4a2ab1244721a6b0
  - ref: requirement-zero#polyglot-surface-mandate
    seen: e93a326b9cf4ee0dc6cb15022ca0bbd7
---

# SPEC-001: Polyglot Governance Enforcement Specification

Derived from [ADR-001.md](ADR-001.md#decision) and [REQUIREMENT-ZERO.md](REQUIREMENT-ZERO.md#polyglot-surface-mandate).

## Normative Requirements

r[gov.python.hash]
The Python surface MUST compute canonical SHA-256 content digests after normalizing CRLF line endings.

r[gov.typescript.schema]
The TypeScript surface MUST validate governance payload envelopes before admitting state transitions.

r[gov.rust.digest]
The Rust surface MUST verify fixed-length hexadecimal digest boundaries in constant-pass validation.

r[gov.powershell.hook]
The PowerShell surface MUST execute local pre-commit gate invocations and propagate non-zero exit codes.
