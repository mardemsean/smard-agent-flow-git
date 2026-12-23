<!-- NEWS.md is maintained under the SMard Agent Flow protocol (:governance-constitute, :retrofit, :converge); present release milestones visibly in chat before ratification per RULES.md R2 and R3 -->

# {{PROJECT_SLUG}} 0.1.0

This entry records the current or founding release narrative of `{{PROJECT_SLUG}}` under the SMard Agent Flow protocol (`mardemsean/smard-agent-flow-git`). Keep releases in reverse chronological order (`# {{PROJECT_SLUG}} <X.Y.Z>`, newest at the top, founding release at the bottom), open each release with a clear human-prose executive summary stating why the release exists and any measured empirical delta (or an explicit **Emergency release** post-mortem, reproducible snippet, and verified mitigation when issuing an urgent hotfix), link every bullet to its concrete Pull Request, issue, or delivery record (`(#NNN)` or `(DEL-NNNN)`), and retain only the sections below that carry real changes in that release (omitting empty sections and never adding multi-author acknowledgment blocks in solo-maintainer repositories).

## Breaking changes

- Record incompatible behavioral, CLI, schema, wire-protocol, or configuration changes with exact migration instructions (`(#NNN)`).

## API changes

**new**

- Document newly exposed public functions, CLI flags, endpoints, configuration keys, or contracts (`(#NNN)`).

**deprecated**

- Document deprecated entrypoints, flags, or schemas alongside their canonical replacement and removal horizon (`(#NNN)`).

## New features

- Describe user-visible capabilities added in this release, including concise fenced before/after or invocation examples whenever behavior expanded (`(#NNN)`).

## Major changes

- Record structural architectural shifts, engine upgrades, or cross-cutting workflow changes backed by ratified atomic ADRs (`ADR-00X-<slug>.md`, `(#NNN)`).

## Minor changes and fixes

- Record incremental improvements, ergonomic refinements, and localized adjustments that preserve backward compatibility (`(#NNN)`).

## Bug fixes

- Record resolved defects traced to `BUG-TRIAGE-LEDGER.md` (`EV-XXXX`) and their deposited regression oracles (`(#NNN)`).

## Other user-facing changes

- Record diagnostics, terminal output, UI readability, or default-option adjustments noticeable to end users (`(#NNN)`).

## Documentation

- Record updates to `INTENT.md`, `REQUIREMENT.md`, specifications, operational guides, or architectural references (`(#NNN)`).

## Performance and code quality improvements

- Record measured latency, memory, throughput, or static-analysis and refactoring improvements with empirical figures (`(#NNN)`).

## Dependency related changes

- Record added, upgraded, pinned, or removed runtime and build dependencies, noting security advisories or footprint reductions (`(#NNN)`).

## Infrastructure

- Record repository governance, `.smard-guardrails.json`, hook runtime, packaging, or deployment topology updates (`(#NNN)`).

## CI

- Record GitHub Actions or continuous-integration pipeline additions, matrix updates, and deterministic gate checks (`(#NNN)`).

## Testing

- Record Red-Green test suites, regression fixtures, headless harnesses, and verification oracles added or hardened (`(#NNN)`).

## Internals

- Record non-public module decompositions, state-machine cleanups, or storage invariants (`<= 600` LOC module discipline, `(#NNN)`).

## Ecosystem integration and adoption

- Record adapters, plugins, MCP bridges, or companion tool integrations verified against external harnesses (`(#NNN)`).

## Other

- Record residual release metadata, archival cleanups, or administrative notes that do not fit the categories above (`(#NNN)`).
