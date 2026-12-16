---
doc_id: "PLAN-V070"
doc_type: "integration-plan"
title: "SMard-Agent-Flow v0.7.0 — Integration Plan: IDD, Atomic MADR, Spec-to-Intent Gap, Benthamian 5-Axis Conformance Ledger, Spec Governor FTS5, Deterministic PR Gates, and 25 Chained Templates"
project: "smard-agent-flow"
version: "0.7.0"
state: "proposed"
created_at: "2026-12-01T03:10:00-03:00"
updated_at: "2026-12-11T12:48:00-03:00"
human_authority: "Professor Sean Mardem, PhD"
---

# Integration Plan: `SMard-Agent-Flow v0.7.0`

## 1. Problem Statement & Economic Justification
Replicating Intent-Driven Development (`INTENT.md`), MADR architectural decisions (`docs/decisions/`), frozen upstream manifests (`upstream_manifest.json`), embedded SQLite FTS5 reference-knowledge injection (`spec_governor/`), and fail-closed AST/PR gates manually across 30 concurrent project sessions consumes >1,200 turns and introduces naming and schema drift. Formalizing these additions once inside `SMard-Agent-Flow v0.7.0` and deploying them via [bootstrap-smard-repo.ps1](../../scripts/bootstrap-smard-repo.ps1) (which atomically installs `scripts/check_guardrails.py`, `scripts/codex_dual_reviewer.py`, `scripts/run_git_hook.py`, `spec_governor/{catalog.json,indexer.py,resolve.py}`, `.githooks/{pre-commit,pre-push}`, and `.github/workflows/pr-deterministic-gate.yml`; optional external CLIs such as `mneme` and `nmem` remain advisory) reduces per-repository adoption to one idempotent command (`< 5 seconds`).

## 2. Conceptual, Ontological, Spelling, and Procedural Shifts (`v0.6.2` -> `v0.7.0`)

### 2.1 Spelling & Filename Standardization
- `REQUIREMENT-ZERO.MD` -> normalized to lowercase extension `REQUIREMENT-ZERO.md` (`10-REQUIREMENT-ZERO.md`), while parsers remain backward-compatible with existing `.MD` files.
- Legacy `.txt` artifacts (`FOLLOWUP-LOG.txt` in early sketches) are strictly forbidden; only legacy playlist URI lists and third-party vendor licenses retain `.txt` extensions.
- Numbered records accept 3- or 4-digit zero-padded IDs (`\d{3,4}`) to reconcile `ADR-001` (`smard-web-find`/`smard-musicfy`) with `ADR-0001` (`smard-agent-flow`).
- Timestamp/session suffixes in filenames are replaced by machine-updatable YAML frontmatter (`git_branch`, `git_commit_sha`, `updated_at`), while exact-byte `SHA-256` digests live externally in `12-DOCUMENTARY-RATIFICATION.md` receipts rather than inside the hashed file itself.

### 2.2 Ontological & Epistemic Separations
- **`INTENT.md` (Append-Only Clinical Ledger) vs. `REQUIREMENT-ZERO.md` (Amendable Founding Commitment):** Past intent entries are immutable; refinements append chronologically.
- **Structural Gate Pass vs. Human Ratification (`R3`):** Passing `.githooks/pre-commit`, `pr-deterministic-gate.yml`, or `spec_governor/resolve.py` never implies human consent.
- **Epistemic Provenance:** Every empirical or analytical assertion carries explicit provenance (`dsp`, `symbolic_music21`, `neural_model`, `metadata_graph`, `llm`).
- **Pre-Code Context Injection (`spec_governor/`):** Replaces fragile prompt memory with deterministic SQLite FTS5 resolution of active `Accepted` ADRs and approved upstreams before editing code.
- **Human Co-Enunciator Voice & Explicit `SPEC -> INTENT` Gap (`R11`, `17-REQUIREMENT-GAP.md`):** Natural-language documents are authored in authentic human prose for a human co-enunciator/reader (never mechanical "for-agents-only" boilerplate), with `REQUIREMENT.md` tracking the exact unbridged delta between the latest approved `SPEC` and `INTENT.md`.
- **Constitutional Rule vs. Instance Conformance & 5-Axis Append-Only Triage (`R12`, `22-CONFORMANCE-CHECKUP.md`, `23-BUG-TRIAGE-LEDGER.md`):** Strict single-decision atomicity (`ADR-00X-<slug>.md`) is reserved for rule-level choices; deliverable complaints flow through pre-carved tick-forms (`MD` + `19px` Cyber-Brutalist `HTML`) into a centralized *append-only* 5-axis causal ledger (`Variance: BREACH/UNDERSPECIFIED/PHASE-DEFERRED`; `Genealogy: UNIMPLEMENTED-MISSED/CONGENITAL/REGRESSION/EMERGENT`; `Persistence: FIRST-SEEN/CARRYOVER/REOPENED`; `Agentic Domain`; `Economic-Gated Causal Locus: SKIP:DIRECT-FIX-CHEAPER` by default) requiring a continuous-evaluation oracle on closure, paired with immediate working-round branch/PR versioning.

### 2.3 Macro-Workflow Evolution
```mermaid
%%{init: {'themeVariables':{'fontSize':'26px'}}}%%
flowchart TB
    N1["1. INTENT Append"] --> N2["2. Explore & ZERO"]
    N2 --> N3["3. Constitution + MADR"]
    N3 --> N4["4. Manifest + Governor"]
    N4 --> N5["5. Spec + Bridge"]
    N5 --> N6["6. AST + PR + Gitleaks"]
    N6 --> N7["7. DEL + Coordinate"]
    N7 --> N8["8. Handoff -> INTENT"]
```

## 3. Twenty-Five Chained Templates (`docs/production-workflow/templates-v2/`)
All 25 templates (plus `assets/conformance-checkup-tick-form.html`) enforce:
1. Searchable & updatable Git/YAML frontmatter (`21` keys; exact-byte `SHA-256` recorded externally in ratification receipts).
2. Strictly `2..5` cohesive `##` sections written for a human co-enunciator.
3. Exact `19` accessible Mermaid diagrams (`<= 12` nodes, `<= 22` char labels, `26px` font) + `6` lean table-only templates (`03`, `07`, `11`, `15`, `20`, `25`).
4. Bidirectional footer (`<!-- smard-doc-chain:start -->`) forming a closed cycle `01-INTENT.md -> ... -> 25-PASSAGE-HANDOFF.md -> 01-INTENT.md`.

Verified automatically by [verify_templates_v2.py](../../tests/verify_templates_v2.py).

## 4. References (ABNT NBR 6023)
- BMAD CODE. **BMAD-METHOD**: breakthrough method for agile AI driven development. [*S. l.*]: BMad Code, 2026. Available at: https://github.com/bmad-code-org/BMAD-METHOD.
- DELIMARSKY, Den; RIEM, Manfred. **Spec Kit**. Version 0.10.2. [*S. l.*]: GitHub, 2026. Available at: https://github.com/github/spec-kit.
- FISSION AI. **OpenSpec**: spec-driven development (SDD) for AI coding assistants. [*S. l.*]: Fission AI, 2026. Available at: https://github.com/Fission-AI/OpenSpec.
- GOOGLE. **Google engineering practices documentation**. [*S. l.*]: Google, 2024. Available at: https://github.com/google/eng-practices.
- GITLAB. **The GitLab handbook**. [*S. l.*]: GitLab, [2026]. Available at: https://gitlab.com/gitlab-com/content-sites/handbook.
- KOPP, Oliver; ARMATO, Jacopo et al. **MADR — Markdown Architectural Decision Records**. [*S. l.*]: adr.github.io, 2025. Available at: https://github.com/adr/madr.
- MNEMEHQ. **Mneme**: architectural drift prevention for AI coding agents. [*S. l.*]: GitHub, 2026. Available at: https://github.com/MnemeHQ/mneme.
- NOWLEDGE LABS. **Nowledge Mem (`nmem`)**: local-first bi-temporal personal knowledge graph. [*S. l.*]: Nowledge, 2026.
- ZACHARYRICE. **Gitleaks**: protect and discover secrets using Gitleaks. [*S. l.*]: GitHub, 2026. Available at: https://github.com/gitleaks/gitleaks.
