# Changelog

Changes that reach the people who use SMard Agent Flow. The version number is the
one in `plugin/smard-agent-flow/.claude-plugin/plugin.json`.

## 0.8.0

- Rewrote all thirteen protocol skills in Literate Programming human prose (`RULES.md` R11) with 7-dimensional narrative, semantic, intertextual, technical, architectural, programmatic, and epistemic coherence.
- Founded `/smard-agent-flow:retrofit` for bidirectional brownfield onboarding (read-only archaeology, ostensive retroactive drafting across `01..18`, and forward deterministic hook lock) and canonicalized the 13-skill roster (`start-flow`, `explore`, `governance-constitute`, `retrofit`, `intent-crystallize`, `architecture-decide`, `contract-sign`, `audit`, `implement`, `converge`, `coordinate`, `handoff-ledger`, `rewrite-clear`).
- Replaced UNIX-only `sed`/`wc` and external `cdnjs` CDN references in `rewrite-clear` with cross-platform `python -I -B` verification, self-contained zero-CDN offline HTML5 output, and a 61-case Python STE regression suite, and mandated root `NEWS.md` injection (`templates/NEWS.md`) across governed repositories.

## 0.7.0

Prepared on 2026-12-22. Integrates Intent-Driven Development (IDD), deterministic
guardrails, and unified visual documentation across harnesses.

**New**

- Twenty-five chained v2 workflow templates (`docs/production-workflow/templates-v2/`),
  explicit `SPEC -> INTENT` gap tracking (`REQUIREMENT-ZERO.md`), atomic MADR
  decisions (`docs/decisions/ADR-*`), and a 5-axis append-only conformance triage ledger.
- Local SQLite FTS5 reference-knowledge resolution (`spec_governor/`) and atomic
  repository bootstrap (`scripts/bootstrap-smard-repo.ps1`).
- Deterministic Git hook and GitHub Actions PR gate (`scripts/check_guardrails.py`,
  `scripts/run_git_hook.py`, `.github/workflows/pr-deterministic-gate.yml`) paired
  with a provider-agnostic dual pre-commit/pre-push reviewer gate (`scripts/dual_reviewer.py`).
- Light PNG visual diagram archetypes and updated Codex/multi-harness plugin packaging.

## 0.6.2

Prepared on 2026-11-13. The first version offered as a release with installers.

**New**

- Install on Windows with a setup program (English and Brazilian Portuguese), with
  a ZIP that has an `Install.cmd`, or with Node.js (`npx`). The Claude Code
  marketplace route stays as it was.
- winget manifests prepared for `SMardLabs.SMardAgentFlow`. They are not yet in
  the winget community repository.
- MIT license. The documentary part of the method that covers the workflow for
  Git and CI/CD was heavily inspired by GitHub's Spec-Driven Development workflow
  documentation (GitHub Spec Kit); the README says so and `LICENSE` keeps GitHub's
  copyright notice.
- `MISSION.md`: why the method exists, with a Portuguese translation.
- `CITATION.cff` (the "Cite this repository" button of GitHub) and a "How to cite"
  section in the README, with the ABNT NBR 6023 reference first.
- `REFERENCIAS.md`: the six repositories that the documentary review covered, as
  ABNT references, with the commit of each snapshot.
- The README is now the front page of the product: what it is, the cycle, the
  state of each piece, how to install.

**Fixed**

- The script installer (`plugin/install.ps1`) stopped before it copied anything,
  and the `/smard-agent-flow` command and the `coordinate` skill pointed to a skill
  that was renamed in 0.4.1 (`method`, now `smard-agent-flow`).
- The plugin tests reported false failures on Linux and macOS, and reported an
  absolute link as a broken relative link.

**Known limits**

- The setup program is not digitally signed. Windows SmartScreen can show a
  warning before it runs.
- The precompact hook, automatic session recovery and the Spec Kit integration
  are still not implemented.

## Earlier versions

Versions 0.4.0 to 0.6.1 were distributed only through the marketplace of the
repository. Their history is in the commits and in the pull requests.
