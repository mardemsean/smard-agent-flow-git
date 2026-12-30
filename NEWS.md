<!-- NEWS.md is maintained under the SMard Agent Flow protocol (:governance-constitute, :retrofit, :converge); present release milestones visibly in chat before ratification per RULES.md R2 and R3 -->

# smard-agent-flow 0.9.0

Released on `2026-12-30`. This release seals the four foundational pillars of SMard Agent Flow `v0.9.0` across specification ontology, lifecycle gates, skill architecture, and deterministic CLI tooling while preserving full compatibility with `0.8.1` and earlier releases.

## New features

- **Sixteenth ontological role and ten how-to guides:** Added `specs-event` (`docs/production-workflow/spec-ontology/specs-event.md`), `HELPER.md`, and ten clean-room transversal guides (`docs/production-workflow/spec-ontology/how-to/01..10`) covering `.sdd` grammar, brownfield triage, refactoring/co-moves, deprecation, authz/idempotency, observability/limits, design smells, `specs-explain` pre-edit resolution, negative testing, and cross-harness smoke checks.
- **Gate 1 through Gate 7 lifecycle, templates 26/27, and drift sensors:** Added `GATE-BASED-INTERFACE-FIRST-SDLC.md` and `PHASE-D-INTERFACE-FIRST-PROTOTYPING.md`, extended `templates-v2` from `25` to `27` with `26-RISK-RAID-CONSTRAINTS.md` and `27-SUNSET-MIGRATION.md`, wired per-module `REQUIREMENT`/`SPEC-DRIFT` traceability sensors, and added `.smard-drift-policy.json` anti-exfiltration controls.
- **Fifteen canonical skills:** Added `/smard-agent-flow:specs-forge` (quarantined `-DRAFT` forging, `7` `specs-*` commands, and 5-lens blind Gate 3 review) and `/smard-agent-flow:specs-contract-sign` (Mechanism 3A receipt verification and immutable `18-SPECS-TASKS-BRIDGE.md`), retained `contract-sign` as a backward-compatible alias, upgraded transversal skills (`coordinate`, `handoff-ledger`, `rewrite-clear`), and routed all `15` skills from `start-flow`.
- **Seven unified `smaf_specs.py` commands and Mechanism 3A promotion:** Shipped `specs-help`, `specs-guides`, `specs-grill` (including self-validated commercial-neutral `--visual-svg` wireframes `< 40 KB` and `>= 20px`), `specs-explain`, `specs-size`, `specs-doctor` (full read-only health, `.sdd`, link, quarantine, global nonce-uniqueness, and orphan audit, ignoring `.gitkeep` markers), and human-only `specs-promote` under Mechanism 3A (local password window with interactive terminal fallback and open `SHA-256` JSON receipts).
- Codified the seven Antepilot structural contracts (`F1`–`F7-c`) across `RULES.md` (`R1`, `R2`, `R7`, `R10`, `R11` — preserving `R1`–`R12`), `docs/production-workflow/SESSION-MEMORY.md` (§8 deterministic two-word core tag, TTS cleanup, and 45-day cross-workspace `Session Miner -> Session Classifier` JSON schema), seven `templates-v2` records (`02`, `04`, `05`, `13`, `14`, `16`, `19`), and nine lifecycle skills (`start-flow`, `explore`, `governance-constitute`, `architecture-decide`, `contract-sign`, `implement`, `converge`, `handoff-ledger`, `rewrite-clear`), wired to `python -I -B spec_governor/v090_guards.py`.

## Minor changes and fixes

- Standardized the two `:coordinate` subagents as `SMard-Coordinate-Surveyor` and `SMard-Coordinate-Reviewer` with lean four-layer cognitive architecture, YAML descriptions compacted to `<= 120` characters (moving invocation examples to Markdown body), and per-harness `tools` frontmatter translation in `plugin/harnesses/agent_frontmatter.py`.
- Resolved the `docs/production-workflow/spec-ontology/INDEX.md` reference drift (`RULES.md` R13 -> R2, R11; provenance credit line -> `AGENTS.md` and `REFERENCIAS.md` with executable hygiene under `RULES.md` R6, R7) without modifying `RULES.md` (`R1..R12`).
- Replaced the legacy hardcoded B-drive path in `docs/production-workflow/SESSION-MEMORY.md` with portable `$HYPERBRAIN_ROOT/DIAMONDS/INDICE.md` to satisfy the self-contained repository gate.

# smard-agent-flow 0.8.1

This patch release adds the `templates/AGENTS-TEMPLATE.md` and `templates/TICK-MENU-GRILL.md` bootstrap records, updates repository documentation and metadata to recognize both the canonical `mardemsean/smaf` slug and the existing `mardemsean/smard-agent-flow-git` remote slug (dual-slug compatibility), and hardens release-asset installation guidance with explicit `gh release verify-asset` attestation checks.

## Minor changes and fixes

- Added `templates/AGENTS-TEMPLATE.md` and `templates/TICK-MENU-GRILL.md` aligned with `RULES.md` `R2`, `R3`, `R11`, `F1` intent certification, `F2` Seven-Option Minimum Repertoire, `F3-b`/`F3-c` table/font-bar invariants, `F6-a`/`F6-b`/`F6-c` code invariants, and `F7-b` `BUS-D` `topic_key` preflight checks.
- Updated `.smard-guardrails.json`, `scripts/check-references.js`, `CITATION.cff`, `package.json`, `plugin/smard-agent-flow/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.claude/settings.json`, `.claude/commands/smard-agent-flow.md`, `plugin/install.ps1`, `plugin/README.md`, `README.md`, `docs/production-workflow/SPECKIT-ADAPTATION.md`, and `templates/NEWS.md` for `0.8.1` dual-slug repository continuity and verified release-asset installation instructions.

# smard-agent-flow 0.8.0

This release rewrites all thirteen protocol skills in Literate Programming human prose (`RULES.md` R11) across seven dimensions of coherence, introduces `/smard-agent-flow:retrofit` for bidirectional brownfield onboarding, mandates root `NEWS.md` injection across every governed repository, ships a zero-CDN cross-platform Python STE verifier (`61` regression cases), and adds a unified four-harness installer (`plugin/install_harnesses.py`) supporting Antigravity, OpenAI Codex, Kimi Code, and Muse Code.

## Breaking changes

- Canonicalized the thirteen-skill protocol roster to verb-clear namespaced identifiers: `:start-flow` (replacing `:smard-agent-flow`), `:explore` (replacing `:clarify`), `:governance-constitute` (replacing `:constitution`), `:retrofit` (new 13th skill), `:intent-crystallize` (replacing `:specify`), `:architecture-decide` (replacing `:preflight`), `:contract-sign` (replacing `:tasks`), `:audit` (replacing `:analyze`), `:implement`, `:converge`, `:coordinate`, `:handoff-ledger` (replacing `:handoff`), and `:rewrite-clear` (replacing `:dont-speak-alien`).

## API changes

**new**

- Added `plugin/install_harnesses.py` (`--harnesses all|antigravity,codex,kimi,muse`, `--verify-only`, `--json`) with atomic SHA-256 bundle synchronization across all four supported agent harnesses.
- Added `/smard-agent-flow:retrofit` for read-only brownfield archaeology, ostensive four-batch retroactive drafting (`templates-v2/01..18`), and forward deterministic hook locking.
- Added mandatory root `NEWS.md` provisioning (`templates/NEWS.md` -> `<TargetRepo>/NEWS.md`) in `scripts/bootstrap-smard-repo.ps1` and protected-path custody in `.smard-guardrails.json`.

**deprecated**

- Retired the legacy skill directory names (`smard-agent-flow`, `clarify`, `constitution`, `specify`, `preflight`, `tasks`, `analyze`, `handoff`, `dont-speak-alien`) and the UNIX-only shell STE test runner in favor of the thirteen canonical v0.8.0 skills and `rewrite-clear/tests/test_ste_check.py`.

## New features

- Mandatory root `NEWS.md` release narrative across governed repositories: `scripts/bootstrap-smard-repo.ps1` now injects `NEWS.md` at the repository root (substituting `{{PROJECT_SLUG}}` without overwriting existing histories), while `:governance-constitute`, `:retrofit`, and `:converge` govern its lifecycle from founding through release confrontation:

```powershell
pwsh -NoProfile -File scripts/bootstrap-smard-repo.ps1 -TargetRepo <path>
python -I -B plugin/install_harnesses.py --harnesses all --verify-only --json
```

- Cross-platform zero-CDN Simplified Technical English (STE) checker and offline HTML5 output in `plugin/smard-agent-flow/skills/rewrite-clear/scripts/ste_check.py`, supporting CommonMark variable-length code fences, quote-preserving sentence segmentation, and imperative-aware `--mode auto` list classification.

## Major changes

- Re-authored all thirteen `SKILL.md` files under Literate Programming principles (`RULES.md` R11) so human readers and agent co-enunciators trace one continuous arc from unnamed discomfort to `INTENT.md`, atomic rule-level ADRs (`RULES.md` R12), signed execution mandates, and software evaluated as a Social Object, linked by explicit upstream anaphoras (`◄──`) and downstream cataphoras (`──►`).

## Minor changes and fixes

- Updated `.claude/commands/smard-agent-flow.md`, `plugin/smard-agent-flow/agents/coordinate-surveyor.md`, `AGENTS.md`, `INDEX.md`, `README.md`, and `plugin/README.md` to reflect the thirteen-skill roster and `NEWS.md` custody.

## Bug fixes

- Fixed 4-backtick CommonMark fence premature closure, quoted-sentence collapsing, gendered pronoun detection (`GR-3`), irregular participle passive/perfect checks, and structural heading/list ordinal alignment in `ste_check.py`.

## Other user-facing changes

- Enforced strict Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'`) and HTML entity escaping (`&`, `<`, `>`, `"`, `'`) in self-contained offline HTML5 artifacts emitted by `:rewrite-clear`.

## Documentation

- Published `NEWS.md` at repository root and `templates/NEWS.md` in the bundled method tree (`plugin/smard-agent-flow/method/`), complementing `CHANGELOG.md`, `CITATION.cff`, and the 25-node `docs/production-workflow/templates-v2/` chain.

## Performance and code quality improvements

- Modularized the multi-harness installer into six focused Python modules under `plugin/harnesses/` and `plugin/install_harnesses.py`, keeping every Python file strictly within the `<= 600` LOC ceiling (`Law 14`).

## Dependency related changes

- Eliminated external `cdnjs` CDN references and POSIX `sed`/`wc`/`bash` runtime requirements from `:rewrite-clear`, relying exclusively on the Python 3.11+ standard library (`python -I -B`).

## Infrastructure

- Added `NEWS.md` to `protected_paths` in `.smard-guardrails.json` and in starter configurations generated by `scripts/bootstrap-smard-repo.ps1`, preventing accidental deletion of release history once committed.

## CI

- Extended `.github/workflows/pr-deterministic-gate.yml` to execute `plugin/test_install_harnesses.py` and the 61-case `rewrite-clear/tests/test_ste_check.py` suite on every Pull Request.

## Testing

- Replaced 38 external shell fixtures with 61 self-contained cross-platform Python unit and regression tests in `plugin/smard-agent-flow/skills/rewrite-clear/tests/test_ste_check.py` plus end-to-end four-harness installer tests in `plugin/test_install_harnesses.py`.

## Internals

- Enforced symlink/reparse-point rejection (`fs_safety.py`), `SHA-256` manifest receipts, and isolated staging transactions across all four harness adapters (`adapters_agy_codex.py`, `adapter_kimi.py`, `adapter_muse.py`).

## Ecosystem integration and adoption

- Certified single-command local installation and `--verify-only` parity across Google Antigravity, OpenAI Codex, Kimi Code, and Muse Code (`plugin/install_harnesses.py --harnesses all`).

# smard-agent-flow 0.7.0

This release shipped the Intent-Driven Development (`IDD`) 25-template `templates-v2` documentary chain (`01-INTENT.md` through `25-PASSAGE-HANDOFF.md`), the five-axis append-only bug-triage ledger (`RULES.md` R12), the `spec_governor` SQLite FTS5 custody index, and deterministic pre-commit, pre-push, and CI guardrails (`#9`, `#11`, `#12`, `#13`).

## New features

- Added the 25-node Hamiltonian `docs/production-workflow/templates-v2/` documentary spine with 25 high-contrast accessible PNG diagrams (`>= 18px`) and offline HTML5 conformance checkup tick-form (`#9`, `#12`).
- Added `scripts/check_guardrails.py`, `scripts/dual_reviewer.py`, `scripts/run_git_hook.py`, and `scripts/bootstrap-smard-repo.ps1` enforcing micro-PR size ceilings (`<= 20` reviewable files, `<= 800` changed lines), UTF-8 no-BOM hygiene, append-only ledger integrity, repository remote-slug pinning, and automated dual code review (`#11`, `#13`).
- Added `spec_governor/indexer.py` and `spec_governor/resolve.py` for zero-dependency SQLite FTS5 indexing of active specifications and atomic ADRs (`#9`, `#11`).

## Major changes

- Established `RULES.md` R12 separating rule-level architectural judgments (`1` decision = `1` atomic `ADR-00X-<slug>.md`) from instance-level defects recorded in `23-BUG-TRIAGE-LEDGER.md` (`#9`).

## Bug fixes

- Hardened SCP-style Git remote URL parsing (`github.com:owner/repo.git` and `git remote get-url --push --all`) and host pinning in `scripts/check_guardrails.py` Mechanism `#9` (`#11`).
- Hardened cross-worktree hook invocation, Fail-Closed reviewer config parsing, and trusted Win32/POSIX binary resolution in `scripts/bootstrap-smard-repo.ps1` and `scripts/run_git_hook.py` (`#11`).

## CI

- Added `.github/workflows/pr-deterministic-gate.yml` running `check_guardrails.py --ci`, `verify_templates_v2.py`, `spec_governor/indexer.py`, `check-references.js`, `sync-method.ps1 -Check`, `plugin/test.ps1`, and `gitleaks` (`#11`).

## Testing

- Added `tests/verify_templates_v2.py` and `tests/test_deterministic_guardrails.py` covering all guardrail mechanisms, remote-slug anti-contamination checks, and dual-reviewer batch caching (`#9`, `#11`).

# smard-agent-flow 0.6.0

This release introduced the `coordinate` multi-session resumption protocol, the Simplified Technical English (`STE`) verification skill, and the native OpenAI Codex installer (`#5`).

## New features

- Added `coordinate` with read-only `coordinate-surveyor` and `coordinate-reviewer` subagents, situation reports, retake plans, and verbatim human coordinator election records (`#5`).
- Added Simplified Technical English (`STE`) + literal Brazilian Portuguese dual-output verification (`ste_check.py`) enforcing `RULES.md` R11 (`#5`).
- Added `plugin/codex/install.py` and `plugin/codex/test_install.py` for native Codex plugin installation and skill synchronization (`#5`).

# smard-agent-flow 0.5.0

This release introduced the `handoff` passage protocol (`SESSION-MEMORY.md`), verifiable session-continuity envelopes, and anti-hallucination cold-start `Verify` blocks (`#4`).

## New features

- Added `docs/production-workflow/SESSION-MEMORY.md` and the three-phase passage workflow (`READ`, `WRITE`, adversarial self-check) with explicit inventory of `sledge-handoff.md` and `DIAMOND.md` without fabrication (`#4`).

# smard-agent-flow 0.4.0

This release packaged `smard-agent-flow` as a portable multi-skill plugin with bundled canonical method mirrors (`plugin/sync-method.ps1`) and automated reference checking (`#3`).

## Infrastructure

- Added `plugin/sync-method.ps1`, `plugin/install.ps1`, `plugin/test.ps1`, and `scripts/check-references.js` (`npm run check:references`) ensuring SHA-256 parity between root method documents and `plugin/smard-agent-flow/method/` (`#3`).

# smard-agent-flow 0.1.0

Initial public methodological foundation of `smard-agent-flow-git`: `MISSION.md`, `METHODOLOGY.md`, `RULES.md` (`R1`–`R11`), `AGENTS.md`, `INDEX.md`, `REFERENCIAS.md`, and `DOCUMENTARY-CONTRACT.md` establishing human sovereignty (`HOMUS-FIATIVUM`), visible elaboration (`draft != presented != ratified`), distinct technical lifecycle events (`merge != approval != deploy != observed benefit`), and epistemic separation (`evidence != inference != hypothesis != observation`).
