---
name: governance-constitute
description: Constitutes a greenfield repository or establishes a proportional methodological baseline in the smard-agent-flow-git method. Distinguishes platform, organizational, legal, and method triggers, derives project principles with explicit provenance, and governs optional deterministic hook bootstrap without creating competing policies.
argument-hint: "[repository or greenfield context to constitute]"
---

# /smard-agent-flow:governance-constitute — Repository Constitution and Triggered Baseline

## Why This Stage Exists: Public Accountability Without Boilerplate Bureaucracy

Creating or governing a repository is an institutional speech act, never a ritual dump of starter Markdown files. As
`docs/production-workflow/DOCUMENTARY-CONTRACT.md` (§1–3) and `docs/production-workflow/METHOD-BASELINE.md` establish,
there is no universal bundle of files that every project must carry on day one. Conflating a technical platform
requirement, an organizational rule, a legal or licensing obligation, a methodological commitment, and an optional
convenience breeds empty templates and false confidence.

On the method's arc from unnamed discomfort to crystallized `INTENT.md`, architectural rulings, signed execution
mandates, and software evaluated as a Social Object, `/smard-agent-flow:governance-constitute` prepares the
institutional ground for a greenfield repository once a real need for Git versioning, secret hygiene, or collaborative
review arises. It inventories only the obligations whose triggers have actually fired, derives project principles from
canonical sources with an explicit origin map rather than inventing a competing shadow policy (`RULES.md` R6), and
keeps reserved sovereign acts — creating remotes, setting visibility, choosing licenses, granting access, or installing
hooks — strictly under human authorization (`RULES.md` R8).

- Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`.
- **Public canonical repository:** `mardemsean/smard-agent-flow-git`.

## 1. Intertextual Position on the Method Arc

- **Upstream anaphoras (`◄──` where we come from):** Entered from `/smard-agent-flow:start-flow` when founding a greenfield workspace, or from `/smard-agent-flow:explore` (`02-EXPLORATION.md`, `03-WHY-AND-MISSION.md`, `04-WHAT-PRESPEC.md`) once exploration triggers a concrete need for versioned custody, secret scanning, or delegated agent collaboration.
- **Records owned by trigger (presented visibly in chat before writing, `RULES.md` R2, R5):**
  - `docs/production-workflow/templates-v2/05-REPOSITORY-CONSTITUTION.md` — repository need, explicit principle origin map, authority matrix, and triggered applicability inventory;
  - `docs/production-workflow/templates-v2/06-AGENTS-GOVERNANCE.md` — local agent routing contract pointing back to canonical sources without duplicating policy;
  - `docs/production-workflow/templates-v2/07-CAPABILITIES-INTEGRATIONS.md` — verified provenance, permissions, effects, and removal procedure for any adopted skill, MCP, or adapter;
  - `docs/production-workflow/templates-v2/08-UPSTREAM-MANIFEST.md` — pinned upstream open-source references, tags, and license obligations;
  - `docs/production-workflow/templates-v2/09-SPEC-GOVERNOR.md` — deterministic FTS5 index and custody scope;
  - Root `NEWS.md` (instantiated from `templates/NEWS.md` with project slug substitution) — mandatory reverse-chronological release narrative (`# <project-slug> <X.Y.Z>`) covering applicable technical sections without multi-author acknowledgment blocks in solo-maintainer repositories;
  - Root `STATE.md` (instantiated from `templates/STATE-TEMPLATE.md` when triggered) — compact operational snapshot capped at `5` active lines with `mutable_timestamp_lines: 0` (no `Last updated:` or `updated_at:` churn);
  - Root `GLOSSARY.md` (instantiated from `templates/GLOSSARY-TEMPLATE.md` when domain terminology warrants pinning) — canonical terms, operational definitions, aliases, and a mandatory linted `Avoid` section keeping human prose and code identifiers aligned.
- **Downstream cataphoras (`──►` where this act leads):** Advances to `/smard-agent-flow:intent-crystallize`
  (`01-INTENT.md`, `10-REQUIREMENT-ZERO.md`) once the constitutional proposal is drafted (and ratified via
  `12-DOCUMENTARY-RATIFICATION.md` before binding enforcement); **or redirects immediately to
  `/smard-agent-flow:retrofit`** if workspace inspection uncovers uncommitted or undocumented product code or specs
  already on disk, ensuring brownfield reality is audited candidly (`17-REQUIREMENT-GAP.md`) rather than overwritten.

## 2. Mandatory Readings and Deterministic Bootstrap Link

1. Read at `ROOT`: `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, `INDEX.md`, `docs/production-workflow/METHOD-BASELINE.md`,
   `docs/production-workflow/DOCUMENTARY-CONTRACT.md` (§1–5), `docs/production-workflow/SPECKIT-ADAPTATION.md` (§6), and
   any pre-existing policies in the target workspace.
2. **Audit disk state before drafting:** Inspect `git status --short` and existing files. If unrecorded product
   implementation already exists, halt greenfield constitution and route to `/smard-agent-flow:retrofit`.
3. **Draft with an explicit origin map:** Classify every obligation by origin (`Platform/tool`, `Organization`,
   `Legal/contractual`, `Method`, `Optional convention`) and real state (`not triggered`, `pending`, `draft`,
   `under review`, `in force`, `not applicable with reason`, `authorized exception`), in sober human prose (`R11`).
4. **Authorized deterministic engine bootstrap (`v0.7.0+`):** Never run bootstrap scripts or the unimplemented Spec Kit
   executor (`AGENTS.md`, Boundaries; `docs/production-workflow/SPECKIT-ADAPTATION.md` §6 — Spec Kit executor remains
   not implemented and unauthorized). Only when the human operator explicitly authorizes deterministic governance
   bootstrap on a clone (`docs/production-workflow/templates-v2/05-REPOSITORY-CONSTITUTION.md`,
   `19-DETERMINISTIC-GUARDRAILS.md`, `RULES.md` R8), invoke or guide
   `pwsh -NoProfile -File scripts/bootstrap-smard-repo.ps1 -TargetRepo "<path>"`. It provisions immutable `.git/smard-hooks`
   (bound via `core.hooksPath` for `python -I -B scripts/check_guardrails.py` and `scripts/dual_reviewer.py`),
   `.smard-guardrails.json` (protecting `NEWS.md` alongside `INTENT.md` and `REPOSITORY-CONSTITUTION.md`),
   root `NEWS.md` from `templates/NEWS.md` (if absent), `spec_governor/indexer.py` & `spec_governor/resolve.py`, and the
   read-only stub pointer `.specify/memory/constitution.md` (`doc_id: "CONST-PTR"`, shipped in `v0.7.0` solely to point
   back to `INTENT.md` and `REPOSITORY-CONSTITUTION.md` without enabling Spec Kit or creating a competing policy, `R6`).

## 3. Programmatic Speech-Act Gate

Stop / Refuse before acting if:

- Uncommitted or undocumented product code or drifted specs already exist on disk (redirect to `/smard-agent-flow:retrofit`);
- Any step attempts to create a repository, alter Git remotes, change visibility, grant permissions, select a `LICENSE`,
  install skills or MCPs, enable CI, or execute `scripts/bootstrap-smard-repo.ps1` without explicit human authorization
  (`AGENTS.md`, Boundaries; `RULES.md` R1, R3, R8);
- A proposed constitution attempts to replace `RULES.md`, `METHODOLOGY.md`, or `INTENT.md` (`RULES.md` R6), marks a
  draft `in force` without a human `12-DOCUMENTARY-RATIFICATION.md` receipt, classifies a post-ratification byte edit as
  "merely editorial" unilaterally, self-injects `resume` / `approve` (`RULES.md` R3), or files an ADR for an instance
  defect instead of `22-CONFORMANCE-CHECKUP.md` and `23-BUG-TRIAGE-LEDGER.md` (`RULES.md` R12);
- Visual or code baselines omit `RULES.md` R7/R11 founding checks: `data-smaf-audience` neutral zero-neon commercial UI
  boundary (`F3-a`), table cell ceiling (`<= 28` words / `<= 200` chars, `F3-b`), sticky `14px..24px` (`2px` step) bar
  (`F3-c`), SOTA human comments with `#![deny(missing_docs)]` in Rust plus semantic check (`F6-a`), `<= 50` effective
  LOC/function AST ceiling (`F6-b`), or zero mutable global state / generic `AppState` / `static mut` (`F6-c`).

## 4. Epistemic Discipline and Verification Oracle

Mark every obligation, capability state, and principle derivation with explicit four-tier provenance:

- `[operator-ratified: "<verbatim quote>"]` — ownership, visibility, license, or rule expressly decided by the human;
- `[verified-this-run: <cmd> -> <out>]` — remotes, hooks, manifests, or files verified directly on disk this turn;
- `[carried-forward from <src>]` — principle or policy derived from an identified canonical document;
- `[inference — draft pending human ruling]` — proposed applicability state awaiting human decision (`fill-before-waive`).

**Verification oracle (cross-platform `pwsh` and POSIX):** confirm every written draft is UTF-8 without BOM with
`state: "draft"` until ratified; when deterministic bootstrap was explicitly authorized and run, verify
`git config --get core.hooksPath`, `python -I -B scripts/check_guardrails.py`, `python -I -B spec_governor/indexer.py`,
and `python -I -B spec_governor/v090_guards.py` exit `0` against real workspace state.

Operator input: $ARGUMENTS
