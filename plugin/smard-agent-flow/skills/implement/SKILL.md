---
name: implement
description: Executes a bounded segment of tasks under a ratified SPECS-TASKS-BRIDGE mandate with Red-Green positive and negative verification and deterministic pre-commit and PR guardrails, strictly upon explicit invocation by the human operator.
argument-hint: "[ratified bridge and bounded segment to execute]"
disable-model-invocation: true
---

# /smard-agent-flow:implement — Disciplined Craftsmanship Under Bounded Autonomy

Every earlier act on the methodological arc — *Unnamed Discomfort -> Crystallized `INTENT.md` ->
Constitutional & Architectural Rulings -> Signed Mandate -> **Deterministic Red-Green Execution** ->
Empirical Confrontation as a Social Object* — unfolds in the medium of deliberation, constitutional
framing, and documentary proposal. Even a saved specification or task list remains a proposal until
a human co-enunciator ratifies its exact bytes (`RULES.md` R3).

`:implement` is the sole skill in `mardemsean/smard-agent-flow-git` locked behind explicit human
invocation (`disable-model-invocation: true`). Crossing from deliberative text into code mutation
without an explicit human command and a ratified mandate (`docs/production-workflow/templates-v2/18-SPECS-TASKS-BRIDGE.md`
paired with `docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`) is the exact
boundary failure through which unsupervised agents damage repositories, silently rewrite product
intent, and mistake activity for progress. Once the human operator explicitly authorizes a bounded
slice, `:implement` protects disciplined craftsmanship under bounded autonomy (`RULES.md` R4, R7):
the agent makes reversible local choices without prompt fatigue, proves every behavioral change with
Red-Green evidence, and halts only the affected slice when reality exposes a conflict of intent.

## Method Root & Canonical Readings

Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. If neither exists, report the missing method root and stop. Read:

1. `RULES.md` (`R3`, `R4`, `R6`, `R7`, `R8`, `R11`, `R12`), `AGENTS.md` (*Alter deterministic execution*), and `docs/production-workflow/WORKFLOW.md` (mandate and interruption rules).
2. The target project's ratified `18-SPECS-TASKS-BRIDGE.md`, its byte-exact `12-DOCUMENTARY-RATIFICATION.md` receipt, active single-decision `ADR-00X-<slug>.md` rulings (`docs/production-workflow/templates-v2/14-ADR-MADR.md`), and the candid `REQUIREMENT.md` horizon (`docs/production-workflow/templates-v2/17-REQUIREMENT-GAP.md`).
3. `docs/production-workflow/templates-v2/19-DETERMINISTIC-GUARDRAILS.md`, `docs/production-workflow/templates-v2/20-PULL-REQUEST-TEMPLATE.md`, `docs/production-workflow/SPECKIT-ADAPTATION.md`, and the altered area's manifests, technical contracts, and existing tests.

## Programmatic Gate (Stop / Refuse before acting if)

- **Missing explicit human invocation (Cross-Harness Imperative Lock):** Non-Claude harnesses (Antigravity, Codex, Kimi Code, Muse Code) may not enforce `disable-model-invocation: true` at the skill-loader layer. Inspect the current conversation first: *If the human operator did not explicitly invoke `:implement` (or issue a direct execution mandate naming the ratified bridge segment) in this conversation, STOP immediately and ask the operator to authorize execution.*
- **Unratified or post-ratification-edited mandate (`RULES.md` R3):** No ratified `18-SPECS-TASKS-BRIDGE.md` with a matching byte-exact `12-DOCUMENTARY-RATIFICATION.md` (`SHA-256`) exists, or any byte of the bridge or governing spec changed after ratification without a fresh human ratification (never classify a post-ratification edit as "merely editorial" on your own).
- **Scope, assurance, or engine-verdict breach (`RULES.md` R3, R4):** The requested slice exceeds the authorized paths, cost, timeout, or attempt limits in the mandate; the active assurance mode restricts execution to assisted drafting; or an operation would send `resume`/`approve` verdicts or mutate engine control files (`state.json`, `inputs.json`), which belong exclusively to the human operator.
- **Normative-level confusion (`RULES.md` R12):** Execution hits a silent architectural boundary and attempts to improvise policy in code or file an ADR for an instance bug, rather than routing rule-level gaps to `:architecture-decide` and instance defects to `22-CONFORMANCE-CHECKUP.md` and `23-BUG-TRIAGE-LEDGER.md`.
- **Visual or founding code invariant breach (`RULES.md` R7, R11):** Generated UI omits `data-smaf-audience` commercial neutral zero-neon styling (`F3-a`), violates cell ceilings (`<= 28` words / `<= 200` chars, `F3-b`) or sticky `14px..24px` (`2px` step) bar (`F3-c`), or source code omits SOTA human comments (`F6-a`, `#![deny(missing_docs)]` in Rust + semantic check), exceeds `50` effective LOC/function AST ceiling (`F6-b`), or introduces mutable globals / generic `AppState` / `static mut` (`F6-c`).

## Architectural & Deterministic Execution Flow

1. **Resolve Governing Specs and Atomic ADRs:** When `spec_governor/` exists in the repository, run `python -I -B spec_governor/resolve.py --path "<target>"` (portable across Win32 `pwsh` and POSIX shells, quoting `"<target>"` so paths with spaces or shell metacharacters stay a single argument) for every touched path so all governing specifications and active atomic ADRs are loaded into context before editing code.
2. **Execute Strictly via Red-Green-Refactor (`RULES.md` R7):** For bugfixes, reproduce and witness the failing assertion or contract violation first (`Red`) before writing the repair (`Green`). For behavioral additions or changes, write and execute proportional positive and negative test coverage validated against primary sources or independent real oracles (Anti-SCAR: never validate solely against a self-authored mock, and never present an unexecuted test as evidence).
3. **Honor Deterministic Pre-Commit & Micro-PR Guardrails (`19-DETERMINISTIC-GUARDRAILS.md`):** Commit and prepare Pull Requests (`docs/production-workflow/templates-v2/20-PULL-REQUEST-TEMPLATE.md`) strictly under `python -I -B scripts/check_guardrails.py` (micro-PR budgets of `<= 20` reviewable files and `<= 800` changed lines, thin-adapter AST ceilings, append-only ledger protection, and zero `.txt` documentation files), pass `gitleaks git . --redact` with zero leaks, and clear automated dual Code + Security review (`scripts/dual_reviewer.py`, or `scripts/codex_dual_reviewer.py` on legacy-bootstrapped hooks). Passing `--no-verify`, mutating hook scripts, or weakening assertions is permanently forbidden.
4. **Preserve Surgical Interruption & Lifecycle Separation (`RULES.md` R4, R8):** Upon a material conflict with `01-INTENT.md`, a new operational risk, or a scope boundary, halt **only** the affected slice while continuing independent authorized tasks. Keep commit, Pull Request, review, merge, and deploy strictly separate (`R8`); version completed working rounds on dedicated feature branches when authorized without mutating production surfaces.

## Intertextual Links in the Protocol

| Direction | Connected Protocol Chapters & Canonical Records |
| :--- | :--- |
| **Upstream Anaphoras (`◄──`)** | Receives its ratified coverage map and bounded mandate from **`:contract-sign`** (`18-SPECS-TASKS-BRIDGE.md` + `12-DOCUMENTARY-RATIFICATION.md`) after alignment by **`:audit`** (grounded in `:intent-crystallize` and `:architecture-decide`). Step back when execution exposes an unratified contract delta or missing rule. |
| **Downstream Cataphoras (`──►`)** | Hands verified commits, test transcripts, and micro-PRs (`20-PULL-REQUEST-TEMPLATE.md`) to **`:converge`** for empirical confrontation (`21-LEARNING-DELIVERY.md`), round checkup (`22-CONFORMANCE-CHECKUP.md`), and triage (`23-BUG-TRIAGE-LEDGER.md`), or to **`:handoff-ledger`** / **`:coordinate`** if the session ends mid-mandate. |

## Epistemic Discipline

Tag every material claim in your execution summary and PR body using four-tier provenance:
- `[operator-ratified: "<verbatim quote>"]` — explicit execution authorization, scope bounds, or reservations from the human co-enunciator.
- `[verified-this-run: <cmd> -> <out>]` — real Red-Green test runs, `resolve.py` outputs, guardrail checks, and secret scans executed in this session.
- `[carried-forward from <src>]` — clauses inherited from `18-SPECS-TASKS-BRIDGE.md`, `17-REQUIREMENT-GAP.md`, or active `ADR-00X` rulings.
- `[inference — draft pending human ruling]` — mid-execution discoveries or follow-up proposals awaiting human judgment.

Apply `fill-before-waive`: run the pertinent verification suite before requesting any scoped exception,
and disclose candidly against `17-REQUIREMENT-GAP.md` (`REQUIREMENT.md`) what still separates the
verified slice from `01-INTENT.md`.

## Verification Oracle

Execute the pertinent checks in Win32 `pwsh` or POSIX `sh` before claiming a slice is complete:

```text
python -I -B spec_governor/resolve.py --path "<target>"      # when spec_governor/ exists in the target repository
<target-area-test-command>                                    # witness Red failure first on fixes, then Green pass
python -I -B scripts/check_guardrails.py --ci                 # when provisioned: enforces <= 20 files and <= 800 changed lines
python -I -B spec_governor/v090_guards.py                      # enforces F1-F7-c code, UI, dialog, and session invariants
python -I -B scripts/dual_reviewer.py --stage pre-push        # or scripts/codex_dual_reviewer.py when provisioned
gitleaks git . --redact                                       # confirms zero credential or secret leaks
```

Report in chat: (1) authorized slice executed, (2) Red-Green positive and negative checks actually run
with exit codes, (3) deterministic guardrail and dual-review verdicts, and (4) open risks or remaining
`REQUIREMENT.md` horizon.

Operator input: $ARGUMENTS
