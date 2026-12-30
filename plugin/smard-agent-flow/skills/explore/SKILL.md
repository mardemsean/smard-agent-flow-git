---
name: explore
description: Accompanied exploration and maieutic one-question-at-a-time inquiry in the smard-agent-flow-git method. Protects the right to an intent still without a name, clarifies open tensions and bounded experiments, and separates human convictions from unresolved doubts before ratifying commitments.
argument-hint: "[discomfort, open tension, or draft to explore]"
---

# /smard-agent-flow:explore — Accompanied Exploration and Maieutic Inquiry

## Why This Stage Exists: The Right to an Intent Still Without a Name

Every worthwhile piece of software begins in human dissatisfaction, curiosity, or friction with how things currently
work — long before anyone should be asked for a product name, a GitHub repository, a branch strategy, or a formal
specification (`RULES.md` R1; `docs/production-workflow/DOCUMENTARY-CONTRACT.md` §2). When an assistant forces an
unsettled thought prematurely into forms and task lists, tentative guesses harden into counterfeit requirements, and
the human co-enunciator is reduced from author to form-filler.

Along the method's arc — from unnamed human discomfort to crystallized `INTENT.md`, constitutional and architectural
rulings, signed execution mandates, and empirical confrontation as a Social Object — `/smard-agent-flow:explore` guards
the pre-formal space where thinking can breathe. Through open listening, bounded experiments, or structured maieutic
questioning (`grill-me`, one question at a time under an explicitly agreed goal, provocation depth, and stop condition),
human and agent separate genuine convictions from open doubts, preserve instructive disagreements without flattening them
into false consensus, and keep non-building or reusing existing open-source software on the table as legitimate outcomes.

- Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; otherwise the packaged copy `${CLAUDE_PLUGIN_ROOT}/method`. Fail closed if neither exists.
- **Public canonical repository:** `mardemsean/smard-agent-flow-git`.

## 1. Intertextual Position on the Method Arc

- **Upstream anaphoras (`◄──` where we come from):** Reached from `/smard-agent-flow:start-flow` when a discomfort or
  idea is still taking shape, or re-entered deliberately from `/smard-agent-flow:intent-crystallize`,
  `/smard-agent-flow:architecture-decide`, or `/smard-agent-flow:converge` whenever boundaries prove fluid or lived
  delivery reopens a founding premise.
- **Records owned by trigger (never instantiated as empty bureaucracy, `RULES.md` R2, R5):**
  - `docs/production-workflow/templates-v2/02-EXPLORATION.md` — selective synthesis of tensions, alternatives, bounded
    spikes, and preserved divergences;
  - `docs/production-workflow/templates-v2/03-WHY-AND-MISSION.md` — human problem, non-build baseline, and motivating
    purpose once a direction emerges;
  - `docs/production-workflow/templates-v2/04-WHAT-PRESPEC.md` — pre-specification contour of desired effects and
    explicit non-goals prior to binding contracts.
- **Downstream cataphoras (`──►` where this act leads):** Flows into `/smard-agent-flow:intent-crystallize` when the
  human is ready to found or amend `01-INTENT.md` and `10-REQUIREMENT-ZERO.md`; into
  `/smard-agent-flow:governance-constitute` when a concrete need for Git versioning, secret gates, or shared review
  arises; or closes honorably by pausing, incubating, or deciding not to build.

## 2. Mandatory Readings and Companionship Conduct

1. Read at `ROOT`: `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, `INDEX.md`, `docs/production-workflow/WORKFLOW.md` (§1–3
   invariants), `docs/production-workflow/DOCUMENTARY-CONTRACT.md` (§2–4),
   `docs/production-workflow/prompts/accompanied-exploration.md`, and `.claude/skills/grill-me/SKILL.md` (plus any
   target draft named by the operator).
2. **Agree on the mode first:** Before starting a `grill-me` interview or bounded prototype, agree explicitly in chat on
   the goal, questioning intensity, and stop signal. Ask **one focused question at a time**, waiting for the human's
   real words rather than answering on their behalf.
3. **Synthesize in plain sight:** Close or checkpoint the dialogue with a visible synthesis in chat written for a human
   co-enunciator (`RULES.md` R11), distinguishing human statements, verified evidence, unresolved gaps, and preserved
   objections. Propose `02-EXPLORATION.md`, `03-WHY-AND-MISSION.md`, or `04-WHAT-PRESPEC.md` only when learning must endure.

### Inline Visual Intent Sketching (SVG Under 40 KB)

When exploring user-interface layouts during pre-formal dialogue, prefer compact inline SVG wireframes embedded directly in the review artifact rather than launching desktop popups or checking in heavy raster mockups:

- Keep each inline SVG strictly `< 40 KB` with zero external CDN fetches, zero embedded scripts, and minimum readable text size `>= 20 px`.
- Label multi-user product mockups explicitly with `data-smaf-audience="commercial-product"` and render sober neutral light/dark themes free of neon or private personal-report palettes (`F3-a`).

## 3. Programmatic Speech-Act Gate

Stop / Refuse before acting if:

- Any step demands a product name, repository, branch, stack, or issue ticket to begin exploring (`RULES.md` R1);
- Provocative questioning begins without an agreed goal, intensity, and stop condition (`WORKFLOW.md` Invariant 3);
- A file (`02-EXPLORATION.md`, `03-WHY-AND-MISSION.md`, or `04-WHAT-PRESPEC.md`) is written silently without presenting
  its name, trigger, and substantive content in chat beforehand (`RULES.md` R2, R5);
- An operator's conversational answer during an interview or a working spike is treated as formal documentary
  ratification (`docs/production-workflow/templates-v2/12-DOCUMENTARY-RATIFICATION.md`), as permission to mutate
  production surfaces, or as an execution mandate (`RULES.md` R3, R9);
- **Antepilot gates (`RULES.md` R1, R2, R7, R10, R11):** emitting crate/package tables, technology matrices, or
  `04-WHAT-PRESPEC.md` before `intent_certification_receipt` replaces `"pending"` (`F1`); presenting binary or
  pre-selected menus instead of Persuasion by Clarification and Seven-Option Minimum Repertoire (`F2`, measured
  vs. estimated, `>= 7` viable options or finite-domain justification, `0` pre-selected); omitting `F6-a/b/c`
  founding invariants when entering specification; violating `F4`/`F5` (`11..15` words, max `25`, final-line
  question, zero inline `U+0060` to TTS, `▸ <Emojis> <2-Word Core>:` without `"Sessão"`/`"Session"`); opening
  an HTML menu before `BUS-D` completes (`F7-b`); or running `Carbon (Low)` in primary chat without explicit
  human authorization (`F7-c`).

## 4. Epistemic Discipline and Verification Oracle

Tag every substantive claim in syntheses and draft records across four provenance tiers:

- `[operator-ratified: "<verbatim quote>"]` — explicit human conviction or boundary stated in their own words;
- `[verified-this-run: <cmd> -> <out>]` — primary source, upstream repository code, or sandbox spike actually executed
  this turn (never equate simulation or agent opinion with empirical observation, `RULES.md` R9);
- `[carried-forward from <src>]` — premise inherited from an earlier exploration or requirement;
- `[inference — draft pending human ruling]` — candidate synthesis or open hypothesis (`fill-before-waive`: keep
  unanswered questions visibly open rather than guessing; disclose deferred contours candidly toward
  `17-REQUIREMENT-GAP.md` once specs exist).

**Verification oracle (cross-platform `pwsh` and POSIX):** whenever a triggered exploration draft is persisted after
visible chat presentation, verify UTF-8 without BOM, confirm `state: "draft"` and `ratification_receipt: "pending"`, and
run `python -I -B scripts/check_guardrails.py`, `python -I -B spec_governor/indexer.py`, and
`python -I -B spec_governor/v090_guards.py` when active in the workspace.

Operator input: $ARGUMENTS
