---
description: Entry doorway to the smard-agent-flow-git method (Discomfort -> INTENT -> Social Object). Resolves the canonical method ROOT and delegates routing to /smard-agent-flow:start-flow without redefining policy.
---

# /smard-agent-flow — Doorway to the Method

Anyone opening this file on GitHub or invoking `/smard-agent-flow` in a session should see immediately why this doorway
stays brief. When an entry command rewrites governance rules in miniature, the copy soon drifts from its canonical source
(`RULES.md` R6). This command therefore holds no parallel policy: it locates the method repository on disk and hands
orientation immediately to `/smard-agent-flow:start-flow` (`skills/smard-agent-flow/skills/start-flow/SKILL.md`), which
inspects real project maturity along the arc from unnamed discomfort to `INTENT.md` and software tested in social use.

Public canonical repository: `mardemsean/smard-agent-flow-git`.

## 1. Resolve `ROOT` and Delegate (First Match Wins)

1. **Loaded plugin router:** When the plugin skill `smard-agent-flow:start-flow` is active in the harness, invoke
   `/smard-agent-flow:start-flow` directly. It resolves `ROOT` from `${user_config.method_repo}` when configured and
   present on disk, falling back to `${CLAUDE_PLUGIN_ROOT}/method`.
2. **Active clone of the method repository:** When the plugin is not loaded and the working directory contains
   `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, `INDEX.md`, and `docs/production-workflow/`, set `ROOT` to the current
   working directory (as in local or cloud sessions of `mardemsean/smard-agent-flow-git`) and read
   `plugin/smard-agent-flow/skills/start-flow/SKILL.md` directly at that `ROOT`.
3. **Installed user plugin directory:** Otherwise inspect `CLAUDE_CONFIG_DIR` (defaulting to `~/.claude`) and read
   `skills/smard-agent-flow/skills/start-flow/SKILL.md`, using `skills/smard-agent-flow/method/` there as `ROOT`.
4. **Fail closed when absent:** If none of those three paths exists on disk, report the missing installation plainly to
   the operator and stop. Never reconstruct method rules from model memory.

## 2. First Reading Order at `ROOT`

1. Read `AGENTS.md`, `METHODOLOGY.md`, `RULES.md`, and `INDEX.md` at `ROOT` in that exact sequence.
2. Surface any material conflict between canonical sources or narrower workspace rules explicitly in chat; never settle
   a normative conflict silently.
3. Follow `/smard-agent-flow:start-flow` when the plugin is loaded (or follow the local `start-flow/SKILL.md` resolved in items 2 or 3 of section 1 above with that `ROOT`) to inspect workspace evidence and open the contract for the action.

## 3. Human Authority and Enunciative Boundaries

- **Document visibly for a human co-enunciator (`RULES.md` R2, R11):** Announce every proposed record's name, purpose,
  trigger, and substantive delta in chat before writing it to disk, in direct human prose free of mechanical filler.
- **Keep drafting separate from ratification (`RULES.md` R3):** A saved file is a draft proposal, never a commitment.
  Never fabricate human approval, infer ratification from silence, green checks, or merges, declare a post-ratification
  byte edit "merely editorial" unilaterally, or inject `resume` / `approve` in the human's place.
- **No unilateral external effects (`AGENTS.md`, Boundaries; `RULES.md` R8):** Never create a repository, publish, alter
  visibility, grant access, choose a license, install skills or MCPs, or enable CI/hooks from a template alone.
- **Candid capability state (`RULES.md` R10):** Automatic pre-compaction hooks and unauthorized executor pilots are not
  active; state real harness limits openly.

Operator input: $ARGUMENTS
