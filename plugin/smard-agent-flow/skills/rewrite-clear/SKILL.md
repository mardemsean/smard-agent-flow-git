---
name: rewrite-clear
description: Use when the operator writes "Esclareça!" alone or "Esclareça:" followed by a text, quote or attachment; when he asks for simplified technical english, STE, or a plain technical rewrite; or when he says a reply is alien, jargon or unreadable.
argument-hint: "[Esclareça! | Esclareça: <text>]"
---

# /smard-agent-flow:rewrite-clear

A human co-enunciator cannot meaningfully deliberate upon, contest, or ratify what an agent has
buried inside opaque jargon, dense noun clusters, passive evasions, or inflated filler (`RULES.md`
R2, R3, R11). Across every stage from raw human Discomfort and `INTENT.md` through architectural
rulings, signed execution mandates, and delivered software as a Social Object, `"Esclareça!"`
invokes an immediate right to intelligible accountability. `:rewrite-clear` rewrites one target
text under ASD-STE100 Simplified Technical English (Part 1 writing rules only), proves mechanical
conformance through `scripts/ste_check.py` rather than model impression, and pairs the result with
a sentence-aligned literal Portuguese translation.

Paths in this file resolve relative to this skill's directory
(`${CLAUDE_PLUGIN_ROOT}/skills/rewrite-clear/` when packaged).

## Protocol navigation (anaphora & cataphora)

- `◄──` **Upstream anaphora:** Triggered on demand from any active protocol stage (`:start-flow`
  through `:handoff-ledger`) the moment the operator writes `"Esclareça!"` or asks for a plain
  technical rewrite.
- `──►` **Downstream cataphora:** Mutates no repository document and grants no approval (`RULES.md`
  R3); once verified clarity is delivered, control returns cleanly to the interrupted dialogue or
  `12-DOCUMENTARY-RATIFICATION.md` gate so the human can judge the commitment in plain sight.

## Stop / Refuse before acting if

- `scripts/ste_check.py` has not been executed to exit `0` (or explicit `errors=E (all kept)`
  limited strictly to technical names and single-word quoted strings), or `--align` has not exited
  `0` on `en.md` and `pt.md`.
- Any prose claims a word is "approved" or "not approved" under an unshipped Part 2 dictionary,
  alters a closed-list exempt token, fetches external CDN scripts, or treats the clarity rewrite
  itself as ratifying a pending proposal (`RULES.md` R3).
- Spoken or chat summaries violate `RULES.md` R11 `F4`: keep one graphic sentence per idea (`11..15`
  words ideal, max `25` words — empirical formulation by Sean Mardem engaging only the general
  processing-effort principle of Relevance Theory by Sperber & Wilson, 1986/1995), isolate any
  question on the final line, and strip inline `U+0060` backticks before TTS synthesis (distinct
  from Portuguese grammatical crase). Verify contract alignment via
  `python -I -B spec_governor/v090_guards.py` when active.

## Trigger and source

| Operator writes | Source text |
| --- | --- |
| `Esclareça!` alone | The assistant's previous reply, whole |
| `Esclareça: <text>` | That text |
| `Esclareça:` with a quote or an attachment | The quoted or attached text |

### Pre-Edit Authority Clarification (`specs-explain`)

When the operator asks for a plain explanation before approving file edits (or passes output from `specs-explain`), rewrite the resolved `.sdd` authority boundaries (`Owns`, `Can modify`, `Forbids`, and conflict flags) into plain short sentences stating what will change, what remains protected, and why the edit is authorized — without inventing missing authority or altering any path literal.

The source may be English or Portuguese. A Portuguese source goes `pt → STE en → literal pt`, so
the final Portuguese differs from the original wording; the header states this pipeline (see Output
recipe).

## Read before acting (mandatory)

1. `reference/ste-rules.md` — the Part 1 rules, paraphrased, tagged `[mechanical]` or `[judgment]`.
2. `reference/approved-words-policy.md` — the word rule used in place of the dictionary.

## Word policy (explicit)

This skill does NOT ship the STE dictionary (Part 2, a copyrighted ASD work). Never claim that a
word is "approved" or "not approved"; nobody in the session can check it. Apply the substitute rule
instead: use the simplest common English word, one meaning per word, the same word for the same
meaning throughout; keep technical nouns and verbs short and constant; never use a technical noun
as a verb. A word you doubt is replaced by a simpler common word, not left with a note.

## Exemptions (never altered in either block)

File paths, URLs, identifiers, commit hashes, command lines, code spans and fenced blocks, quoted
strings (one word, rule 8.6), proper names, and the protocol's epistemic provenance markers
(`[operator-ratified: "<quote>"]`, `[verified-this-run: <cmd> -> <out>]`,
`[carried-forward from <src>]`, `[inference — draft pending human ruling]`). Copy them byte for byte
into both blocks and rewrite only the prose around them so an inference is never promoted to a
verified fact during clarification.

## Procedure (every step is required)

1. **Count the source.** Save the source to `SRC.md` in the session's scratch directory before
   counting. `N` = words of the source with fenced code blocks and inline backticks excluded,
   budget = `floor(1.2 × N)` (uses `\x60` for backticks so Windows `pwsh` and POSIX shells run the
   exact line identically):
   ~~~
   python -I -B -c "import math,pathlib,re; t=re.sub(r'(?ms)^[ \t]{0,3}(\x60{3,}|~{3,})[^\x60\r\n]*\r?\n.*?(?:^[ \t]{0,3}\1[\x60~]*[ \t]*(?=\r?$)|\Z)',' ',pathlib.Path('SRC.md').read_text(encoding='utf-8')); n=len(re.sub(r'(\x60+)(?!\x60).*?(?<!\x60)\1(?!\x60)',' ',t).split()); print(f'N={n} budget={math.floor(1.2*n)}')"
   ~~~
2. **Write the English STE block** to a scratch file `en.md`. Split sentences when a rule needs it;
   never add content, examples, headings or comments that the source does not have. Keep the
   source's paragraph and list structure, but split a source paragraph when rule 6.6 (more than 6
   sentences) or rule 5.1 or 6.3 requires it.
3. **Check, fix, repeat.** Run `python -I -B scripts/ste_check.py en.md --mode auto` (add
   `--allow w1,w2` only for `-ing` technical names or bare single-slash relative path tokens). Read every finding. Fix it, or
   keep the flagged form only when it is a technical name, exempt path, or quoted string, and record it for the
   footer. Repeat until exit 0, or until every remaining error is a recorded kept form. Exit 2
   means a usage or I/O error; fix the call, never skip the step.
4. **Check the budget.** `M` = words of `en.md`, computed with the same `python -I -B -c` command
   as step 1 (reading `en.md`). If `M` > budget, shorten (merge back splits, drop repetition of the
   source's own words), then rerun step 3. If the budget still cannot be met, deliver the blocks
   anyway (the operator asked for a clarification) and add the footer line
   `budget: exceeded (M > 1.2 × N)` with the rule that forced the growth, usually 5.2 (one
   instruction per sentence) or 5.1 (length).
5. **Translate literally** to `pt.md`: sentence by sentence, same order, same paragraphs and lists
   as the STE block (not the source), same numbering. One English term maps to one Portuguese term
   throughout; keep a term list while you translate. No restyling into natural Portuguese; stiff
   sentences are expected. A technical term the operator himself uses stays in his form.
6. **Align.** Run `python -I -B scripts/ste_check.py --align en.md pt.md` until exit 0. A
   misalignment is fixed in `pt.md`, never by changing `en.md` structure after step 3.
7. **Choose the surface** (see Surface conditional) and emit the Output recipe.

## Output recipe (fixed, in this order)

```
STE (ASD-STE100 Part 1, no dictionary) — source: <language>, <N> words → <M> words
<English STE block>
Português literal
<Portuguese block>
<footer, at most three lines>
```

- `<language>` is `English`, or `Portuguese (pt → STE en → literal pt)`.
- The header and the line `Português literal` are copied as written. Add no other headings,
  dividers, labels or comments, in any language.
- Footer line 1: `kept: <RULE> '<form>' — technical name|quoted string; ...`, or `kept: none`.
- Footer line 2: `ste_check: errors=0 info=K; align: ok`. When kept forms remain, write
  `errors=E (all kept)` in place of `errors=0`.
- Footer line 3 (only when needed): the budget line from step 4 and the artifact pointer, joined by
  `"; "` when both apply.

## Surface conditional

Count the characters of the two blocks together.

- `≤ 3,000` characters: the whole recipe goes in the chat reply.
- `> 3,000` characters: the chat reply carries only the header and the footer; the two blocks go to
  a self-contained, zero-CDN offline HTML5 artifact page rendered directly in the session's scratch
  or artifact directory:

1. `<!doctype html>`, `<meta charset="utf-8">`, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`, responsive `<meta name="viewport">`, and `<title>STE Rewrite</title>`.
2. Inline CSS tokens on `:root` (dark-first with `@media (prefers-color-scheme: light)` parity) and zero external stylesheets.
3. `body` with explicit high-contrast background/foreground, `19px` base type (`>= 18px` floor), and `1.6` line height.
4. Main container with `16px` side gutter, readable column measure (`<= 72ch` per column), and zero horizontal overflow.
5. Zero `<script>` tags (external or inline), zero inline event-handler attributes (`onclick`, `onload`, `onerror`), zero external CDNs, and zero runtime network fetches — 100% static offline HTML5 + CSS.
6. The verbatim Output recipe header banner placed at the top of `<main>`.
7. Responsive CSS Grid (`grid-template-columns: 1fr 1fr` above `900px`, stacked single column at or below `900px`) aligning `"STE English"` and `"Português literal"`.
8. Semantic sections for `"STE English"` and `"Português literal"` preserving paragraph and list order one-to-one.
9. Monospace `<pre>` and `<code>` blocks preserving the logical text of every exempt token, path, and command while strictly HTML-entity escaping all source-derived and generated text (`&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`, `"` -> `&quot;`, `'` -> `&#39;`) across every HTML text node and attribute — never interpolate raw unescaped input into the artifact DOM.
10. The verbatim Output recipe footer placed at the bottom of `<main>`.

## Quick reference: the ten most frequent mechanical violations

| Checker rule | Violation | STE-conformant form |
| --- | --- | --- |
| COLON | Colon inside a sentence ("The result was clear: it failed.") | Colon only before a list; else write two sentences ("The result was clear. It failed.") |
| SLASH | Slash between words ("and/or", "read/write") | Write the words out ("read and write", "A, B, or both") |
| 3.5 | -ing form as a verb or noun ("after copying") | A finite verb ("after you copy"); `--allow` only for technical names |
| 8.1 | Semicolon | Two sentences |
| PAREN | Parentheses in a procedural sentence | A separate sentence or a note |
| 4.3a | List item that starts with a lowercase letter | Capital letter at the start of each item |
| 3.6 | Passive voice in a procedure ("the file is removed") | Active imperative ("Remove the file.") |
| 5.2 | Two instructions in one sentence | One instruction per sentence |
| 5.1 / 6.3 | Sentence over 20 words (procedure) or 25 words (description) | Split at the logical joint; keep the content |
| 4.2a | Contraction ("don't", "it's") | Full form ("do not", "it is") |

## Common mistakes

- **Believing STE was applied without running the checker.** Without `ste_check.py` in the loop,
  rewrites retain mechanical errors while adding sentences. Running `python -I -B scripts/ste_check.py`
  to exit 0 is the proof.
- **Inflating volume.** The English block has a hard budget of `1.2 × N`. Splitting is allowed;
  adding content is not. An exceeded budget is reported in the footer, never hidden and never a
  reason to withhold blocks.
- **Approving words from memory.** No Part 2 dictionary is shipped; never label words "probably
  unapproved" and leave them — apply the substitute rule.
- **Mixed-language headers.** Extra headings or labels break the fixed recipe; use only the header
  line and `Português literal`.
- **Posting very long blocks in chat.** Above 3,000 characters of blocks, chat gets header and
  footer only; blocks go to the offline HTML5 artifact page.
- **Deciding exemptions case by case.** The exemption list is closed and applies identically to
  both blocks.

## What this skill does not do

- It does not judge the source's content or add opinions after the blocks.
- It does not ship, cite or reproduce the STE Part 2 dictionary, nor fetch external CDN assets.
- It does not commit, push or edit files outside the session's scratch or artifact directory.
