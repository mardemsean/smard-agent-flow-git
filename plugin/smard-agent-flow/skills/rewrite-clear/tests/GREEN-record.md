# GREEN record — rewrite-clear (2026-10-24, Sonnet with SKILL.md loaded)
MACHINE PAYLOAD. N=837 is the code-excluded count (`sed '/^```/,/^```/d; s/`[^`]*`//g' | wc -w`). Independent scoring by the controller with scripts/ste_check.py (50-case initial baseline; expanded to 61-case cross-platform suite in this release, ALL PASS).

| text | RED errors (STE block) | GREEN errors | align | words src→en (budget 1.2×) | chars both blocks | route |
|---|---|---|---|---|---|---|
| A (en, agent report) | 23 | 2 — both on one verbatim quoted string, declared in footer | ok (43 ¶) | 837→952 (≤1004) | 14,763 | artifact page |
| B (pt, README explanation) | 9 | 0 | ok (6 ¶) | 281→324 (≤337) | 3,968 | artifact page |

Assertions A1–A12 of tests/test_skill_green.md: pass, except that A.en.md exits 1 with 2 kept errors (footer `errors=2 (all kept)` as the skill allows).
REFACTOR items found during initial 2026-10-24 RED->GREEN pass (both subsequently implemented and verified in the shipped `scripts/ste_check.py`): (1) checker counted words inside a double-quoted string for 5.1/5.2 — rule 8.5 says a quoted string is one word (`count_words` and `mask_quotes` now collapse double-quoted strings to one word `Q` and exempt quoted content); (2) SKILL.md said both "keep the source paragraph structure" and "split paragraphs over 6 sentences (6.6)" — resolved: the PT block mirrors the STE block's structure while the STE block splits over-long source paragraphs.
