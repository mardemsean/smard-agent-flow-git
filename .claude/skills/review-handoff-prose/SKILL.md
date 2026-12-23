---
name: review-handoff-prose
description: Review the narrative of the SMard Agent Flow handoff after a protocol or upstream change. Use for a readability pass on the Markdown skill or for drift between the source contract and its packaged copy.
---

<!-- doc-audience: ai -->

# Review the handoff narrative

A reader taking over a session needs to recover a decision, its evidence and the work still owed. Read the source in order and try that recovery from one real passage. A sentence earns its place by changing what the reader understands or can verify.

1. From the project root run `python3 .claude/skills/review-handoff-prose/audit.py plugin/smard-agent-flow/skills/handoff-ledger/SKILL.md`. Read each reported passage in context. The scan locates unwritten table preambles and bare document references. Judge claims about meaning against the cited passage at its revision.
2. Choose one improvement and one cleanup supported by the audit. Explain a failure the reader could otherwise miss. For a bare reference, link the exact destination and preserve the lookup precedence of the active method root. Preserve the author's terms and attributed speech.
3. Treat a change to timing, ownership, required artifacts or the COMPLETE verdict as a contract proposal. Identify its source, show the diff to the operator and record its ratification separately. Keep the editorial change identifiable.
4. Reread the passage as the operator judging what was handed over, then as the successor deciding what to do. What would each reader lose if the passage were removed? Can the successor identify its own checkpoint, recover open obligations, and locate the passage supporting each decision? Distinguish a missing record from a negative decision. Attribute a cause only to evidence that tests it.
5. Re-run the scan. Verify modified links and compare canonical documents with their packaged copies. Check `git diff --check` and the applicable project tests. Markdown is the source for this plugin. Use tangle verification only for a target whose source is Org.
6. Publish an authorized iteration on a topic branch. Use a clean index or a separate worktree, stage named paths and inspect the staged diff. Preserve other agents' staged work. Stop after one improvement and one cleanup, within roughly 120 net lines and at most one commit per repository.

Adapted from Jingtao Xu’s [literate-agent](https://github.com/jingtaozf/literate-agent/tree/2ee10f23ce1c6a4dc00c421f3b297ad2208986e9), consulted through the SMard fork of [lp-style-refactor](https://github.com/mardemsean/Epistemic-Driven-Development--literate-agent/blob/2ee10f23ce1c6a4dc00c421f3b297ad2208986e9/skills/lp-style-refactor/SKILL.md). The [phenomena-by-mechanism synthesis](https://github.com/mardemsean/Epistemic-Driven-Development--literate-agent/blob/2ee10f23ce1c6a4dc00c421f3b297ad2208986e9/docs/agent-native-phenomena.org) motivates the checks for reconstruction, citation fidelity and continuity of obligations.
