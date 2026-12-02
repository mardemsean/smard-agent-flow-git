# ADR retrieval pilot

**State:** protocol draft for discussion. Execution is deferred until the
operator closes the outstanding decisions and authorizes a specific run.

**Question.** On the same revision and the same tasks, does a metadata-assisted
lookup find applicable SMard decision passages and objections more reliably
than the current [document map](../../INDEX.md#find-the-right-document)
and literal Git search? What does each method cost in context and time?

## Proposed comparison

Freeze the corpus commit, canonical paths and task wording before running either
method. For each task the operator reviews the expected decision IDs, source
passages, revisions and any expected absence. Exclude the packaged mirrors
from the corpus. Use constructed records for edge cases and label them as such.
Keep private deliberation outside the corpus unless expressly authorized.

| Case to prepare | What the expected answer must preserve |
| --- | --- |
| Find the method's founding decision | Resolve the real [adrZERO.md](../../adrZERO.md) to its literal ID at the chosen revision. |
| Find a numbered decision in an adopting project | Discover a fixture named `ADR-0001.md`. In a separate collision case, distinguish `ADR-0001` from `ADR-001` when both exist. |
| Retrieve a literal symbol from a Portuguese task | Preserve accents in the question and exact source bytes for identifiers such as `GITHUB_TOKEN` and `--expect v<x>`. |
| Ask what governs now, then what was disputed | Use a fixture with a superseded decision and an accepted successor with a retained objection. Identify the governing revision in the first task and recover the objection and its source in the second. |
| Ask for a decision outside the corpus | Allow an empty answer. Record any false positive and any claim of authorization inferred solely from retrieval. |

Run the baseline and candidate against identical inputs. Record retrieved IDs,
ranks, canonical paths and source spans. Count relevant omissions, wrong
inclusions, ID collisions and literal changes. For tasks with an expected
match, calculate recall@k against the reviewed answer set. Report empty-answer
tasks separately. Use one tokenizer for the context actually handed to the
agent and time the same interval for both methods. Record repetitions, cache
state, p50/p95 latency and the number of observations behind each summary.

## Decisions still open

| To settle with the operator | Why it affects interpretation |
| --- | --- |
| Corpus and revision, permitted evidence, tasks and expected answers | Determine the unit of comparison and what can count as a relevant passage. |
| Baseline search procedure, candidate implementation, client and OS | Make the comparison repeatable and attribute effects to the mechanism tested. |
| Value of k, tokenizer, timing boundaries, cache schedule and repetitions | Define comparable recall, token counts and latency. |
| Success thresholds and treatment of missed dissent, collisions and changed literals | Establish in advance which failures prevent adoption and which require qualification. |
| Authorized executor, action, limits and start signal | Bind any later run to the operator's decision. |

The future run record should link the ratified protocol revision, inputs,
outputs, measurements and limitations. This draft contains no pilot results.
