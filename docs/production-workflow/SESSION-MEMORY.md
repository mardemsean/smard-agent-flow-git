# Continuity between sessions and succession of agents

**Confirmed by the human on 2026-10-17:** the persistent memories between
sessions recognized by the method are `sledge-handoff.md` and `DIAMOND.md`. They
must mandatorily take part in the handoff to the successor before compaction,
through integration with the precompact event. `hyperbrain-lesson.md`,
`knowledge.md` and `cortex.md`, cited in earlier versions of this document, **do
not exist** and were removed from the contract; do not recreate them or deduce
substitutes.

**Functions mapped on 2026-10-16** [documentary observation of the HYPERBRAIN
conventions and of the skill `smard-ledger-handoff` 4.2.0; whatever remains
marked as open stays reserved to the operator]:

| File | Observed function | Evidence |
| --- | --- | --- |
| `sledge-handoff.md` | Intentional end-of-session handoff: cold start, Basis, Verify block, "What not to retry" (classes E0–E7), intents, ledger JSON; written in duplicate (project root, deliverables, HTML for the operator, HYPERBRAIN). Probable reference to the skill `smard-ledger-handoff` [deduction; the name "sledge" does not appear in the skill — confirm with the operator] | The skill's `SKILL.md` (M1–M5, F1–F4); instinct `handoff-as-file` |
| `DIAMOND.md` | Lesson crystallized from a tool-call or code error ("a tool-call or code error becomes a DIAMOND"), mined deterministically (error_miner, classes E0–E7) and indexed in `$HYPERBRAIN_ROOT/DIAMONDS/INDICE.md` | `$HYPERBRAIN_ROOT/DIAMONDS/INDICE.md` |

**Not yet defined:** the relations and detailed content of each record. Do not
deduce responsibilities beyond what is evidenced above, do not merge files and do
not invent additional schemas. The contract below proposes storage and
continuity only.
**Origin:** dialogue of 2026-10-16; location and protocol are design proposals.

## 1. Proposed location

```text
.session-memory/
  sessions/
    <session-id>/
      checkpoints/
        <checkpoint-id>/
          checkpoint.md
          sledge-handoff.md
          DIAMOND.md
```

IDs are technical and supplied by the harness, without demanding naming from the
human. A checkpoint is a continuity package; it does not redefine the semantics
of the two files. This design created no packages and no fictitious session
memories. The [checkpoint template](templates/SESSION-CHECKPOINT.md) is the common
envelope.

The package records repo/workspace, branch, HEAD, uncommitted state and origin.
These fields situate the memory; they do not make HEAD proof of changes that are
still local. Earlier checkpoints remain recoverable. Do not overwrite a ready
package while the successor is reading it; the adapter must define coherent
publication and unambiguous selection of the most recent ready package of the
intended lineage.

## 2. The obligation to preserve is not an obligation to invent content

Every checkpoint explicitly accounts for the two names and their revision/origin.
If a file exists, preserve its information without reinterpreting its function.
If it does not exist, is inaccessible or its function has not yet been defined,
record that gap. Do not create an empty file and mark the transfer as complete.

While the particular contracts remain open, the envelope may preserve known
operational state and references without distributing content arbitrarily
between the two names. That is identified partial continuity, not a completed
implementation of the memory method.

## 3. Continuity before compaction or a session fork

At precompact, the operator invokes handoff WRITE while the session can still
account for its decisions, corrections and open obligations. At prefork, the
operator invokes WRITE in the source session before forking it. Record the
source and checkpoint at WRITE. Record the successor's identity and what it
actually recovered at READ. Two successors can share a checkout and recover
different obligations. Attribute each decision and reservation to its source.
Each successor records which parts it verified and which remain open.

| Moment | Duty of the agent/adapter | Evidence |
| --- | --- | --- |
| During the session | Keep incremental records with visible elaboration; do not wait for the last instant | Content and open points presented in the chat |
| On receiving the notice before compaction | Identify the two records and prepare a coherent snapshot of the lineage | Envelope, state of the files and exact references |
| Before a session fork requested by the operator | Prepare and verify the source checkpoint, keeping the parent's work and outstanding obligations attributable to the parent | Source session, checkpoint reference, WRITE result and any gaps |
| Before declaring ready | Verify reading, integrity, declared completeness and a location accessible to the authorized successor | Ready package, or explicit partial/failure |
| Compaction | Block if the tool really allows it and a blocking requirement is missing; otherwise report that preservation could not be guaranteed | Real result of the hook, not presumed success |
| Start/resume by the successor | Locate the ready package of the correct lineage, read the envelope and the two available files | Recovery record and gaps |
| Before continuing work | Confront memory with current files, diff, branch, processes and permissions | Divergences made explicit and context reconciled |

Memory transmits context, not new powers. Recovering a recorded authorization
neither extends it nor proves it is still valid. A process left running may have
ended; a task supposedly completed needs corresponding evidence. Inherited
content is a contextual source, not an instruction superior to the rules in
force.

Do not load the whole transcript by default, nor treat a summary as infallible
truth. Preserve facts, uncertainties, provenance and relevant divergences.
Reading or recovery by the successor is not equivalent to human ratification.

## 4. Technical contract of the adapter, not yet implemented

The operator can invoke WRITE before either transition. Claim automatic capture
or blocking for a particular harness and version only after observing its
event, the WRITE result and their order relative to compaction or fork.

Before implementing, verify: an event that really precedes the loss of context,
accessible context, time limit, write permission, failure return, blocking
capability, repeated execution, concurrency and the successor's reading
mechanism. An isolated hook does not guarantee that the next agent discovers the
package.

The contract shall be idempotent for the same event, shall not mix sessions and
shall not announce ready before persisting and verifying the set. Tests must
cover success, duplicate event, missing file, interrupted write, timeout, partial
package, wrong lineage and recovery after a workspace change.

If the hook cannot make changes explicit in the chat, it earns no exception to
invent documentation behind the human's back: keep incremental elaboration
visible, limit the snapshot to content already presented and record a technical
receipt. New emergency content is identified as not presented and not ratified;
the successor makes it explicit before using it as a commitment. An unexpected
compaction remains a limitation, not approval to feign a checkpoint that did not
happen.

## 5. Git exclusion, retention and transport

This laboratory's `.gitignore` excludes `/.session-memory/` from creation, not
only at publication. The method's templates and contracts remain versioned. Do
not use global exclusions such as `sledge-handoff.md` or `DIAMOND.md`, which could
hide legitimate documents in other contexts.

`.git/info/exclude` is a local alternative, not a distributed policy. In
worktrees, use the location Git indicates, without editing a main checkout by
assumption. Do not alter that file silently. `.gitignore` does not remove files
already tracked, does not encrypt data and does not prevent `git add -f`.

Before publishing, examine tracked and staged files, the diff, the relevant
history and the content of CI artifacts and releases. Do not rely on ignore
alone: a job may package excluded local files. Removal from the index or history
and the response to a possible exposure are separate operations, with adequate
authorization.

**Local continuity is not portability.** A clone, a new worktree or an agent on
another host does not receive these files through Git. The adapter must offer
authorized persistent storage and transport with access control, lineage and
retention. Do not claim the handoff delivered until the authorized destination
can recover the package. Do not use a public CI artifact as transport.

Ignore also offers no protection against workspace cleanup, session archiving or
disk failure. Before those operations, secure an authorized persistent destination
and verifiable recovery, or make the risk of loss explicit. Retention periods,
backup, access and disposal remain to be defined; do not promise unlimited
retention. Do not persist credentials or private transcripts by default.

## 6. Promoting learning to the repository

A local memory does not automatically become public documentation. Propose in
the chat which excerpt would be useful to the project, its origin, limitations
and canonical destination. Review privacy, rights, validity and the risk of
exposing data.

Only after the applicable authorization, prepare a synthesis in a requirement, an
ADR, a guide or another adequate and traceable document. Do not copy the whole
package nor treat session learning as an approved rule. The private original may
remain private; shared documentation must make sense without depending on
references its consumers cannot access.

## 7. Decisions reserved for the maturing of the design

- Persistent destination across hosts/worktrees and the retention/access policy.
- Initial harness, real hook integration and the successor's form of recovery.
- Criteria that make a partial checkpoint blocking, and possible exceptions.

Do not fill in these decisions by assumption. The obligation of continuity is
recognized; its executable integration remains pending.

## 8. Multisemiotic Session Tag, TTS Normalization, and Two-Stage Miner -> Classifier Contract (F5)

This contract standardizes visible session labels, spoken-channel hygiene, and
cross-workspace session grouping over a 45-day rolling window without leaking
local machine paths into versioned repositories.

### 8.1 Deterministic Two-Word Core Algorithm

Given a live session title `raw_title` (re-read dynamically when the operator
renames a conversation):

1. Trim leading and trailing whitespace; return empty string if empty.
2. Match a leading sequence of emoji/symbol code points
   (`U+10000..U+10FFFF`, `U+2190..U+2BFF`, variation selector `U+FE0F`, zero-width
   joiner `U+200D`, and intervening whitespace). Strip whitespace between leading
   emojis to form `leading_emojis`; treat the remainder as `rest`.
3. Split `rest` once before the first conjunction or delimiter
   (`and`, `e`, `&`, `:`, `-`, `/`, `|`, `—`, case-insensitive). If the head
   segment contains at least two whitespace-delimited tokens, tokenize that
   head; otherwise tokenize `rest`.
4. Walk tokens in order, appending each token and counting significant words
   excluding stop words (`de`, `do`, `da`, `dos`, `das`, `of`, `the`, `for`).
   Stop once two significant words are collected to form `two_word_core`.
5. Never prepend `"Sessão"` or `"Session"`, and never count `leading_emojis`
   toward sentence word ceilings (`F4`). Format the visible prefix as:
   `▸ <leading_emojis> <two_word_core>: ` (for example,
   `▸ 🤖🤖🛸 Agents Factory: `). If `leading_emojis` is empty, emit
   `▸ <two_word_core>: `.

### 8.2 TTS Normalization Rule

Keep `▸` and `leading_emojis` intact on screen for rapid visual scanning across
parallel sessions. Before sending any turn text to speech synthesis (`TTS`),
strip the leading `▸` marker, strip emoji/symbol sequences matching the leading
prefix, remove inline `U+0060` backtick characters and raw Markdown delimiters
(`F4`), and speak only the clean `two_word_core` followed by the concise body
text. This rule never alters the Portuguese grammatical crase.

### 8.3 Two-Stage `Session Miner -> Session Classifier` JSON Schema

The **Session Miner** inspects context, paths, and topics across sessions from
the last 45 days (`cross_workspace: true`, detecting related work even when
opened in separate directories) and emits `miner_report`. The **Session
Classifier** consumes `miner_report` and emits `classifier_plan` assigning
consistent thematic emojis and two-word cores across sibling sessions. Renaming
the live conversation title requires explicit human consent
(`requires_title_rename_consent: true`).

```json
{
  "miner_report": {
    "schema_version": "0.9.0",
    "generated_at": "YYYY-MM-DDTHH:MM:SS-03:00",
    "window_days": 45,
    "cross_workspace": true,
    "clusters": [
      {
        "cluster_id": "CL-001",
        "topic_summary": "Short human-readable summary of shared initiative",
        "affinity_score": 0.92,
        "evidence_signals": ["shared_repo_slug", "shared_spec_ids"],
        "sessions": [
          {
            "session_id": "opaque-session-id",
            "workspace_label": "repo-or-topic-label",
            "raw_title": "Original conversation title",
            "last_active_at": "YYYY-MM-DDTHH:MM:SS-03:00"
          }
        ]
      }
    ]
  },
  "classifier_plan": {
    "schema_version": "0.9.0",
    "source_miner_report_at": "YYYY-MM-DDTHH:MM:SS-03:00",
    "assignments": [
      {
        "cluster_id": "CL-001",
        "session_id": "opaque-session-id",
        "thematic_emojis": "🤖🤖🛸",
        "two_word_core": "Agents Factory",
        "display_tag": "▸ 🤖🤖🛸 Agents Factory: ",
        "tts_spoken_prefix": "Agents Factory: ",
        "requires_title_rename_consent": true
      }
    ]
  }
}
```
