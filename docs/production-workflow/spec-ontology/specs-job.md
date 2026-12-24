# How to Write a Job Spec (`specs-job`)

A job spec governs asynchronous, scheduled, queued, or batch background execution outside interactive requests — contracting triggers, idempotency under retries, blast-radius limits, and failure reporting.

## When to Use `specs-job`
- Authoring cron schedules, queue consumers, indexers, or batch maintenance workers.
- Guaranteeing safe idempotent reruns and bounded write blast radius.

## Authoring Steps
1. **Name One Background Unit Without Stem Collisions:** Place `<worker>.job.sdd` beside `<worker>.job.ts` for same-basename resolution (or, when the source file uses a different stem, verify `<worker>.job` does not collide with any adjacent source file and link it via `References` from the governing directory spec), owning only the worker and its test files.
2. **List Triggers & Failure Branches in `Handles` and Inputs in `Accepts`:** Distinguish normal triggers (schedule tick, queue message) from failure conditions (missing record, storage timeout).
3. **Mandate Idempotency in `Must`:** State explicitly what happens when the same job runs twice with identical input.
4. **Fence Destructive Blast Radius in `Must not` / `Forbids`:** Block unapproved deletions, external notifications, or direct writes bypassing storage ports.

## Canonical `.sdd` Example

```text
Spec: Trip Summary Job

Purpose:
  Generate idempotent daily trip summaries from scheduled background triggers.

Owns:
  ./trip-summary.job.ts
  ./trip-summary.job.test.ts
  @runTripSummaryJob

Accepts:
  trip ID
  summary date `YYYY-MM-DD`

Handles:
  nightly cron trigger
  missing trip record
  storage write failure

Raises:
  @TripSummaryJobFailedError

Must:
  Produce at most one summary per `(tripId, date)` pair.
  Preserve the single persisted summary without duplicates across repeated successful executions on unchanged trip data, while allowing a retry after a transient failure clears to succeed and persist that summary.
  Persist summaries exclusively via @TripSummaryStoragePort.
  Raise @TripSummaryJobFailedError when the target trip is missing or storage persistence fails.

Must not:
  Delete trip records.
  Dispatch external emails directly.

Depends on:
  @TripSummaryStoragePort

Done when:
  Nightly trigger execution, repeated-success idempotency without duplicate summaries, post-failure retry recovery once transient storage failure clears, missing-trip and storage-failure @TripSummaryJobFailedError propagation, and zero record-deletion or external-email side-effect checks pass.
```

## Verification Checklist
- Triggers, idempotency guarantees, retry safety, failure errors, and forbidden side effects are all explicitly verifiable.
