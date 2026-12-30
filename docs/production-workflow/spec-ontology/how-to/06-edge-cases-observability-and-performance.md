Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 06: Edge Cases, Observability Signals, and Performance Budgets

A specification is complete only when it tells the implementer what to do at the boundary, what never to do under pressure,
and how a machine will prove both. This guide shows how to write boundary conditions, failure modes, structured
observability signals, latency and memory budgets, and deterministic test contracts in the SDD grammar.

## Goal

Turn vague resilience and speed expectations into verifiable clauses in `Must`, `Must not`, `Handles`, `Raises`,
`Scenario`, and `Done when`, following [RULES.md](../../../../RULES.md) R7 and R11. Each rule names an observable outcome,
a workload where budgets apply, and the exact evidence required for closure.

## Prerequisites

- Ratified human intent with an `intent_certification_receipt` value distinct from `"pending"` (rule `F1` in R1).
- A governing ontological role chosen from [the specification taxonomy](../INDEX.md), such as
  [specs-api](../specs-api.md) for endpoints or [specs-job](../specs-job.md) for background workers.
- Accepted atomic architecture decisions for any rule-level constraint (R12; one decision per ADR).
- Python 3.12+ available on the command line and the repository guard CLI at
  spec_governor/v090_guards.py.

## Step-by-Step Procedure

### Step 1: Enumerate Real Boundary Conditions

List boundaries that have failed before, affect money or data, or invite a wrong local fallback. Cover empty collections,
whitespace-only strings, malformed encoding, maximum payload size, duplicate identifiers, concurrent writers, clock and
time-zone transitions, permission expiry, and upstream timeout. Keep cross-system policy in the parent spec that owns it.

### Step 2: Write Failure Modes as Positive and Negative Rules

Use `Must` for required handling and `Must not` for unsafe fallbacks, such as retrying a non-retryable permission denial or
saving a partial record after validation fails. Put conditions owned by the component in `Handles` and emitted errors or
events in `Raises`. Add a `Scenario` block whenever behavior depends on three or more interacting conditions.

### Step 3: Specify Structured Observability Signals

Name each log event, metric, trace span, and audit record, plus its severity and bounded labels. Require correlation
identifiers to propagate across service and adapter calls. Bound label cardinality: never use request IDs, user emails,
or raw input text as metric labels. Use `Must not` and `Forbids` to block secrets, tokens, `.env` contents, and private
payload bodies from logs, traces, and external sinks (rule R9).

### Step 4: Declare Latency and Memory Budgets with Workloads

State input size, concurrency, and percentile alongside every latency limit. Pair response-time limits with memory or
allocation ceilings and query-count ceilings to catch N+1 regressions. Specify implementation technology only when an
accepted ADR makes it part of the contract; otherwise constrain observable resource use. Name the measurement environment
(single process, warm cache state after warmup runs, pinned dataset fixture) so benchmarks are reproducible across machines
and not tuned to a single developer workstation.

For user-facing latency, specify percentiles (`p50` and `p95`, or `p99` where tail latency matters) rather than averages,
which hide slow outliers behind many fast responses. Pair every timeout with an explicit cancellation rule so abandoned
requests release worker slots, file handles, and memory instead of accumulating background work after the caller left.

### Step 5: Bind Deterministic Test Contracts

Write tests with a frozen clock, seeded randomness, fixed fixtures, and fake transports instead of wall-clock sleeps or
live network calls. Cover both the happy path and every negative rule under R7. Check code-level invariants `F6-a`, `F6-b`,
and `F6-c` (SOTA human comments, 50-line AST ceiling, zero mutable global state) with `python -I -B` commands.

## Complete Valid Example

The following `.sdd` fragment specifies a background retry worker with explicit failure modes, telemetry, budgets, and
deterministic verification contracts.

```sdd
Spec: Webhook Delivery Worker

Purpose:
  Deliver signed webhook payloads to subscriber endpoints with bounded retries and observable outcomes.

Owns:
  ./webhook_delivery.py
  ./test_webhook_delivery.py

Handles:
  subscriber HTTP 5xx and connection timeout
  subscriber HTTP 410 endpoint gone

Raises:
  @WebhookDeliveryExhausted when all 5 attempts fail

Must:
  Retry only HTTP 5xx and connection timeout outcomes with exponential backoff starting at 1 second and a 60 second cap.
  Deliver payloads within 2 seconds at p95 for 1,000 concurrent deliveries of 32 KB payloads.
  Keep peak additional process memory under 128 MB for a batch of 10,000 queued deliveries.
  Emit metric webhook_delivery_attempts_total tagged only by outcome_code in [success, retryable, permanent, exhausted].
  Log a warning event webhook_delivery.exhausted with delivery_id, attempt_count, and correlation_id on final failure.

Must not:
  Retry HTTP 4xx responses other than 429, or retry any failure more than 5 times.
  Log full payload bodies, signing secrets, or authorization headers in any log, metric, or trace sink.
  Issue one database query per delivery when loading a batch of deliveries.

Scenario: Permanent subscriber rejection
  Given a subscriber returning HTTP 400
  When the worker processes the delivery
  Then the worker records permanent failure and performs zero retry attempts

Scenario: Transient timeout exhaustion
  Given a subscriber that times out on every attempt
  When the worker exhausts all 5 attempts
  Then the worker raises @WebhookDeliveryExhausted and emits one webhook_delivery.exhausted warning log

Done when:
  Injected-clock tests prove exact backoff intervals and zero retries on HTTP 400 without real sleeping.
  Tests assert captured logs and metrics contain no secret, payload body, or high-cardinality label values.
  A 10,000-item fixture benchmark verifies p95 delivery latency under 2 seconds and peak memory delta under 128 MB.
  Function bodies pass `python -I -B spec_governor/v090_guards.py f6-b --input ./webhook_delivery.py` within 50 lines.
```

## Expected Verification Result

- Unit tests run with `python -I -B -m unittest` pass offline in deterministic time with a frozen clock.
- Negative tests prove that non-retryable errors stop immediately and that secrets never reach captured log handlers.
- The benchmark fixture satisfies stated latency, memory, and query-count limits on a representative workload.
- `python -I -B spec_governor/v090_guards.py f6-b --input <file>` and `f6-c --input <file>` exit with `0` and print
  JSON containing `"ok": true`.

## How to Roll Back

If the specification is still a draft, edit or discard the draft file; a draft never authorizes execution (rule R3). If
clauses were already ratified or promoted, any edit is presumed material: present the delta in chat and obtain fresh human
ratification before changing code. Revert faulty code and budget tests together in one reviewed Micro-PR, never delete a
failing negative test just to silence a regression, and record recurring instance defects in the five-axis ledger
described in [23-BUG-TRIAGE-LEDGER.md](../../templates-v2/23-BUG-TRIAGE-LEDGER.md).
