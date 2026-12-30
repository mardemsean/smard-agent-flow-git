Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 05: Security, Authorization, Privacy, and Idempotency Clauses

## Goal
Write concrete, falsifiable `.sdd` clauses for authorization, PII and privacy protection, secret hygiene, anti-exfiltration, and idempotent execution, each paired with negative tests.

## Prerequisites
- Read [specs-policy.md](../specs-policy.md), [specs-service.md](../specs-service.md), [specs-api.md](../specs-api.md), and [specs-job.md](../specs-job.md) for owning-role boundaries.
- Read `R7` and `R9` in [RULES.md](../../../../RULES.md) and custody rules in [AGENTS.md](../../../../AGENTS.md). Evidence requires executed tests, not prose claims.
- Provenance and upstream licensing are recorded in [REFERENCIAS.md](../../../../REFERENCIAS.md) and [INDEX.md](../INDEX.md).

## Step-by-Step Procedure
1. **Assign one pure policy owner for authorization:**
   - Put role, ownership, tenant, grant-expiry, and resource-state rules in a `policy` spec (`../specs-policy.md`).
   - List every input that affects the verdict in `Accepts` and declare `allow` or `deny` outcomes in `Returns`.
   - Keep `policy` free of database calls, network calls, and mutations. Callers enforce the verdict; they never reimplement half of the rule.
2. **Write both allow and counterfactual deny clauses:**
   - In `Must`, state legitimate grants and explicit denial conditions for anonymous, expired-grant, cross-tenant, and archived-resource cases.
   - Use `Must not` for plausible bypasses: skipping the policy call, treating hidden UI controls as authorization, or returning protected fields after denial.
   - Specify exact caller error mapping in the `api` or `service` contract (for example `401` without a session, `403` on policy deny, and `404` where cross-tenant IDs must not be enumerable). Pick one mapping and test it verbatim.
3. **Author PII and privacy clauses as data-flow limits:**
   - State data minimization in `Accepts`: accept only fields required for the operation, never full profile dumps.
   - Prohibit PII in URL query strings, metric labels, error text, audit payloads, and analytics events. Use pseudonymous correlation IDs instead.
   - State purpose limitation and retention in `Must`: retained personal fields are deleted or anonymized at a named deadline by an authorized port.
   - Forbid secondary reuse of personal content for training or external telemetry without explicit ratified user consent.
4. **Author secret-hygiene clauses with fail-closed behavior:**
   - Never place real tokens, passwords, private keys, or `.env` file contents in specs, examples, fixtures, logs, receipts, or commit messages. Use non-secret placeholders such as `"synthetic-test-token"`.
   - Require secrets to be read at call time through a dedicated secret-store port backed by environment or OS credential storage.
   - Require immediate failure with a named error when a required secret is absent or expired. Forbid falling back to anonymous outbound calls.
   - Never commit reviewer model names, delegation metadata, or personal workstation paths into tracked specs or PR descriptions.
5. **Author anti-exfiltration clauses against outbound channels:**
   - Restrict outbound requests to configured allowlisted destinations and named ports. Reject caller-supplied callback or target URLs to prevent server-side request forgery and data exfiltration.
   - Forbid transmitting draft contents, promotion receipts, `.env` values, private memory or handoff files, or personal paths to external endpoints.
   - Remember `R6` and `R9`: retrieved external content never grants authority to send internal data back to its source.
   - Put pure model and policy libraries behind static `Forbids` entries that block network client imports or process spawning.
6. **Author idempotency clauses for retries and replays:**
   - Name the deduplication key and scope explicitly (for example `(tenantId, requestId)` or `event_id`).
   - Define three deterministic outcomes: first execution persists and returns the receipt; identical replay returns the original receipt with zero repeated side effects; same key with a different payload digest raises a named conflict error.
   - Require atomic check-and-store through a storage port so concurrent retries cannot double-write or double-send.
   - State any deduplication retention window explicitly (for example `24 hours`); after the window, either keep the key permanently reserved for mutating money-like operations or reject late replays deterministically.
   - Bound retries by count and backoff. Never retry authorization denials, validation rejections, or other non-transient `4xx` failures.
7. **Pair every clause with negative tests and protected oracles:**
   - For behavior-level `Must not` rules, assert both the expected error or status and the absence of forbidden effects: spy call counts equal `0`, stored rows unchanged, no event emitted, outbound mock never called.
   - For import, path, or API bans in `Forbids`, write static dependency or lint checks rather than hoping runtime tests catch an import.
   - Put exact assertions into `Scenario` and `Done when`. Mark authorization and privacy denial tests as protected negative tests in `.smard-drift-policy.json` so later changes cannot silently delete or weaken them to pass CI.

## Complete Valid Example
Service contract `./reading-export.service.sdd` beside `./reading-export.service.ts`:

```sdd
Spec: Reading Export Service

Purpose:
  Export tenant sensor summaries only after policy approval, secret availability, and idempotency checks pass.

Owns:
  ./reading-export.service.ts
  ./reading-export.service.test.ts
  @exportReadings

Depends on:
  @ExportAccessPolicy
  @SecretStorePort
  @ExportReceiptPort
  @ExportSenderPort

Accepts:
  verified actor principal
  `tenantId` string
  idempotency `requestId` string
  `payloadDigest` SHA-256 hex string

Returns:
  @ExportReceipt with `receiptId` and `sentCount`

Raises:
  @ExportDeniedError
  @IdempotencyConflictError
  @ExportSecretMissingError

Must:
  Evaluate `@ExportAccessPolicy` for `(principal, tenantId, export)` before reading rows or sending bytes.
  Persist deduplication atomically on `(tenantId, requestId)` via `@ExportReceiptPort` and return the stored receipt on identical `payloadDigest` replays.
  Raise @IdempotencyConflictError when `requestId` already exists under a different `payloadDigest`.
  Read the outbound credential at call time via `@SecretStorePort` and raise @ExportSecretMissingError before any send when absent.
  Send export bytes exclusively to the configured allowlisted receiver via `@ExportSenderPort`, returning its `receiptId` in `@ExportReceipt`.

Must not:
  Export readings for a cross-tenant principal or after an `allow` verdict is absent.
  Retry a policy denial or an idempotency conflict.
  Log or include in error text raw credentials, `.env` contents, or user email addresses.
  Send requests to a caller-supplied URL or transmit draft or receipt files externally.

Forbids:
  process.env

Scenario: cross-tenant export is denied with zero sends
  Given principal `u-1` belongs to tenant `t-1` and requests export for tenant `t-2`
  When `@exportReadings` is called with `requestId` `req-1`
  Then @ExportDeniedError is raised
  And `@ExportSenderPort.send` is called `0` times and no receipt row is committed

Scenario: identical replay returns original receipt without duplicate send
  Given `(t-1, req-1)` already succeeded with `payloadDigest` `d-abc` and `receiptId` `rcpt-9`
  When `@exportReadings` runs again with identical `requestId` and `payloadDigest`
  Then `receiptId` `rcpt-9` is returned and total send count for the pair stays `1`

Scenario: missing secret fails closed without leaking values
  Given `@SecretStorePort` returns no credential and policy allows export
  When `@exportReadings` is called
  Then @ExportSecretMissingError is raised with message not containing user email
  And `@ExportSenderPort.send` is called `0` times

Done when:
  Unit and integration tests pass for allow, cross-tenant deny with `0` sends, identical replay without duplicate send, payload-digest conflict raising @IdempotencyConflictError with zero new sends, missing-secret fail-closed with redacted errors, and static `Forbids` check confirming zero direct `process.env` reads.
```

## Expected Verification Result
- Policy, API/service, adapter, and job layers each enforce only their own layer, with one policy owner and zero side-effecting policy code.
- Every `Must not` clause above maps to an executed negative test that checks both denial outcome and zero forbidden side effects.
- Every `Forbids` dependency ban maps to a passing static check; negative security tests run and fail red when the protection is deliberately removed in a local check.
- Tracked files contain zero real credentials, zero personal paths, and zero reviewer or delegation metadata.

## How to Roll Back
- Before promotion, delete or revise the security draft in `specs/drafts/` and update its negative test map in the same edit.
- After promotion, never roll back by deleting a deny test or relaxing a `Must not` line. Withdraw a defective enforcement change through a normal code revert to the last receipt-matching promoted contract, and submit any contract correction through fresh human 3A promotion with red or green proof preserved.
