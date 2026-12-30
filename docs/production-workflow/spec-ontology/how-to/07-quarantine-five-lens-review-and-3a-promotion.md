Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 07: Draft Quarantine, Five-Lens Review, and Mechanism 3A Promotion

In SMAF v0.9.0, a specification draft is not a commitment and cannot promote itself. Drafts live in quarantine until a
blind five-lens review and human deliberation at Gate 3 converge on a contract that only a human can promote. This guide
walks the full lifecycle under Mechanism 3A (decision `3A` of the v0.9.0 plan, rules `R3` and `R7` in
[RULES.md](../../../../RULES.md)).

## Goal

Move a contract safely by atomic promotion from specs/drafts/<name>-DRAFT.md to its definitive promoted path
specs/<name>.md plus specs/<name>.receipt.json (or dossier docs/specs/<subject>.specs-<role>.md plus sidecar .receipt.json),
removing the draft from quarantine with zero autonomous agent promotion and one open, machine-verifiable SHA-256 receipt.

## Prerequisites

- Python 3.12+ (standard library only) and Git for Windows configured for the repository.
- The v0.9.0 forge and promotion components delivered by their respective PRs: `specs-forge` skill, `contract-sign`
  skill (evolved to `specs-contract-sign` in PR v090-09, keeping `:contract-sign` as a compatible alias), dispatcher
  `smaf_specs.py`, firewall `scripts/hooks/block_agent_draft_promotion.py`, and `specs-doctor` command.
  Paths to components from sibling PRs are written as code literals here, never as broken Markdown links.
- Human password verifier provisioned outside Git at `%USERPROFILE%\.smaf\promoter_verifier.json` (PBKDF2-HMAC-SHA256 with
  per-user salt and iteration count). The password and verifier file never enter Git or CI secrets.

## Step-by-Step Procedure

### Step 1: Author Exclusively Inside Quarantine

Run the `specs-forge` skill after intent certification and atomic ADRs exist. It writes drafts only to
`specs/drafts/<name>-DRAFT.md`, using lowercase kebab-case `<name>` slugs with no spaces or non-ASCII characters. Never
create a `-DRAFT.md` file directly inside `specs/` and never rename a draft into `specs/` by hand, script, or agent tool.
A draft is a proposal; under R3 it never authorizes its own implementation.

### Step 2: Run the Blind Five-Lens Review at Gate 3

Dispatch five separate reviewer contexts with the draft text and governing parent rules, withholding author rationale and
chat history so reviewers judge the text rather than its author's story. Each lens returns findings with line references
and a severity (`P0` to `P3`), and produces no edits to promoted areas:

| Lens | What the reviewer checks | Blocking defect examples |
| :--- | :--- | :--- |
| Format | SDD grammar, mandatory sections, `Owns` and `References` hygiene, stable UIDs | Task verbs in `Must`, unowned paths, missing `Done when` |
| Security | Authorization, input validation, secret handling, anti-exfiltration rules | Unbounded input, tokens in logs, missing denial cases |
| Contracts | Parent `Must not` and `Forbids` inheritance, API shapes, idempotency, ADR fit | Weakening a parent constraint, unversioned breaking payload |
| Interface (UI) | `data-smaf-audience` classification, sober multi-user palette, table and font limits | Neon on commercial UI, missing audience tag, prose cells |
| Tests | Positive and negative coverage per `Must`/`Must not`, deterministic oracle, R7 | Untestable adjectives, missing failure path, sleep-based timing |

Present the consolidated findings and proposed draft fixes visibly in chat (rule R2). Resolve findings in the quarantine
draft, repeat affected lenses until no `P0` or `P1` remains, and obtain explicit human Gate 3 approval to promote.

### Step 3: Respect the PreToolUse Agent Promotion Firewall

The PreToolUse hook `block_agent_draft_promotion.py` intercepts agent tool calls before they run. It blocks Write, Edit,
Move-Item, Copy-Item, and shell commands that move, copy, rename, or write draft content outside `specs/drafts/` without a
valid human receipt, and it blocks agent writes to `specs/*.receipt.json`. The hook also blocks forged receipts and checks
receipt hashes when a human-originated promotion is verified. When an agent hits this block, it must stop and ask the
human to run the promotion personally, never attempt an alternate tool to bypass the firewall.

### Step 4: Run `specs-promote` Personally Under Mechanism 3A

Invoke the dispatcher from a human terminal in the repository root, replacing the path with your draft:

```powershell
python -I -B smaf_specs.py specs-promote specs/drafts/payments-api-DRAFT.md
```

Mechanism 3A authenticates the human operator through exactly one of two modes:

1. **Local password GUI window (default):** opens a native local dialog (no browser, no network socket) with a hidden
   password field. It compares the derived PBKDF2-HMAC-SHA256 key in constant time against
   `%USERPROFILE%\.smaf\promoter_verifier.json`.
2. **Interactive TTY fallback (headless or SSH):** when no graphical display exists, it reads the password without echo
   only if `stdin` is a real human interactive terminal. It aborts immediately on an agent subprocess, piped input
   without a TTY, or agent session environment variables. Never pipe a password through `echo` or a here-string.

### Step 5: Verify the Open SHA-256 JSON Receipt

On success, `specs-promote` atomically promotes and removes `specs/drafts/<name>-DRAFT.md` from quarantine, writes the
promoted contract `specs/<name>.md` (or dossier `docs/specs/<subject>.specs-<role>.md`), and writes its sidecar
`specs/<name>.receipt.json` (or `.receipt.json` sidecar). The receipt is open audit data committed to Git: it proves which
draft bytes became which contract bytes, at what UTC time, under which mode, with a single-use anti-replay nonce. Local
pre-commit hooks, `specs-doctor`, and GitHub Actions recompute the real SHA-256 digests and check nonce uniqueness without
ever receiving the password verifier. After promotion, `:contract-sign` (evolved to `:specs-contract-sign` in PR v090-09,
keeping `:contract-sign` as a compatible alias; linking the bridge pattern in
[18-SPECS-TASKS-BRIDGE.md](../../templates-v2/18-SPECS-TASKS-BRIDGE.md)) can generate verifiable tasks from the contract.

## Complete Valid Example

After running `specs-promote` for `payments-api-DRAFT.md`, promotion is an atomic move that removes
`payments-api-DRAFT.md` from `specs/drafts/`, leaving only the promoted contract and its open receipt (or the equivalent
dossier `docs/specs/<subject>.specs-<role>.md` plus sidecar `.receipt.json`). Digests below are the well-known SHA-256
values of `"abc"` and `"test"`, shown as format examples:

```text
specs/
  payments-api.md
  payments-api.receipt.json
  drafts/
```

```json
{
  "schema_version": "1.0",
  "mechanism": "3A",
  "draft_path": "specs/drafts/payments-api-DRAFT.md",
  "contract_path": "specs/payments-api.md",
  "draft_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  "promoted_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "promoted_at_utc": "2026-12-30T14:05:00Z",
  "nonce": "7b3e1c2a9d4f4e6b8a1c0d5e2f3a4b6c",
  "mode": "local_gui",
  "prev_receipt_sha256": null
}
```

For a later amendment, promote a revised draft and set `prev_receipt_sha256` to the prior receipt filename or digest. Editing
a promoted contract directly without a fresh human promotion breaks receipt verification.

## Expected Verification Result

- `specs/<name>.md` exists and its computed SHA-256 equals `promoted_sha256` in `specs/<name>.receipt.json`.
- `specs/drafts/<name>-DRAFT.md` no longer exists inside quarantine, and `draft_sha256` records the original pre-promotion
  draft digest while `promoted_at_utc` is ISO-8601 UTC and the nonce appears in no other receipt under `specs/`.
- `python -I -B smaf_specs.py specs-doctor` and pre-commit checks exit `0` with no receipt or orphan errors.
- An agent attempt to copy the draft into `specs/` or edit the receipt is denied by the PreToolUse hook with a non-zero
  block response.

## How to Roll Back

A wrong password, non-TTY pipe, or agent environment aborts before writing the contract or receipt; re-run from a real
human session after checking `%USERPROFILE%\.smaf\promoter_verifier.json`. If the wrong draft was promoted and no task
bridge depends on it yet, the human may remove the unreferenced contract and receipt in one reviewed commit. Otherwise,
never delete or hand-edit receipts: draft the correction in a new `-DRAFT.md`, pass Gate 3 review, and promote an
amendment that links `prev_receipt_sha256` so the audit chain stays intact. For general post-ratification edits, apply rule
R3 and present the change in context per [DOCUMENTARY-CONTRACT.md](../../DOCUMENTARY-CONTRACT.md).
