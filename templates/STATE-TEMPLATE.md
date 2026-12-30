---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
module_scope: "{{MODULE_SCOPE}}"
max_active_lines: 5
mutable_timestamp_lines: 0
---

# Module State: `{{MODULE_SCOPE}}`

> Copy to `<module>/STATE.md` or keep one root `STATE.md`. Keep at most
> **5 active state lines** and **zero mutable timestamp lines**.
> Never write `Last updated:`, `updated_at:`, or any clock churn here.

## Current State (at most 5 lines)

- `{{AREA-01}}`: {{one-line status with owner and next step}}.
- `{{AREA-02}}`: {{one-line status with owner and next step}}.
- `{{AREA-03}}`: {{one-line status with owner and next step}}.

## What Stays Out of This File

- Release history goes to `NEWS.md`, never here.
- Architectural rationale goes to `ADR-NNN`, never here.
- Bugs and debts go to `BUG-TRIAGE-LEDGER.md`, never here.
- Durable contracts go to `*.sdd` specs, never here.
- Clock stamps go nowhere in this file: zero mutable timestamp lines.

## Hygiene Rules

- Non-empty body MUST stay within 5 active lines and 150 words total.
- Each line names an area, a status, and the next step in one sentence.
- Delete or aggregate a line before adding a new one past the budget.
- Timestamps, if ever needed, live in Git history, not in this text.
