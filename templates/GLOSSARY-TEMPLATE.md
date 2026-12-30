---
Version: "0.9.0"
Website: "https://github.com/mardemsean/smaf"
Changelog: "https://github.com/mardemsean/smaf/blob/main/NEWS.md"
Copyright: "2026 Sean Mardem and SMard Labs®️"
module_scope: "{{MODULE_SCOPE}}"
---

# Domain Glossary: `{{MODULE_SCOPE}}`

> Copy to `<module>/GLOSSARY.md`. One entry per term. Every entry needs
> a canonical meaning, allowed aliases, and a mandatory `Avoid` line that
> deterministic lint enforces on new drafts.

## How to Use This Glossary

- Prefer the canonical term in specs, code symbols, and chat decisions.
- Aliases exist only for search across PT-BR and EN prose.
- `Avoid` terms are banned in new drafts; lint rejects them automatically.
- Keep entries human-short: one meaning, one scope, one testable boundary.

## Terms

### `{{TermOne}}`

- **Canonical meaning:** {{operational definition with scope and boundary}}.
- **Aliases:** {{alias PT-BR}}, {{alias EN}}.
- **Avoid:** {{ambiguous term}}, {{retired synonym}}, {{overloaded generic}}.

### `{{TermTwo}}`

- **Canonical meaning:** {{operational definition with scope and boundary}}.
- **Aliases:** {{alias PT-BR}}, {{alias EN}}.
- **Avoid:** {{ambiguous term}}, {{retired synonym}}.

## Repertoire Hygiene

- Treat the human engineer as the decision maker: present real options
  with trade-offs, never reduce the human to a recall index for the model
  (anti-tensorization).
- Keep a minimum repertoire of seven genuine alternatives (one justified
  proposal plus at least six viable ones) or write an explicit
  finite-domain justification when fewer real options exist.
- Never invent strawman options to fill the repertoire count.

## Lint Contract

- Each `Avoid` term feeds `specs-check` glossary lint on new drafts.
- A draft using an `Avoid` term MUST either adopt the canonical term or
  record an operator-signed exemption with rationale.
- Retired terms stay listed in `Avoid` so history remains searchable.
