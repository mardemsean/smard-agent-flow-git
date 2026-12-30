"""
Declarative immutable rule table for SMAF v0.9.0 source-adjacent `.sdd` contracts.

Purpose:
  Publish the canonical 24 contract rules (SDD-001..SDD-024) and 10 design rules
  (SDD-DES-001..SDD-DES-010) as frozen descriptors consumed by specs_validate.py.

Architectural Boundary:
  Pure data-only contract table with zero I/O and no execution logic beyond
  immutable container construction.

Invariants:
  - Every module-level binding is immutable (frozenset, tuple, MappingProxyType, Final).
  - Rule identifiers are unique and ordered deterministically for reproducible reports.
  - Declarative check parameters never encode host-specific absolute paths.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, NamedTuple


@dataclass(frozen=True)
class SddRule:
    """Immutable descriptor binding one rule identifier to a named engine check.

    Args:
      rule_id: Stable identifier (`SDD-NNN` or `SDD-DES-NNN`).
      kind: Category label, either `contract` or `design`.
      check: Engine checker key, or empty string for human Gate 3 review rules.
      params: Immutable positional string parameters passed to the checker.
      summary: Human-oriented rationale and remediation guidance.

    Mutual obligations:
      Descriptors never execute checks themselves; specs_validate.py resolves
      `check` against its immutable checker registry and formats `summary`.
    """

    rule_id: str
    kind: str
    check: str
    params: tuple[str, ...]
    summary: str


INLINE_ONLY: Final[frozenset[str]] = frozenset({"Spec", "Platform"})
BODY_ONLY: Final[frozenset[str]] = frozenset({
    "Purpose", "Owns", "Can modify", "Can read", "References", "Structure",
    "Must", "Must not", "Forbids", "Depends on", "Exposes", "Accepts",
    "Returns", "Raises", "Handles", "Done when", "Tasks",
})
HYBRID_LABELS: Final[frozenset[str]] = frozenset({"Scenario", "Example"})
KNOWN_LABELS: Final[frozenset[str]] = INLINE_ONLY | BODY_ONLY | HYBRID_LABELS
PATH_SECTIONS: Final[tuple[str, ...]] = (
    "Owns", "Can modify", "Can read", "References", "Structure",
)
WRITE_SECTIONS: Final[tuple[str, ...]] = ("Owns", "Can modify")
TASK_VERBS_PATTERN: Final[str] = (
    r"(?i)\b(?:implement|implements|implemented|implementing|migrate|migrates"
    r"|migrated|migrating|fix|fixes|fixed|fixing)\b"
)
SECRET_PATTERN: Final[str] = (
    r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\b(?:password|api_secret|private_key)\s*=\s*['\"][^'\"]{4,}['\"]"
)

def glob_posix_match(path: str, pat: str) -> bool:
    """Segment-aware POSIX glob match: '*' never crosses '/', only '**' does."""
    p_s = [s for s in path.strip("/").split("/") if s and s != "."]
    g_s = [s for s in pat.strip("/").split("/") if s and s != "."]
    dp = [[False] * (len(p_s) + 1) for _ in range(len(g_s) + 1)]
    dp[0][0] = True
    for i, g in enumerate(g_s, 1):
        if g == "**":
            seen = False
            for j in range(len(p_s) + 1):
                seen = seen or dp[i - 1][j]
                dp[i][j] = seen
        else:
            for j in range(1, len(p_s) + 1):
                dp[i][j] = dp[i - 1][j - 1] and fnmatch.fnmatchcase(p_s[j - 1], g)
    return dp[len(g_s)][len(p_s)]


CONTRACT_RULES: Final[tuple[SddRule, ...]] = (
    SddRule("SDD-001", "contract", "must_match", ("first", r"^Spec:\s*\S"), "Open with `Spec: <Subject>` as the first non-blank, non-comment line."),
    SddRule("SDD-002", "contract", "must_not_match", ("raw", r"^[ \t]*---[ \t]*$|^(?:Owner|Status)\s*:"), "Never place YAML frontmatter `---` or `Owner:`/`Status:` labels inside `.sdd`."),
    SddRule("SDD-003", "contract", "must_not_match", ("raw", r"[\r\x00\ufeff]"), "Keep pure LF line endings with no CR, UTF-8 BOM, or NUL bytes."),
    SddRule("SDD-004", "contract", "must_match", ("lines", r"^(?:\S| {2}\S)"), "Indent every non-comment body entry with exactly two spaces and never tabs."),
    SddRule("SDD-005", "contract", "section_headers", (), "Use supported labels only, respect inline/body colon shape, and keep singletons unique."),
    SddRule("SDD-006", "contract", "section_bodies", (), "Keep body-only sections non-empty and inline-only `Spec`/`Platform` free of body lines."),
    SddRule("SDD-007", "contract", "scenarios", (), "Give each `Scenario` a unique title and Given/When/Then steps with at least one `Then`."),
    SddRule("SDD-008", "contract", "must_match", ("Example", r"^(input|output|raises):"), "Restrict `Example` entries to minimal `input:`, `output:`, and `raises:` lines."),
    SddRule("SDD-009", "contract", "path_hygiene", (), "Reject Windows drive paths, backslashes, `~/` home paths, and UNC `//` prefixes."),
    SddRule("SDD-010", "contract", "path_prefix", (), "Start explicit paths with `./`, `../`, or `/` and never escape repository root via `../`."),
    SddRule("SDD-011", "contract", "must_not_match", ("Owns,Can modify", r"(?i)\.sdd\b"),
            "Never list `.sdd` contracts in `Owns` or `Can modify`; link them via `References`."),
    SddRule("SDD-012", "contract", "forbids_precedence", (),
            "Keep `Forbids` stronger than `Depends on`: banned dependencies cannot be imported back."),
    SddRule("SDD-013", "contract", "section_required", ("Must",), "Declare non-empty `Must:` outcomes with zero unresolved TBD/TODO placeholders."),
    SddRule("SDD-014", "contract", "section_required", ("Must not",), "Declare non-empty `Must not:` plausible boundary bans with zero TBD/TODO placeholders."),
    SddRule("SDD-015", "contract", "section_required", ("Done when", "Scenario"), "Map `Verify` into `.sdd` through non-empty `Done when:` entries and/or `Scenario:` bodies."),
    SddRule("SDD-016", "contract", "section_required", ("Purpose",), "State the enduring subject scope in a non-empty `Purpose:` section."),
    SddRule("SDD-017", "contract", "must_not_match", ("Purpose", TASK_VERBS_PATTERN), "Keep `Purpose` free of ticket task verbs such as implement, migrate, or fix."),
    SddRule("SDD-018", "contract", "must_match", ("Tasks", r"^(?:-\s+)?\[ \]\s+\S"), "Format `Tasks:` as open `[ ]` items; keep live `[x]` progress ticks in the task bridge."),
    SddRule("SDD-019", "contract", "task_ids_unique", (), "Keep task IDs unique per snapshot and freeze signed Tasks against post-signature edits."),
    SddRule("SDD-020", "contract", "must_not_match", ("Owns,Can modify", r"^(?:\.|\./|/|/\*\*?|\./\*\*?|\*\*|\*\*/\*)$"), "Reject blanket root write grants; promotion widening blocked by AUTHORITY_WIDENING."),
    SddRule("SDD-021", "contract", "quarantine_refs", (), "Never point promoted `References` into `specs/drafts/` or `-DRAFT` quarantine files."),
    SddRule("SDD-022", "contract", "must_match", ("Structure", r"^(?![^:]*\*\*)[^:]+:\s*\S"), "Format `Structure:` entries as immediate `target: role` mappings without `**` recursion."),
    SddRule("SDD-023", "contract", "must_not_match", ("Exposes", r"\.sdd\b|(?:^|\s)\.{1,2}/"), "Declare public symbol/API surfaces in `Exposes:`, never relative spec document links."),
    SddRule("SDD-024", "contract", "must_not_match", ("raw", SECRET_PATTERN), "Never embed private keys or literal credential assignments inside tracked contracts."),
)

DESIGN_RULES: Final[tuple[SddRule, ...]] = (
    SddRule("SDD-DES-001", "design", "boundary_clarity", (), "Declare a non-empty effective write boundary through `Owns` or `Can modify`."),
    SddRule("SDD-DES-002", "design", "commercial_ui_neutral", ("F3-a",), "Keep multi-user commercial UI neutral and free of neon under `F3-a` separation."),
    SddRule("SDD-DES-003", "design", "", ("F6-b", "50"), "Keep every implemented function within 50 effective AST lines (`F6-b`)."),
    SddRule("SDD-DES-004", "design", "", ("F6-c",), "Keep global scope free of mutable state containers (`F6-c`)."),
    SddRule("SDD-DES-005", "design", "negative_tests", (), "Pair every `Must not` ban with executed negative denial evidence and zero side effects."),
    SddRule("SDD-DES-006", "design", "idempotency", (),
            "Pair retry/replay semantics with an explicit idempotency or deduplication key."),
    SddRule("SDD-DES-007", "design", "", ("policy",),
            "Keep authorization policy pure and single-owner, returning allow/deny without side effects."),
    SddRule("SDD-DES-008", "design", "", ("authz",),
            "State counterfactual authorization denials and exact error status mapping."),
    SddRule("SDD-DES-009", "design", "", ("privacy",),
            "Minimize personal fields, redact PII and secrets, and forbid data exfiltration."),
    SddRule("SDD-DES-010", "design", "", ("editorial",),
            "Describe one durable subject per contract instead of mixed backlog ticket prose."),
)

ALL_RULES: Final[tuple[SddRule, ...]] = CONTRACT_RULES + DESIGN_RULES
RULES_BY_ID: Final[MappingProxyType[str, SddRule]] = MappingProxyType(
    {rule.rule_id: rule for rule in ALL_RULES}
)
_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^([A-Za-z][A-Za-z ]*?):(.*)$")


class SddSection(NamedTuple):
    """Immutable parsed `.sdd` section (label, inline value, raw body lines)."""
    label: str
    inline: str
    body: tuple[str, ...]


class SddDoc(NamedTuple):
    """Immutable parsed `.sdd` view (raw text, ordered sections, invalid headers)."""
    raw: str
    sections: tuple[SddSection, ...]
    bad: tuple[str, ...]


def section_entries(sec: SddSection) -> tuple[str, ...]:
    """Return non-blank, non-comment body entries stripped of outer whitespace.

    Args:
      sec: Parsed section descriptor. Returns tuple of trimmed entries in source order.
    """
    return tuple(v for ln in sec.body if (v := ln.strip()) and not v.startswith("#"))


def collect_entries(doc: SddDoc, labels: tuple[str, ...]) -> tuple[str, ...]:
    """Collect entries across sections named in labels, preserving label and source order.

    Args:
      doc: Parsed `.sdd` document. Returns concatenated tuple of stripped entries.
    """
    return tuple(e for lbl in labels for s in doc.sections if s.label == lbl for e in section_entries(s))


def parse_sdd(text: str) -> SddDoc:
    """Parse `.sdd` text into immutable sections without judging rule compliance.

    Args:
      text: Raw `.sdd` source text. Returns frozen SddDoc with raw text, sections,
        and unindented malformed lines. Never raises on malformed input.
    """
    heads: list[tuple[str, str]] = []
    bodies: list[list[str]] = []
    bad: list[str] = []
    for raw in text.split("\n"):
        s = raw.strip()
        if not s or s.startswith("#"):
            if heads and s:
                bodies[-1].append(raw)
        elif not raw[0].isspace():
            m = _HEADER_RE.match(raw)
            if m:
                heads.append((m.group(1), m.group(2).strip()))
                bodies.append([])
            else:
                bad.append(s)
        elif heads:
            bodies[-1].append(raw)
        else:
            bad.append(s)
    secs = tuple(SddSection(k, v, tuple(b)) for (k, v), b in zip(heads, bodies))
    return SddDoc(text, secs, tuple(bad))
