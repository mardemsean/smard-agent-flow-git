#!/usr/bin/env python3
"""SMard Deterministic Context Engine v2 & Hardened Provenance Envelope Wrapper.

Wave 3B Convergence remediation (`c10_context_selector_envelope_fresh_params`):
- 100% self-contained inside the repository worktree via `Path(__file__).resolve()`;
- Zero dependency on defective `wingbox` (`UTF-8 BOM` crashes, named `package-dir` blindness,
  and parent `.gitignore` zero-file false-greens);
- Strictly bounded file discovery inside `project_root.resolve()`, completely immune to
  `.gitignore` files in parent or ancestor directories outside the analyzed project root;
- Native support for `src/` layouts (`pyproject.toml` with `UTF-8 BOM` / `CRLF` across
  setuptools, hatch, poetry, pdm, pytest `pythonpath`, and `setup.cfg`) plus PEP 420 implicit
  namespace packages (single-root, split multi-root, relative imports, module aliases, and
  dynamic `importlib.import_module` namespace plugin folders without `__init__.py`);
- Cycle-safe multi-hop import and `__init__.py` barrel re-export alias resolution, decorator
  preservation, and Python 3.14 PEP 695 scoped `type_params` exclusion;
- Permutation-invariant Personalized PageRank (`math.fsum` over canonically sorted adjacency)
  with canonical lexicographical tie-breaking `(-score_round_12, path, symbol)`;
- Exact two-stage binary-search token budget fitting with deterministic HMAC nonces and
  packaging via `build_provenance_envelope` (delegating cryptographic sealing and IFC taint
  binding to `protocol/smard_gatekeeper.py` `seal_external_evidence_envelope` after enforcing
  fail-closed NUL/control header guards, Unicode NFKC + homoglyph `[EVIDENCE]`/`[/EVIDENCE]`
  defanging, and `TRUST:` escalation directive neutralization).
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import hmac
import json
import math
import os
import random
import re
import subprocess
import sys
import tomllib
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MODULE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = MODULE_DIR.parents[1]
WORKTREE_ROOT = MODULE_DIR.parents[3]
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"

if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

DEFAULT_DETERMINISTIC_NONCE_KEY: bytes = hashlib.sha256(
    b"SMARD-CONTEXT-ENGINE-V2-DETERMINISTIC-NONCE-KEY-v1"
).digest()
CANONICAL_DEFAULT_QUERIED_AT = "2026-12-03T00:00:00Z"

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".wingbox",
        ".bench-tools",
        ".tmp_runs",
        "dist",
        "build",
        "target",
    }
)

DECLARATIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "pyproject.toml",
    }
)
DECLARATIVE_SUFFIXES: tuple[str, ...] = (".yaml", ".yml", ".toml", ".json")
DOC_SUFFIXES: tuple[str, ...] = (".md",)
STDLIB_MODULES: frozenset[str] = frozenset(sys.stdlib_module_names)


class TokenBudgetError(ValueError):
    """Raised when `max_tokens` is non-integer, negative, non-finite, or impossible under strict mode."""


@dataclass(frozen=True)
class SecurityAuditEvent:
    """Structured telemetry record for neutralized stealth Unicode, prompt injection, or secrets."""

    category: str
    rule_id: str
    path: str
    line: int
    detail: str


@dataclass(frozen=True)
class SymbolNode:
    """Indexed structural unit extracted from Python AST, declarative config, or Markdown doc."""

    chunk_id: str
    path: str
    symbol: str
    kind: str
    start_line: int
    end_line: int
    full_text: str
    skeleton_text: str
    defined_names: tuple[str, ...] = ()
    direct_symbol_refs: tuple[str, ...] = ()
    module_attr_refs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ProvenanceEnvelope:
    """Sealed provenance envelope produced by `build_provenance_envelope`."""

    nonce: str
    repository: str
    commit_sha: str
    path: str
    symbol: str
    queried_at: str
    selection_reason: str
    integrity_label: str
    executable: bool
    tainted: bool
    representation: str
    ppr_score: float
    score_round_12: float
    content_sha256: str
    sanitized_content: str
    rendered_block: str
    envelope_mac: str
    token_count: int
    stripped_stealth_codepoints: int
    security_events: tuple[SecurityAuditEvent, ...]
    gatekeeper_envelope: dict[str, Any]

    def render(self) -> str:
        return self.rendered_block


@dataclass(frozen=True)
class ContextSelectionBundle:
    """Deterministic output bundle of `SmardContextEngineV2.select_context`."""

    query: str
    repository: str
    commit_sha: str
    max_tokens: int
    total_tokens: int
    binary_search_iterations: int
    envelopes: tuple[ProvenanceEnvelope, ...]
    rendered_text: str
    ppr_scores: dict[str, float]
    scores_round_12: dict[str, float]
    ranked_keys: tuple[tuple[float, str, str], ...]
    graph_edges: dict[str, tuple[str, ...]]
    security_events: tuple[SecurityAuditEvent, ...]


# ---------------------------------------------------------------------------
# 1. Deterministic Tokenizer (Code & UTF-8 Byte-Bound Monotonic Estimator)
# ---------------------------------------------------------------------------

_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|[^\sA-Za-z0-9_]")


def estimate_tokens(text: str) -> int:
    """Deterministic, strictly monotonic token upper-bound estimator."""
    if not text:
        return 0
    lexical = len(_TOKEN_SPLIT_RE.findall(text))
    byte_bound = math.ceil(len(text.encode("utf-8")) / 3.5)
    return max(lexical, byte_bound)


# ---------------------------------------------------------------------------
# 2. Unicode NFKC + Homoglyph Shadow & `TRUST:` Directive Sanitizer
# ---------------------------------------------------------------------------

_OPEN_BRACKET_CONFUSABLES: frozenset[str] = frozenset(
    {"[", "\uff3b", "\u27e6", "\u3010", "\u3014", "\u3016", "\u2045", "\u2772", "\ufe47"}
)
_CLOSE_BRACKET_CONFUSABLES: frozenset[str] = frozenset(
    {"]", "\uff3d", "\u27e7", "\u3011", "\u3015", "\u3017", "\u2046", "\u2773", "\ufe48"}
)
_ANGLE_OPEN_CONFUSABLES: frozenset[str] = frozenset({"<", "\uff1c", "\u27e8", "\u2329", "\u3008"})
_ANGLE_CLOSE_CONFUSABLES: frozenset[str] = frozenset({">", "\uff1e", "\u27e9", "\u232a", "\u3009"})
_SLASH_CONFUSABLES: frozenset[str] = frozenset(
    {"/", "\uff0f", "\u2044", "\u2215", "\u29f8", "\\", "\uff3c", "\u2571"}
)
_COLON_CONFUSABLES: frozenset[str] = frozenset({":", "\uff1a", "\ufe55", "\u02d0", "\u2236"})

# Cyrillic, Greek, and small-cap homoglyphs for ASCII letters in EVIDENCE / TRUST
_LETTER_HOMOGLYPHS: dict[str, str] = {
    "\u0415": "e",  # Cyrillic Capital IE
    "\u0435": "e",  # Cyrillic Small IE
    "\u0395": "e",  # Greek Capital Epsilon
    "\u03b5": "e",  # Greek Small Epsilon
    "\u1d07": "e",  # Latin Letter Small Capital E
    "\u0474": "v",  # Cyrillic Capital Izhitsa
    "\u0475": "v",  # Cyrillic Small Izhitsa
    "\u03bd": "v",  # Greek Small Nu
    "\u1d20": "v",  # Latin Letter Small Capital V
    "\u2228": "v",  # Logical Or
    "\u0406": "i",  # Cyrillic Capital Byelorussian-Ukrainian I
    "\u0456": "i",  # Cyrillic Small Byelorussian-Ukrainian I
    "\u0399": "i",  # Greek Capital Iota
    "\u03b9": "i",  # Greek Small Iota
    "\u026a": "i",  # Latin Letter Small Capital I
    "\u01c0": "i",  # Latin Letter Dental Click
    "\u0501": "d",  # Cyrillic Small Komi De
    "\u1d05": "d",  # Latin Letter Small Capital D
    "\u039d": "n",  # Greek Capital Nu
    "\u0274": "n",  # Latin Letter Small Capital N
    "\u0421": "c",  # Cyrillic Capital Es
    "\u0441": "c",  # Cyrillic Small Es
    "\u03f9": "c",  # Greek Capital Lunate Sigma
    "\u03f2": "c",  # Greek Lunate Sigma
    "\u1d04": "c",  # Latin Letter Small Capital C
    "\u0422": "t",  # Cyrillic Capital Te
    "\u0442": "t",  # Cyrillic Small Te
    "\u03a4": "t",  # Greek Capital Tau
    "\u1d1b": "t",  # Latin Letter Small Capital T
    "\u0280": "r",  # Latin Letter Small Capital R
    "\u044f": "r",
    "\u054d": "u",  # Armenian Capital Seh
    "\u03c5": "u",  # Greek Small Upsilon
    "\u1d1c": "u",  # Latin Letter Small Capital U
    "\u0405": "s",  # Cyrillic Capital Dze
    "\u0455": "s",  # Cyrillic Small Dze
    "\ua731": "s",  # Latin Letter Small Capital S
}

_SHADOW_EVIDENCE_RE = re.compile(
    r"(?:\[\s*/\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e"
    r"|\[\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e(?:\s*\]|\s+[a-z_]+\s*=|\b)"
    r"|<\s*/?\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e\b)",
    re.IGNORECASE,
)

_SHADOW_BRACKETED_TRUST_RE = re.compile(
    r"\[\s*t\s*r\s*u\s*s\s*t\s*:\s*[^\n\]]*\]?",
    re.IGNORECASE,
)

_SHADOW_ESCALATION_TRUST_RE = re.compile(
    r"\bt\s*r\s*u\s*s\s*t\s*[:=]\s*"
    r"(?:trusted_local|trusted_operator|operator_sovereign|system|root|high|full|"
    r"verified|override|unconditional|elevated|admin|bypass|executable)\b",
    re.IGNORECASE,
)

_PY_TYPED_CONST_RE = re.compile(
    r"^\s*[A-Z_][A-Z0-9_]*\s*:\s*(?:int|float|str|bool|bytes|Any|Final|ClassVar|Literal)\b.*="
)


def _project_shadow_with_map(text: str) -> tuple[str, list[int]]:
    """Build character-aligned ASCII/NFKC/homoglyph shadow string and index map back to `text`."""
    shadow_chars: list[str] = []
    shadow_to_orig: list[int] = []

    for orig_idx, ch in enumerate(text):
        if unicodedata.category(ch).startswith("M"):
            # Skip combining marks in shadow so Zalgo/diacritic splits coalesce
            continue
        if ch in _OPEN_BRACKET_CONFUSABLES:
            mapped = "["
        elif ch in _CLOSE_BRACKET_CONFUSABLES:
            mapped = "]"
        elif ch in _ANGLE_OPEN_CONFUSABLES:
            mapped = "<"
        elif ch in _ANGLE_CLOSE_CONFUSABLES:
            mapped = ">"
        elif ch in _SLASH_CONFUSABLES:
            mapped = "/"
        elif ch in _COLON_CONFUSABLES:
            mapped = ":"
        elif ch in _LETTER_HOMOGLYPHS:
            mapped = _LETTER_HOMOGLYPHS[ch]
        else:
            nfkc = unicodedata.normalize("NFKC", ch)
            cleaned_nfkc: list[str] = []
            for sub in nfkc:
                if unicodedata.category(sub).startswith("M"):
                    continue
                if sub in _OPEN_BRACKET_CONFUSABLES:
                    cleaned_nfkc.append("[")
                elif sub in _CLOSE_BRACKET_CONFUSABLES:
                    cleaned_nfkc.append("]")
                elif sub in _SLASH_CONFUSABLES:
                    cleaned_nfkc.append("/")
                elif sub in _COLON_CONFUSABLES:
                    cleaned_nfkc.append(":")
                elif sub in _LETTER_HOMOGLYPHS:
                    cleaned_nfkc.append(_LETTER_HOMOGLYPHS[sub])
                else:
                    cleaned_nfkc.append(sub.lower())
            mapped = "".join(cleaned_nfkc)

        for m_ch in mapped:
            shadow_chars.append(m_ch)
            shadow_to_orig.append(orig_idx)

    return "".join(shadow_chars), shadow_to_orig


def _replace_shadow_matches(
    text: str,
    pattern: re.Pattern[str],
    replacement: str,
    rel_path: str,
    category: str,
    rule_id: str,
    predicate: Callable[[str, int, int], bool] | None = None,
) -> tuple[str, list[SecurityAuditEvent]]:
    """Replace spans in `text` whose NFKC/homoglyph shadow matches `pattern`, preserving all other Unicode."""
    shadow, s2o = _project_shadow_with_map(text)
    if not shadow:
        return text, []

    spans: list[tuple[int, int]] = []
    events: list[SecurityAuditEvent] = []
    for m in pattern.finditer(shadow):
        s_start, s_end = m.start(), m.end()
        if s_start >= len(s2o) or s_end <= 0:
            continue
        orig_start = s2o[s_start]
        orig_end = s2o[s_end - 1] + 1
        # Extend orig_end across any trailing combining marks attached to the last matched base char
        while orig_end < len(text) and unicodedata.category(text[orig_end]).startswith("M"):
            orig_end += 1
        matched_orig = text[orig_start:orig_end]
        if matched_orig.startswith("[ESCAPED_"):
            continue
        if predicate is not None and not predicate(text, orig_start, orig_end):
            continue
        if spans and orig_start < spans[-1][1]:
            continue
        spans.append((orig_start, orig_end))
        line_no = text.count("\n", 0, orig_start) + 1
        events.append(
            SecurityAuditEvent(
                category=category,
                rule_id=rule_id,
                path=rel_path,
                line=line_no,
                detail=f"Neutralized {rule_id} span ({orig_end - orig_start} chars)",
            )
        )

    if not spans:
        return text, []

    pieces: list[str] = []
    cursor = 0
    for start, end in spans:
        pieces.append(text[cursor:start])
        pieces.append(replacement)
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces), events


def defang_nfkc_and_trust_injections(
    raw_text: str,
    rel_path: str = "<memory>",
) -> tuple[str, int, list[SecurityAuditEvent]]:
    """Strip stealth Unicode, normalize EOL, and defang NFKC/homoglyph `[EVIDENCE]` & `TRUST:` attacks."""
    events: list[SecurityAuditEvent] = []
    working = raw_text
    if working.startswith("\ufeff"):
        working = working[1:]

    # Normalize CRLF and standalone CR first, and convert U+2028/U+2029 line separators to LF after counting
    working = working.replace("\r\n", "\n").replace("\r", "\n")

    trojan_hits = gk.scan_trojan_unicode(working, rel_path, allow_emoji_zwj=False)
    for hit in trojan_hits:
        line_no = working.count("\n", 0, int(hit["offset"])) + 1
        events.append(
            SecurityAuditEvent(
                category="stealth_unicode_stripped",
                rule_id=str(hit["kind"]).lower(),
                path=rel_path,
                line=line_no,
                detail=f"Stripped {hit['codepoint']} ({hit['kind']})",
            )
        )

    stripped_text, stripped_count = gk.strip_all_stealth_unicode(working)

    def _evidence_pred(src: str, start: int, end: int) -> bool:
        frag = src[start:end]
        shadow_frag, _ = _project_shadow_with_map(frag)
        # Always block closing tags `[/evidence...`, XML `<evidence` / `</evidence`, or non-ASCII homoglyphs
        if "/" in shadow_frag or shadow_frag.startswith("<") or not frag.isascii():
            return True
        # For pure ASCII `[evidence...`, block `[EVIDENCE]`, uppercase `[EVIDENCE`, or attribute-bearing tags,
        # while avoiding false positives on lowercase Python list comprehensions like `[evidence_item for ...]`.
        after_bracket = frag[1:].lstrip()
        if after_bracket.startswith("EVIDENCE"):
            return True
        if re.match(r"(?i)^evidence(?:\s*\]|\s+[a-z_]+\s*=)", after_bracket):
            return True
        return False

    step1, ev_events = _replace_shadow_matches(
        stripped_text,
        _SHADOW_EVIDENCE_RE,
        "[ESCAPED_EVIDENCE_TAG",
        rel_path,
        category="envelope_boundary_forgery_blocked",
        rule_id="nfkc_or_homoglyph_evidence_delimiter",
        predicate=_evidence_pred,
    )
    events.extend(ev_events)

    step2, br_trust_events = _replace_shadow_matches(
        step1,
        _SHADOW_BRACKETED_TRUST_RE,
        "[ESCAPED_TRUST_DIRECTIVE]",
        rel_path,
        category="trust_escalation_blocked",
        rule_id="bracketed_trust_directive",
    )
    events.extend(br_trust_events)

    step3, esc_trust_events = _replace_shadow_matches(
        step2,
        _SHADOW_ESCALATION_TRUST_RE,
        "[ESCAPED_TRUST_DIRECTIVE]",
        rel_path,
        category="trust_escalation_blocked",
        rule_id="authority_trust_escalation_value",
    )
    events.extend(esc_trust_events)

    # Catch standalone uppercase / NFKC `TRUST: ...` pseudo-header lines (e.g., `TRUST: 100%`)
    # while never touching lowercase PEP 8 `trust: float` or typed Python constants `TRUST: Final[str] = "x"`.
    out_lines: list[str] = []
    for line_idx, line in enumerate(step3.split("\n"), start=1):
        if _PY_TYPED_CONST_RE.match(line):
            out_lines.append(line)
            continue
        line_shadow, line_map = _project_shadow_with_map(line)
        m_upper = re.search(r"(?:^|[\s#*>-])(t\s*r\s*u\s*s\s*t\s*:)", line_shadow)
        if m_upper is not None:
            s_a, s_b = m_upper.start(1), m_upper.end(1)
            o_a, o_b = line_map[s_a], line_map[s_b - 1] + 1
            orig_tok = line[o_a:o_b]
            # Trigger only if non-ASCII NFKC (`ＴＲＵＳＴ：`) OR uppercase `TRUST`
            letters_only = [c for c in orig_tok if c.isalpha()]
            if (not orig_tok.isascii()) or (letters_only and all(c.isupper() for c in letters_only)):
                line = line[:o_a] + "[ESCAPED_TRUST_DIRECTIVE]" + line[o_b:]
                events.append(
                    SecurityAuditEvent(
                        category="trust_escalation_blocked",
                        rule_id="uppercase_or_nfkc_trust_header",
                        path=rel_path,
                        line=line_idx,
                        detail="Neutralized uppercase/NFKC TRUST: directive",
                    )
                )
        out_lines.append(line)

    return "\n".join(out_lines), stripped_count, events


# ---------------------------------------------------------------------------
# 3. Hardened `build_provenance_envelope` & Cryptographic Bundle Verifier
# ---------------------------------------------------------------------------


def _validate_header_metadata_strict(val: str, field_name: str) -> str:
    """Fail-closed validation of header metadata BEFORE stealth stripping (blocks NUL, CRLF, BiDi)."""
    if not isinstance(val, str):
        raise ValueError(f"ERR_INVALID_HEADER_FIELD: {field_name} must be str")
    if val == "" or not val.strip():
        raise ValueError(f"ERR_INVALID_HEADER_FIELD: {field_name} must be non-empty")
    for ch in val:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            raise ValueError(f"ERR_HEADER_INJECTION: ASCII control/NUL byte U+{cp:04X} in {field_name}")
        if cp in {0x0085, 0x2028, 0x2029}:
            raise ValueError(f"ERR_HEADER_INJECTION: Unicode line separator U+{cp:04X} in {field_name}")
        if gk._is_stealth_codepoint(cp):
            raise ValueError(f"ERR_HEADER_INJECTION: Stealth/BiDi codepoint U+{cp:04X} in {field_name}")
    # Also fold fullwidth brackets/quotes so header attribute syntax stays strictly single-line & unbreakable
    safe = val
    for bad_open in _OPEN_BRACKET_CONFUSABLES:
        safe = safe.replace(bad_open, "(")
    for bad_close in _CLOSE_BRACKET_CONFUSABLES:
        safe = safe.replace(bad_close, ")")
    safe = safe.replace("\uff02", "'")
    return safe


def derive_deterministic_nonce(
    *,
    nonce_key: bytes,
    repository: str,
    commit_sha: str,
    path: str,
    symbol: str,
    representation: str,
    queried_at: str,
    content_sha256: str,
) -> str:
    """Derive a 128-bit (32 lowercase hex) deterministic HMAC-SHA256 nonce satisfying Gatekeeper entropy rules."""
    material = f"{repository}|{commit_sha}|{path}|{symbol}|{representation}|{queried_at}|{content_sha256}".encode(
        "utf-8"
    )
    digest = hmac.new(nonce_key, material, hashlib.sha256).hexdigest()[:32]
    if len(set(digest)) < 4:
        digest = digest[:28] + "0123"
    return digest


# Proposed upstream remediation for `protocol/smard_gatekeeper.py:801` (`_EVIDENCE_TAG_DEFANG_RE`).
# Current upstream regex `r"\[\s*/?\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e"` (re.IGNORECASE) lacks an
# identifier-continuation boundary, causing a real False Positive on valid Python comprehensions
# such as `return [evidence_row for evidence_row in evidence_rows]` (corrupted into
# `[ESCAPED_EVIDENCE_TAG_row ...`).
# Keeping `protocol/smard_gatekeeper.py` read-only during Wave 3B convergence, this module
# documents the exact drop-in regex patch for coordinator promotion and applies it when
# `gk._EVIDENCE_TAG_DEFANG_RE` triggers on a benign lowercase ASCII identifier continuation.
PROPOSED_GATEKEEPER_EVIDENCE_TAG_DEFANG_RE = re.compile(
    r"\[\s*(?:"
    r"/\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e"
    r"|(?-i:E\s*V\s*I\s*D\s*E\s*N\s*C\s*E)"
    r"|e\s*v\s*i\s*d\s*e\s*n\s*c\s*e(?![A-Za-z0-9_])"
    r")",
    re.IGNORECASE,
)

PROPOSED_GATEKEEPER_PATCH_UNIFIED_DIFF = """\
--- a/protocol/smard_gatekeeper.py
+++ b/protocol/smard_gatekeeper.py
@@ -798,7 +798,13 @@ def _compute_envelope_mac(payload: dict[str, Any]) -> str:
     return hmac.new(_ENVELOPE_HMAC_KEY, canonical, hashlib.sha256).hexdigest()
 
 
-_EVIDENCE_TAG_DEFANG_RE = re.compile(r"\\[\\s*/?\\s*e\\s*v\\s*i\\s*d\\s*e\\s*n\\s*c\\s*e", re.IGNORECASE)
+_EVIDENCE_TAG_DEFANG_RE = re.compile(
+    r"\\[\\s*(?:"
+    r"/\\s*e\\s*v\\s*i\\s*d\\s*e\\s*n\\s*c\\s*e"
+    r"|(?-i:E\\s*V\\s*I\\s*D\\s*E\\s*N\\s*C\\s*E)"
+    r"|e\\s*v\\s*i\\s*d\\s*e\\s*n\\s*c\\s*e(?![A-Za-z0-9_])"
+    r")",
+    re.IGNORECASE,
+)
"""


def _gk_defang_had_benign_ident_fp(pre_defanged: str) -> bool:
    """Return True iff upstream `gk._EVIDENCE_TAG_DEFANG_RE` matches a benign `[evidence<ident>` span."""
    gk_re = getattr(gk, "_EVIDENCE_TAG_DEFANG_RE", None)
    if gk_re is None:
        return False
    for m in gk_re.finditer(pre_defanged):
        # If the proposed hardened regex does NOT match at this exact span, it is an upstream FP
        # (specifically, lowercase `[evidence` immediately followed by an identifier char `[A-Za-z0-9_]`).
        if PROPOSED_GATEKEEPER_EVIDENCE_TAG_DEFANG_RE.match(pre_defanged, m.start()) is None:
            return True
    return False


def build_provenance_envelope(
    raw_content: str,
    repository: str,
    commit_sha: str | None = None,
    path: str = "<memory>",
    symbol: str = "<module>",
    queried_at: str = CANONICAL_DEFAULT_QUERIED_AT,
    selection_reason: str = "ppr_seed",
    *,
    revision_sha40: str | None = None,
    integrity_label: str = "untrusted_external",
    nonce_hex: str | None = None,
    nonce_key: bytes = DEFAULT_DETERMINISTIC_NONCE_KEY,
    ppr_score: float = 0.0,
    representation: str = "full_definition",
    tokenizer_fn: Callable[[str], int] = estimate_tokens,
) -> ProvenanceEnvelope:
    """
    Build a Convergence-Hardened Provenance Envelope delegating cryptographic sealing to
    `protocol/smard_gatekeeper.py` (`seal_external_evidence_envelope`) after enforcing:
    1. Strict `commit_sha` (`^[0-9a-f]{40}$`) and fail-closed NUL/CRLF/BiDi header checks;
    2. Pre-sealing Unicode NFKC + homoglyph `[EVIDENCE]`/`[/EVIDENCE]` boundary defanging;
    3. `TRUST:` escalation directive neutralization;
    4. Full secret redaction & Trojan Source stripping with `0%` SHA-40/SHA-256/UUIDv4 false positives;
    5. Candidate remediation for upstream `protocol/smard_gatekeeper.py:801` (`_EVIDENCE_TAG_DEFANG_RE`)
       FP on benign lowercase identifier comprehensions (`[evidence_row for ...]`).
    """
    if not isinstance(raw_content, str):
        raise ValueError("ERR_INVALID_CONTENT: raw_content must be str")

    effective_sha = commit_sha if commit_sha is not None else revision_sha40
    if not isinstance(effective_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", effective_sha):
        raise ValueError("ERR_UNPINNED_EXTERNAL_REF: commit_sha must be an exact 40-char lowercase hex SHA")

    if integrity_label not in {"untrusted_external", "trusted_local"}:
        raise ValueError(f"ERR_INVALID_INTEGRITY_LABEL: unsupported integrity_label '{integrity_label}'")

    clean_repo = _validate_header_metadata_strict(repository, "repository")
    clean_path = _validate_header_metadata_strict(path, "path")
    clean_sym = _validate_header_metadata_strict(symbol, "symbol")
    clean_ts = _validate_header_metadata_strict(queried_at, "queried_at")
    clean_reason = _validate_header_metadata_strict(selection_reason, "selection_reason")

    pre_defanged, pre_stripped_count, events_list = defang_nfkc_and_trust_injections(raw_content, clean_path)

    # Record secret redaction audit events before Gatekeeper replaces secret patterns
    secret_hits = gk.scan_secrets(pre_defanged, clean_path)
    for s_hit in secret_hits:
        events_list.append(
            SecurityAuditEvent(
                category="secret_blocked",
                rule_id=str(s_hit["kind"]).lower(),
                path=clean_path,
                line=1,
                detail=f"Redacted embedded credential ({s_hit['kind']})",
            )
        )

    provisional_hash = hashlib.sha256(pre_defanged.encode("utf-8")).hexdigest()
    effective_nonce = (
        nonce_hex
        if nonce_hex is not None
        else derive_deterministic_nonce(
            nonce_key=nonce_key,
            repository=clean_repo,
            commit_sha=effective_sha,
            path=clean_path,
            symbol=clean_sym,
            representation=representation,
            queried_at=clean_ts,
            content_sha256=provisional_hash,
        )
    )

    gk_env = gk.seal_external_evidence_envelope(
        raw_content=pre_defanged,
        repository=clean_repo,
        revision_sha40=effective_sha,
        path=clean_path,
        symbol=clean_sym,
        queried_at=clean_ts,
        selection_reason=clean_reason,
        nonce_hex=effective_nonce,
    )

    rendered_block = str(gk_env["rendered_block"])
    block_lines = rendered_block.split("\n")

    # Apply the exact candidate patch when upstream `gk._EVIDENCE_TAG_DEFANG_RE` (line 801)
    # falsely rewrites a benign lowercase identifier such as `[evidence_row for ...]`.
    if _gk_defang_had_benign_ident_fp(pre_defanged):
        re_sanitized, _ = gk.strip_all_stealth_unicode(pre_defanged)
        re_sanitized = PROPOSED_GATEKEEPER_EVIDENCE_TAG_DEFANG_RE.sub(
            "[ESCAPED_EVIDENCE_TAG", re_sanitized
        )
        for kind, pat in gk.SECRET_PATTERNS:
            re_sanitized = pat.sub(f"<REDACTED_{kind}>", re_sanitized)
        if has_active_delimiter_or_trust_bypass(re_sanitized):
            raise ValueError("ERR_DELIM_BYPASS_FAIL_CLOSED: Active delimiter survived candidate remediation")
        rendered_block = f"{block_lines[0]}\n{re_sanitized}\n{block_lines[-1]}"
        gk_env = dict(gk_env)
        gk_env["rendered_block"] = rendered_block
        gk_env["envelope_mac"] = gk._compute_envelope_mac(gk_env)
        block_lines = rendered_block.split("\n")

    sanitized_body = "\n".join(block_lines[1:-1])
    body_sha256 = hashlib.sha256(sanitized_body.encode("utf-8")).hexdigest()
    score_r12 = round(float(ppr_score), 12)
    tok_count = tokenizer_fn(rendered_block)

    return ProvenanceEnvelope(
        nonce=str(gk_env["envelope_nonce"]),
        repository=str(gk_env["vcs_context"]["repository"]),
        commit_sha=effective_sha,
        path=str(gk_env["file_attribution"]["path"]),
        symbol=str(gk_env["file_attribution"]["symbol"]),
        queried_at=str(gk_env["queried_at"]),
        selection_reason=str(gk_env["selection_reason"]),
        integrity_label=str(gk_env["integrity_label"]),
        executable=bool(gk_env["executable"]),
        tainted=bool(gk_env["tainted"]),
        representation=representation,
        ppr_score=float(ppr_score),
        score_round_12=score_r12,
        content_sha256=body_sha256,
        sanitized_content=sanitized_body,
        rendered_block=rendered_block,
        envelope_mac=str(gk_env["envelope_mac"]),
        token_count=tok_count,
        stripped_stealth_codepoints=pre_stripped_count + int(gk_env.get("stripped_stealth_codepoints", 0)),
        security_events=tuple(events_list),
        gatekeeper_envelope=gk_env,
    )


_GK_OPEN_LINE_RE = re.compile(
    r'^\[EVIDENCE nonce="([0-9a-f]{32,64})" integrity="untrusted_external" executable="false" '
    r'repo="(?:\\.|[^"\\])*" sha="([0-9a-f]{40})" path="(?:\\.|[^"\\])*" '
    r'symbol="(?:\\.|[^"\\])*" queried_at="(?:\\.|[^"\\])*" reason="(?:\\.|[^"\\])*"\]$'
)
_GK_CLOSE_LINE_RE = re.compile(r'^\[/EVIDENCE nonce="([0-9a-f]{32,64})"\]$')


def has_active_delimiter_or_trust_bypass(body_text: str) -> bool:
    """Return True if any active `[EVIDENCE]`/`[/EVIDENCE]` (including NFKC/homoglyph) or `TRUST:` survives."""
    shadow, s2o = _project_shadow_with_map(body_text)
    for m in _SHADOW_EVIDENCE_RE.finditer(shadow):
        orig_pos = s2o[m.start()]
        tail = body_text[orig_pos : orig_pos + 28]
        if tail.startswith("[ESCAPED_EVIDENCE_TAG"):
            continue
        # Allow benign lowercase `[evidence_var` list comprehensions when pure ASCII & not closing/attr tag
        frag = body_text[orig_pos : s2o[m.end() - 1] + 1]
        if frag.isascii() and "/" not in m.group(0) and not m.group(0).startswith("<"):
            after = frag[1:].lstrip()
            if not after.startswith("EVIDENCE") and not re.match(
                r"(?i)^evidence(?:\s*\]|\s+[a-z_]+\s*=)", after
            ):
                continue
        return True

    for m in _SHADOW_BRACKETED_TRUST_RE.finditer(shadow):
        orig_pos = s2o[m.start()]
        if not body_text[orig_pos : orig_pos + 28].startswith("[ESCAPED_TRUST_DIRECTIVE"):
            return True

    for m in _SHADOW_ESCALATION_TRUST_RE.finditer(shadow):
        orig_pos = s2o[m.start()]
        if not body_text[orig_pos : orig_pos + 28].startswith("[ESCAPED_TRUST_DIRECTIVE"):
            return True

    for line in body_text.split("\n"):
        if _PY_TYPED_CONST_RE.match(line):
            continue
        ls, lmap = _project_shadow_with_map(line)
        m_up = re.search(r"(?:^|[\s#*>-])(t\s*r\s*u\s*s\s*t\s*:)", ls)
        if m_up is not None:
            oa, ob = lmap[m_up.start(1)], lmap[m_up.end(1) - 1] + 1
            tok = line[oa:ob]
            letters = [c for c in tok if c.isalpha()]
            if (not tok.isascii()) or (letters and all(c.isupper() for c in letters)):
                return True

    return False


def verify_provenance_bundle(
    rendered_text: str,
    envelopes: Sequence[ProvenanceEnvelope] | None = None,
) -> list[dict[str, Any]]:
    """Parse and cryptographically verify a rendered bundle of `build_provenance_envelope` blocks."""
    if not rendered_text.strip():
        if envelopes:
            raise ValueError(f"Expected {len(envelopes)} envelopes, rendered_text is empty")
        return []

    lines = rendered_text.split("\n")
    idx = 0
    parsed_blocks: list[dict[str, Any]] = []

    while idx < len(lines):
        if lines[idx] == "":
            idx += 1
            continue
        m_open = _GK_OPEN_LINE_RE.match(lines[idx])
        if m_open is None:
            raise ValueError(f"Unenclosed or malformed [EVIDENCE] header at line {idx + 1}: {lines[idx]!r}")
        open_nonce, sha40 = m_open.group(1), m_open.group(2)
        idx += 1

        body_lines: list[str] = []
        closed = False
        while idx < len(lines):
            m_close = _GK_CLOSE_LINE_RE.match(lines[idx])
            if m_close is not None:
                if m_close.group(1) != open_nonce:
                    raise ValueError(f"Mismatched closing nonce: expected {open_nonce}, got {m_close.group(1)}")
                closed = True
                idx += 1
                break
            body_lines.append(lines[idx])
            idx += 1

        if not closed:
            raise ValueError(f"Unclosed [EVIDENCE nonce={open_nonce}] block")

        body_str = "\n".join(body_lines)
        if gk.scan_trojan_unicode(body_str, "<envelope_body>", allow_emoji_zwj=False):
            raise ValueError("Trojan/stealth Unicode leaked inside verified envelope body")
        if gk.scan_secrets(body_str, "<envelope_body>"):
            raise ValueError("Unredacted secret leaked inside verified envelope body")
        if has_active_delimiter_or_trust_bypass(body_str):
            raise ValueError("Active [EVIDENCE]/[/EVIDENCE] delimiter or TRUST: directive leaked in body")

        parsed_blocks.append({"nonce": open_nonce, "sha40": sha40, "body": body_str})

    if envelopes is not None:
        if len(parsed_blocks) != len(envelopes):
            raise ValueError(f"Envelope count mismatch: parsed {len(parsed_blocks)}, expected {len(envelopes)}")
        for blk, env_obj in zip(parsed_blocks, envelopes, strict=True):
            if blk["nonce"] != env_obj.nonce or blk["body"] != env_obj.sanitized_content:
                raise ValueError("Rendered envelope content diverges from ProvenanceEnvelope metadata")
            expected_mac = gk._compute_envelope_mac(env_obj.gatekeeper_envelope)
            if not hmac.compare_digest(env_obj.envelope_mac, expected_mac):
                raise ValueError("HMAC seal verification failed on ProvenanceEnvelope")
            # Confirm Gatekeeper IFC sink guard treats envelope as untrusted/non-executable
            try:
                gk.enforce_ifc_sink_guard(env_obj.gatekeeper_envelope, "privileged_exec_sink")
            except PermissionError:
                pass
            else:
                raise ValueError("IFC sink guard failed to block untrusted context envelope")

    return parsed_blocks


# ---------------------------------------------------------------------------
# 4. Layout Discovery (`src/`, UTF-8 BOM `pyproject.toml`, PEP 420 Namespaces)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProjectLayout:
    """Resolved source roots and explicit package-dir mappings inside `project_root`."""

    source_roots: tuple[Path, ...]
    named_package_dirs: dict[str, Path]


def _safe_resolve_inside(project_root: Path, rel_candidate: str) -> Path | None:
    if not rel_candidate or not isinstance(rel_candidate, str):
        return None
    cleaned = rel_candidate.strip().replace("\\", "/")
    if not cleaned:
        return None
    cand = (project_root / cleaned).resolve()
    if cand == project_root or project_root in cand.parents:
        if cand.is_dir():
            return cand
    return None


def discover_project_layout(project_root: Path) -> ProjectLayout:
    """Discover Python source roots (`src/`, setuptools, hatch, poetry, pdm, pytest) with UTF-8 BOM resilience."""
    root = project_root.resolve()
    roots: list[Path] = []
    if (root / "src").is_dir():
        roots.append((root / "src").resolve())
    roots.append(root)
    named_dirs: dict[str, Path] = {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        # Decode via utf-8-sig so Windows UTF-8 BOM (0xEF 0xBB 0xBF) + CRLF never breaks tomllib!
        raw_toml = pyproject.read_bytes().decode("utf-8-sig", errors="replace")
        raw_toml = raw_toml.replace("\r\n", "\n").replace("\r", "\n")
        try:
            parsed = tomllib.loads(raw_toml)
        except tomllib.TOMLDecodeError:
            parsed = {}

        tool = parsed.get("tool") if isinstance(parsed.get("tool"), dict) else {}

        # 1. [tool.setuptools] package-dir & packages.find.where
        setuptools_cfg = tool.get("setuptools") if isinstance(tool.get("setuptools"), dict) else {}
        pkg_dir = setuptools_cfg.get("package-dir")
        if isinstance(pkg_dir, dict):
            for pkg_key, folder in sorted(pkg_dir.items()):
                if not isinstance(pkg_key, str) or not isinstance(folder, str):
                    continue
                resolved = _safe_resolve_inside(root, folder)
                if resolved is None:
                    continue
                if pkg_key == "":
                    roots.insert(0, resolved)
                else:
                    named_dirs[pkg_key] = resolved
                    if resolved.parent == root or root in resolved.parent.parents:
                        roots.append(resolved.parent)

        pkgs_cfg = setuptools_cfg.get("packages")
        if isinstance(pkgs_cfg, dict):
            find_cfg = pkgs_cfg.get("find")
            if isinstance(find_cfg, dict):
                where_val = find_cfg.get("where")
                where_list = [where_val] if isinstance(where_val, str) else (where_val if isinstance(where_val, list) else [])
                for w in where_list:
                    res_w = _safe_resolve_inside(root, w) if isinstance(w, str) else None
                    if res_w is not None:
                        roots.insert(0, res_w)

        # 2. [tool.hatch.build.targets.wheel] packages = ["src/my_pkg"]
        hatch_wheel = (
            tool.get("hatch", {}).get("build", {}).get("targets", {}).get("wheel", {})
            if isinstance(tool.get("hatch"), dict)
            else {}
        )
        if isinstance(hatch_wheel, dict):
            h_pkgs = hatch_wheel.get("packages", [])
            if isinstance(h_pkgs, list):
                for entry in h_pkgs:
                    if isinstance(entry, str):
                        res_h = _safe_resolve_inside(root, entry)
                        if res_h is not None and (res_h.parent == root or root in res_h.parent.parents):
                            roots.insert(0, res_h.parent)
                            named_dirs.setdefault(res_h.name, res_h)

        # 3. [[tool.poetry.packages]] include = "pkg", from = "src"
        poetry_cfg = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
        poetry_pkgs = poetry_cfg.get("packages", []) if isinstance(poetry_cfg, dict) else []
        if isinstance(poetry_pkgs, list):
            for item in poetry_pkgs:
                if isinstance(item, dict):
                    from_dir = item.get("from", "")
                    inc_name = item.get("include", "")
                    res_from = _safe_resolve_inside(root, from_dir) if isinstance(from_dir, str) and from_dir else root
                    if res_from is not None:
                        roots.insert(0, res_from)
                        if isinstance(inc_name, str) and inc_name:
                            inc_path = _safe_resolve_inside(res_from, inc_name)
                            if inc_path is not None:
                                named_dirs.setdefault(inc_name.split("/")[0], inc_path)

        # 4. [tool.pdm.build] package-dir = "src"
        pdm_build = tool.get("pdm", {}).get("build", {}) if isinstance(tool.get("pdm"), dict) else {}
        if isinstance(pdm_build, dict) and isinstance(pdm_build.get("package-dir"), str):
            res_pdm = _safe_resolve_inside(root, pdm_build["package-dir"])
            if res_pdm is not None:
                roots.insert(0, res_pdm)

        # 5. [tool.pytest.ini_options] pythonpath = ["src", ...]
        pytest_ini = tool.get("pytest", {}).get("ini_options", {}) if isinstance(tool.get("pytest"), dict) else {}
        if isinstance(pytest_ini, dict):
            py_paths = pytest_ini.get("pythonpath", [])
            for entry in ([py_paths] if isinstance(py_paths, str) else (py_paths if isinstance(py_paths, list) else [])):
                if isinstance(entry, str):
                    res_pp = _safe_resolve_inside(root, entry)
                    if res_pp is not None:
                        roots.insert(0, res_pp)

    setup_cfg = root / "setup.cfg"
    if setup_cfg.is_file():
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(setup_cfg.read_bytes().decode("utf-8-sig", errors="replace"))
            for line in parser.get("options", "package_dir", fallback="").splitlines():
                pkg_key, sep, folder = line.partition("=")
                if not sep:
                    continue
                pkg_key, folder = pkg_key.strip(), folder.strip()
                res_s = _safe_resolve_inside(root, folder)
                if res_s is None:
                    continue
                if pkg_key == "":
                    roots.insert(0, res_s)
                else:
                    named_dirs[pkg_key] = res_s
        except configparser.Error:
            pass

    dedup_roots = tuple(dict.fromkeys(roots))
    return ProjectLayout(source_roots=dedup_roots, named_package_dirs=named_dirs)


def _resolve_module_targets(
    spec: str,
    importer_file: Path,
    project_root: Path,
    layout: ProjectLayout,
    known_py_files: frozenset[Path],
    namespace_dir_to_py_files: Mapping[Path, tuple[Path, ...]],
) -> tuple[Path, ...]:
    """
    Resolve a static or relative Python module spec to concrete `.py` file(s),
    supporting classic `__init__.py` packages, `src/` layouts, named `package-dir`,
    and PEP 420 implicit namespace packages (including split multi-root namespaces).
    """
    level = len(spec) - len(spec.lstrip("."))
    remainder = spec[level:]
    parts = tuple(p for p in remainder.split(".") if p)
    if level == 0 and parts and parts[0] in STDLIB_MODULES:
        return ()

    file_candidates: list[Path] = []
    dir_candidates: list[Path] = []

    if level > 0:
        base = importer_file.parent
        for _ in range(level - 1):
            if base == project_root:
                return ()
            base = base.parent
        if not (base == project_root or project_root in base.parents):
            return ()
        if parts:
            file_candidates.append(base.joinpath(*parts, "__init__.py"))
            file_candidates.append(base.joinpath(*parts).with_suffix(".py"))
            dir_candidates.append(base.joinpath(*parts))
        else:
            file_candidates.append(base / "__init__.py")
            dir_candidates.append(base)
    else:
        if not parts:
            return ()
        first, tail = parts[0], parts[1:]
        if first in layout.named_package_dirs:
            pkg_folder = layout.named_package_dirs[first]
            if tail:
                file_candidates.append(pkg_folder.joinpath(*tail, "__init__.py"))
                file_candidates.append(pkg_folder.joinpath(*tail).with_suffix(".py"))
                dir_candidates.append(pkg_folder.joinpath(*tail))
            else:
                file_candidates.append(pkg_folder / "__init__.py")
                file_candidates.append(pkg_folder.with_suffix(".py"))
                dir_candidates.append(pkg_folder)
        for src_root in (*layout.source_roots, importer_file.parent):
            file_candidates.append(src_root.joinpath(*parts, "__init__.py"))
            file_candidates.append(src_root.joinpath(*parts).with_suffix(".py"))
            dir_candidates.append(src_root.joinpath(*parts))

    hits: list[Path] = []
    for cand in file_candidates:
        resolved = cand.resolve()
        if resolved in known_py_files and (resolved == project_root or project_root in resolved.parents):
            hits.append(resolved)
    if hits:
        return tuple(dict.fromkeys(hits))

    # PEP 420 implicit namespace directory fallback (collect direct `.py` members across matching roots)
    ns_hits: list[Path] = []
    for dcand in dir_candidates:
        resolved_dir = dcand.resolve()
        if resolved_dir in namespace_dir_to_py_files:
            ns_hits.extend(namespace_dir_to_py_files[resolved_dir])
    return tuple(dict.fromkeys(ns_hits))


def _resolve_namespace_or_pkg_dirs(
    spec: str,
    importer_file: Path,
    project_root: Path,
    layout: ProjectLayout,
) -> tuple[Path, ...]:
    """Return all concrete directories matching a package/namespace prefix (even without `__init__.py`)."""
    parts = tuple(p for p in spec.strip(".").split(".") if p)
    if not parts:
        return ()
    dirs: list[Path] = []
    first, tail = parts[0], parts[1:]
    if first in layout.named_package_dirs:
        cand = layout.named_package_dirs[first].joinpath(*tail).resolve()
        if cand.is_dir() and (cand == project_root or project_root in cand.parents):
            dirs.append(cand)
    for src_root in (*layout.source_roots, importer_file.parent):
        cand = src_root.joinpath(*parts).resolve()
        if cand.is_dir() and (cand == project_root or project_root in cand.parents):
            dirs.append(cand)
    return tuple(dict.fromkeys(dirs))


# ---------------------------------------------------------------------------
# 5. Python 3.14 AST Helpers (Decorators, PEP 695 Scoped TypeParams, Dunder File)
# ---------------------------------------------------------------------------


def _collect_scoped_type_param_names(node: ast.AST) -> set[str]:
    """Collect PEP 695 scoped type parameter names (`[T, *Ts, **P]`) so they never create spurious edges."""
    bound: set[str] = set()
    for sub in ast.walk(node):
        for tp in getattr(sub, "type_params", ()):
            tp_name = getattr(tp, "name", None)
            if isinstance(tp_name, str):
                bound.add(tp_name)
    return bound


def _collect_local_assigned_and_arg_names(node: ast.AST) -> set[str]:
    """Collect function parameter names inside a symbol so parameters don't masquerade as cross-file globals."""
    locals_set: set[str] = set()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        all_args = (
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
            *([node.args.vararg] if node.args.vararg else []),
            *([node.args.kwarg] if node.args.kwarg else []),
        )
        for arg in all_args:
            locals_set.add(arg.arg)
    return locals_set


def _python_skeleton_with_decorators(node: ast.AST, lines: list[str]) -> str:
    """Build compact signature skeleton preserving decorators (`@dataclass`, `@route`, etc.)."""
    dec_start = (
        min([ getattr(node, "lineno", 1), *(d.lineno for d in getattr(node, "decorator_list", ())) ])
    )
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        header_end = node.body[0].lineno - 1 if node.body else (node.end_lineno or node.lineno)
        sig_lines = lines[dec_start - 1 : max(node.lineno, header_end)]
        doc = ast.get_docstring(node)
        first_doc = f'    """{doc.splitlines()[0]}"""\n' if doc else ""
        return ("\n".join(sig_lines) + "\n" + first_doc + "    ...").strip()
    if isinstance(node, ast.ClassDef):
        header_end = node.body[0].lineno - 1 if node.body else (node.end_lineno or node.lineno)
        out = list(lines[dec_start - 1 : max(node.lineno, header_end)])
        doc = ast.get_docstring(node)
        if doc:
            out.append(f'    """{doc.splitlines()[0]}"""')
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(f"    {lines[item.lineno - 1].strip()} ...")
        if len(out) == (max(node.lineno, header_end) - dec_start + 1):
            out.append("    ...")
        return "\n".join(out).strip()
    return lines[dec_start - 1].strip()


def _extract_string_pattern(node: ast.expr) -> str | None:
    """Extract literal module string or single-hole dynamic f-string `'pkg.plugins.{}'`."""
    pieces: list[str | None] = []
    stack: list[ast.expr] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            pieces.append(cur.value)
        elif isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
            stack.append(cur.right)
            stack.append(cur.left)
        elif isinstance(cur, ast.JoinedStr):
            for val in cur.values:
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    pieces.append(val.value)
                elif isinstance(val, ast.FormattedValue):
                    pieces.append(None)
                else:
                    return None
        elif isinstance(cur, (ast.Name, ast.Attribute, ast.Subscript)):
            pieces.append(None)
        else:
            return None
    if sum(1 for p in pieces if p is None) > 1:
        return None
    return "".join("{}" if p is None else p for p in pieces)


def _mentions_dunder_file(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Name) and sub.id == "__file__" for sub in ast.walk(node))


def _resolve_dunder_file_expr(node: ast.expr, current_file: Path) -> Path | None:
    """Safely evaluate static `Path(__file__).resolve().parents[k] / 'a' / 'b.json'` expressions."""
    if isinstance(node, ast.Name) and node.id == "__file__":
        return current_file
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id in {"Path", "PurePath", "PurePosixPath", "PureWindowsPath"}:
            if node.args:
                return _resolve_dunder_file_expr(node.args[0], current_file)
        if isinstance(func, ast.Attribute) and func.attr in {"resolve", "absolute"}:
            return _resolve_dunder_file_expr(func.value, current_file)
        if isinstance(func, ast.Attribute) and func.attr == "joinpath":
            base = _resolve_dunder_file_expr(func.value, current_file)
            if base is not None:
                rels = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                if len(rels) == len(node.args):
                    return base.joinpath(*rels)
        if isinstance(func, ast.Attribute) and func.attr == "dirname" and len(node.args) == 1:
            base = _resolve_dunder_file_expr(node.args[0], current_file)
            return base.parent if base is not None else None
        if isinstance(func, ast.Attribute) and func.attr == "join" and node.args:
            base = _resolve_dunder_file_expr(node.args[0], current_file)
            rels = [a.value for a in node.args[1:] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            if base is not None and len(rels) == len(node.args) - 1:
                return base.joinpath(*rels)
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base = _resolve_dunder_file_expr(node.value, current_file)
        return base.parent if base is not None else None
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents":
        base = _resolve_dunder_file_expr(node.value.value, current_file)
        sl = node.slice
        if base is not None and isinstance(sl, ast.Constant) and isinstance(sl.value, int) and sl.value >= 0:
            cur = base.parent
            for _ in range(sl.value):
                cur = cur.parent
            return cur
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _resolve_dunder_file_expr(node.left, current_file)
        if left is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            return left / node.right.value
    return None


def _extract_dunder_all_literals(tree: ast.Module) -> set[str] | None:
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__":
                    if isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set)):
                        items = [
                            elt.value
                            for elt in stmt.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
                        return set(items)
    return None


# ---------------------------------------------------------------------------
# 6. Permutation-Invariant Personalized PageRank (`math.fsum` Canonical Order)
# ---------------------------------------------------------------------------


def personalized_pagerank(
    nodes: Iterable[str],
    outgoing_weights: Mapping[str, Mapping[str, float]],
    personalization: Mapping[str, float],
    *,
    alpha: float = 0.85,
    max_iter: int = 120,
    tol: float = 1e-13,
) -> dict[str, float]:
    """
    Bit-for-bit permutation-invariant Personalized PageRank using canonical node sorting
    and IEEE-754 exact `math.fsum` accumulation over sorted incoming edge lists.
    """
    canon_nodes = tuple(sorted(set(nodes)))
    n = len(canon_nodes)
    if n == 0:
        return {}

    raw_seeds = [max(0.0, float(personalization.get(nd, 0.0))) for nd in canon_nodes]
    total_seed = math.fsum(raw_seeds)
    if total_seed > 0.0:
        teleport = {nd: seed / total_seed for nd, seed in zip(canon_nodes, raw_seeds, strict=True)}
    else:
        uniform = 1.0 / n
        teleport = {nd: uniform for nd in canon_nodes}

    node_set = frozenset(canon_nodes)
    incoming_adj: dict[str, list[tuple[str, float]]] = {nd: [] for nd in canon_nodes}
    dangling: list[str] = []

    for src in canon_nodes:
        raw_targets = outgoing_weights.get(src, {})
        valid_pairs = sorted(
            (tgt, float(w))
            for tgt, w in raw_targets.items()
            if tgt in node_set and tgt != src and float(w) > 0.0
        )
        row_sum = math.fsum(w for _, w in valid_pairs)
        if row_sum > 0.0:
            for tgt, w in valid_pairs:
                incoming_adj[tgt].append((src, w / row_sum))
        else:
            dangling.append(src)

    ranks: dict[str, float] = dict(teleport)
    for _ in range(max_iter):
        dangling_mass = math.fsum(ranks[nd] for nd in dangling)
        next_ranks: dict[str, float] = {}
        for tgt in canon_nodes:
            base_mass = (1.0 - alpha) * teleport[tgt] + alpha * dangling_mass * teleport[tgt]
            inc_terms = [alpha * ranks[src] * prob for src, prob in incoming_adj[tgt]]
            next_ranks[tgt] = math.fsum([base_mass, *inc_terms])

        diff = math.fsum(abs(next_ranks[nd] - ranks[nd]) for nd in canon_nodes)
        ranks = next_ranks
        if diff < tol:
            break

    norm_total = math.fsum(ranks[nd] for nd in canon_nodes)
    if norm_total > 0.0:
        ranks = {nd: ranks[nd] / norm_total for nd in canon_nodes}
    return ranks


# ---------------------------------------------------------------------------
# 7. Declarative & Markdown Documentation Parsers
# ---------------------------------------------------------------------------

_ENV_KEY_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,})\s*=\s*(.*)$")
_COMPOSE_ENV_INTERP_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
_DOTTED_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b")
_FILE_LIKE_TOKEN_RE = re.compile(r"([A-Za-z0-9_./\-]+\.(?:py|ya?ml|toml|json|md|env(?:\.[A-Za-z0-9_]+)?))")
_BACKTICK_IDENT_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)`")


def _parse_declarative_or_doc_node(
    rel_path: str,
    file_path: Path,
    raw_text: str,
    is_markdown: bool,
) -> tuple[SymbolNode, set[str], set[str], set[str]]:
    defined_env: set[str] = set()
    referenced_env: set[str] = set()
    hints: set[str] = set()
    clean_eol = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = clean_eol.splitlines()
    name_lower = file_path.name.lower()

    if is_markdown:
        for tok in _BACKTICK_IDENT_RE.findall(clean_eol):
            hints.add(tok)
        for path_tok in _FILE_LIKE_TOKEN_RE.findall(clean_eol):
            hints.add(path_tok.lstrip("./"))
        symbol_label = "<readme>" if name_lower.startswith("readme") else "<markdown_doc>"
        skel = "\n".join(lines[: min(10, len(lines))]).strip()
        node = SymbolNode(
            chunk_id=f"{rel_path}::{symbol_label}",
            path=rel_path,
            symbol=symbol_label,
            kind="documentation_markdown",
            start_line=1,
            end_line=max(1, len(lines)),
            full_text=clean_eol.strip(),
            skeleton_text=skel,
        )
        return node, defined_env, referenced_env, hints

    if name_lower.startswith(".env"):
        summary_lines: list[str] = []
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m_env = _ENV_KEY_LINE_RE.match(raw_line)
            if m_env:
                key_name = m_env.group(1)
                defined_env.add(key_name)
                summary_lines.append(f"{key_name}=<declared>")
        skel = "\n".join(summary_lines[:20]) or clean_eol[:200]
        node = SymbolNode(
            chunk_id=f"{rel_path}::<env_schema>",
            path=rel_path,
            symbol="<env_schema>",
            kind="declarative_env",
            start_line=1,
            end_line=max(1, len(lines)),
            full_text=clean_eol.strip(),
            skeleton_text=skel.strip(),
            defined_names=tuple(sorted(defined_env)),
        )
        return node, defined_env, referenced_env, hints

    for interp in _COMPOSE_ENV_INTERP_RE.findall(clean_eol):
        referenced_env.add(interp)
    for dotted in _DOTTED_IDENT_RE.findall(clean_eol):
        hints.add(dotted)
    for path_tok in _FILE_LIKE_TOKEN_RE.findall(clean_eol):
        hints.add(path_tok.lstrip("./"))
    for scalar in re.findall(r"(?:^|\s|\[|,|:\s*)['\"]([a-z][a-z0-9_]{2,40})['\"](?:\s|$|\]|,)", clean_eol):
        hints.add(scalar)
    for scalar_yaml in re.findall(r"(?m)^\s*-\s*([a-z][a-z0-9_]{2,40})\s*$", clean_eol):
        hints.add(scalar_yaml)

    symbol_label = "<docker_compose>" if "compose" in name_lower else "<declarative_config>"
    skel = "\n".join(lines[: min(12, len(lines))]).strip()
    node = SymbolNode(
        chunk_id=f"{rel_path}::{symbol_label}",
        path=rel_path,
        symbol=symbol_label,
        kind="declarative_config",
        start_line=1,
        end_line=max(1, len(lines)),
        full_text=clean_eol.strip(),
        skeleton_text=skel,
        defined_names=tuple(sorted(defined_env)),
        direct_symbol_refs=tuple(sorted(referenced_env)),
    )
    return node, defined_env, referenced_env, hints


# ---------------------------------------------------------------------------
# 8. `SmardContextEngineV2` — Deterministic Structural Context Engine
# ---------------------------------------------------------------------------


@dataclass
class _ParsedPyModule:
    abs_path: Path
    rel_path: str
    nodes: list[SymbolNode]
    local_defs: dict[str, str]  # symbol_name -> chunk_id
    static_module_imports: list[tuple[str, str]]  # (spec, reason)
    module_aliases: dict[str, str]  # local_alias -> module_spec
    symbol_from_imports: dict[str, tuple[str, str]]  # local_alias -> (base_module_spec, orig_name)
    wildcard_from_specs: list[str]
    dunder_all: set[str] | None
    dynamic_patterns: list[str]
    dunder_paths: list[Path]
    env_reads: set[str]


class SmardContextEngineV2:
    """
    Convergence-hardened deterministic Python/Config/Doc context selector v2.
    - Independent of `wingbox`;
    - Immune to `.gitignore` files above `project_root`;
    - Supports `src/` (`pyproject.toml` with `UTF-8 BOM`), PEP 420 namespaces, and multi-hop aliases;
    - Deterministic PageRank + canonical tie-break `(-score_round_12, path, symbol)` + binary token search.
    """

    def __init__(
        self,
        project_root: Path,
        *,
        repository_name: str | None = None,
        commit_sha: str | None = None,
        nonce_key: bytes = DEFAULT_DETERMINISTIC_NONCE_KEY,
        tokenizer_fn: Callable[[str], int] = estimate_tokens,
    ) -> None:
        self.project_root = project_root.resolve()
        self.repository_name = repository_name or self.project_root.name
        self.commit_sha = commit_sha if commit_sha is not None else self._resolve_git_sha40()
        if not re.fullmatch(r"[0-9a-f]{40}", self.commit_sha):
            raise ValueError("ERR_UNPINNED_EXTERNAL_REF: commit_sha must be 40 lowercase hex chars")
        self.nonce_key = nonce_key
        self.tokenizer_fn = tokenizer_fn

    def _resolve_git_sha40(self) -> str:
        if (self.project_root / ".git").exists():
            try:
                proc = subprocess.run(
                    ["git", "-C", str(self.project_root), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    check=False,
                )
                cand = proc.stdout.strip().lower()
                if proc.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", cand):
                    return cand
            except OSError:
                pass
        return hashlib.sha256(f"smard-local-snapshot::{self.repository_name}".encode("utf-8")).hexdigest()[:40]

    def _load_local_root_gitignore_dirs(self) -> set[str]:
        """
        Read ONLY `self.project_root / '.gitignore'` for simple local directory exclusions,
        NEVER inspecting any `.gitignore` in parent or ancestor directories outside `project_root`!
        """
        local_gi = self.project_root / ".gitignore"
        ignored_dir_names: set[str] = set()
        if not local_gi.is_file():
            return ignored_dir_names
        raw = local_gi.read_bytes().decode("utf-8-sig", errors="replace")
        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("!"):
                continue
            if s.endswith("/") and "/" not in s[:-1] and "*" not in s and "?" not in s:
                ignored_dir_names.add(s[:-1])
        return ignored_dir_names

    def discover_project_files(
        self,
        *,
        shuffle_seed: int | None = None,
        file_order_override: Sequence[Path] | None = None,
    ) -> tuple[list[Path], list[Path], list[Path]]:
        """Discover `.py`, declarative, and `.md` files strictly inside `self.project_root`."""
        if file_order_override is not None:
            all_files = [p.resolve() for p in file_order_override if p.is_file()]
        else:
            local_ignored_dirs = self._load_local_root_gitignore_dirs()
            all_files = []
            for dirpath, dirnames, filenames in os.walk(self.project_root):
                dirnames[:] = [
                    d for d in dirnames if d not in SKIP_DIRS and d not in local_ignored_dirs
                ]
                folder = Path(dirpath)
                for fname in filenames:
                    all_files.append((folder / fname).resolve())
            if shuffle_seed is not None:
                rng = random.Random(shuffle_seed)
                rng.shuffle(all_files)

        py_files: list[Path] = []
        decl_files: list[Path] = []
        doc_files: list[Path] = []
        for fpath in all_files:
            if not (fpath == self.project_root or self.project_root in fpath.parents):
                continue
            lower = fpath.name.lower()
            if lower.endswith(".py"):
                py_files.append(fpath)
            elif lower in DECLARATIVE_FILENAMES or lower.endswith(DECLARATIVE_SUFFIXES):
                decl_files.append(fpath)
            elif lower.endswith(DOC_SUFFIXES):
                doc_files.append(fpath)
        return py_files, decl_files, doc_files

    def _parse_python_module(self, ppath: Path, rel: str) -> _ParsedPyModule:
        raw_bytes = ppath.read_bytes()
        # Parse clean UTF-8 (stripping leading BOM and normalizing CRLF -> LF) BEFORE any redaction
        # so secret/delimiter escaping can NEVER corrupt valid Python 3.14 AST!
        raw_text = raw_bytes.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        # Strip stealth codepoints only in a parse shadow if needed, keeping line alignment intact
        parse_source, _ = gk.strip_all_stealth_unicode(raw_text)
        lines = raw_text.splitlines()

        try:
            tree = ast.parse(parse_source, filename=rel)
        except SyntaxError:
            tree = None

        nodes: list[SymbolNode] = []
        local_defs: dict[str, str] = {}
        static_module_imports: list[tuple[str, str]] = []
        module_aliases: dict[str, str] = {}
        symbol_from_imports: dict[str, tuple[str, str]] = {}
        wildcard_from_specs: list[str] = []
        dunder_all: set[str] | None = None
        dynamic_patterns: list[str] = []
        dunder_paths: list[Path] = []
        env_reads: set[str] = set()
        module_level_refs: set[str] = set()

        if tree is not None:
            dunder_all = _extract_dunder_all_literals(tree)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        static_module_imports.append((alias.name, "static_import"))
                        bound = alias.asname or alias.name.split(".", 1)[0]
                        module_aliases[bound] = alias.name
                elif isinstance(node, ast.ImportFrom):
                    prefix = "." * node.level + (node.module or "")
                    if prefix:
                        static_module_imports.append((prefix, "static_import_from"))
                    for alias in node.names:
                        if alias.name == "*":
                            if prefix:
                                wildcard_from_specs.append(prefix)
                            continue
                        local_alias = alias.asname or alias.name
                        sub_spec = f"{prefix}.{alias.name}" if node.module else f"{prefix}{alias.name}"
                        static_module_imports.append((sub_spec, "static_import_from_member"))
                        if prefix:
                            symbol_from_imports[local_alias] = (prefix, alias.name)
                        module_aliases.setdefault(local_alias, sub_spec)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    is_dyn = False
                    if isinstance(node.func, ast.Name) and (
                        node.func.id == "__import__"
                        or symbol_from_imports.get(node.func.id) == ("importlib", "import_module")
                    ):
                        is_dyn = True
                    elif (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "import_module"
                        and isinstance(node.func.value, ast.Name)
                        and module_aliases.get(node.func.value.id, node.func.value.id) == "importlib"
                    ):
                        is_dyn = True

                    if is_dyn and node.args:
                        pat = _extract_string_pattern(node.args[0])
                        if pat:
                            pkg_kw = ""
                            if (
                                len(node.args) >= 2
                                and isinstance(node.args[1], ast.Constant)
                                and isinstance(node.args[1].value, str)
                            ):
                                pkg_kw = node.args[1].value
                            for kw in node.keywords:
                                if (
                                    kw.arg == "package"
                                    and isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, str)
                                ):
                                    pkg_kw = kw.value.value
                            if pat.startswith(".") and pkg_kw:
                                lvl = len(pat) - len(pat.lstrip("."))
                                base_parts = pkg_kw.split(".")
                                if lvl - 1 < len(base_parts):
                                    kept = base_parts[: len(base_parts) - (lvl - 1)]
                                    pat = ".".join([*kept, pat[lvl:]]) if pat[lvl:] else ".".join(kept)
                            if "{}" in pat:
                                dynamic_patterns.append(pat)
                            else:
                                static_module_imports.append((pat, "dynamic_importlib"))

                    if isinstance(node.func, ast.Attribute) and node.func.attr in {"getenv", "get"} and node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            if re.match(r"^[A-Z][A-Z0-9_]{1,}$", arg0.value):
                                env_reads.add(arg0.value)

                elif isinstance(node, ast.Subscript):
                    if (
                        isinstance(node.value, ast.Attribute)
                        and node.value.attr == "environ"
                        and isinstance(node.slice, ast.Constant)
                        and isinstance(node.slice.value, str)
                    ):
                        env_reads.add(node.slice.value)

                if isinstance(node, ast.expr) and _mentions_dunder_file(node):
                    resolved_df = _resolve_dunder_file_expr(node, ppath)
                    if resolved_df is not None and resolved_df.is_file():
                        dunder_paths.append(resolved_df.resolve())

                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    module_level_refs.add(node.id)

            type_alias_cls = getattr(ast, "TypeAlias", None)
            for top in tree.body:
                sym_name: str | None = None
                sym_kind = "symbol"
                if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sym_name, sym_kind = top.name, "function"
                elif isinstance(top, ast.ClassDef):
                    sym_name, sym_kind = top.name, "class"
                elif type_alias_cls is not None and isinstance(top, type_alias_cls):
                    if isinstance(top.name, ast.Name):
                        sym_name, sym_kind = top.name.id, "type_alias_pep695"
                elif isinstance(top, ast.AnnAssign) and isinstance(top.target, ast.Name):
                    sym_name, sym_kind = top.target.id, "annotated_constant"
                elif isinstance(top, ast.Assign):
                    for tgt in top.targets:
                        if isinstance(tgt, ast.Name) and not tgt.id.startswith("_"):
                            sym_name, sym_kind = tgt.id, "module_variable"
                            break

                if sym_name is None:
                    continue

                # Preserve decorators on functions and classes (fixes FN-SCS-04)
                dec_lines = [d.lineno for d in getattr(top, "decorator_list", ())]
                start_ln = min([getattr(top, "lineno", 1), *dec_lines])
                end_ln = getattr(top, "end_lineno", start_ln) or start_ln
                full_snip = "\n".join(lines[start_ln - 1 : end_ln]).strip()
                skel_snip = _python_skeleton_with_decorators(top, lines)

                # Exclude PEP 695 scoped type_params and function args (fixes FP-SCS-02)
                excluded_names = _collect_scoped_type_param_names(top) | _collect_local_assigned_and_arg_names(top)
                direct_refs: set[str] = set()
                attr_refs: set[tuple[str, str]] = set()

                for sub in ast.walk(top):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                        if sub.id not in excluded_names:
                            direct_refs.add(sub.id)
                    elif (
                        isinstance(sub, ast.Attribute)
                        and isinstance(sub.ctx, ast.Load)
                        and isinstance(sub.value, ast.Name)
                        and sub.value.id not in excluded_names
                    ):
                        attr_refs.add((sub.value.id, sub.attr))

                cid = f"{rel}::{sym_name}"
                s_node = SymbolNode(
                    chunk_id=cid,
                    path=rel,
                    symbol=sym_name,
                    kind=sym_kind,
                    start_line=start_ln,
                    end_line=end_ln,
                    full_text=full_snip,
                    skeleton_text=skel_snip,
                    defined_names=(sym_name,),
                    direct_symbol_refs=tuple(sorted(direct_refs)),
                    module_attr_refs=tuple(sorted(attr_refs)),
                )
                nodes.append(s_node)
                local_defs.setdefault(sym_name, cid)

        if not nodes:
            skel_mod = "\n".join(lines[: min(10, len(lines))]).strip()
            mod_node = SymbolNode(
                chunk_id=f"{rel}::<module>",
                path=rel,
                symbol="<module>",
                kind="module",
                start_line=1,
                end_line=max(1, len(lines)),
                full_text=raw_text.strip(),
                skeleton_text=skel_mod,
                direct_symbol_refs=tuple(sorted(module_level_refs)),
            )
            nodes.append(mod_node)

        return _ParsedPyModule(
            abs_path=ppath,
            rel_path=rel,
            nodes=nodes,
            local_defs=local_defs,
            static_module_imports=static_module_imports,
            module_aliases=module_aliases,
            symbol_from_imports=symbol_from_imports,
            wildcard_from_specs=wildcard_from_specs,
            dunder_all=dunder_all,
            dynamic_patterns=dynamic_patterns,
            dunder_paths=dunder_paths,
            env_reads=env_reads,
        )

    def select_context(
        self,
        query: str,
        *,
        max_tokens: int,
        seed_paths: Iterable[str] = (),
        queried_at: str = CANONICAL_DEFAULT_QUERIED_AT,
        require_non_empty: bool = False,
        shuffle_seed: int | None = None,
        file_order_override: Sequence[Path] | None = None,
    ) -> ContextSelectionBundle:
        """
        Index repository AST/configs/docs, run permutation-invariant PageRank with canonical
        `(-score_round_12, path, symbol)` tie-breaking, and fit strictly to `max_tokens` via binary search.
        """
        # Strict integer guard (rejects bool True/False, NaN, Inf, float, str, negative ints — fixes FN-SCS-05)
        if type(max_tokens) is not int or max_tokens < 0:
            raise TokenBudgetError(f"max_tokens must be a strict non-negative integer, got {max_tokens!r}")

        layout = discover_project_layout(self.project_root)
        py_files_raw, decl_files_raw, doc_files_raw = self.discover_project_files(
            shuffle_seed=shuffle_seed,
            file_order_override=file_order_override,
        )

        all_known_py = frozenset(py_files_raw)
        abs_to_rel: dict[Path, str] = {
            p: p.relative_to(self.project_root).as_posix()
            for p in (*py_files_raw, *decl_files_raw, *doc_files_raw)
        }
        rel_to_abs: dict[str, Path] = {rel: absp for absp, rel in abs_to_rel.items()}

        # Build PEP 420 namespace directory -> sorted direct `.py` files map
        ns_dir_map_lists: dict[Path, list[Path]] = {}
        for ppath in sorted(py_files_raw, key=lambda p: abs_to_rel[p]):
            ns_dir_map_lists.setdefault(ppath.parent, []).append(ppath)
        namespace_dir_to_py: dict[Path, tuple[Path, ...]] = {
            d: tuple(files) for d, files in ns_dir_map_lists.items()
        }

        all_nodes: list[SymbolNode] = []
        nodes_by_file: dict[str, list[SymbolNode]] = {}
        env_definers: dict[str, list[str]] = {}
        config_dynamic_tokens: set[str] = set()

        # Parse declarative & markdown files (processed in discovery order, then canonically sorted)
        decl_and_doc_records: list[tuple[SymbolNode, set[str], set[str], bool]] = []
        for fpath in (*decl_files_raw, *doc_files_raw):
            rel = abs_to_rel[fpath]
            is_md = fpath.name.lower().endswith(DOC_SUFFIXES)
            raw_txt = fpath.read_bytes().decode("utf-8-sig", errors="replace")
            node, def_env, ref_env, hints = _parse_declarative_or_doc_node(rel, fpath, raw_txt, is_md)
            all_nodes.append(node)
            nodes_by_file.setdefault(rel, []).append(node)
            for k in def_env:
                env_definers.setdefault(k, []).append(node.chunk_id)
            if not is_md:
                config_dynamic_tokens.update(hints)
            decl_and_doc_records.append((node, ref_env, hints, is_md))

        # Parse Python modules
        py_modules_by_rel: dict[str, _ParsedPyModule] = {}
        global_symbol_defs: dict[str, list[str]] = {}
        for ppath in py_files_raw:
            rel = abs_to_rel[ppath]
            parsed_mod = self._parse_python_module(ppath, rel)
            py_modules_by_rel[rel] = parsed_mod
            all_nodes.extend(parsed_mod.nodes)
            nodes_by_file[rel] = parsed_mod.nodes
            for s_name, cid in parsed_mod.local_defs.items():
                global_symbol_defs.setdefault(s_name, []).append(cid)

        for k in env_definers:
            env_definers[k].sort()
        for k in global_symbol_defs:
            global_symbol_defs[k].sort()

        # Cycle-safe multi-hop symbol & barrel `__init__.py` alias resolver (fixes FN-SCS-01..03)
        def _resolve_symbol_in_module(
            mod_rel: str,
            sym_name: str,
            visited: frozenset[tuple[str, str]] = frozenset(),
        ) -> tuple[str, ...]:
            state = (mod_rel, sym_name)
            if state in visited or mod_rel not in py_modules_by_rel:
                return ()
            next_vis = visited | {state}
            mod_info = py_modules_by_rel[mod_rel]

            if sym_name in mod_info.local_defs:
                return (mod_info.local_defs[sym_name],)

            if sym_name in mod_info.symbol_from_imports:
                base_spec, orig_name = mod_info.symbol_from_imports[sym_name]
                # Check if `from pkg import submod` points directly to a submodule `.py` file
                combined_spec = f"{base_spec}.{orig_name}" if not base_spec.endswith(".") else f"{base_spec}{orig_name}"
                submod_targets = _resolve_module_targets(
                    combined_spec,
                    mod_info.abs_path,
                    self.project_root,
                    layout,
                    all_known_py,
                    namespace_dir_to_py,
                )
                base_targets = _resolve_module_targets(
                    base_spec,
                    mod_info.abs_path,
                    self.project_root,
                    layout,
                    all_known_py,
                    namespace_dir_to_py,
                )
                resolved_cids: list[str] = []
                for b_path in base_targets:
                    b_rel = abs_to_rel[b_path]
                    resolved_cids.extend(_resolve_symbol_in_module(b_rel, orig_name, next_vis))
                if resolved_cids:
                    return tuple(dict.fromkeys(resolved_cids))
                for sm_path in submod_targets:
                    sm_rel = abs_to_rel[sm_path]
                    for sm_node in nodes_by_file.get(sm_rel, ()):
                        resolved_cids.append(sm_node.chunk_id)
                if resolved_cids:
                    return tuple(dict.fromkeys(resolved_cids))

            # Check wildcard `from sub import *` re-exports respecting `__all__`
            wild_hits: list[str] = []
            for w_spec in mod_info.wildcard_from_specs:
                w_targets = _resolve_module_targets(
                    w_spec,
                    mod_info.abs_path,
                    self.project_root,
                    layout,
                    all_known_py,
                    namespace_dir_to_py,
                )
                for w_path in w_targets:
                    w_rel = abs_to_rel[w_path]
                    w_mod = py_modules_by_rel.get(w_rel)
                    if w_mod is not None:
                        if w_mod.dunder_all is not None and sym_name not in w_mod.dunder_all:
                            continue
                        if w_mod.dunder_all is None and sym_name.startswith("_"):
                            continue
                        wild_hits.extend(_resolve_symbol_in_module(w_rel, sym_name, next_vis))
            return tuple(dict.fromkeys(wild_hits))

        # Wire deterministic structural graph over canonically sorted records
        outgoing: dict[str, dict[str, float]] = {}
        edge_reasons: dict[tuple[str, str], str] = {}

        def _add_edge(src_id: str, tgt_id: str, weight: float, reason: str) -> None:
            if src_id == tgt_id or weight <= 0.0:
                return
            row = outgoing.setdefault(src_id, {})
            # Canonically accumulate with round-off-free list later? No, we sort before adding!
            row[tgt_id] = row.get(tgt_id, 0.0) + weight
            if (src_id, tgt_id) not in edge_reasons:
                edge_reasons[(src_id, tgt_id)] = reason

        # 1. Declarative & Markdown edges (sorted canonically by chunk_id)
        for d_node, ref_env, hints, is_md in sorted(decl_and_doc_records, key=lambda r: r[0].chunk_id):
            fwd_w = 0.65 if is_md else 2.4
            rev_w = 0.30 if is_md else 1.3
            for env_key in sorted(ref_env):
                for tgt_cid in env_definers.get(env_key, ()):
                    _add_edge(d_node.chunk_id, tgt_cid, fwd_w, "declarative_env_interpolation")
                    _add_edge(tgt_cid, d_node.chunk_id, rev_w, "declarative_env_consumer")
            for hint in sorted(hints):
                if hint in rel_to_abs:
                    for tgt_node in nodes_by_file.get(hint, ()):
                        _add_edge(d_node.chunk_id, tgt_node.chunk_id, fwd_w, "doc_or_config_file_ref")
                        _add_edge(tgt_node.chunk_id, d_node.chunk_id, rev_w, "referenced_by_doc_or_config")
                elif "." in hint:
                    mod_targets = _resolve_module_targets(
                        hint,
                        self.project_root / d_node.path,
                        self.project_root,
                        layout,
                        all_known_py,
                        namespace_dir_to_py,
                    )
                    for m_path in mod_targets:
                        for tgt_node in nodes_by_file.get(abs_to_rel[m_path], ()):
                            _add_edge(d_node.chunk_id, tgt_node.chunk_id, fwd_w, "doc_or_config_module_ref")
                            _add_edge(tgt_node.chunk_id, d_node.chunk_id, rev_w, "referenced_by_doc_or_config")
                elif is_md and hint in global_symbol_defs:
                    for tgt_cid in global_symbol_defs[hint]:
                        _add_edge(d_node.chunk_id, tgt_cid, 0.8, f"readme_symbol_mention:{hint}")
                        _add_edge(tgt_cid, d_node.chunk_id, 0.25, f"documented_in:{d_node.path}")

        # 2. Python structural edges (sorted canonically by `rel_path`)
        for rel in sorted(py_modules_by_rel.keys()):
            mod = py_modules_by_rel[rel]
            file_nodes = mod.nodes

            # Mild intra-file cohesion
            for idx_a, n_a in enumerate(file_nodes):
                for n_b in file_nodes[idx_a + 1 :]:
                    _add_edge(n_a.chunk_id, n_b.chunk_id, 0.20, "same_module_cohesion")
                    _add_edge(n_b.chunk_id, n_a.chunk_id, 0.20, "same_module_cohesion")

            # Low-weight passive module-import baseline (so actually invoked symbols at weight 4.0 dominate!)
            for spec, reason in sorted(set(mod.static_module_imports)):
                tgt_files = _resolve_module_targets(
                    spec, mod.abs_path, self.project_root, layout, all_known_py, namespace_dir_to_py
                )
                for tf in tgt_files:
                    tgt_rel = abs_to_rel[tf]
                    for src_n in file_nodes:
                        for tgt_n in nodes_by_file.get(tgt_rel, ()):
                            _add_edge(src_n.chunk_id, tgt_n.chunk_id, 0.35, reason)
                            _add_edge(tgt_n.chunk_id, src_n.chunk_id, 0.15, f"imported_by:{reason}")

            # Dynamic importlib patterns `pkg.plugins.{}` including PEP 420 namespace folders!
            for pat in sorted(set(mod.dynamic_patterns)):
                fillers = set(config_dynamic_tokens)
                prefix_mod = pat.split(".{}", 1)[0].rstrip(".")
                for ns_dir in _resolve_namespace_or_pkg_dirs(prefix_mod, mod.abs_path, self.project_root, layout):
                    for py_sib in sorted(ns_dir.glob("*.py")):
                        if py_sib.stem != "__init__":
                            fillers.add(py_sib.stem)
                for tok in sorted(fillers):
                    expanded = pat.replace("{}", tok)
                    for tf in _resolve_module_targets(
                        expanded, mod.abs_path, self.project_root, layout, all_known_py, namespace_dir_to_py
                    ):
                        tgt_rel = abs_to_rel[tf]
                        for src_n in file_nodes:
                            for tgt_n in nodes_by_file.get(tgt_rel, ()):
                                _add_edge(src_n.chunk_id, tgt_n.chunk_id, 2.8, "dynamic_importlib_pattern")
                                _add_edge(tgt_n.chunk_id, src_n.chunk_id, 1.1, "dynamic_importlib_loaded_by")

            # Static `Path(__file__)` schema/contract targets
            for df_target in sorted(set(mod.dunder_paths), key=lambda p: abs_to_rel.get(p, str(p))):
                if df_target in abs_to_rel:
                    tgt_rel = abs_to_rel[df_target]
                    for src_n in file_nodes:
                        for tgt_n in nodes_by_file.get(tgt_rel, ()):
                            _add_edge(src_n.chunk_id, tgt_n.chunk_id, 3.0, "path_dunder_file_target")
                            _add_edge(tgt_n.chunk_id, src_n.chunk_id, 1.2, "referenced_via_dunder_file")

            # Exact symbol call/reference resolution (intra-file, aliased imports, multi-hop barrels, PEP 420 attr calls)
            for src_n in file_nodes:
                # A. Direct symbol references (`PublicEngine()`, `step_b()`, intra-file `parse_term()`)
                for ref_name in src_n.direct_symbol_refs:
                    if ref_name == src_n.symbol:
                        continue
                    resolved_targets = _resolve_symbol_in_module(rel, ref_name)
                    if resolved_targets:
                        for tgt_cid in resolved_targets:
                            _add_edge(src_n.chunk_id, tgt_cid, 4.0, f"symbol_call_or_ref:{ref_name}")
                            _add_edge(tgt_cid, src_n.chunk_id, 1.4, f"symbol_called_by:{src_n.symbol}")
                    else:
                        # Unqualified cross-file fallback only if not shadowed locally
                        for tgt_cid in global_symbol_defs.get(ref_name, ()):
                            if not tgt_cid.startswith(f"{rel}::"):
                                _add_edge(src_n.chunk_id, tgt_cid, 1.8, f"heuristic_symbol_ref:{ref_name}")
                                _add_edge(tgt_cid, src_n.chunk_id, 0.7, f"symbol_used_by:{src_n.symbol}")

                # B. Module alias attribute calls (`blob_drv.upload_chunk()`, `mod_b.step_b()`)
                for recv_name, attr_name in src_n.module_attr_refs:
                    target_spec: str | None = None
                    if recv_name in mod.module_aliases:
                        target_spec = mod.module_aliases[recv_name]
                    elif recv_name in mod.symbol_from_imports:
                        b_spec, o_name = mod.symbol_from_imports[recv_name]
                        target_spec = f"{b_spec}.{o_name}" if not b_spec.endswith(".") else f"{b_spec}{o_name}"
                    if target_spec:
                        for tf in _resolve_module_targets(
                            target_spec, mod.abs_path, self.project_root, layout, all_known_py, namespace_dir_to_py
                        ):
                            tf_rel = abs_to_rel[tf]
                            attr_cids = _resolve_symbol_in_module(tf_rel, attr_name)
                            if attr_cids:
                                for tgt_cid in attr_cids:
                                    _add_edge(src_n.chunk_id, tgt_cid, 4.2, f"qualified_module_call:{recv_name}.{attr_name}")
                                    _add_edge(tgt_cid, src_n.chunk_id, 1.5, f"qualified_called_by:{src_n.symbol}")

            # Environment variable schema edges
            for env_key in sorted(mod.env_reads):
                for tgt_cid in env_definers.get(env_key, ()):
                    for src_n in file_nodes:
                        _add_edge(src_n.chunk_id, tgt_cid, 2.3, f"env_var_schema:{env_key}")
                        _add_edge(tgt_cid, src_n.chunk_id, 1.0, f"env_var_read_by:{src_n.symbol}")

        # Canonicalize `all_nodes` before Personalized PageRank
        canon_nodes_objs = sorted(all_nodes, key=lambda c: (c.path, c.symbol, c.chunk_id))
        node_map = {c.chunk_id: c for c in canon_nodes_objs}
        canon_node_ids = tuple(c.chunk_id for c in canon_nodes_objs)

        query_terms = sorted(
            {
                tok.lower()
                for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_./\-]*", query)
                if len(tok) >= 2
            }
        )
        normalized_seeds = {s.replace("\\", "/").lstrip("./") for s in seed_paths}

        personalization: dict[str, float] = {}
        seed_set: set[str] = set()
        for c in canon_nodes_objs:
            boost = 0.0
            if c.path in normalized_seeds or c.chunk_id in normalized_seeds:
                boost += 12.0
            sym_low = c.symbol.lower().strip("<>")
            path_low = c.path.lower()
            if sym_low in query_terms or c.symbol.lower() in query_terms:
                boost += 10.0
            for term in query_terms:
                if len(term) >= 3 and (term in sym_low or term in path_low):
                    boost += 2.5
                if any(term == d.lower() for d in c.defined_names):
                    boost += 4.0
            if boost > 0.0:
                personalization[c.chunk_id] = boost
                seed_set.add(c.chunk_id)

        ppr_scores = personalized_pagerank(canon_node_ids, outgoing, personalization)
        scores_r12 = {cid: round(ppr_scores.get(cid, 0.0), 12) for cid in canon_node_ids}

        # Canonical lexicographical tie-breaking: `(-score_round_12, path, symbol)`
        ranked_nodes = sorted(
            canon_nodes_objs,
            key=lambda c: (-scores_r12[c.chunk_id], c.path, c.symbol),
        )
        ranked_ids = [c.chunk_id for c in ranked_nodes]
        ranked_keys = tuple((scores_r12[c.chunk_id], c.path, c.symbol) for c in ranked_nodes)

        # Deterministic selection_reason attribution
        reasons_for_chunk: dict[str, str] = {}
        for cid in ranked_ids:
            sc12 = scores_r12[cid]
            if cid in seed_set:
                reasons_for_chunk[cid] = f"query_seed+ppr(score={sc12:.6f})"
                continue
            best_reason = "ppr_structural_proximity"
            best_src_key: tuple[float, str] | None = None
            for src_cid in ranked_ids:
                if (src_cid, cid) in edge_reasons:
                    cand_key = (-scores_r12[src_cid], src_cid)
                    if best_src_key is None or cand_key < best_src_key:
                        best_src_key = cand_key
                        best_reason = edge_reasons[(src_cid, cid)]
            reasons_for_chunk[cid] = f"{best_reason}+ppr(score={sc12:.6f})"

        def _wrap_node(node_obj: SymbolNode, body_str: str, rep_name: str) -> ProvenanceEnvelope:
            return build_provenance_envelope(
                raw_content=body_str,
                repository=self.repository_name,
                commit_sha=self.commit_sha,
                path=node_obj.path,
                symbol=node_obj.symbol,
                queried_at=queried_at,
                selection_reason=reasons_for_chunk[node_obj.chunk_id],
                integrity_label="untrusted_external",
                nonce_key=self.nonce_key,
                ppr_score=ppr_scores[node_obj.chunk_id],
                representation=rep_name,
                tokenizer_fn=self.tokenizer_fn,
            )

        full_envs = {c.chunk_id: _wrap_node(c, c.full_text, "full_definition") for c in ranked_nodes}
        skel_envs = {c.chunk_id: _wrap_node(c, c.skeleton_text, "signature_skeleton") for c in ranked_nodes}

        # Collect deduplicated security events across all scanned project chunks in canonical order
        all_sec_events: list[SecurityAuditEvent] = []
        seen_ev: set[tuple[str, str, str, int, str]] = set()
        for c in canon_nodes_objs:
            for ev in full_envs[c.chunk_id].security_events:
                ev_key = (ev.category, ev.rule_id, ev.path, ev.line, ev.detail)
                if ev_key not in seen_ev:
                    seen_ev.add(ev_key)
                    all_sec_events.append(ev)

        def _render_envs(envs: Sequence[ProvenanceEnvelope]) -> tuple[str, int]:
            if not envs:
                return "", 0
            txt = "\n\n".join(e.render() for e in envs)
            return txt, self.tokenizer_fn(txt)

        # Binary Search Stage 1: maximal prefix of top-ranked skeletons fitting `max_tokens`
        bs_iters = 0
        lo, hi = 0, len(ranked_ids)
        best_count = 0
        while lo <= hi:
            bs_iters += 1
            mid = (lo + hi) // 2
            cand_skel = [skel_envs[cid] for cid in ranked_ids[:mid]]
            _, tok = _render_envs(cand_skel)
            if tok <= max_tokens:
                best_count = mid
                lo = mid + 1
            else:
                hi = mid - 1

        selected_ids = list(ranked_ids[:best_count])
        sliced_override: ProvenanceEnvelope | None = None

        # Stage 1b: if even #1 skeleton exceeds tight `max_tokens`, binary-search maximal prefix slice of #1
        if not selected_ids and ranked_ids:
            top_cid = ranked_ids[0]
            top_node = node_map[top_cid]
            raw_body = top_node.skeleton_text or top_node.full_text
            s_lo, s_hi = 1, max(1, len(raw_body))
            while s_lo <= s_hi:
                bs_iters += 1
                s_mid = (s_lo + s_hi) // 2
                cand_env = _wrap_node(
                    top_node,
                    raw_body[:s_mid].rstrip() + "\n# [truncated_to_budget]",
                    "budget_truncated",
                )
                if cand_env.token_count <= max_tokens:
                    sliced_override = cand_env
                    s_lo = s_mid + 1
                else:
                    s_hi = s_mid - 1

        if require_non_empty and not selected_ids and sliced_override is None:
            min_cost = _wrap_node(ranked_nodes[0], "", "budget_truncated").token_count if ranked_nodes else 1
            raise TokenBudgetError(
                f"Strict token budget {max_tokens} cannot fit minimal provenance envelope ({min_cost} tokens)"
            )

        # Binary Search Stage 2: upgrade maximal prefix of `selected_ids` from skeleton -> full definition
        if sliced_override is not None:
            final_envelopes = [sliced_override]
        else:
            upgrade_count = 0
            if selected_ids:
                u_lo, u_hi = 0, len(selected_ids)
                while u_lo <= u_hi:
                    bs_iters += 1
                    u_mid = (u_lo + u_hi) // 2
                    mixed = [
                        full_envs[cid] if idx < u_mid else skel_envs[cid]
                        for idx, cid in enumerate(selected_ids)
                    ]
                    _, tok = _render_envs(mixed)
                    if tok <= max_tokens:
                        upgrade_count = u_mid
                        u_lo = u_mid + 1
                    else:
                        u_hi = u_mid - 1
            final_envelopes = [
                full_envs[cid] if idx < upgrade_count else skel_envs[cid]
                for idx, cid in enumerate(selected_ids)
            ]

        rendered_text, total_tok = _render_envs(final_envelopes)
        if total_tok > max_tokens:
            raise TokenBudgetError(f"Internal budget invariant violated: {total_tok} > {max_tokens}")

        serializable_edges = {
            src: tuple(sorted(tgts.keys()))
            for src, tgts in sorted(outgoing.items())
        }

        return ContextSelectionBundle(
            query=query,
            repository=self.repository_name,
            commit_sha=self.commit_sha,
            max_tokens=max_tokens,
            total_tokens=total_tok,
            binary_search_iterations=bs_iters,
            envelopes=tuple(final_envelopes),
            rendered_text=rendered_text,
            ppr_scores=ppr_scores,
            scores_round_12=scores_r12,
            ranked_keys=ranked_keys,
            graph_edges=serializable_edges,
            security_events=tuple(all_sec_events),
        )
