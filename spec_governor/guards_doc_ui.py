"""
Deterministic document, UI, dialog, and session-tag validators for SMard-Agent-Flow v0.9.0.

Purpose:
  Enforce the F1 through F5 antepilot contracts in pure Python 3.12+ standard library
  code, returning immutable GuardVerdict records with exact diagnostic error codes.

Architectural Boundary:
  Pure validation module with zero filesystem writes, zero network calls, and zero
  dependencies on repository-external paths or third-party packages.

Invariants:
  - Every module-level binding is immutable (Final, tuple, frozenset, or compiled Pattern).
  - Every function stays within 50 effective executable AST lines (excluding docstrings).
  - Returned GuardVerdict objects are frozen dataclasses carrying deterministic error codes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Final

_TPL_PRESPEC_RE: Final[re.Pattern[str]] = re.compile(
    r"""doc_id\s*:\s*["']?(?:TPL-04|TPL-13)["']?""",
    re.IGNORECASE,
)
_STACK_TABLE_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"\|[^\n]*(?:crate|package|pacote|library|biblioteca|stack|matrix|matriz|depend)[^\n]*\|",
    re.IGNORECASE,
)
_TABLE_SEP_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*\|", re.MULTILINE)
_INTENT_TRUE_RE: Final[re.Pattern[str]] = re.compile(
    r"""intent_certified\s*:\s*["']?true["']?\b""",
    re.IGNORECASE,
)
_INTENT_RECEIPT_RE: Final[re.Pattern[str]] = re.compile(
    r"""intent_certification_receipt\s*:\s*["']?([^"'\r\n]+)["']?""",
    re.IGNORECASE,
)
_MISNAMED_ARCHETYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:seven[-\s]+option\s+archetype|arqu[eé]tipo\s+das\s+(?:sete|7)\s+op[cç][oõ]es)",
    re.IGNORECASE,
)
_HTML_CHECKED_RE: Final[re.Pattern[str]] = re.compile(
    r"<input\b[^>]*?(?<![\w-])checked(?:\s*=\s*[\"']?(?:checked|true|1)[\"']?(?=\s|>|/|$)|(?=\s|>|/|$))"
    r"|defaultChecked\s*[:=]\s*\{?\s*true\b",
    re.IGNORECASE,
)
_MD_CHECKED_RE: Final[re.Pattern[str]] = re.compile(r"^\s*[-*+]\s*\[[xX]\]", re.MULTILINE)
_FINITE_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:finite[-_\s]*domain\s*justification|justificativa\s+de\s+dom[ií]nio\s+finito)"
    r"""\s*[:=]\s*["']?([^\r\n"']+)["']?""",
    re.IGNORECASE,
)
_EXPLICIT_OPTION_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:#{1,6}\s+|\*{2}|[-*+]\s+|\d+[.)]\s+|\|\s*(?:\d+\s*\|\s*)?)"
    r"(?:option|op[cç][aã]o|alt(?:ernative|ernativa)?|proposta\s+principal|primary\s+proposal)\b",
    re.IGNORECASE | re.MULTILINE,
)
_LIST_ITEM_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)(?!\s*$)\S+", re.MULTILINE)
_MEASURED_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:measured|medid[oa]s?)\b", re.IGNORECASE)
_ESTIMATED_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:estimated|estimad[oa]s?)\b", re.IGNORECASE)
_BENEFIT_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:benefits?|benef[ií]cios?|pros|pr[oó]s|gains?|ganhos?)\b", re.IGNORECASE)
_COST_RISK_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:costs?|custos?|risks?|riscos?|trade[-\s]?offs?|cons|contras)\b",
    re.IGNORECASE,
)
_AUDIENCE_RE: Final[re.Pattern[str]] = re.compile(
    r"""data-smaf-audience\s*=\s*["'](commercial-product|personal-operator-report)["']""",
    re.IGNORECASE,
)
_NEON_FORBIDDEN_TOKENS: Final[tuple[str, ...]] = (
    "#00f5ff",
    "#ff2e97",
    "#fcee0a",
    "#39ff14",
    "neon-theme",
    "wireglow",
    "hero-tron",
)
_STICKY_RULE_RE: Final[re.Pattern[str]] = re.compile(
    r"position\s*:\s*sticky\b[^;}]*top\s*:\s*0(?:px|em|rem|%)?(?![0-9.])"
    r"|top\s*:\s*0(?:px|em|rem|%)?(?![0-9.])[^;}]*position\s*:\s*sticky\b",
    re.IGNORECASE,
)
_STICKY_BLOCK_RE: Final[re.Pattern[str]] = re.compile(r"\{([^}]*)\}|style\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_DECREASE_BTN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:aria-label\s*=\s*[\"'][^\"']*(?:diminuir|decrease|reduzir|smaller)[^\"']*[\"']"
    r"|>[\s]*(?:\u2212|&minus;|&#8722;|&#x2212;|\[-\]|A-)[\s]*<)",
    re.IGNORECASE,
)
_INCREASE_BTN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:aria-label\s*=\s*[\"'][^\"']*(?:aumentar|increase|ampliar|larger)[^\"']*[\"']"
    r"|>[\s]*(?:\+|&#43;|\[\+\]|A\+)[\s]*<)",
    re.IGNORECASE,
)
_STEP_TWO_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:step\s*[:=]\s*[\"']?2[\"']?\b|[+-]=\s*2\b|[+-]\s*2\b|14\s*,\s*16\s*,\s*18\s*,\s*20\s*,\s*22\s*,\s*24)",
    re.IGNORECASE,
)
_FONT_MIN_MAX_RE: Final[tuple[re.Pattern[str], re.Pattern[str]]] = (
    re.compile(r"(?<!\d)14(?:px|\b)"),
    re.compile(r"(?<!\d)24(?:px|\b)"),
)
_BACKTICK_CHAR: Final[str] = chr(96)
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:" + _BACKTICK_CHAR * 3 + r"|~~~)")
_CHECKPOINT_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*[abc]\)\s+")
_RULE_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$")
_URL_RE: Final[re.Pattern[str]] = re.compile(r"https?://[^\s)\]>]+")
_MD_LINK_RE: Final[re.Pattern[str]] = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_LEADING_EMOJI_RE: Final[re.Pattern[str]] = re.compile(
    r"^([\U00010000-\U0010ffff\u2190-\u2BFF\uFE0F\u200D\s]+)(.*)$"
)
_TAG_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\u25b8\s+[^:\r\n]+:\s*")
_SESSION_WORD_RE: Final[re.Pattern[str]] = re.compile(r"\bsess(?:[aã]o|ion)\b", re.IGNORECASE)
_TAG_SPLIT_RE: Final[re.Pattern[str]] = re.compile(
    r"\s+(?:and|e|&)\s+|\s*[:\-/|—]\s*",
    re.IGNORECASE,
)
_WORD_RE: Final[re.Pattern[str]] = re.compile(r"[^\W_]+(?:['-][^\W_]+)*", re.UNICODE)
_SENTENCE_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"(?<=[.!?])\s+")
_STOPWORDS: Final[frozenset[str]] = frozenset(
    {"de", "do", "da", "dos", "das", "of", "the", "for", "sessão", "sessao", "session"}
)
_PLACEHOLDER_VALUES: Final[frozenset[str]] = frozenset({"", "pending", "null", "none", "todo", "false", "n/a"})
_TEX_BAR_RE: Final[re.Pattern[str]] = re.compile(r"\$\\color\{[^}]+\}\\rule\{[^}]+\}\{[^}]+\}[^$]*\$")
_MD_EMPH_RE: Final[re.Pattern[str]] = re.compile(r"\*\*|__|~~|(?<!\w)[*_](?=\S)|(?<=\S)[*_](?!\w)")
_MD_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^\s*#{1,6}\s+", re.MULTILINE)


@dataclass(frozen=True)
class GuardVerdict:
    """Immutable validation result emitted by every v0.9.0 antepilot guard.

    Args:
      ok: True when all invariants pass, False otherwise.
      code: Stable machine-readable status or failure code.
      errors: Tuple of concise diagnostic messages describing violations.
    """

    ok: bool
    code: str
    errors: tuple[str, ...] = ()


def _is_valid_non_placeholder(raw: str, min_len: int = 1) -> bool:
    """Return True when raw text is non-empty, not a placeholder token, and meets min_len."""
    cleaned = raw.strip().strip("\"'")
    if len(cleaned) < min_len or "{{" in cleaned or "}}" in cleaned:
        return False
    return cleaned.lower() not in _PLACEHOLDER_VALUES


def _strip_fenced_blocks(text: str) -> str:
    """Remove fenced code blocks while preserving surrounding line ordering."""
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def validate_f1_intent_certification(text: str) -> GuardVerdict:
    """Ensure pre-specification artifacts record certified human intent before advancing.

    Args:
      text: Raw Markdown or YAML-frontmatter document text to inspect.

    Returns:
      GuardVerdict passing for non-prespec docs or certified artifacts, else F1_UNCERTIFIED_INTENT.
    """
    is_prespec = bool(_TPL_PRESPEC_RE.search(text)) or (
        bool(_STACK_TABLE_HEADER_RE.search(text)) and bool(_TABLE_SEP_RE.search(text))
    )
    if not is_prespec:
        return GuardVerdict(ok=True, code="OK")
    if _INTENT_TRUE_RE.search(text):
        return GuardVerdict(ok=True, code="OK")
    match = _INTENT_RECEIPT_RE.search(text)
    if match and _is_valid_non_placeholder(match.group(1), min_len=4):
        return GuardVerdict(ok=True, code="OK")
    return GuardVerdict(
        ok=False,
        code="F1_UNCERTIFIED_INTENT",
        errors=("Pre-spec artifact requires intent_certified: true or a valid intent_certification_receipt.",),
    )


def _count_dict_options(data: dict[str, Any]) -> tuple[int, bool, str]:
    """Extract minimum per-decision option count, prechecked flag, and justification."""
    prechecked = False
    groups: list[tuple[list[Any], str]] = []
    if isinstance(data.get("options"), list):
        groups.append((data["options"], str(data.get("finite_domain_justification") or "")))
    elif isinstance(data.get("decisions"), list):
        for dec in data["decisions"]:
            if isinstance(dec, dict) and isinstance(dec.get("options"), list):
                groups.append((dec["options"], str(dec.get("finite_domain_justification") or "")))
    min_count = 0
    selected_just = str(data.get("finite_domain_justification") or "")
    for items, just in groups:
        for opt in items:
            if isinstance(opt, dict) and any(
                bool(opt.get(k)) for k in ("checked", "defaultChecked", "default_checked", "selected")
            ):
                prechecked = True
        if len(items) < 7 and not _is_valid_non_placeholder(just, min_len=24):
            return len(items), prechecked, just
        min_count = len(items) if min_count == 0 else min(min_count, len(items))
        if just and not selected_just:
            selected_just = just
    return min_count, prechecked, selected_just


def _count_text_options(text: str) -> int:
    """Count distinct proposed options in Markdown or plain-text decision artifacts."""
    explicit = _EXPLICIT_OPTION_RE.findall(text)
    if explicit:
        return len(explicit)
    return len(_LIST_ITEM_RE.findall(text))


def validate_f2_seven_options_clarification(payload: str | dict[str, Any]) -> GuardVerdict:
    """Validate Seven-Option Minimum Repertoire and persuasion-by-clarification rules.

    Args:
      payload: Decision artifact as Markdown/HTML string or parsed JSON dictionary.

    Returns:
      GuardVerdict failing on misnamed archetype, prechecked option, <7 options, or missing data.
    """
    data: dict[str, Any] | None = payload if isinstance(payload, dict) else None
    text = json.dumps(payload, ensure_ascii=False) if isinstance(payload, dict) else payload
    if data is None and text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = None
    if _MISNAMED_ARCHETYPE_RE.search(text):
        return GuardVerdict(
            ok=False,
            code="F2_MISNAMED_ARCHETYPE",
            errors=("Use 'Seven-Option Minimum Repertoire', never 'Seven-Option Archetype'.",),
        )
    if data is not None:
        count, prechecked, justification = _count_dict_options(data)
    else:
        count = _count_text_options(text)
        prechecked = bool(_HTML_CHECKED_RE.search(text) or _MD_CHECKED_RE.search(text))
        match = _FINITE_DOMAIN_RE.search(text)
        justification = match.group(1) if match else ""
    if prechecked:
        return GuardVerdict(
            ok=False,
            code="F2_PRECHECKED_OPTION",
            errors=("Decision menus must ship with zero prechecked or preselected options.",),
        )
    if count < 7 and not _is_valid_non_placeholder(justification, min_len=24):
        return GuardVerdict(
            ok=False,
            code="F2_INSUFFICIENT_OPTIONS",
            errors=(f"Found {count} options; provide >=7 real options or >=24-char finite_domain_justification.",),
        )
    has_epistemic_split = bool(_MEASURED_RE.search(text) and _ESTIMATED_RE.search(text))
    has_tradeoffs = bool(_BENEFIT_RE.search(text) and _COST_RISK_RE.search(text))
    if not (has_epistemic_split and has_tradeoffs):
        return GuardVerdict(
            ok=False,
            code="F2_MISSING_CLARIFICATION_DATA",
            errors=("Separate Measured vs Estimated evidence and include benefit plus cost/risk trade-offs.",),
        )
    return GuardVerdict(ok=True, code="OK")


def validate_f3a_audience_palette(html_text: str) -> GuardVerdict:
    """Block private neon aesthetics inside commercial multi-user product HTML artifacts.

    Args:
      html_text: Full HTML markup string of the artifact or prototype.

    Returns:
      GuardVerdict enforcing data-smaf-audience and neutral light/dark themes on products.
    """
    match = _AUDIENCE_RE.search(html_text)
    if not match:
        return GuardVerdict(
            ok=False,
            code="F3A_MISSING_AUDIENCE",
            errors=("Declare data-smaf-audience='commercial-product' or 'personal-operator-report'.",),
        )
    if match.group(1).lower() == "personal-operator-report":
        return GuardVerdict(ok=True, code="OK")
    lower = html_text.lower()
    hits = [tok for tok in _NEON_FORBIDDEN_TOKENS if tok in lower]
    has_themes = ("light" in lower and "dark" in lower) and (
        "prefers-color-scheme" in lower or "data-theme" in lower
    )
    errors: list[str] = []
    if hits:
        errors.append(f"Forbidden private neon tokens in commercial-product: {', '.join(hits)}.")
    if not has_themes:
        errors.append("Commercial products must support neutral light and dark themes.")
    if errors:
        return GuardVerdict(ok=False, code="F3A_NEON_CONTAMINATION_IN_PRODUCT", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")


class _TableCellExtractor(HTMLParser):
    """Collect visible text per td/th element while skipping script and style subtrees."""

    def __init__(self) -> None:
        """Initialize empty extraction buffers and tag depth counters."""
        super().__init__(convert_charrefs=True)
        self.cells: list[str] = []
        self._stack: list[list[str]] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Track script/style skips and push a new cell buffer on td/th."""
        low = tag.lower()
        if low in ("script", "style"):
            self._skip_depth += 1
        elif low in ("td", "th"):
            self._stack.append([])

    def handle_endtag(self, tag: str) -> None:
        """Finalize the active td/th text buffer when its closing tag arrives."""
        low = tag.lower()
        if low in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif low in ("td", "th") and self._stack:
            raw = " ".join(self._stack.pop())
            self.cells.append(" ".join(raw.split()))

    def handle_data(self, data: str) -> None:
        """Append visible character data to every open table cell buffer."""
        if self._skip_depth == 0 and self._stack:
            self._stack[-1].append(data)


def validate_f3b_cell_prose_ceiling(
    html_text: str,
    max_words: int = 28,
    max_chars: int = 200,
) -> GuardVerdict:
    """Reject HTML table cells containing prose blocks above word or character ceilings.

    Args:
      html_text: HTML markup containing tables to audit.
      max_words: Maximum allowed visible words per td/th cell (default 28).
      max_chars: Maximum allowed visible characters per td/th cell (default 200).

    Returns:
      GuardVerdict failing with F3B_CELL_PROSE_OVERFLOW if any cell exceeds either ceiling.
    """
    parser = _TableCellExtractor()
    parser.feed(html_text)
    parser.close()
    errors = tuple(
        f"Cell {idx} exceeds ceiling ({len(cell.split())} words, {len(cell)} chars)."
        for idx, cell in enumerate(parser.cells, start=1)
        if len(cell.split()) > max_words or len(cell) > max_chars
    )
    if errors:
        return GuardVerdict(ok=False, code="F3B_CELL_PROSE_OVERFLOW", errors=errors)
    return GuardVerdict(ok=True, code="OK")


def validate_f3c_sticky_font_bar(html_text: str) -> GuardVerdict:
    """Verify sticky top-0 font-size bar covering 14px..24px in 2px increments.

    Args:
      html_text: Full HTML markup string to inspect.

    Returns:
      GuardVerdict passing when sticky bar, +/- controls, and 14..24 step-2 range exist.
    """
    has_sticky = any(
        _STICKY_RULE_RE.search(m.group(1) or m.group(2) or "") for m in _STICKY_BLOCK_RE.finditer(html_text)
    )
    has_dec = bool(_DECREASE_BTN_RE.search(html_text))
    has_inc = bool(_INCREASE_BTN_RE.search(html_text))
    has_bounds = all(pat.search(html_text) for pat in _FONT_MIN_MAX_RE) and bool(_STEP_TWO_RE.search(html_text))
    errors: list[str] = []
    if not has_sticky:
        errors.append("Missing CSS rule combining position: sticky and top: 0.")
    if not (has_dec and has_inc):
        errors.append("Missing decrease (-) and increase (+) font-size controls.")
    if not has_bounds:
        errors.append("Missing 14px..24px font-size range with 2px step coverage.")
    if errors:
        return GuardVerdict(ok=False, code="F3C_MISSING_STICKY_FONT_BAR", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")


def normalize_for_tts(reply_text: str) -> str:
    """Strip visual chrome and raw Markdown markers while preserving Portuguese diacritics.

    Args:
      reply_text: Raw assistant reply destined for screen and speech synthesis.

    Returns:
      Natural spoken text free of U+0060, rule dividers, triangle anchors, and leading emojis.
    """
    cleaned_lines: list[str] = []
    for line in _strip_fenced_blocks(reply_text).splitlines():
        if _RULE_LINE_RE.match(line):
            continue
        cur = line.replace(_BACKTICK_CHAR, "")
        cur = _TEX_BAR_RE.sub("", cur)
        cur = cur.replace("\u25b8", "").lstrip()
        match = _LEADING_EMOJI_RE.match(cur)
        if match and match.group(1).strip():
            cur = match.group(2).lstrip()
        cur = _MD_LINK_RE.sub(r"\1", cur)
        cur = _MD_HEADING_RE.sub("", cur)
        cur = _MD_EMPH_RE.sub("", cur)
        cur = " ".join(cur.split())
        if cur:
            cleaned_lines.append(cur)
    return "\n".join(cleaned_lines)


def validate_f4_operator_reply_and_tts(reply_text: str) -> GuardVerdict:
    """Enforce U+0060 ban, <=25-word sentences, and last-line question isolation.

    Args:
      reply_text: Visible reply content addressed to the operator.

    Returns:
      GuardVerdict failing on inline backticks, overlong sentences, or buried questions.
    """
    outside = _strip_fenced_blocks(reply_text)
    if _BACKTICK_CHAR in outside:
        return GuardVerdict(
            ok=False,
            code="F4_INLINE_BACKTICK_U0060",
            errors=("Inline U+0060 characters are forbidden outside fenced code blocks.",),
        )
    conv_lines: list[str] = []
    for raw in outside.splitlines():
        if _RULE_LINE_RE.match(raw) or _CHECKPOINT_LINE_RE.match(raw):
            continue
        stripped = _URL_RE.sub("", _MD_LINK_RE.sub(r"\1", _TAG_PREFIX_RE.sub("", raw))).strip()
        if stripped:
            conv_lines.append(stripped)
    for idx, line in enumerate(conv_lines):
        if "?" in line and idx < len(conv_lines) - 1:
            return GuardVerdict(
                ok=False,
                code="F4_BURIED_QUESTION",
                errors=("Conversational questions must appear only on the final non-empty line.",),
            )
    prose = " ".join(conv_lines)
    for sentence in _SENTENCE_SPLIT_RE.split(prose):
        words = _WORD_RE.findall(sentence)
        if len(words) > 25:
            return GuardVerdict(
                ok=False,
                code="F4_SENTENCE_WORD_CEILING",
                errors=(f"Sentence has {len(words)} words (hard ceiling is 25).",),
            )
    return GuardVerdict(ok=True, code="OK")


def compact_session_tag(raw_title: str) -> str:
    """Preserve leading emojis and compress a session title to two core words.

    Args:
      raw_title: Raw live session title, optionally prefixed with emojis.

    Returns:
      Short multisemiotic label without the word 'Sessao' or 'Session'.
    """
    title = (raw_title or "").strip()
    if not title:
        return ""
    match = _LEADING_EMOJI_RE.match(title)
    emojis = re.sub(r"\s+", "", match.group(1)) if match else ""
    rest = match.group(2).strip() if match else title
    rest = _SESSION_WORD_RE.sub("", rest).strip(" :-/|—")
    head = _TAG_SPLIT_RE.split(rest, maxsplit=1)[0].strip()
    words = head.split() if len(head.split()) >= 2 else rest.split()
    picked: list[str] = []
    for word in words:
        picked.append(word)
        sig = [tok for tok in picked if tok.lower() not in _STOPWORDS]
        if len(sig) >= 2:
            break
    short_text = " ".join(picked).strip()
    return f"{emojis} {short_text}".strip() if emojis else short_text


def _significant_word_count(label_text: str) -> int:
    """Count non-stopword lexical tokens after removing leading emoji glyphs."""
    match = _LEADING_EMOJI_RE.match(label_text.strip())
    body = match.group(2).strip() if match else label_text.strip()
    tokens = _WORD_RE.findall(body)
    return sum(1 for tok in tokens if tok.lower() not in _STOPWORDS)


def validate_f5_session_tag(opening_line: str) -> GuardVerdict:
    """Validate that an opening line uses the short '▸ <emojis> <2 words>:' anchor.

    Args:
      opening_line: First conversational line carrying the session anchor.

    Returns:
      GuardVerdict failing with F5_INVALID_SESSION_TAG when rules are violated.
    """
    stripped = opening_line.strip()
    if not stripped.startswith("\u25b8 ") or ":" not in stripped:
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_SESSION_TAG",
            errors=("Opening line must start with '▸ ' and terminate the tag with ':'.",),
        )
    label = stripped[2:].split(":", 1)[0].strip()
    if not label or _SESSION_WORD_RE.search(label):
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_SESSION_TAG",
            errors=("Session tag must be non-empty and forbid the word 'Sessão'/'Session'.",),
        )
    sig_count = _significant_word_count(label)
    if sig_count < 1 or sig_count > 2:
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_SESSION_TAG",
            errors=(f"Session tag has {sig_count} significant words; expected 1..2.",),
        )
    return GuardVerdict(ok=True, code="OK")


def _check_miner_cluster(cluster: Any) -> str | None:
    """Validate a single miner_report cluster record and return an error message or None."""
    if not isinstance(cluster, dict):
        return "Each cluster must be a JSON object."
    if not str(cluster.get("cluster_id") or "").strip():
        return "Cluster missing cluster_id."
    if not str(cluster.get("initiative_slug") or "").strip():
        return "Cluster missing initiative_slug."
    conf = cluster.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        return "Cluster confidence must be a number in [0, 1]."
    refs = cluster.get("evidence_refs")
    if not isinstance(refs, list) or not refs:
        return "Cluster evidence_refs must be a non-empty list."
    members = cluster.get("member_sessions")
    valid_members = (isinstance(members, list) and len(members) >= 1) or (
        isinstance(members, int) and not isinstance(members, bool) and members >= 1
    )
    return None if valid_members else "Cluster member_sessions must have >= 1 entry."


def _check_classifier_assignment(entry: Any) -> str | None:
    """Validate a single classifier_plan assignment record and return an error or None."""
    if not isinstance(entry, dict):
        return "Each assignment must be a JSON object."
    if not str(entry.get("session_id") or "").strip():
        return "Assignment missing session_id."
    if not str(entry.get("thematic_emojis") or "").strip():
        return "Assignment missing thematic_emojis."
    core = str(entry.get("two_word_core") or "").strip()
    if not core or _SESSION_WORD_RE.search(core) or _significant_word_count(core) not in (1, 2):
        return "Assignment two_word_core must contain 1..2 significant words without 'Sessão'."
    tag = str(entry.get("display_tag") or "").strip()
    if not tag.startswith("\u25b8 ") or not validate_f5_session_tag(tag if ":" in tag else f"{tag}:").ok:
        return "Assignment display_tag must start with '▸ ' and satisfy F5 tag constraints."
    if not isinstance(entry.get("requires_title_rename_consent"), bool):
        return "Assignment requires_title_rename_consent must be boolean."
    return None


def validate_f5_miner_classifier_contract(payload: dict[str, Any]) -> GuardVerdict:
    """Validate the two-stage Miner -> Classifier JSON handoff payload.

    Args:
      payload: Dictionary containing 'miner_report' and 'classifier_plan' objects.

    Returns:
      GuardVerdict failing with F5_INVALID_MINER_CLASSIFIER_CONTRACT on schema drift.
    """
    miner = payload.get("miner_report") if isinstance(payload, dict) else None
    planner = payload.get("classifier_plan") if isinstance(payload, dict) else None
    if not isinstance(miner, dict) or not isinstance(planner, dict):
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_MINER_CLASSIFIER_CONTRACT",
            errors=("Payload must contain miner_report and classifier_plan objects.",),
        )
    window = miner.get("window_days")
    if isinstance(window, bool) or window != 45 or miner.get("cross_workspace") is not True:
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_MINER_CLASSIFIER_CONTRACT",
            errors=("miner_report requires window_days == 45 and cross_workspace == true.",),
        )
    clusters = miner.get("clusters")
    assignments = planner.get("assignments")
    if not isinstance(clusters, list) or not clusters or not isinstance(assignments, list) or not assignments:
        return GuardVerdict(
            ok=False,
            code="F5_INVALID_MINER_CLASSIFIER_CONTRACT",
            errors=("clusters and assignments must be non-empty lists.",),
        )
    errors = [e for c in clusters if (e := _check_miner_cluster(c))]
    errors.extend(e for a in assignments if (e := _check_classifier_assignment(a)))
    if errors:
        return GuardVerdict(ok=False, code="F5_INVALID_MINER_CLASSIFIER_CONTRACT", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")
