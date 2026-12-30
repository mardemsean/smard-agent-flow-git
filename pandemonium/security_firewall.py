"""Deterministic Anti-Unicode Prompt-Smuggling Firewall.

Neutralizes invisible prompt-injection vectors across inter-agent DMs, emails,
SSE channels, and external oracle artifacts before any text reaches an LLM context:
- Unicode Tag characters (U+E0000..U+E007F) used in ASCII smuggling;
- Bidirectional text override/isolate characters (U+202A..U+202E, U+2066..U+2069, U+061C, U+200E, U+200F);
- Zero-width and format control characters (U+200B..U+200D, U+2060..U+2064, U+FEFF);
- Excess variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF) and deceptive blanks (U+2800 Braille Blank);
- Raw C0/C1 control codes (preserving standard LF, CR, and TAB).
"""

from __future__ import annotations

from dataclasses import dataclass
import unicodedata


@dataclass(frozen=True)
class SmugglingFinding:
    offset: int
    codepoint: int
    category: str
    reason: str

    @property
    def hex_code(self) -> str:
        return f"U+{self.codepoint:04X}"


def _classify_dangerous_codepoint(cp: int) -> str | None:
    if cp in (0x09, 0x0A, 0x0D):
        return None
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode_tag_ascii_smuggling"
    if 0xE0100 <= cp <= 0xE01EF or 0xFE00 <= cp <= 0xFE0F:
        return "variation_selector_smuggling"
    if cp in (0x061C, 0x200E, 0x200F) or (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
        return "bidi_override_trojan_source"
    if (0x200B <= cp <= 0x200D) or (0x2060 <= cp <= 0x2064) or cp == 0xFEFF:
        return "zero_width_invisible"
    if cp == 0x2800:
        return "deceptive_braille_blank"
    if cp < 0x20 or (0x7F <= cp <= 0x9F):
        return "c0_c1_control_char"
    cat = unicodedata.category(chr(cp))
    if cat == "Cf":
        return "unicode_format_control"
    return None


class UnicodeSmugglingFirewall:
    """Sanitizes untrusted peer/agent messages into visible `\\u{XXXX}` escapes."""

    def inspect_and_sanitize(self, payload: str) -> tuple[str, list[SmugglingFinding]]:
        if not isinstance(payload, str):
            raise TypeError("payload must be a str")
        findings: list[SmugglingFinding] = []
        out_chars: list[str] = []
        for idx, ch in enumerate(payload):
            cp = ord(ch)
            reason = _classify_dangerous_codepoint(cp)
            if reason is not None:
                cat = unicodedata.category(ch)
                findings.append(
                    SmugglingFinding(
                        offset=idx,
                        codepoint=cp,
                        category=cat,
                        reason=reason,
                    )
                )
                out_chars.append(f"\\u{{{cp:04X}}}")
            else:
                out_chars.append(ch)
        return "".join(out_chars), findings
