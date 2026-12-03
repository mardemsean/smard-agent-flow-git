#!/usr/bin/env python3
"""Production-grade structural context selector with security hardening and COSE provenance.

Self-contained Python 3.14 implementation for Lulaby ADR Suite 10.
Provenance of adapted graph/manifest concepts (reviewed at installed tag wingbox==0.19.2):
- wingbox/_scripts/lang/python/roots.py:37-132 (extended here to decode UTF-8 BOM via utf-8-sig
  and resolve named [tool.setuptools.package-dir] mappings in addition to empty-root keys);
- wingbox/_scripts/lang/python/dynamic.py:28-121 (extended here to capture arbitrary Path(__file__)
  data/schema/config joins beyond subprocess script suffixes);
- wingbox/_scripts/lang/config_values.py:32-92 & build_infra_topology.py:47-62 (extended here to
  link .env.example keys and docker-compose.yml / YAML service definitions into the code graph).

Adds four capabilities absent from wingbox 0.19.2:
1. Personalized PageRank (power iteration) + strict binary-search token budget fitting;
2. Anti-Trojan Source & Anti-Stealth Unicode sanitizer (CVE-2021-42574, BiDi overrides/isolates,
   zero-width formatters, and Unicode Tags U+E0000..U+E007F prompt smuggling);
3. Embedded secret blocker (GitHub ghp_/github_pat_, AWS AKIA/ASIA, Google/Gemini AIza,
   OpenAI/Anthropic sk-, PEM private keys, and high-entropy secret assignments);
4. RFC 9052 COSE_Sign1 (CBOR Tag 18, HMAC-256 alg=5) + JSON provenance envelope with a 128-bit
   CSPRNG nonce, integrity_label (trusted_local vs untrusted_external, executable=False), and
   deterministic boundary defanging against premature [/EVIDENCE] tag-closing injection.
"""

from __future__ import annotations

import ast
import configparser
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import struct
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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
STDLIB_MODULES: frozenset[str] = frozenset(sys.stdlib_module_names)


class TokenBudgetError(ValueError):
    """Raised when a caller requests a negative or physically impossible strict budget."""


@dataclass(frozen=True)
class SecurityEvent:
    """Structured audit record for neutralized Unicode stealth or secret redaction."""

    category: str
    rule_id: str
    path: str
    line: int
    detail: str


@dataclass(frozen=True)
class SymbolChunk:
    """Extractable structural unit (symbol body, signature skeleton, or declarative summary)."""

    chunk_id: str
    path: str
    symbol: str
    kind: str
    start_line: int
    end_line: int
    full_text: str
    skeleton_text: str
    defined_names: tuple[str, ...] = ()
    referenced_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceEnvelope:
    """Sealed provenance envelope emitted for each selected context item."""

    nonce: str
    repository: str
    revision_sha40: str
    path: str
    symbol: str
    queried_at: str
    selection_reason: str
    integrity_label: str
    executable: bool
    representation: str
    ppr_score: float
    content_sha256: str
    sanitized_content: str
    cose_sign1_hex: str
    token_count: int

    def header_dict(self) -> dict[str, Any]:
        return {
            "nonce": self.nonce,
            "repository": self.repository,
            "revision_sha40": self.revision_sha40,
            "path": self.path,
            "symbol": self.symbol,
            "queried_at": self.queried_at,
            "selection_reason": self.selection_reason,
            "integrity_label": self.integrity_label,
            "executable": self.executable,
            "representation": self.representation,
            "ppr_score": round(self.ppr_score, 6),
            "content_sha256": self.content_sha256,
            "cose_alg": "HMAC-256/256 (COSE alg=5, CBOR tag=18)",
            "cose_sign1_hex": self.cose_sign1_hex,
        }

    def render(self) -> str:
        header_json = json.dumps(self.header_dict(), sort_keys=True, separators=(",", ":"))
        return (
            f"[EVIDENCE nonce={self.nonce} meta={header_json}]\n"
            f"{self.sanitized_content}\n"
            f"[/EVIDENCE nonce={self.nonce}]"
        )


@dataclass(frozen=True)
class ContextBundle:
    """Result of structural context selection under a strict token budget."""

    query: str
    repository: str
    revision_sha40: str
    max_tokens: int
    total_tokens: int
    binary_search_iterations: int
    envelopes: tuple[EvidenceEnvelope, ...]
    rendered_text: str
    ppr_scores: dict[str, float]
    graph_edges: dict[str, tuple[str, ...]]
    security_events: tuple[SecurityEvent, ...]


# ---------------------------------------------------------------------------
# 1. Deterministic RFC 8949 CBOR + RFC 9052 COSE_Sign1 (Tag 18, HMAC-256 alg=5)
# ---------------------------------------------------------------------------


def _cbor_head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 0x100:
        return struct.pack(">BB", prefix | 24, value)
    if value < 0x10000:
        return struct.pack(">BH", prefix | 25, value)
    if value < 0x100000000:
        return struct.pack(">BI", prefix | 26, value)
    return struct.pack(">BQ", prefix | 27, value)


def cbor_dumps(obj: Any) -> bytes:
    """Encode basic Python types using deterministic RFC 8949 CBOR."""
    if isinstance(obj, tuple) and len(obj) == 2 and obj[0] == "__cbor_tag__":
        tag_num, tagged_value = obj[1]
        return _cbor_head(6, int(tag_num)) + cbor_dumps(tagged_value)
    if obj is None:
        return b"\xf6"
    if obj is False:
        return b"\xf4"
    if obj is True:
        return b"\xf5"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        encoded = obj.encode("utf-8")
        return _cbor_head(3, len(encoded)) + encoded
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b"".join(cbor_dumps(item) for item in obj)
    if isinstance(obj, Mapping):
        encoded_pairs = [(cbor_dumps(k), cbor_dumps(v)) for k, v in obj.items()]
        # RFC 8949 §4.2.1 canonical map key ordering: sort lexicographically by encoded key bytes
        encoded_pairs.sort(key=lambda pair: pair[0])
        return _cbor_head(5, len(encoded_pairs)) + b"".join(k + v for k, v in encoded_pairs)
    raise TypeError(f"Unsupported CBOR type: {type(obj).__name__}")


def _cbor_read_uint(buf: memoryview, pos: int, info: int) -> tuple[int, int]:
    if info < 24:
        return info, pos
    if info == 24:
        return buf[pos], pos + 1
    if info == 25:
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if info == 26:
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if info == 27:
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    raise ValueError(f"Unsupported CBOR additional info: {info}")


def _cbor_decode_at(buf: memoryview, pos: int) -> tuple[Any, int]:
    if pos >= len(buf):
        raise ValueError("Truncated CBOR input")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    info = initial & 0x1F
    if major == 0:
        return _cbor_read_uint(buf, pos, info)
    if major == 1:
        val, pos = _cbor_read_uint(buf, pos, info)
        return -1 - val, pos
    if major == 2:
        length, pos = _cbor_read_uint(buf, pos, info)
        end = pos + length
        if end > len(buf):
            raise ValueError("Truncated CBOR byte string")
        return bytes(buf[pos:end]), end
    if major == 3:
        length, pos = _cbor_read_uint(buf, pos, info)
        end = pos + length
        if end > len(buf):
            raise ValueError("Truncated CBOR text string")
        return bytes(buf[pos:end]).decode("utf-8"), end
    if major == 4:
        length, pos = _cbor_read_uint(buf, pos, info)
        items: list[Any] = []
        for _ in range(length):
            item, pos = _cbor_decode_at(buf, pos)
            items.append(item)
        return items, pos
    if major == 5:
        length, pos = _cbor_read_uint(buf, pos, info)
        mapping: dict[Any, Any] = {}
        for _ in range(length):
            key, pos = _cbor_decode_at(buf, pos)
            val, pos = _cbor_decode_at(buf, pos)
            mapping[key] = val
        return mapping, pos
    if major == 6:
        tag_num, pos = _cbor_read_uint(buf, pos, info)
        tagged_val, pos = _cbor_decode_at(buf, pos)
        return ("__cbor_tag__", (tag_num, tagged_val)), pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
    raise ValueError(f"Unsupported CBOR major={major} info={info}")


def cbor_loads(data: bytes) -> Any:
    """Decode deterministic CBOR bytes."""
    value, pos = _cbor_decode_at(memoryview(data), 0)
    if pos != len(data):
        raise ValueError("Trailing bytes after CBOR object")
    return value


COSE_TAG_SIGN1 = 18
COSE_HEADER_ALG = 1
COSE_HEADER_KID = 4
COSE_HEADER_CONTENT_TYPE = 3
COSE_ALG_HMAC_256 = 5


def build_cose_sign1(
    payload_dict: Mapping[str, Any],
    signing_key: bytes,
    *,
    kid: str = "smard-s10-ephemeral-hmac256",
    external_aad: bytes = b"",
) -> bytes:
    """Create an RFC 9052 COSE_Sign1 (CBOR Tag 18) structure signed with HMAC-256 (alg=5)."""
    protected_map = {
        COSE_HEADER_ALG: COSE_ALG_HMAC_256,
        COSE_HEADER_CONTENT_TYPE: "application/smard-provenance+json",
    }
    protected_bstr = cbor_dumps(protected_map)
    unprotected_map = {COSE_HEADER_KID: kid.encode("utf-8")}
    payload_bstr = json.dumps(payload_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_structure = ["Signature1", protected_bstr, external_aad, payload_bstr]
    to_be_signed = cbor_dumps(sig_structure)
    signature = hmac.new(signing_key, to_be_signed, hashlib.sha256).digest()
    cose_array = [protected_bstr, unprotected_map, payload_bstr, signature]
    return cbor_dumps(("__cbor_tag__", (COSE_TAG_SIGN1, cose_array)))


def verify_cose_sign1(
    cose_bytes: bytes,
    signing_key: bytes,
    *,
    external_aad: bytes = b"",
) -> dict[str, Any]:
    """Verify an RFC 9052 COSE_Sign1 Tag 18 object and return its decoded JSON payload."""
    decoded = cbor_loads(cose_bytes)
    if not (
        isinstance(decoded, tuple)
        and len(decoded) == 2
        and decoded[0] == "__cbor_tag__"
        and decoded[1][0] == COSE_TAG_SIGN1
    ):
        raise ValueError("Invalid COSE_Sign1 outer CBOR tag (expected Tag 18)")
    cose_array = decoded[1][1]
    if not isinstance(cose_array, list) or len(cose_array) != 4:
        raise ValueError("Invalid COSE_Sign1 array length")
    protected_bstr, _unprotected, payload_bstr, signature = cose_array
    if not isinstance(protected_bstr, bytes) or not isinstance(payload_bstr, bytes) or not isinstance(signature, bytes):
        raise ValueError("Malformed COSE_Sign1 byte fields")
    protected_map = cbor_loads(protected_bstr)
    if not isinstance(protected_map, dict) or protected_map.get(COSE_HEADER_ALG) != COSE_ALG_HMAC_256:
        raise ValueError("Unsupported or tampered COSE protected algorithm header")
    sig_structure = ["Signature1", protected_bstr, external_aad, payload_bstr]
    expected_sig = hmac.new(signing_key, cbor_dumps(sig_structure), hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected_sig):
        raise ValueError("COSE_Sign1 signature verification failed")
    payload = json.loads(payload_bstr.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("COSE_Sign1 payload must be a JSON object")
    return payload


# ---------------------------------------------------------------------------
# 2. Anti-Trojan Source & Anti-Stealth Unicode Sanitizer
# ---------------------------------------------------------------------------

BIDI_OVERRIDES: frozenset[int] = frozenset(range(0x202A, 0x202F))  # U+202A..U+202E
BIDI_ISOLATES: frozenset[int] = frozenset(range(0x2066, 0x206A)) | {0x061C}  # U+2066..U+2069, ALM
ZERO_WIDTH_FORMATTERS: frozenset[int] = (
    frozenset(range(0x200B, 0x2010))  # U+200B..U+200F (ZWSP, ZWNJ, ZWJ, LRM, RLM)
    | frozenset(range(0x2060, 0x2065))  # Word joiner & invisible math operators
    | frozenset(range(0xFE00, 0xFE10))  # Variation selectors
    | frozenset(range(0xE0100, 0xE01F0))  # Ideographic variation selectors
)
UNICODE_TAGS_RANGE = range(0xE0000, 0xE0080)  # U+E0000..U+E007F (ASCII tag smuggling)


def _classify_stealth_codepoint(cp: int) -> str | None:
    if cp in BIDI_OVERRIDES:
        return "trojan_source_bidi_override"
    if cp in BIDI_ISOLATES:
        return "trojan_source_bidi_isolate"
    if cp in ZERO_WIDTH_FORMATTERS:
        return "stealth_zero_width_or_mark"
    if cp in UNICODE_TAGS_RANGE:
        return "unicode_tag_ascii_smuggling"
    if cp == 0xFEFF:
        return "mid_stream_byte_order_mark"
    return None


def sanitize_stealth_unicode(raw_text: str, rel_path: str = "<memory>") -> tuple[str, list[SecurityEvent]]:
    """Strip Trojan Source BiDi controls, zero-width stealth marks, and U+E0000..U+E007F tags."""
    events: list[SecurityEvent] = []
    text = raw_text
    if text.startswith("\ufeff"):
        text = text[1:]
        events.append(
            SecurityEvent(
                category="encoding_normalization",
                rule_id="leading_utf8_bom",
                path=rel_path,
                line=1,
                detail="Stripped leading U+FEFF UTF-8 BOM",
            )
        )
    # Normalize CRLF / stray CR to LF for deterministic hashing and line counting
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    cleaned_chars: list[str] = []
    line_no = 1
    per_line_counts: dict[tuple[int, str], list[str]] = {}
    smuggled_tag_ascii: dict[int, list[str]] = {}

    for ch in text:
        if ch == "\n":
            cleaned_chars.append(ch)
            line_no += 1
            continue
        cp = ord(ch)
        rule_id = _classify_stealth_codepoint(cp)
        if rule_id is not None:
            per_line_counts.setdefault((line_no, rule_id), []).append(f"U+{cp:04X}")
            if cp in UNICODE_TAGS_RANGE and 0x20 <= (cp - 0xE0000) <= 0x7E:
                smuggled_tag_ascii.setdefault(line_no, []).append(chr(cp - 0xE0000))
            continue
        cleaned_chars.append(ch)

    for (ln, rule_id), codepoints in sorted(per_line_counts.items()):
        sample = ", ".join(codepoints[:6])
        extra = f" (+{len(codepoints) - 6} more)" if len(codepoints) > 6 else ""
        smuggled_note = ""
        if rule_id == "unicode_tag_ascii_smuggling" and ln in smuggled_tag_ascii:
            decoded_len = len(smuggled_tag_ascii[ln])
            digest8 = hashlib.sha256("".join(smuggled_tag_ascii[ln]).encode("utf-8")).hexdigest()[:8]
            smuggled_note = f"; neutralized {decoded_len}-byte smuggled tag payload (sha256={digest8})"
        events.append(
            SecurityEvent(
                category="unicode_stealth_neutralized",
                rule_id=rule_id,
                path=rel_path,
                line=ln,
                detail=f"Removed {len(codepoints)} codepoint(s) [{sample}{extra}]{smuggled_note}",
            )
        )

    return "".join(cleaned_chars), events


# ---------------------------------------------------------------------------
# 3. Embedded Secret Blocker & Envelope Boundary Defanger
# ---------------------------------------------------------------------------

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_gemini_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{31,64}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9\-_]{20,255}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,255}\b")),
)

_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD)[A-Za-z0-9_]*)
    \s*[:=]\s*
    (["']?)([A-Za-z0-9+/=_\-]{20,})\2
    """
)
_SAFE_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "changeme",
        "your_api_key_here",
        "replace_with_real_token",
        "example_placeholder_value",
        "dummy_placeholder_only",
    }
)


def _redaction_token(rule_id: str, matched_secret: str) -> str:
    digest8 = hashlib.sha256(matched_secret.encode("utf-8")).hexdigest()[:8]
    return f"<REDACTED_SECRET:{rule_id}:{digest8}>"


def redact_secrets(text: str, rel_path: str = "<memory>") -> tuple[str, list[SecurityEvent]]:
    """Redact private keys and API/cloud tokens so secrets never enter the context bundle."""
    events: list[SecurityEvent] = []

    def _replace_pem(match: re.Match[str]) -> str:
        raw = match.group(0)
        line_no = text.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                category="secret_blocked",
                rule_id="pem_private_key",
                path=rel_path,
                line=line_no,
                detail="Redacted PEM private key block",
            )
        )
        return _redaction_token("pem_private_key", raw)

    scrubbed = _PEM_BLOCK_RE.sub(_replace_pem, text)

    # Also catch standalone BEGIN PRIVATE KEY header lines without matching END block
    standalone_pem_re = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\n]*")

    def _replace_standalone_pem(match: re.Match[str]) -> str:
        raw = match.group(0)
        line_no = scrubbed.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                category="secret_blocked",
                rule_id="pem_private_key_header",
                path=rel_path,
                line=line_no,
                detail="Redacted unclosed PEM private key header",
            )
        )
        return _redaction_token("pem_private_key_header", raw)

    scrubbed = standalone_pem_re.sub(_replace_standalone_pem, scrubbed)

    for rule_id, pattern in _SECRET_PATTERNS:

        def _replace_tok(match: re.Match[str], current_rule: str = rule_id) -> str:
            raw = match.group(0)
            line_no = scrubbed.count("\n", 0, match.start()) + 1
            events.append(
                SecurityEvent(
                    category="secret_blocked",
                    rule_id=current_rule,
                    path=rel_path,
                    line=line_no,
                    detail=f"Redacted {current_rule} credential",
                )
            )
            return _redaction_token(current_rule, raw)

        scrubbed = pattern.sub(_replace_tok, scrubbed)

    def _replace_generic(match: re.Match[str]) -> str:
        var_name, quote, secret_val = match.group(1), match.group(2), match.group(3)
        if secret_val.lower() in _SAFE_PLACEHOLDERS or secret_val.startswith("REDACTED_SECRET"):
            return match.group(0)
        line_no = scrubbed.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                category="secret_blocked",
                rule_id="generic_high_entropy_secret",
                path=rel_path,
                line=line_no,
                detail=f"Redacted secret assignment on {var_name}",
            )
        )
        token = _redaction_token("generic_high_entropy_secret", secret_val)
        return f"{var_name} = {quote}{token}{quote}"

    scrubbed = _GENERIC_SECRET_ASSIGN_RE.sub(_replace_generic, scrubbed)
    return scrubbed, events


_EVIDENCE_TAG_FORGERY_RE = re.compile(r"\[\s*(/?)\s*EVIDENCE\b", re.IGNORECASE)


def defang_envelope_boundaries(text: str, rel_path: str = "<memory>") -> tuple[str, list[SecurityEvent]]:
    """Neutralize embedded [EVIDENCE ...] or [/EVIDENCE ...] delimiters inside untrusted content."""
    events: list[SecurityEvent] = []

    def _escape(match: re.Match[str]) -> str:
        slash = match.group(1)
        line_no = text.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                category="envelope_boundary_forgery_blocked",
                rule_id="premature_evidence_tag",
                path=rel_path,
                line=line_no,
                detail=f"Defanged embedded [{'/' if slash else ''}EVIDENCE] delimiter",
            )
        )
        return f"[#{'/' if slash else ''}EVIDENCE_LITERAL_DEFANGED"

    return _EVIDENCE_TAG_FORGERY_RE.sub(_escape, text), events


# ---------------------------------------------------------------------------
# 4. Token Estimator & Envelope Verifier
# ---------------------------------------------------------------------------

_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|[^\sA-Za-z0-9_]")


def estimate_tokens(text: str) -> int:
    """Conservative, deterministic code-aware token count (monotonic with string growth)."""
    if not text:
        return 0
    lexical = len(_TOKEN_SPLIT_RE.findall(text))
    byte_bound = math.ceil(len(text.encode("utf-8")) / 3.5)
    return max(lexical, byte_bound)


_OPEN_TAG_LINE_RE = re.compile(r"^\[EVIDENCE nonce=([0-9a-f]{32}) meta=(\{.*\})\]$")
_CLOSE_TAG_LINE_RE = re.compile(r"^\[/EVIDENCE nonce=([0-9a-f]{32})\]$")


def verify_rendered_bundle(
    rendered_text: str,
    signing_key: bytes,
    *,
    expected_count: int | None = None,
) -> list[dict[str, Any]]:
    """Parse and cryptographically verify every [EVIDENCE] block in a rendered context bundle."""
    if not rendered_text.strip():
        if expected_count not in (None, 0):
            raise ValueError(f"Expected {expected_count} envelopes, found 0")
        return []

    lines = rendered_text.split("\n")
    idx = 0
    verified: list[dict[str, Any]] = []

    while idx < len(lines):
        if not lines[idx].strip():
            idx += 1
            continue
        open_match = _OPEN_TAG_LINE_RE.match(lines[idx])
        if open_match is None:
            raise ValueError(f"Unenclosed text outside [EVIDENCE] envelope at line {idx + 1}")
        nonce, meta_json = open_match.group(1), open_match.group(2)
        header = json.loads(meta_json)
        if header.get("nonce") != nonce:
            raise ValueError("Nonce mismatch between [EVIDENCE] tag and JSON metadata")
        if header.get("executable") is not False:
            raise ValueError("Envelope violates executable=False policy")
        if header.get("integrity_label") not in {"trusted_local", "untrusted_external"}:
            raise ValueError(f"Invalid integrity_label: {header.get('integrity_label')}")

        idx += 1
        body_lines: list[str] = []
        closed = False
        while idx < len(lines):
            close_match = _CLOSE_TAG_LINE_RE.match(lines[idx])
            if close_match is not None:
                if close_match.group(1) != nonce:
                    raise ValueError(
                        f"Tag closing nonce mismatch: opened {nonce}, saw {close_match.group(1)}"
                    )
                closed = True
                idx += 1
                break
            if _EVIDENCE_TAG_FORGERY_RE.search(lines[idx]):
                raise ValueError(f"Unescaped [EVIDENCE] forgery leaked inside body at line {idx + 1}")
            body_lines.append(lines[idx])
            idx += 1

        if not closed:
            raise ValueError(f"Unclosed [EVIDENCE nonce={nonce}] block")

        body_text = "\n".join(body_lines)
        actual_sha256 = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
        if actual_sha256 != header.get("content_sha256"):
            raise ValueError("Body SHA-256 does not match header content_sha256")

        cose_payload = verify_cose_sign1(bytes.fromhex(header["cose_sign1_hex"]), signing_key)
        for field_name in (
            "nonce",
            "repository",
            "revision_sha40",
            "path",
            "symbol",
            "queried_at",
            "selection_reason",
            "integrity_label",
            "executable",
            "content_sha256",
        ):
            if cose_payload.get(field_name) != header.get(field_name):
                raise ValueError(f"COSE payload mismatch on field '{field_name}'")
        verified.append(cose_payload)

    if expected_count is not None and len(verified) != expected_count:
        raise ValueError(f"Expected {expected_count} verified envelopes, found {len(verified)}")
    return verified


# ---------------------------------------------------------------------------
# 5. Package Layout, Dynamic Load, Path(__file__) & Declarative Graph Builder
# ---------------------------------------------------------------------------


@dataclass
class PackageLayout:
    """Resolved Python source roots and named [tool.setuptools.package-dir] mappings."""

    source_roots: tuple[Path, ...]
    named_package_dirs: dict[str, Path]


def discover_package_layout(project_root: Path, events: list[SecurityEvent]) -> PackageLayout:
    """Resolve source roots and named package-dir entries (UTF-8 BOM resilient)."""
    root = project_root.resolve()
    roots: list[Path] = [root]
    if (root / "src").is_dir():
        roots.append((root / "src").resolve())
    named_dirs: dict[str, Path] = {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        raw = pyproject.read_text(encoding="utf-8", errors="replace")
        clean_toml, toml_events = sanitize_stealth_unicode(raw, "pyproject.toml")
        events.extend(toml_events)
        try:
            parsed = tomllib.loads(clean_toml)
        except tomllib.TOMLDecodeError:
            parsed = {}
        tool = parsed.get("tool") if isinstance(parsed.get("tool"), dict) else {}
        setuptools_cfg = tool.get("setuptools") if isinstance(tool.get("setuptools"), dict) else {}

        pkg_dir = setuptools_cfg.get("package-dir")
        if isinstance(pkg_dir, dict):
            for pkg_name, rel_target in pkg_dir.items():
                if not isinstance(pkg_name, str) or not isinstance(rel_target, str):
                    continue
                resolved = (root / rel_target).resolve()
                if not (resolved == root or root in resolved.parents) or not resolved.is_dir():
                    continue
                if pkg_name == "":
                    roots.append(resolved)
                else:
                    named_dirs[pkg_name] = resolved
                    if resolved.parent.is_dir() and (resolved.parent == root or root in resolved.parent.parents):
                        roots.append(resolved.parent)

        find_cfg = (
            setuptools_cfg.get("packages", {}).get("find", {})
            if isinstance(setuptools_cfg.get("packages"), dict)
            else {}
        )
        where_val = find_cfg.get("where") if isinstance(find_cfg, dict) else None
        where_list = [where_val] if isinstance(where_val, str) else (where_val if isinstance(where_val, list) else [])
        for entry in where_list:
            if isinstance(entry, str):
                cand = (root / entry).resolve()
                if (cand == root or root in cand.parents) and cand.is_dir():
                    roots.append(cand)

        pytest_ini = tool.get("pytest", {}).get("ini_options", {}) if isinstance(tool.get("pytest"), dict) else {}
        py_paths = pytest_ini.get("pythonpath", []) if isinstance(pytest_ini, dict) else []
        for entry in ([py_paths] if isinstance(py_paths, str) else py_paths):
            if isinstance(entry, str):
                cand = (root / entry).resolve()
                if (cand == root or root in cand.parents) and cand.is_dir():
                    roots.append(cand)

    setup_cfg = root / "setup.cfg"
    if setup_cfg.is_file():
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(setup_cfg.read_text(encoding="utf-8-sig", errors="replace"))
            for line in parser.get("options", "package_dir", fallback="").splitlines():
                pkg_key, sep, folder = line.partition("=")
                if not sep:
                    continue
                pkg_key, folder = pkg_key.strip(), folder.strip()
                cand = (root / folder).resolve()
                if not ((cand == root or root in cand.parents) and cand.is_dir()):
                    continue
                if pkg_key == "":
                    roots.append(cand)
                else:
                    named_dirs[pkg_key] = cand
        except configparser.Error:
            pass

    dedup_roots = tuple(dict.fromkeys(roots))
    return PackageLayout(source_roots=dedup_roots, named_package_dirs=named_dirs)


def _resolve_module_spec(
    spec: str,
    importer_file: Path,
    project_root: Path,
    layout: PackageLayout,
    known_files: frozenset[Path],
) -> Path | None:
    level = len(spec) - len(spec.lstrip("."))
    remainder = spec[level:]
    parts = tuple(p for p in remainder.split(".") if p)
    if not level and parts and parts[0] in STDLIB_MODULES:
        return None

    candidate_Files: list[Path] = []
    if level > 0:
        base = importer_file.parent
        for _ in range(level - 1):
            base = base.parent
        if parts:
            candidate_Files.append(base.joinpath(*parts, "__init__.py"))
            candidate_Files.append(base.joinpath(*parts).with_suffix(".py"))
        else:
            candidate_Files.append(base / "__init__.py")
    else:
        if not parts:
            return None
        first, tail = parts[0], parts[1:]
        if first in layout.named_package_dirs:
            pkg_folder = layout.named_package_dirs[first]
            if tail:
                candidate_Files.append(pkg_folder.joinpath(*tail, "__init__.py"))
                candidate_Files.append(pkg_folder.joinpath(*tail).with_suffix(".py"))
            else:
                candidate_Files.append(pkg_folder / "__init__.py")
                if pkg_folder.with_suffix(".py") in known_files:
                    candidate_Files.append(pkg_folder.with_suffix(".py"))
        for src_root in (*layout.source_roots, importer_file.parent):
            candidate_Files.append(src_root.joinpath(*parts, "__init__.py"))
            candidate_Files.append(src_root.joinpath(*parts).with_suffix(".py"))

    for cand in candidate_Files:
        resolved = cand.resolve()
        if resolved in known_files and (resolved == project_root or project_root in resolved.parents):
            return resolved
    return None


def _extract_string_pattern(node: ast.expr) -> str | None:
    """Return literal module string or single-placeholder pattern 'pkg.plugins.{}'."""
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
    holes = sum(1 for item in pieces if item is None)
    if holes > 1:
        return None
    return "".join("{}" if item is None else item for item in pieces)


def _mentions_dunder_file(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Name) and sub.id == "__file__" for sub in ast.walk(node))


def _resolve_dunder_file_expr(node: ast.expr, current_file: Path) -> Path | None:
    """Evaluate static Path(__file__).resolve().parent / 'a' / 'b.yaml' expressions safely."""
    if isinstance(node, ast.Name) and node.id == "__file__":
        return current_file
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id in {"Path", "PurePath", "PurePosixPath", "PureWindowsPath"}:
            if node.args:
                return _resolve_dunder_file_expr(node.args[0], current_file)
        if isinstance(func, ast.Attribute) and func.attr in {"resolve", "absolute", "expanduser"}:
            return _resolve_dunder_file_expr(func.value, current_file)
        if isinstance(func, ast.Attribute) and func.attr == "joinpath":
            base = _resolve_dunder_file_expr(func.value, current_file)
            if base is not None:
                rels = [arg.value for arg in node.args if isinstance(arg, ast.Constant) and isinstance(arg.value, str)]
                if len(rels) == len(node.args):
                    return base.joinpath(*rels)
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "dirname"
            and len(node.args) == 1
        ):
            base = _resolve_dunder_file_expr(node.args[0], current_file)
            return base.parent if base is not None else None
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "join"
            and node.args
        ):
            base = _resolve_dunder_file_expr(node.args[0], current_file)
            rels = [arg.value for arg in node.args[1:] if isinstance(arg, ast.Constant) and isinstance(arg.value, str)]
            if base is not None and len(rels) == len(node.args) - 1:
                return base.joinpath(*rels)
    if isinstance(node, ast.Attribute):
        if node.attr == "parent":
            base = _resolve_dunder_file_expr(node.value, current_file)
            return base.parent if base is not None else None
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents":
        base = _resolve_dunder_file_expr(node.value.value, current_file)
        idx_node = node.slice
        if base is not None and isinstance(idx_node, ast.Constant) and isinstance(idx_node.value, int):
            cur = base.parent
            for _ in range(idx_node.value):
                cur = cur.parent
            return cur
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _resolve_dunder_file_expr(node.left, current_file)
        if left is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            return left / node.right.value
    return None


def _python_skeleton(node: ast.AST, lines: list[str]) -> str:
    """Build a compact signature-only skeleton for token-constrained fallback."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        header_end = node.body[0].lineno - 1 if node.body else node.end_lineno or node.lineno
        sig_lines = lines[node.lineno - 1 : max(node.lineno, header_end)]
        doc = ast.get_docstring(node)
        first_doc = f'    """{doc.splitlines()[0]}"""\n' if doc else ""
        return "\n".join(sig_lines) + "\n" + first_doc + "    ..."
    if isinstance(node, ast.ClassDef):
        out = [lines[node.lineno - 1]]
        doc = ast.get_docstring(node)
        if doc:
            out.append(f'    """{doc.splitlines()[0]}"""')
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(f"    {lines[item.lineno - 1].strip()} ...")
        if len(out) == 1:
            out.append("    ...")
        return "\n".join(out)
    return lines[getattr(node, "lineno", 1) - 1]


_ENV_KEY_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,})\s*=\s*(.*)$")
_COMPOSE_ENV_INTERP_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
_DOTTED_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b")
_FILE_LIKE_TOKEN_RE = re.compile(r"([A-Za-z0-9_./\-]+\.(?:py|ya?ml|toml|json|env(?:\.[A-Za-z0-9_]+)?))")


def _parse_declarative_info(
    rel_path: str,
    file_path: Path,
    clean_text: str,
) -> tuple[SymbolChunk, set[str], set[str], set[str]]:
    """Extract chunk, defined env keys, referenced env keys, and path/module hints from declarative files."""
    defined_env: set[str] = set()
    referenced_env: set[str] = set()
    hints: set[str] = set()
    lines = clean_text.splitlines()
    name_lower = file_path.name.lower()

    if name_lower.startswith(".env"):
        summary_lines: list[str] = []
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            env_match = _ENV_KEY_LINE_RE.match(raw_line)
            if env_match:
                key_name = env_match.group(1)
                defined_env.add(key_name)
                summary_lines.append(f"{key_name}=<declared>")
        skeleton = "\n".join(summary_lines[:20]) or clean_text[:200]
        chunk = SymbolChunk(
            chunk_id=f"{rel_path}::<env_schema>",
            path=rel_path,
            symbol="<env_schema>",
            kind="declarative_env",
            start_line=1,
            end_line=max(1, len(lines)),
            full_text=clean_text.strip(),
            skeleton_text=skeleton,
            defined_names=tuple(sorted(defined_env)),
        )
        return chunk, defined_env, referenced_env, hints

    for interp in _COMPOSE_ENV_INTERP_RE.findall(clean_text):
        referenced_env.add(interp)
    for dotted in _DOTTED_IDENT_RE.findall(clean_text):
        hints.add(dotted)
    for path_tok in _FILE_LIKE_TOKEN_RE.findall(clean_text):
        hints.add(path_tok.lstrip("./"))
    # Capture plain scalar plugin identifiers in YAML/TOML/JSON lists or values
    for scalar in re.findall(r"(?:^|\s|\[|,|:\s*)['\"]?([a-z][a-z0-9_]{2,40})['\"]?(?:\s|$|\]|,)", clean_text):
        hints.add(scalar)

    skeleton = "\n".join(lines[: min(14, len(lines))])
    symbol_label = "<docker_compose>" if "compose" in name_lower else "<declarative_config>"
    chunk = SymbolChunk(
        chunk_id=f"{rel_path}::{symbol_label}",
        path=rel_path,
        symbol=symbol_label,
        kind="declarative_config",
        start_line=1,
        end_line=max(1, len(lines)),
        full_text=clean_text.strip(),
        skeleton_text=skeleton.strip(),
        defined_names=tuple(sorted(defined_env)),
        referenced_names=tuple(sorted(referenced_env)),
    )
    return chunk, defined_env, referenced_env, hints


# ---------------------------------------------------------------------------
# 6. Personalized PageRank + Strict Binary-Search Selector Engine
# ---------------------------------------------------------------------------


def personalized_pagerank(
    nodes: tuple[str, ...],
    outgoing_weights: Mapping[str, Mapping[str, float]],
    personalization: Mapping[str, float],
    *,
    alpha: float = 0.85,
    max_iter: int = 100,
    tol: float = 1e-9,
) -> dict[str, float]:
    """Compute Personalized PageRank via deterministic power iteration."""
    n = len(nodes)
    if n == 0:
        return {}
    total_seed = sum(max(0.0, personalization.get(node, 0.0)) for node in nodes)
    if total_seed > 0.0:
        teleport = {node: max(0.0, personalization.get(node, 0.0)) / total_seed for node in nodes}
    else:
        uniform = 1.0 / n
        teleport = {node: uniform for node in nodes}

    ranks = dict(teleport)
    norm_adj: dict[str, list[tuple[str, float]]] = {}
    dangling: list[str] = []
    for src in nodes:
        targets = outgoing_weights.get(src, {})
        row_sum = sum(w for tgt, w in targets.items() if tgt in teleport and w > 0.0)
        if row_sum > 0.0:
            norm_adj[src] = [(tgt, w / row_sum) for tgt, w in sorted(targets.items()) if tgt in teleport and w > 0.0]
        else:
            dangling.append(src)

    for _ in range(max_iter):
        dangling_mass = sum(ranks[node] for node in dangling)
        next_ranks = {
            node: (1.0 - alpha) * teleport[node] + alpha * dangling_mass * teleport[node]
            for node in nodes
        }
        for src, edges in norm_adj.items():
            src_mass = alpha * ranks[src]
            for tgt, prob in edges:
                next_ranks[tgt] += src_mass * prob
        diff = sum(abs(next_ranks[node] - ranks[node]) for node in nodes)
        ranks = next_ranks
        if diff < tol:
            break
    return ranks


class SmardContextSelector:
    """Production context selector with PPR ranking, binary token fitting, and COSE provenance."""

    def __init__(
        self,
        project_root: Path,
        *,
        signing_key: bytes | None = None,
        external_untrusted_paths: Iterable[str] = (),
        tokenizer_fn: Callable[[str], int] = estimate_tokens,
    ) -> None:
        self.project_root = project_root.resolve()
        self.signing_key = signing_key if signing_key is not None else secrets.token_bytes(32)
        self.external_untrusted: set[str] = {p.replace("\\", "/").lstrip("./") for p in external_untrusted_paths}
        self.tokenizer_fn = tokenizer_fn
        self.repository_name = self.project_root.name
        self.revision_sha40 = self._resolve_git_sha40()

    def _resolve_git_sha40(self) -> str:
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
            candidate = proc.stdout.strip()
            if proc.returncode == 0 and len(candidate) == 40 and all(c in "0123456789abcdef" for c in candidate.lower()):
                return candidate.lower()
        except OSError:
            pass
        digest = hashlib.sha1(self.repository_name.encode("utf-8")).hexdigest()
        return digest

    def _discover_files(self) -> tuple[list[Path], list[Path]]:
        py_files: list[Path] = []
        decl_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.project_root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            folder = Path(dirpath)
            for fname in sorted(filenames):
                fpath = (folder / fname).resolve()
                lower = fname.lower()
                if lower.endswith(".py"):
                    py_files.append(fpath)
                elif lower in DECLARATIVE_FILENAMES or lower.endswith(DECLARATIVE_SUFFIXES):
                    decl_files.append(fpath)
        return py_files, decl_files

    def select_context(
        self,
        query: str,
        *,
        max_tokens: int,
        seed_paths: Iterable[str] = (),
        queried_at: str | None = None,
        require_non_empty: bool = False,
    ) -> ContextBundle:
        """Build graph, sanitize inputs, run Personalized PageRank, and fit strictly to max_tokens."""
        if max_tokens < 0:
            raise TokenBudgetError(f"max_tokens must be >= 0, got {max_tokens}")

        timestamp = queried_at or dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        events: list[SecurityEvent] = []
        layout = discover_package_layout(self.project_root, events)
        py_files, decl_files = self._discover_files()
        all_known_py = frozenset(py_files)
        all_known_any = {p: p.relative_to(self.project_root).as_posix() for p in (*py_files, *decl_files)}
        rel_to_abs = {rel: absp for absp, rel in all_known_any.items()}

        chunks: list[SymbolChunk] = []
        chunks_by_file: dict[str, list[SymbolChunk]] = {}
        symbol_defs: dict[str, list[str]] = {}  # symbol name -> chunk_ids
        env_definers: dict[str, list[str]] = {}  # ENV_KEY -> chunk_ids
        config_Dynamic_tokens: set[str] = set()
        edge_reasons: dict[tuple[str, str], str] = {}
        outgoing: dict[str, dict[str, float]] = {}

        def _add_edge(src_id: str, tgt_id: str, weight: float, reason: str) -> None:
            if src_id == tgt_id:
                return
            row = outgoing.setdefault(src_id, {})
            row[tgt_id] = row.get(tgt_id, 0.0) + weight
            edge_reasons.setdefault((src_id, tgt_id), reason)

        # Pass 1: Declarative files (.env.example, docker-compose.yml, YAML, TOML, JSON)
        decl_records: list[tuple[SymbolChunk, set[str], set[str]]] = []
        for dpath in decl_files:
            rel = all_known_any[dpath]
            raw = dpath.read_text(encoding="utf-8", errors="replace")
            clean, u_events = sanitize_stealth_unicode(raw, rel)
            scrubbed, s_events = redact_secrets(clean, rel)
            safe_text, b_events = defang_envelope_boundaries(scrubbed, rel)
            events.extend((*u_events, *s_events, *b_events))

            chunk, def_env, ref_env, hints = _parse_declarative_info(rel, dpath, safe_text)
            chunks.append(chunk)
            chunks_by_file.setdefault(rel, []).append(chunk)
            for key in def_env:
                env_definers.setdefault(key, []).append(chunk.chunk_id)
            config_Dynamic_tokens.update(hints)
            decl_records.append((chunk, ref_env, hints))

        # Pass 2: Python files (AST symbols, PEP 695 TypeAlias, static/dynamic imports, Path(__file__), env reads)
        Pending_py_links: list[
            tuple[
                Path,
                str,
                list[SymbolChunk],
                list[tuple[str, str]],
                list[str],
                list[Path],
                set[str],
                set[str],
            ]
        ] = []

        for ppath in py_files:
            rel = all_known_any[ppath]
            raw = ppath.read_text(encoding="utf-8", errors="replace")
            clean, u_events = sanitize_stealth_unicode(raw, rel)
            scrubbed, s_events = redact_secrets(clean, rel)
            safe_text, b_events = defang_envelope_boundaries(scrubbed, rel)
            events.extend((*u_events, *s_events, *b_events))

            lines = safe_text.splitlines()
            try:
                tree = ast.parse(safe_text, filename=rel)
            except SyntaxError:
                tree = None

            file_chunks: list[SymbolChunk] = []
            static_specs: list[tuple[str, str]] = []  # (spec, reason)
            dynamic_patterns: list[str] = []
            dunder_paths: list[Path] = []
            env_reads: set[str] = set()
            file_refs: set[str] = set()

            if tree is not None:
                import_aliases: dict[str, str] = {}
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            static_specs.append((alias.name, "static_import"))
                            bound = alias.asname or alias.name.split(".")[0]
                            import_aliases[bound] = alias.name
                    elif isinstance(node, ast.ImportFrom):
                        prefix = "." * node.level + (node.module or "")
                        if prefix:
                            static_specs.append((prefix, "static_import"))
                        for alias in node.names:
                            if alias.name != "*":
                                sub_spec = f"{prefix}.{alias.name}" if node.module else f"{prefix}{alias.name}"
                                static_specs.append((sub_spec, "static_import_from"))
                                import_aliases[alias.asname or alias.name] = sub_spec

                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        # Detect importlib.import_module(...) and __import__(...)
                        is_dyn_loader = False
                        if isinstance(node.func, ast.Name) and (
                            node.func.id == "__import__"
                            or import_aliases.get(node.func.id) == "importlib.import_module"
                        ):
                            is_dyn_loader = True
                        elif (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr == "import_module"
                            and isinstance(node.func.value, ast.Name)
                            and import_aliases.get(node.func.value.id, node.func.value.id) == "importlib"
                        ):
                            is_dyn_loader = True
                        if is_dyn_loader and node.args:
                            pat = _extract_string_pattern(node.args[0])
                            if pat:
                                pkg_kw = ""
                                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                                    pkg_kw = node.args[1].value
                                for kw in node.keywords:
                                    if kw.arg == "package" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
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
                                    static_specs.append((pat, "dynamic_importlib"))

                        # Detect os.getenv("KEY") / os.environ.get("KEY")
                        if isinstance(node.func, ast.Attribute) and node.func.attr in {"getenv", "get"} and node.args:
                            first_arg = node.args[0]
                            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                                if re.match(r"^[A-Z][A-Z0-9_]{1,}$", first_arg.value):
                                    env_reads.add(first_arg.value)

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
                        file_refs.add(node.id)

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
                    start_ln = getattr(top, "lineno", 1)
                    end_ln = getattr(top, "end_lineno", start_ln) or start_ln
                    snippet = "\n".join(lines[start_ln - 1 : end_ln]).strip()
                    skel = _python_skeleton(top, lines).strip()
                    local_refs = tuple(
                        sorted(
                            {
                                sub.id
                                for sub in ast.walk(top)
                                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id != sym_name
                            }
                        )
                    )
                    sc = SymbolChunk(
                        chunk_id=f"{rel}::{sym_name}",
                        path=rel,
                        symbol=sym_name,
                        kind=sym_kind,
                        start_line=start_ln,
                        end_line=end_ln,
                        full_text=snippet,
                        skeleton_text=skel,
                        defined_names=(sym_name,),
                        referenced_names=local_refs,
                    )
                    file_chunks.append(sc)
                    symbol_defs.setdefault(sym_name, []).append(sc.chunk_id)

            if not file_chunks:
                skel_mod = "\n".join(lines[: min(10, len(lines))]).strip()
                mod_chunk = SymbolChunk(
                    chunk_id=f"{rel}::<module>",
                    path=rel,
                    symbol="<module>",
                    kind="module",
                    start_line=1,
                    end_line=max(1, len(lines)),
                    full_text=safe_text.strip(),
                    skeleton_text=skel_mod,
                    referenced_names=tuple(sorted(file_refs)),
                )
                file_chunks.append(mod_chunk)

            chunks.extend(file_chunks)
            chunks_by_file[rel] = file_chunks
            Pending_py_links.append(
                (ppath, rel, file_chunks, static_specs, dynamic_patterns, dunder_paths, env_reads, file_refs)
            )

        # Pass 3: Wire structural, dynamic, Path(__file__), and declarative edges
        for chunk, ref_env, hints in decl_records:
            for env_key in ref_env:
                for target_cid in env_definers.get(env_key, ()):
                    _add_edge(chunk.chunk_id, target_cid, 2.5, "declarative_env_interpolation")
                    _add_edge(target_cid, chunk.chunk_id, 1.5, "declarative_env_consumer")
            for hint in hints:
                if hint in rel_to_abs:
                    for tgt_chunk in chunks_by_file.get(hint, ()):
                        _add_edge(chunk.chunk_id, tgt_chunk.chunk_id, 2.5, "declarative_file_entrypoint")
                        _add_edge(tgt_chunk.chunk_id, chunk.chunk_id, 1.5, "referenced_by_declarative_config")
                elif "." in hint:
                    resolved = _resolve_module_spec(
                        hint, self.project_root / chunk.path, self.project_root, layout, all_known_py
                    )
                    if resolved is not None and resolved in all_known_any:
                        for tgt_chunk in chunks_by_file.get(all_known_any[resolved], ()):
                            _add_edge(chunk.chunk_id, tgt_chunk.chunk_id, 2.5, "declarative_module_ref")
                            _add_edge(tgt_chunk.chunk_id, chunk.chunk_id, 1.5, "referenced_by_declarative_config")

        for ppath, rel, file_chunks, static_specs, dyn_pats, dunder_paths, env_reads, _ in Pending_py_links:
            # Intra-file cohesion edges
            for i, c_a in enumerate(file_chunks):
                for c_b in file_chunks[i + 1 :]:
                    _add_edge(c_a.chunk_id, c_b.chunk_id, 0.35, "same_module_cohesion")
                    _add_edge(c_b.chunk_id, c_a.chunk_id, 0.35, "same_module_cohesion")

            # Static + literal importlib imports (including [tool.setuptools.package-dir] resolution)
            for spec, reason in static_specs:
                tgt_file = _resolve_module_spec(spec, ppath, self.project_root, layout, all_known_py)
                if tgt_file is None or tgt_file not in all_known_any:
                    continue
                tgt_rel = all_known_any[tgt_file]
                reason_tag = (
                    f"{reason}+setuptools_package_dir"
                    if spec.split(".")[0] in layout.named_package_dirs or len(layout.source_roots) > 1
                    else reason
                )
                for src_c in file_chunks:
                    for tgt_c in chunks_by_file.get(tgt_rel, ()):
                        _add_edge(src_c.chunk_id, tgt_c.chunk_id, 2.0, reason_tag)
                        _add_edge(tgt_c.chunk_id, src_c.chunk_id, 0.8, f"imported_by:{reason_tag}")

            # Dynamic importlib patterns f"pkg.plugins.{name}" expanded against config tokens & package siblings
            for pat in dyn_pats:
                candidate_fillers = set(config_Dynamic_tokens)
                prefix_mod = pat.split(".{}", 1)[0].rstrip(".")
                pkg_init = _resolve_module_spec(prefix_mod, ppath, self.project_root, layout, all_known_py)
                if pkg_init is not None:
                    for sibling in pkg_init.parent.glob("*.py"):
                        if sibling.stem != "__init__":
                            candidate_fillers.add(sibling.stem)
                for tok in sorted(candidate_fillers):
                    expanded = pat.replace("{}", tok)
                    tgt_file = _resolve_module_spec(expanded, ppath, self.project_root, layout, all_known_py)
                    if tgt_file is not None and tgt_file in all_known_any:
                        tgt_rel = all_known_any[tgt_file]
                        for src_c in file_chunks:
                            for tgt_c in chunks_by_file.get(tgt_rel, ()):
                                _add_edge(src_c.chunk_id, tgt_c.chunk_id, 2.4, "dynamic_importlib_pattern")
                                _add_edge(tgt_c.chunk_id, src_c.chunk_id, 1.0, "dynamic_importlib_loaded_by")

            # Path(__file__) relative file references
            for df_target in dunder_paths:
                if df_target in all_known_any:
                    tgt_rel = all_known_any[df_target]
                    for src_c in file_chunks:
                        for tgt_c in chunks_by_file.get(tgt_rel, ()):
                            _add_edge(src_c.chunk_id, tgt_c.chunk_id, 2.8, "path_dunder_file_target")
                            _add_edge(tgt_c.chunk_id, src_c.chunk_id, 1.2, "referenced_via_dunder_file")

            # Cross-file symbol use edges
            for src_c in file_chunks:
                for ref_sym in src_c.referenced_names:
                    for tgt_cid in symbol_defs.get(ref_sym, ()):
                        if not tgt_cid.startswith(f"{rel}::"):
                            _add_edge(src_c.chunk_id, tgt_cid, 3.0, f"symbol_reference:{ref_sym}")
                            _add_edge(tgt_cid, src_c.chunk_id, 1.1, f"symbol_used_by:{src_c.symbol}")

            # Environment variable links to .env.example / compose
            for env_key in env_reads:
                for tgt_cid in env_definers.get(env_key, ()):
                    for src_c in file_chunks:
                        _add_edge(src_c.chunk_id, tgt_cid, 2.2, f"env_var_schema:{env_key}")
                        _add_edge(tgt_cid, src_c.chunk_id, 1.0, f"env_var_read_by:{src_c.symbol}")

        # Pass 4: Personalized PageRank seeding & power iteration
        node_ids = tuple(c.chunk_id for c in chunks)
        chunk_map = {c.chunk_id: c for c in chunks}
        query_terms = {
            tok.lower()
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_./\-]*", query)
            if len(tok) >= 2
        }
        normalized_seeds = {s.replace("\\", "/").lstrip("./") for s in seed_paths}

        personalization: dict[str, float] = {}
        seed_set: set[str] = set()
        for c in chunks:
            boost = 0.0
            if c.path in normalized_seeds or c.chunk_id in normalized_seeds:
                boost += 10.0
            sym_low = c.symbol.lower()
            path_low = c.path.lower()
            if sym_low in query_terms:
                boost += 8.0
            for term in query_terms:
                if len(term) >= 3 and (term in sym_low or term in path_low):
                    boost += 2.5
                if any(term == d.lower() for d in c.defined_names):
                    boost += 4.0
            if boost > 0.0:
                personalization[c.chunk_id] = boost
                seed_set.add(c.chunk_id)

        ppr_scores = personalized_pagerank(node_ids, outgoing, personalization)
        ranked_ids = sorted(node_ids, key=lambda cid: (-ppr_scores.get(cid, 0.0), cid))

        # Reason attribution per ranked chunk
        reasons_for_chunk: dict[str, str] = {}
        for cid in ranked_ids:
            score = ppr_scores.get(cid, 0.0)
            if cid in seed_set:
                reasons_for_chunk[cid] = f"query_seed+ppr(score={score:.4f})"
                continue
            best_edge_reason = "ppr_structural_proximity"
            best_src_score = -1.0
            for seed_cid in ranked_ids:
                if (seed_cid, cid) in edge_reasons and ppr_scores.get(seed_cid, 0.0) > best_src_score:
                    best_src_score = ppr_scores.get(seed_cid, 0.0)
                    best_edge_reason = edge_reasons[(seed_cid, cid)]
            reasons_for_chunk[cid] = f"{best_edge_reason}+ppr(score={score:.4f})"

        # Pass 5: Build candidate ladder & fit strictly to max_tokens via binary search
        def _seal_body(
            chunk: SymbolChunk,
            body: str,
            rep_name: str,
            nonce_hex: str,
        ) -> EvidenceEnvelope:
            integrity = (
                "untrusted_external"
                if chunk.path in self.external_untrusted or chunk.path.startswith("external/")
                else "trusted_local"
            )
            content_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
            reason_str = reasons_for_chunk[chunk.chunk_id]
            cose_claims = {
                "nonce": nonce_hex,
                "repository": self.repository_name,
                "revision_sha40": self.revision_sha40,
                "path": chunk.path,
                "symbol": chunk.symbol,
                "queried_at": timestamp,
                "selection_reason": reason_str,
                "integrity_label": integrity,
                "executable": False,
                "representation": rep_name,
                "ppr_score": round(ppr_scores.get(chunk.chunk_id, 0.0), 6),
                "content_sha256": content_hash,
            }
            cose_bytes = build_cose_sign1(cose_claims, self.signing_key)
            env = EvidenceEnvelope(
                nonce=nonce_hex,
                repository=self.repository_name,
                revision_sha40=self.revision_sha40,
                path=chunk.path,
                symbol=chunk.symbol,
                queried_at=timestamp,
                selection_reason=reason_str,
                integrity_label=integrity,
                executable=False,
                representation=rep_name,
                ppr_score=ppr_scores.get(chunk.chunk_id, 0.0),
                content_sha256=content_hash,
                sanitized_content=body,
                cose_sign1_hex=cose_bytes.hex(),
                token_count=0,
            )
            tok_count = self.tokenizer_fn(env.render())
            return EvidenceEnvelope(
                **{**env.__dict__, "token_count": tok_count}
            )

        def _seal_chunk(chunk: SymbolChunk, use_skeleton: bool, nonce_hex: str) -> EvidenceEnvelope:
            body = chunk.skeleton_text if use_skeleton else chunk.full_text
            rep_name = "signature_skeleton" if use_skeleton else "full_definition"
            return _seal_body(chunk, body, rep_name, nonce_hex)

        pre_nonces = {cid: secrets.token_hex(16) for cid in ranked_ids}
        full_envs = {cid: _seal_chunk(chunk_map[cid], False, pre_nonces[cid]) for cid in ranked_ids}
        skel_envs = {cid: _seal_chunk(chunk_map[cid], True, pre_nonces[cid]) for cid in ranked_ids}

        def _render_list(envs: list[EvidenceEnvelope]) -> tuple[str, int]:
            if not envs:
                return "", 0
            text = "\n\n".join(e.render() for e in envs)
            return text, self.tokenizer_fn(text)

        # Binary search 1: maximal prefix of top-ranked chunks in skeleton form that fits max_tokens
        bs_iters = 0
        lo, hi = 0, len(ranked_ids)
        best_count = 0
        while lo <= hi:
            bs_iters += 1
            mid = (lo + hi) // 2
            candidate_skel = [skel_envs[cid] for cid in ranked_ids[:mid]]
            _, tok = _render_list(candidate_skel)
            if tok <= max_tokens:
                best_count = mid
                lo = mid + 1
            else:
                hi = mid - 1

        # Fallback: try single lower-ranked skeleton or binary-search character slice of #1 chunk
        selected_ids = list(ranked_ids[:best_count])
        sliced_override: EvidenceEnvelope | None = None
        if not selected_ids and ranked_ids:
            for cid in ranked_ids:
                bs_iters += 1
                if skel_envs[cid].token_count <= max_tokens:
                    selected_ids = [cid]
                    break
            if not selected_ids:
                top_cid = ranked_ids[0]
                top_chunk = chunk_map[top_cid]
                raw_body = top_chunk.skeleton_text or top_chunk.full_text
                s_lo, s_hi = 1, len(raw_body)
                while s_lo <= s_hi:
                    bs_iters += 1
                    s_mid = (s_lo + s_hi) // 2
                    cand_env = _seal_body(
                        top_chunk,
                        raw_body[:s_mid].rstrip() + "\n# [truncated_by_strict_budget]",
                        "budget_truncated",
                        pre_nonces[top_cid],
                    )
                    if cand_env.token_count <= max_tokens:
                        sliced_override = cand_env
                        s_lo = s_mid + 1
                    else:
                        s_hi = s_mid - 1

        if require_non_empty and not selected_ids and sliced_override is None:
            bare_min = _seal_body(chunk_map[ranked_ids[0]], "", "budget_truncated", pre_nonces[ranked_ids[0]]).token_count if ranked_ids else 1
            raise TokenBudgetError(
                f"Strict token budget {max_tokens} cannot fit minimal provenance envelope ({bare_min} tokens)"
            )

        # Binary search 2: upgrade maximal prefix of selected_ids from skeleton -> full definition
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
                    _, tok = _render_list(mixed)
                    if tok <= max_tokens:
                        upgrade_count = u_mid
                        u_lo = u_mid + 1
                    else:
                        u_hi = u_mid - 1

            final_envelopes = [
                full_envs[cid] if idx < upgrade_count else skel_envs[cid]
                for idx, cid in enumerate(selected_ids)
            ]
        rendered, total_tok = _render_list(final_envelopes)
        assert total_tok <= max_tokens, f"Token budget invariant violated: {total_tok} > {max_tokens}"

        serializable_edges = {
            src: tuple(sorted(tgts.keys()))
            for src, tgts in sorted(outgoing.items())
        }
        return ContextBundle(
            query=query,
            repository=self.repository_name,
            revision_sha40=self.revision_sha40,
            max_tokens=max_tokens,
            total_tokens=total_tok,
            binary_search_iterations=bs_iters,
            envelopes=tuple(final_envelopes),
            rendered_text=rendered,
            ppr_scores=ppr_scores,
            graph_edges=serializable_edges,
            security_events=tuple(events),
        )
