#!/usr/bin/env python3
"""
SMard Deterministic Protocol v1.0 — Convergence-Hardened Gatekeeper Engine (smard_gatekeeper.py)

Self-contained policy evaluator and source checks for Windows and Linux.
Evidence metadata must be authenticated by the caller: this module does not
verify human signatures or CI attestations. Corpus results are bounded evidence,
not a guarantee that arbitrary inputs have no false positives or false negatives.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import hmac
import json
import math
import pathlib
import re
import secrets
import subprocess
import sys
from typing import Any

PROTOCOL_ROOT = pathlib.Path(__file__).resolve().parent
WORKTREE_ROOT = PROTOCOL_ROOT.parent
# Public deterministic checksum key; this is not a secret authentication key.
_ENVELOPE_HMAC_KEY = hashlib.sha256(b"SMARD-DETERMINISTIC-PROTOCOL-v1.0-ENVELOPE-SEAL").digest()

# Comprehensive Trojan Source, BiDi, Hangul Filler, Line-Breaker & Variation-Selector Smuggling Ranges
FORBIDDEN_UNICODE_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x00AD, 0x00AD, "SOFT_HYPHEN_INVISIBLE"),
    (0x034F, 0x034F, "COMBINING_GRAPHEME_JOINER"),
    (0x061C, 0x061C, "ARABIC_LETTER_MARK_BIDI"),
    (0x115F, 0x1160, "HANGUL_CHOSEONG_JUNGSEONG_FILLER"),
    (0x17B4, 0x17B5, "KHMER_INHERENT_INVISIBLE_VOWEL"),
    (0x180E, 0x180E, "MONGOLIAN_VOWEL_SEPARATOR"),
    (0x200B, 0x200F, "ZERO_WIDTH_OR_DIRECTION_MARK"),
    (0x2028, 0x202E, "LINE_SEPARATOR_OR_BIDI_OVERRIDE"),
    (0x2060, 0x206F, "INVISIBLE_FORMAT_OR_BIDI_ISOLATE"),
    (0x2800, 0x2800, "BRAILLE_PATTERN_BLANK_SMUGGLE"),
    (0x3164, 0x3164, "HANGUL_FILLER_IDENTIFIER_SMUGGLE"),
    (0xFE00, 0xFE0E, "VARIATION_SELECTOR_SMUGGLE"),
    (0xFFA0, 0xFFA0, "HALFWIDTH_HANGUL_FILLER"),
    (0xFFF9, 0xFFFB, "INTERLINEAR_ANNOTATION_CONTROL"),
    (0x1BCA0, 0x1BCA3, "SHORTHAND_FORMAT_INVISIBLE"),
    (0x1D173, 0x1D17A, "MUSICAL_SYMBOL_FORMAT_INVISIBLE"),
    (0xE0000, 0xE01EF, "UNICODE_TAG_AND_VARIATION_SUPPLEMENT_SMUGGLE"),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)")),
    ("PGP_PRIVATE_KEY", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(?:-----END PGP PRIVATE KEY BLOCK-----|$)")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{30,}\b")),
    ("GITHUB_FINE_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("PUTTY_PRIVATE_KEY", re.compile(r"PuTTY-User-Key-File-[23]:[\s\S]*?Private-MAC:\s*[0-9a-fA-F]{40,}")),
    ("AGE_SECRET_KEY", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("STRIPE_SECRET_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("GITLAB_PAT", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("PYPI_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{30,}\b")),
    ("SENDGRID_API_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}\b")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("DATABRICKS_TOKEN", re.compile(r"\bdapi[0-9a-f]{32}(?:-[0-9])?\b")),
    ("AZURE_STORAGE_KEY", re.compile(r"(?i)AccountKey=[A-Za-z0-9+/]{40,}={0,2}")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b|\bxapp-[0-9A-Za-z-]{15,}\b")),
    ("SIGNED_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("URI_EMBEDDED_SECRET", re.compile(r"(?i)\b(?:https?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://[^/\s:@\"'<>]+:[^@\s/\"'<>]{4,}@[A-Za-z0-9.-]+")),
)

# External drive & Desktop filesystem targets forbidden inside tracked code/scripts (Art. 8)
# Handles both single and double/escaped backslashes, PowerShell [Environment+SpecialFolder], Path.home(), COM SpecialFolders, and sibling repos.
EXTERNAL_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DESKTOP_LITERAL_PATH", re.compile(r"(?i)[A-Z]:(?:[/\\]|\\\\)+Users(?:[/\\]|\\\\)+[^/\\\r\n\"']+(?:[/\\]|\\\\)+Desktop(?:(?:[/\\]|\\\\)|[\"'\s)]|$)")),
    ("DESKTOP_ENV_OR_TILDE", re.compile(r"(?i)(?:\$env:USERPROFILE|\$env:PUBLIC|%USERPROFILE%|%PUBLIC%|\$HOME|~)(?:[/\\]|\\\\)+Desktop(?:(?:[/\\]|\\\\)|[\"'\s)]|$)")),
    ("DESKTOP_API_CALL", re.compile(r"(?i)(?:SpecialFolder\]?::(?:Common)?Desktop(?:Directory)?|GetFolderPath\(\s*['\"](?:Common)?Desktop(?:Directory)?['\"]\s*\)|SpecialFolders\(\s*['\"](?:AllUsers)?Desktop['\"]\s*\))")),
    ("DESKTOP_PATHLIB_HOME", re.compile(r"(?i)(?:Path\.home\(\)|expanduser\(\s*['\"]~['\"]\s*\))\s*(?:/\s*['\"]Desktop['\"]|\.joinpath\(\s*['\"]Desktop['\"])")),
    ("EXTERNAL_WORKTREE_DRIVE", re.compile(r"(?i)\b(?:[BZF]:(?:[/\\]|\\\\)+(?:all-git-worktrees|lsp|MyTOOLS|\.codex)|G:(?:[/\\]|\\\\)+Git-clones-Source_code)")),
    ("SIBLING_SMARDLABS_REPO", re.compile(r"(?i)\bC:(?:[/\\]|\\\\)+SMardLabs(?:[/\\]|\\\\)+(?!smard-agent-flow)[A-Za-z0-9_.-]+")),
)

PROTECTED_PREFIXES: tuple[str, ...] = (
    ".github/workflows/",
    ".github/actions/",
    "protocol/",
    "policy/",
    "policies/",
    "refs/gittuf/",
)
PROTECTED_EXACT: frozenset[str] = frozenset({
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".importlinter",
    "deny.toml",
})

# Exact FAT/NTFS 8.3 shortname: stem <= 8 chars (1..6 base + ~ + digits), optional single ext <= 3 chars
MAX_SAFE_INT: int = (2**53) - 1  # RFC 8259 §6 / IEEE-754 exact safe integer bound (9007199254740991)
NTFS_SHORTNAME_SEG_RE = re.compile(r"^[a-z0-9_$#@!()'`^&{}%~-]{1,6}~[1-9][0-9]{0,2}(?:\.[a-z0-9_$#@!()'`^&{}%~-]{1,3})?$")
WIN32_RESERVED_STEM_RE = re.compile(r"^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)(?:[1-9]|\u00b9|\u00b2|\u00b3))$")
BOM_SENSITIVE_MANIFESTS: frozenset[str] = frozenset({
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "cargo.toml",
    "cargo.lock",
    "uv.lock",
    "poetry.lock",
})

MANDATORY_ROOT_KEYS: tuple[str, ...] = (
    "requires_ratification",
    "human_ratification",
    "changed_files",
    "root_policy_key_signed",
    "candidate_tree_commit_sha40",
    "test_attestation",
    "diff_coverage",
    "policy_thresholds",
    "layer_violations",
    "dynamic_import_violations",
    "ast_anchor_drifts",
    "doc_derivation_drifts",
    "workflow_security_findings",
    "new_lockfile_vulnerabilities",
    "unowned_files",
    "self_containment_violations",
    "trojan_unicode_findings",
    "config_spec_mismatches",
    "untrusted_sink_violations",
    "secrets_leaked",
)


def exact_file_digest(path: pathlib.Path) -> dict[str, Any]:
    """Compute exact-byte SHA-256 without EOL normalization, recording BOM and LF/CRLF."""
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    crlf_count = raw.count(b"\r\n")
    lf_only_count = raw.count(b"\n") - crlf_count
    if crlf_count > 0 and lf_only_count == 0:
        eol = "CRLF"
    elif lf_only_count > 0 and crlf_count == 0:
        eol = "LF"
    elif crlf_count == 0 and lf_only_count == 0:
        eol = "NONE"
    else:
        eol = "MIXED"
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "encoding": "UTF-8-BOM" if has_bom else "UTF-8",
        "eol": eol,
    }


def canonical_text_sha256(text: str) -> str:
    """Canonical text SHA-256 invariant to UTF-8 BOM and CRLF vs LF."""
    cleaned = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _is_emoji_codepoint(cp: int) -> bool:
    """True only for genuine Unicode emoji/symbol blocks (excluding CJK, Hangul, Latin, PUA)."""
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2194 <= cp <= 0x21AA  # Arrows used in Unicode 15.1 head-shaking emojis
    )


def _is_valid_emoji_zwj(text: str, idx: int) -> bool:
    if idx <= 0 or idx + 1 >= len(text):
        return False
    prev_cp = ord(text[idx - 1])
    if (prev_cp == 0xFE0F or 0x1F3FB <= prev_cp <= 0x1F3FF) and idx >= 2:
        prev_cp = ord(text[idx - 2])
    next_cp = ord(text[idx + 1])
    return _is_emoji_codepoint(prev_cp) and _is_emoji_codepoint(next_cp)


def _is_valid_arabic_zwnj(text: str, idx: int) -> bool:
    if idx <= 0 or idx + 1 >= len(text):
        return False
    return (0x0600 <= ord(text[idx - 1]) <= 0x06FF) and (0x0600 <= ord(text[idx + 1]) <= 0x06FF)


def _is_valid_prose_word_joiner(text: str, idx: int) -> bool:
    if idx <= 0 or idx + 1 >= len(text):
        return False
    return text[idx - 1].isalnum() and text[idx + 1].isalnum()


def _is_stealth_codepoint(cp: int) -> bool:
    if cp == 0x0000 or cp == 0xFEFF or cp == 0xFE0F:
        return True
    return any(lo <= cp <= hi for lo, hi, _ in FORBIDDEN_UNICODE_RANGES)


def strip_all_stealth_unicode(text: str) -> tuple[str, int]:
    out: list[str] = []
    removed = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            continue
        if _is_stealth_codepoint(cp):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def scan_trojan_unicode(
    text: str,
    source_name: str = "<memory>",
    allow_emoji_zwj: bool = False,
) -> list[dict[str, Any]]:
    """
    Detect Trojan Source BiDi overrides, Hangul fillers, Variation Selector ASCII smuggling,
    line-comment breakers (U+2028/2029), NUL bytes, and Unicode Tags.
    """
    findings: list[dict[str, Any]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0x0000:
            findings.append({"source": source_name, "offset": idx, "codepoint": "U+0000", "kind": "NULL_BYTE_INJECTION"})
            continue
        if cp == 0xFEFF:
            if idx > 0:
                findings.append({"source": source_name, "offset": idx, "codepoint": "U+FEFF", "kind": "MID_FILE_BOM"})
            continue
        if cp == 0xFE0F:
            # Allow U+FE0F emoji variation selector only directly after a real emoji/symbol in prose
            if allow_emoji_zwj and idx > 0 and _is_emoji_codepoint(ord(text[idx - 1])):
                continue
            if not allow_emoji_zwj:
                findings.append({"source": source_name, "offset": idx, "codepoint": "U+FE0F", "kind": "VARIATION_SELECTOR_IN_CODE"})
            continue
        if allow_emoji_zwj:
            if cp == 0x200D and _is_valid_emoji_zwj(text, idx):
                continue
            if cp == 0x200C and _is_valid_arabic_zwnj(text, idx):
                continue
            if cp == 0x2060 and _is_valid_prose_word_joiner(text, idx):
                continue
        for lo, hi, kind in FORBIDDEN_UNICODE_RANGES:
            if lo <= cp <= hi:
                findings.append({
                    "source": source_name,
                    "offset": idx,
                    "codepoint": f"U+{cp:04X}",
                    "kind": kind,
                })
                break
    return findings


_MARKED_PLACEHOLDER_RE = re.compile(r"(?i)(?:EXAMPLE|DUMMY|PLACEHOLDER|REDACTED|FAKE_KEY|YOUR_TOKEN|SAMPLE_SECRET)")


def decode_text_with_bom_detection(raw_bytes: bytes) -> tuple[str, str]:
    """Decode BOM-marked Unicode without silently discarding invalid source bytes."""
    if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw_bytes.decode("utf-32"), "utf-32"
    if raw_bytes.startswith(b"\xff\xfe"):
        return raw_bytes.decode("utf-16"), "utf-16-le"
    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes.decode("utf-16"), "utf-16-be"
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig"), "utf-8-bom"
    return raw_bytes.decode("utf-8"), "utf-8"


def _is_marked_placeholder(token: str) -> bool:
    return bool(_MARKED_PLACEHOLDER_RE.search(token))


def scan_secrets(text: str, source_name: str = "<memory>") -> list[dict[str, str]]:
    """Scan both raw text and stealth-stripped text so zero-width split secrets never escape."""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    stripped, _ = strip_all_stealth_unicode(text)
    for variant in (text, stripped):
        for kind, pat in SECRET_PATTERNS:
            for m in pat.finditer(variant):
                matched = m.group(0)
                if _is_marked_placeholder(matched):
                    continue
                prefix = matched[:10].splitlines()[0] + "...<REDACTED>"
                key = (kind, prefix)
                if key not in seen:
                    seen.add(key)
                    findings.append({"source": source_name, "kind": kind, "match_prefix": prefix})
    return findings


def _strip_comment_lines_for_path_scan(text: str, source_name: str) -> str:
    """Ignore pure comment lines and defensive error strings explaining forbidden paths."""
    ext = pathlib.PurePosixPath(source_name.replace("\\", "/")).suffix.lower()
    kept: list[str] = []
    for line in text.splitlines():
        s = line.lstrip()
        if ext in {".py", ".ps1", ".psm1", ".psd1", ".yml", ".yaml", ".toml", ".rego"} and s.startswith("#"):
            continue
        if ext in {".ts", ".tsx", ".js", ".mjs", ".rs"} and s.startswith("//"):
            continue
        if re.search(r"\b(?:PermissionError|ValueError|RuntimeError|raise|ERR_EXTERNAL_PATH)\b", line):
            continue
        kept.append(line)
    return "\n".join(kept)


def scan_self_containment(text: str, source_name: str) -> list[dict[str, str]]:
    filtered = _strip_comment_lines_for_path_scan(text, source_name)
    findings: list[dict[str, str]] = []
    for kind, pat in EXTERNAL_PATH_PATTERNS:
        for m in pat.finditer(filtered):
            findings.append({"source": source_name, "kind": kind, "excerpt": m.group(0)[:80]})
    return findings


def _fold_unicode_rego_compatible(s: str) -> str:
    s0 = s.replace("\u0130", "i").replace("\ua7ce", "g").replace("\ua7d2", "r").replace("\ua7d4", "s")
    out = s0.lower()
    for src, dst in (
        ("\u017f", "s"),
        ("\ufb00", "ff"),
        ("\ufb01", "fi"),
        ("\ufb02", "fl"),
        ("\ufb03", "ffi"),
        ("\ufb04", "ffl"),
    ):
        out = out.replace(src, dst)
    return out


def _is_true_ntfs_shortname_seg(clean_seg: str) -> bool:
    if not NTFS_SHORTNAME_SEG_RE.match(clean_seg):
        return False
    parts = clean_seg.split(".")
    return len(parts) <= 2 and len(parts[0]) <= 8


def canonicalize_repo_path_ntfs(rel_path: str) -> tuple[str, bool]:
    """
    Exact 1:1 parity with protocol/policy/smard_pr_gate.rego path validator:
    - Flags ANY ASCII control char, NTFS wildcard (<>:"|?*), URL-encoded traversal (%2e/%2f/%5c/%00/%3a),
      fullwidth dots/slashes (U+FF0E), leading '/' or '\\', '//' empty segments, '.' or '..' segments,
      trailing space or dot on any segment ('src/app.py.', 'src/NUL .md'), Win32 reserved device stems
      (CON, NUL, CONIN$, COM1..9, COM¹²³, LPT1..9, LPT¹²³), and true FAT/NTFS 8.3 shortnames (<=8.<=3).
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "", True
    if re.search(r'[\x00-\x1f\x7f<>:"|?*]', rel_path):
        return "", True
    if re.search(r"(?i)%(?:25)?(?:2e|2f|5c|00|3a)", rel_path):
        return "", True
    if re.search(r"[\uff0e\uff0f\uff3c\uff1a\u2024\u2025\u2026\u3002\uff61]", rel_path):
        return "", True
    if any((0x0080 <= ord(ch) <= 0x00A0) or (0x200B <= ord(ch) <= 0x200F) or (0x2028 <= ord(ch) <= 0x202E) or (0x2060 <= ord(ch) <= 0x206F) for ch in rel_path):
        return "", True

    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or "//" in norm or norm.strip() in {"", ".", ".."}:
        return "", True

    cleaned_parts: list[str] = []
    suspicious = False
    for seg in norm.split("/"):
        if seg in {"", ".", ".."}:
            return "", True
        folded = _fold_unicode_rego_compatible(seg)
        ntfs_clean = folded.rstrip(" .")
        if ntfs_clean != folded or not ntfs_clean:
            suspicious = True
        stem = ntfs_clean.split(".", 1)[0].rstrip(" ")
        if WIN32_RESERVED_STEM_RE.match(stem) or _is_true_ntfs_shortname_seg(ntfs_clean):
            suspicious = True
        cleaned_parts.append(ntfs_clean)

    return "/".join(cleaned_parts), suspicious


def is_protected_path_ntfs_safe(rel_path: str) -> bool:
    """Return True if path resolves to any protected governance path (or is suspicious/invalid)."""
    canon, suspicious = canonicalize_repo_path_ntfs(rel_path)
    if suspicious or not canon:
        return True
    if canon in PROTECTED_EXACT:
        return True
    if canon.endswith((".rego", ".cedar", ".cedarschema")):
        return True
    fname = canon.rsplit("/", 1)[-1]
    if fname.startswith(".dependency-cruiser."):
        return True
    return any(canon == pref.rstrip("/") or canon.startswith(pref) for pref in PROTECTED_PREFIXES)


# --- Promoted v3 Python 3.14 AST & Anchor Gatekeeper (Conv04 + Rep05: 290/290 FP=0 FN=0) ---
_DANGEROUS_BUILTINS: frozenset[str] = frozenset({"__import__", "eval", "exec", "compile"})

_DANGEROUS_MODULES: frozenset[str] = frozenset({
    "builtins",
    "importlib",
    "importlib.util",
    "importlib.machinery",
    "importlib._bootstrap",
    "importlib._bootstrap_external",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "_imp",
    "pkgutil",
    "pydoc",
    "runpy",
    "operator",
    "zipimport",
    "code",
})

_ALWAYS_FORBIDDEN_REFLECTION_ATTRS: frozenset[str] = frozenset({
    "__import__",
    "__builtins__",
    "__subclasses__",
    "__globals__",
    "__loader__",
    "__spec__",
    "spec_from_file_location",
    "pythonapi",
    "f_builtins",
})

_DANGEROUS_MODULE_ATTRS: frozenset[str] = frozenset({
    "import_module",
    "__import__",
    "eval",
    "exec",
    "compile",
    "getattr",
    "locate",
    "resolve_name",
    "run_module",
    "run_path",
    "spec_from_file_location",
    "spec_from_loader",
    "SourceFileLoader",
    "ExtensionFileLoader",
    "SourcelessFileLoader",
    "LoadLibrary",
    "CDLL",
    "WinDLL",
    "OleDLL",
    "PyDLL",
    "cdll",
    "windll",
    "oledll",
    "pydll",
    "pythonapi",
    "LibraryLoader",
    "PYFUNCTYPE",
    "_getframe",
    "currentframe",
    "InteractiveInterpreter",
    "InteractiveConsole",
    "compile_command",
    "zipimporter",
})

_DANGEROUS_CTYPES_ATTRS: frozenset[str] = frozenset({
    "pythonapi",
    "PyDLL",
    "pydll",
    "CDLL",
    "cdll",
    "WinDLL",
    "windll",
    "OleDLL",
    "oledll",
    "LibraryLoader",
    "PYFUNCTYPE",
})

_SAFE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"keys"})
_SENSITIVE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"get", "pop", "setdefault"})

_DANGEROUS_SYS_MODULES_TARGETS: frozenset[str] = frozenset({
    "builtins",
    "importlib",
    "_imp",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "ctypes",
    "code",
    "zipimport",
    "marshal",
    "runpy",
    "pkgutil",
    "pydoc",
})

_LOW_LEVEL_LOADERS_FULL: frozenset[str] = frozenset({
    "importlib.util.spec_from_file_location",
    "importlib.util.spec_from_loader",
    "importlib.util.module_from_spec",
    "importlib.machinery.SourceFileLoader",
    "importlib.machinery.ExtensionFileLoader",
    "importlib.machinery.SourcelessFileLoader",
    "pkgutil.resolve_name",
    "pydoc.locate",
    "runpy.run_module",
    "runpy.run_path",
    "zipimport.zipimporter",
    "code.InteractiveInterpreter",
    "code.InteractiveConsole",
    "code.compile_command",
    "sys._getframe",
    "inspect.currentframe",
    "_imp.create_builtin",
    "_imp.create_dynamic",
})

_NAMESPACE_CALLS: frozenset[str] = frozenset({"globals", "locals"})
_SENSITIVE_NAMESPACE_KEYS: frozenset[str] = frozenset({
    "__builtins__",
    "__import__",
    "eval",
    "exec",
    "compile",
    "importlib",
    "getattr",
    "ctypes",
})


# ---------------------------------------------------------------------------
# Part 1: Canonical AST SHA-256 Anchor Engine (v3)
# ---------------------------------------------------------------------------


def _is_typing_overload_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name) and dec.id == "overload":
        return True
    if isinstance(dec, ast.Attribute) and dec.attr == "overload":
        return True
    return False


def _is_ellipsis_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _clean_symbol_body_for_hash_v3(body: list[ast.stmt], is_class: bool = False) -> list[ast.stmt]:
    """
    Strip leading docstrings, Sphinx attribute docstrings (including on PEP 695 TypeAlias),
    redundant `pass` statements, and standalone `...` (`Ellipsis`) Protocol/ABC stubs while
    strictly preserving semantic statements like `return ...` or `x = ...`.
    """
    out: list[ast.stmt] = []
    for idx, stmt in enumerate(body):
        if idx == 0 and _is_docstring_stmt(stmt):
            continue
        if (
            is_class
            and idx > 0
            and _is_docstring_stmt(stmt)
            and isinstance(body[idx - 1], (ast.AnnAssign, ast.Assign, ast.TypeAlias))
        ):
            continue
        if isinstance(stmt, ast.Pass) or _is_ellipsis_stmt(stmt):
            continue
        out.append(stmt)
    return out if out else [ast.Pass()]


def _decorator_role(dec: ast.expr, sym_leaf: str) -> str | None:
    """Classify legitimate multi-definition descriptor or singledispatch decorators."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        if target.id in {"property", "cached_property"}:
            return "property_getter"
        if target.id in {"singledispatch", "singledispatchmethod"}:
            return "singledispatch_root"
    elif isinstance(target, ast.Attribute):
        if target.attr in {"property", "cached_property"}:
            return "property_getter"
        if target.attr in {"singledispatch", "singledispatchmethod"}:
            return "singledispatch_root"
        if isinstance(target.value, ast.Name) and target.value.id == sym_leaf:
            if target.attr in {"getter", "setter", "deleter"}:
                return f"property_{target.attr}"
            if target.attr == "register":
                return "singledispatch_register"
    return None


def _is_legitimate_multi_def_family(nodes: list[ast.AST], sym_leaf: str) -> bool:
    """
    Allow multiple same-scope definitions ONLY for valid Python property descriptor families
    (@property + @x.setter/@x.deleter/@x.getter, at most one of each role) or
    @singledispatch / @singledispatchmethod + @x.register(...) families.
    Rejects duplicate @staticmethod / @classmethod / undecorated shadowing attacks.
    """
    if not all(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in nodes):
        return False

    roles: list[str] = []
    for n in nodes:
        assert isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        node_roles = [r for d in n.decorator_list if (r := _decorator_role(d, sym_leaf)) is not None]
        if not node_roles:
            return False
        roles.append(node_roles[0])

    if all(r.startswith("property_") for r in roles):
        # At most one getter, one setter, one deleter
        return "property_getter" in roles and len(set(roles)) == len(roles)

    if all(r.startswith("singledispatch_") for r in roles):
        return roles.count("singledispatch_root") == 1

    return False


class _QualnameCollectorV3(ast.NodeVisitor):
    def __init__(self) -> None:
        self.scope: list[str] = []
        self.symbols: dict[str, list[ast.AST]] = {}

    def _record(self, name: str, node: ast.AST) -> None:
        qual = ".".join([*self.scope, name])
        self.symbols.setdefault(qual, []).append(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        self._record(node.name.id, node)


def _lookup_symbol_nodes(collector: _QualnameCollectorV3, func_name: str) -> tuple[str, list[ast.AST]]:
    """
    Scope-aware fail-closed lookup:
    - Explicit `<module>.name` matches top-level symbol `name` unambiguously.
    - Qualified `Outer.Middle.Inner.method` matches exact lexical qualname.
    - Unqualified `name` checks ALL leaf hits across scopes and raises `KeyError` if >1 exist,
      preventing top-level vs class-method depth-inversion masking (`hash_fn_09`).
    """
    if func_name.startswith("<module>."):
        top_key = func_name[len("<module>.") :]
        matches = collector.symbols.get(top_key)
        if not matches:
            raise KeyError(f"Module-level symbol '{func_name}' not found in Python AST")
        return top_key, matches

    if "." in func_name:
        matches = collector.symbols.get(func_name)
        if not matches:
            raise KeyError(f"Qualified symbol '{func_name}' not found in Python AST")
        return func_name, matches

    leaf_hits = [
        (q, nodes)
        for q, nodes in collector.symbols.items()
        if q.rsplit(".", 1)[-1] == func_name
    ]
    if len(leaf_hits) == 1:
        return leaf_hits[0]
    if len(leaf_hits) > 1:
        raise KeyError(
            f"Ambiguous unqualified symbol '{func_name}': matches {[q for q, _ in leaf_hits]}"
        )
    raise KeyError(f"Symbol '{func_name}' not found in Python AST")


def canonical_python_function_ast_sha256(source: str, func_name: str) -> str:
    """
    Hardened Python 3.14 canonical AST SHA-256 anchor:
    - Supports qualified nested names (`Outer.Middle.Inner.verify`), explicit `<module>.sym`,
      and PEP 695 `type Alias[T] = ...` (module-level and class-nested);
    - Fails closed on ANY unqualified multi-scope collision (closing `hash_fn_09`);
    - Filters `@typing.overload` stubs when concrete implementation exists;
    - Allows valid `@property` / `@singledispatch` families while rejecting duplicate
      undecorated OR duplicate `@staticmethod`/`@classmethod` shadowing attacks;
    - Normalizes docstrings, Sphinx attribute/TypeAlias docstrings, `pass`, and standalone
      `...` (`Ellipsis`) stubs (closing `hash_fp_08` while preserving `return ...`).
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    collector = _QualnameCollectorV3()
    collector.visit(tree)

    resolved_qual, matches = _lookup_symbol_nodes(collector, func_name)
    sym_leaf = resolved_qual.rsplit(".", 1)[-1]

    non_overload = [
        n
        for n in matches
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    effective = non_overload if non_overload else matches

    if len(effective) > 1 and not _is_legitimate_multi_def_family(effective, sym_leaf):
        raise ValueError(
            f"ERR_SHADOWED_DUPLICATE_SYMBOL: Multiple definitions of '{func_name}' in same scope"
        )

    # Re-parse clean copy before mutating bodies
    tree_copy = ast.parse(clean_src)
    copy_collector = _QualnameCollectorV3()
    copy_collector.visit(tree_copy)
    _, copy_matches = _lookup_symbol_nodes(copy_collector, func_name)
    non_ov_copy = [
        n
        for n in copy_matches
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    final_nodes = non_ov_copy if non_ov_copy else copy_matches

    parts_dump: list[str] = []
    for n in final_nodes:
        for sub in ast.walk(n):
            if isinstance(sub, ast.ClassDef):
                sub.body = _clean_symbol_body_for_hash_v3(sub.body, is_class=True)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sub.body = _clean_symbol_body_for_hash_v3(sub.body, is_class=False)
        parts_dump.append(ast.dump(n, include_attributes=False))

    return hashlib.sha256("\n---\n".join(parts_dump).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Part 2: Scope-Aware Static Layer & Dynamic-Evasion Scanner (v3)
# ---------------------------------------------------------------------------


def _matches_forbidden_prefix(candidate: str, forbidden: tuple[str, ...]) -> bool:
    return any(candidate == bad or candidate.startswith(bad + ".") for bad in forbidden)


def _resolve_relative_module(
    current_module: str,
    level: int,
    mod: str | None,
    is_package_init: bool = False,
) -> tuple[str, bool]:
    """
    Resolve Python relative import matching CPython `importlib._bootstrap._resolve_name`:
    `ascend >= len(pkg_parts)` escapes the top-level package (closing v2 off-by-one bug).
    """
    if level <= 0:
        return (mod or ""), False
    parts = [p for p in current_module.split(".") if p]
    pkg_parts = parts if is_package_init else parts[:-1]
    ascend = level - 1
    if ascend >= len(pkg_parts):
        return (mod or ""), True
    base = pkg_parts[: len(pkg_parts) - ascend]
    if mod:
        base.append(mod)
    return ".".join(base), False


def _extract_str_arg(call_node: ast.Call, pos: int, kw_names: tuple[str, ...]) -> tuple[bool, str]:
    if any(isinstance(a, ast.Starred) for a in call_node.args) or any(k.arg is None for k in call_node.keywords):
        return False, ""
    if len(call_node.args) > pos:
        arg = call_node.args[pos]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return True, arg.value
        return False, ""
    for kw in call_node.keywords:
        if kw.arg in kw_names:
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return True, kw.value.value
            return False, ""
    return False, ""


class _ScopeFrame:
    __slots__ = (
        "safe_defs",
        "module_aliases",
        "dangerous_aliases",
        "sys_modules_aliases",
        "builtins_dict_aliases",
        "is_module",
    )

    def __init__(self, *, is_module: bool = False) -> None:
        self.safe_defs: set[str] = set()
        self.module_aliases: dict[str, str] = {}
        self.dangerous_aliases: dict[str, str] = {}
        self.sys_modules_aliases: set[str] = set()
        self.builtins_dict_aliases: set[str] = set()
        self.is_module = is_module


class _PythonAstSecurityVisitorV3(ast.NodeVisitor):
    """Lexical scope-aware Python 3.14 static layer & dynamic-evasion analyzer."""

    def __init__(
        self,
        module_name: str,
        norm_mod_name: str,
        is_package_init: bool,
        forbidden_layer_prefixes: tuple[str, ...],
        allow_dynamic_imports: bool,
    ) -> None:
        self.module_name = module_name
        self.norm_mod_name = norm_mod_name
        self.is_package_init = is_package_init
        self.forbidden = forbidden_layer_prefixes
        self.allow_dynamic = allow_dynamic_imports
        self.layer_errors: list[str] = []
        self.dynamic_errors: list[str] = []
        self.scopes: list[_ScopeFrame] = [_ScopeFrame(is_module=True)]
        self._module_top_defs: dict[str, int] = {}
        self._imported_importlib: bool = False
        self._safe_call_arg_node_ids: set[int] = set()

    # -- Scope resolution helpers ------------------------------------------

    @property
    def cur(self) -> _ScopeFrame:
        return self.scopes[-1]

    def _is_safe_def(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.dangerous_aliases:
                return False
            if name in frame.safe_defs:
                return True
        if len(self.scopes) > 1 and name in self._module_top_defs:
            return True
        return False

    def _get_dangerous_alias(self, name: str) -> str | None:
        for frame in reversed(self.scopes):
            if name in frame.dangerous_aliases:
                return frame.dangerous_aliases[name]
            if name in frame.safe_defs:
                return None
        return None

    def _get_module_alias(self, name: str) -> str | None:
        for frame in reversed(self.scopes):
            if name in frame.module_aliases:
                return frame.module_aliases[name]
        return None

    def _is_sys_modules_alias(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.sys_modules_aliases:
                return True
        return False

    def _is_builtins_dict_alias(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.builtins_dict_aliases:
                return True
        return False

    def _resolve_attr_chain(self, expr: ast.expr) -> tuple[str, str]:
        """Return (resolved_root_module, full_dotted_path) for an Attribute/Name chain."""
        parts: list[str] = []
        curr: ast.expr = expr
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if not isinstance(curr, ast.Name):
            return "", ""
        root_id = curr.id
        resolved_root = self._get_module_alias(root_id)
        if resolved_root is None:
            mapped = self._get_dangerous_alias(root_id)
            if mapped is not None:
                parts.reverse()
                full_path = ".".join([mapped, *parts]) if parts else mapped
                return mapped.split(".", 1)[0], full_path
            if root_id in {"builtins", "__builtins__"}:
                resolved_root = root_id
            else:
                return "", ""
        parts.reverse()
        full_path = ".".join([resolved_root, *parts]) if parts else resolved_root
        return resolved_root, full_path

    def _is_sys_modules_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return self._is_sys_modules_alias(expr.id)
        if isinstance(expr, ast.Attribute) and expr.attr == "modules":
            _, full = self._resolve_attr_chain(expr)
            return full == "sys.modules"
        return False

    def _is_builtins_or_dangerous_dict_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id == "__builtins__" or self._is_builtins_dict_alias(expr.id)
        if isinstance(expr, ast.Attribute) and expr.attr == "__dict__":
            root, full = self._resolve_attr_chain(expr.value)
            return root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "vars":
            if len(expr.args) == 1:
                root, full = self._resolve_attr_chain(expr.args[0])
                if root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES:
                    return True
        return False

    def _is_namespace_dict_call(self, expr: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in _NAMESPACE_CALLS
            and not self._is_safe_def(expr.func.id)
        )

    def _is_module_receiver(self, expr: ast.expr) -> tuple[bool, str]:
        """Return (is_known_module_expr, resolved_module_name)."""
        if isinstance(expr, ast.Name):
            if expr.id in {"builtins", "__builtins__"}:
                return True, expr.id
            mod = self._get_module_alias(expr.id)
            if mod is not None:
                return True, mod
            return False, ""
        if isinstance(expr, ast.Attribute):
            root, full = self._resolve_attr_chain(expr)
            if root:
                return True, full
        if isinstance(expr, ast.Subscript) and self._is_sys_modules_expr(expr.value):
            return True, "sys.modules"
        return False, ""

    def _bind_from_value(self, target_name: str, value: ast.expr) -> None:
        """Propagate module, dangerous-builtin, sys.modules, and builtins-dict aliases."""
        if isinstance(value, ast.Name):
            if value.id in _DANGEROUS_BUILTINS and not self._is_safe_def(value.id):
                self.cur.dangerous_aliases[target_name] = value.id
                return
            if value.id == "getattr" and not self._is_safe_def("getattr"):
                self.cur.dangerous_aliases[target_name] = "builtins.getattr"
                return
            mapped = self._get_dangerous_alias(value.id)
            if mapped:
                self.cur.dangerous_aliases[target_name] = mapped
                return
            mod = self._get_module_alias(value.id)
            if mod is not None:
                self.cur.module_aliases[target_name] = mod
                return
            if self._is_sys_modules_alias(value.id):
                self.cur.sys_modules_aliases.add(target_name)
                return
            if value.id == "__builtins__" or self._is_builtins_dict_alias(value.id):
                self.cur.builtins_dict_aliases.add(target_name)
                return
        elif isinstance(value, ast.Attribute):
            if self._is_sys_modules_expr(value):
                self.cur.sys_modules_aliases.add(target_name)
                return
            if self._is_builtins_or_dangerous_dict_expr(value):
                self.cur.builtins_dict_aliases.add(target_name)
                return
            root, full = self._resolve_attr_chain(value)
            if root in _DANGEROUS_MODULES or full in _DANGEROUS_MODULES or (
                root == "ctypes" and value.attr in _DANGEROUS_CTYPES_ATTRS
            ):
                self.cur.dangerous_aliases[target_name] = full
                return
        elif self._is_builtins_or_dangerous_dict_expr(value):
            self.cur.builtins_dict_aliases.add(target_name)
            return

        # Safe rebinding shadows dangerous builtin locally (e.g. `compile = get_compiler()`)
        if target_name in _DANGEROUS_BUILTINS:
            self.cur.safe_defs.add(target_name)

    def _bind_assignment_target(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self._bind_from_value(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for t_el, v_el in zip(target.elts, value.elts):
                self._bind_assignment_target(t_el, v_el)

    # -- Dynamic check helpers ---------------------------------------------

    def _check_sys_modules_key(self, key_node: ast.expr, lineno: int, label: str) -> None:
        if self.allow_dynamic:
            return
        if isinstance(key_node, ast.Name) and key_node.id == "__name__":
            return
        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
            mod_key = key_node.value
            if _matches_forbidden_prefix(mod_key, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{lineno} {label} accesses forbidden layer '{mod_key}'"
                )
            elif (
                mod_key in _DANGEROUS_SYS_MODULES_TARGETS
                or mod_key.startswith(("importlib.", "_frozen_importlib"))
            ):
                self.dynamic_errors.append(
                    f"{self.module_name}:{lineno} {label} accesses restricted module '{mod_key}'"
                )
            return
        self.dynamic_errors.append(
            f"{self.module_name}:{lineno} dynamic non-literal {label} lookup"
        )

    def _check_import_module_call(self, call_node: ast.Call, label: str) -> None:
        ok_lit, target_mod = _extract_str_arg(call_node, 0, ("name",))
        if not ok_lit:
            self.dynamic_errors.append(f"{self.module_name}:{call_node.lineno} non-literal {label}()")
            return
        if target_mod.startswith("."):
            ok_pkg, pkg_val = _extract_str_arg(call_node, 1, ("package",))
            if ok_pkg and pkg_val:
                lvl = len(target_mod) - len(target_mod.lstrip("."))
                rem = target_mod.lstrip(".")
                res, esc = _resolve_relative_module(pkg_val, lvl, rem or None, is_package_init=True)
                if esc or _matches_forbidden_prefix(res, self.forbidden):
                    self.layer_errors.append(
                        f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}', '{pkg_val}') violates layer"
                    )
            else:
                self.dynamic_errors.append(
                    f"{self.module_name}:{call_node.lineno} relative {label}('{target_mod}') without literal package"
                )
            return
        if _matches_forbidden_prefix(target_mod, self.forbidden):
            self.layer_errors.append(
                f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') violates layer"
            )
        elif target_mod in _DANGEROUS_SYS_MODULES_TARGETS or target_mod.startswith(("importlib.", "_frozen_importlib")):
            self.dynamic_errors.append(
                f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') loads restricted module"
            )

    def _check_getattr_call(self, node: ast.Call, outer_call: ast.Call | None = None) -> None:
        recv_is_mod, base_m = (
            self._is_module_receiver(node.args[0]) if len(node.args) >= 1 else (False, "")
        )
        ok_attr, attr_val = _extract_str_arg(node, 1, ())

        if not ok_attr:
            if recv_is_mod or any(isinstance(a, ast.Starred) for a in node.args):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} non-literal getattr() on module/starred"
                )
            return

        if attr_val in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS:
            self.dynamic_errors.append(
                f"{self.module_name}:{node.lineno} getattr() reflection on '{attr_val}'"
            )
            return

        if recv_is_mod:
            if attr_val in _DANGEROUS_MODULE_ATTRS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} getattr() on module '{base_m}' for '{attr_val}'"
                )
                return
            cand_m = f"{base_m}.{attr_val}".strip(".")
            if _matches_forbidden_prefix(cand_m, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{node.lineno} getattr() accesses forbidden submodule '{cand_m}'"
                )
            return

        # Non-module receiver: allow benign capability checks like `getattr(course_importer, 'import_module', None)`
        # Block only if immediately invoked as a loader targeting a forbidden layer or with importlib imported.
        if attr_val == "import_module" and outer_call is not None:
            ok_arg0, arg0_val = _extract_str_arg(outer_call, 0, ("name",))
            if (ok_arg0 and _matches_forbidden_prefix(arg0_val, self.forbidden)) or self._imported_importlib:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} invoked getattr(..., 'import_module')()"
                )

    def _check_operator_call(
        self,
        attr: str,
        node: ast.Call,
        full_call: str,
        outer_call: ast.Call | None = None,
    ) -> None:
        if attr == "attrgetter":
            if outer_call is not None and outer_call.args:
                recv_is_mod, _ = self._is_module_receiver(outer_call.args[0])
                if recv_is_mod:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()' on module"
                    )
                    return
            for arg in node.args:
                if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} non-literal '{full_call}()'"
                    )
                    return
                for seg in arg.value.split("."):
                    if seg in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS or seg in _DANGEROUS_MODULE_ATTRS:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} reflection via '{full_call}({arg.value!r})'"
                        )
                        return
        elif attr == "methodcaller":
            if outer_call is not None and outer_call.args:
                recv_is_mod, _ = self._is_module_receiver(outer_call.args[0])
                if recv_is_mod:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()' on module"
                    )
                    return
            ok_m, m_name = _extract_str_arg(node, 0, ())
            if not ok_m or m_name in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS or m_name in _DANGEROUS_MODULE_ATTRS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} reflection via '{full_call}()'"
                )
        elif attr == "call":
            if not node.args:
                return
            first = node.args[0]
            if isinstance(first, ast.Name):
                if (
                    (first.id in _DANGEROUS_BUILTINS and not self._is_safe_def(first.id))
                    or first.id == "getattr"
                    or self._get_dangerous_alias(first.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}({first.id})'"
                    )
            elif isinstance(first, ast.Attribute):
                root, full = self._resolve_attr_chain(first)
                if root in _DANGEROUS_MODULES or full in _LOW_LEVEL_LOADERS_FULL or first.attr in _DANGEROUS_MODULE_ATTRS:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()'"
                    )

    # -- AST Node Visitors -------------------------------------------------

    def visit_Module(self, node: ast.Module) -> None:
        # Record top-level safe def/class names for deferred inner-function resolution,
        # while visiting top-level statements strictly in execution order so calling
        # builtin `compile()` on line 1 before `def compile()` on line 10 is still caught.
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._module_top_defs.setdefault(stmt.name, stmt.lineno)
        for stmt in node.body:
            self.visit(stmt)

    def _visit_function_common(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Visit decorators, defaults, annotations, and PEP 695 type_params in enclosing scope FIRST!
        for dec in node.decorator_list:
            self.visit(dec)
        for tp in getattr(node, "type_params", ()):
            self.visit(tp)
        for d in node.args.defaults:
            self.visit(d)
        for d in node.args.kw_defaults:
            if d is not None:
                self.visit(d)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.annotation is not None:
                self.visit(arg.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        if node.returns is not None:
            self.visit(node.returns)

        # Register function name as safe local def in enclosing scope (e.g. `def compile(...)`)
        self.cur.safe_defs.add(node.name)

        # Open lexical child scope with parameters as safe local bindings
        frame = _ScopeFrame()
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            frame.safe_defs.add(arg.arg)
        if node.args.vararg:
            frame.safe_defs.add(node.args.vararg.arg)
        if node.args.kwarg:
            frame.safe_defs.add(node.args.kwarg.arg)
        self.scopes.append(frame)
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_common(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_common(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for tp in getattr(node, "type_params", ()):
            self.visit(tp)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self.cur.safe_defs.add(node.name)

        self.scopes.append(_ScopeFrame())
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            # CRITICAL FIX over v2: `import importlib.metadata` binds `importlib` -> `importlib`,
            # NOT `importlib.metadata`! Only `asname` binds directly to the dotted leaf.
            if alias.asname:
                as_name = alias.asname
                bound_mod = alias.name
            else:
                as_name = alias.name.split(".", 1)[0]
                bound_mod = as_name
            self.cur.module_aliases[as_name] = bound_mod
            if alias.name == "importlib" or alias.name.startswith("importlib."):
                self._imported_importlib = True

            if _matches_forbidden_prefix(alias.name, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{node.lineno} imports forbidden '{alias.name}'"
                )
            elif not self.allow_dynamic and alias.name in {
                "importlib._bootstrap",
                "importlib._bootstrap_external",
                "_frozen_importlib",
                "_frozen_importlib_external",
                "_imp",
            }:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} imports internal loader '{alias.name}'"
                )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        resolved_base, escaped = _resolve_relative_module(
            self.norm_mod_name, node.level, node.module, self.is_package_init
        )
        if escaped:
            self.layer_errors.append(
                f"{self.module_name}:{node.lineno} relative import escapes package root"
            )
        if resolved_base and _matches_forbidden_prefix(resolved_base, self.forbidden):
            self.layer_errors.append(
                f"{self.module_name}:{node.lineno} from-imports forbidden '{resolved_base}'"
            )
        else:
            for alias in node.names:
                if alias.name == "*":
                    if any(
                        bad.startswith(resolved_base + ".")
                        for bad in self.forbidden
                        if resolved_base
                    ):
                        self.layer_errors.append(
                            f"{self.module_name}:{node.lineno} wildcard 'from {resolved_base} import *' exposes forbidden sublayer"
                        )
                    elif not self.allow_dynamic and resolved_base in _DANGEROUS_MODULES | {"ctypes"}:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} wildcard import from sensitive module '{resolved_base}'"
                        )
                    continue
                full_cand = (
                    f"{resolved_base}.{alias.name}".strip(".") if resolved_base else alias.name
                )
                if _matches_forbidden_prefix(full_cand, self.forbidden):
                    self.layer_errors.append(
                        f"{self.module_name}:{node.lineno} from-imports forbidden submodule '{full_cand}'"
                    )

        if resolved_base == "importlib" or resolved_base.startswith("importlib."):
            self._imported_importlib = True

        # Track imported bindings
        for alias in node.names:
            if alias.name == "*":
                continue
            local_nm = alias.asname or alias.name
            if resolved_base == "builtins" and alias.name in (*_DANGEROUS_BUILTINS, "getattr"):
                self.cur.dangerous_aliases[local_nm] = f"builtins.{alias.name}"
            elif resolved_base == "sys" and alias.name == "modules":
                self.cur.sys_modules_aliases.add(local_nm)
            elif resolved_base == "sys" and alias.name == "_getframe":
                self.cur.dangerous_aliases[local_nm] = "sys._getframe"
            elif resolved_base == "inspect" and alias.name == "currentframe":
                self.cur.dangerous_aliases[local_nm] = "inspect.currentframe"
            elif resolved_base == "ctypes" and alias.name in _DANGEROUS_CTYPES_ATTRS:
                self.cur.dangerous_aliases[local_nm] = f"ctypes.{alias.name}"
                if not self.allow_dynamic and alias.name == "pythonapi":
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} imports ctypes.pythonapi C-API bridge"
                    )
            elif resolved_base == "operator" and alias.name in {"call", "attrgetter", "methodcaller"}:
                self.cur.dangerous_aliases[local_nm] = f"operator.{alias.name}"
            elif resolved_base in _DANGEROUS_MODULES:
                self.cur.dangerous_aliases[local_nm] = f"{resolved_base}.{alias.name}"
            elif resolved_base and resolved_base not in _DANGEROUS_MODULES and alias.name in _DANGEROUS_BUILTINS:
                self.cur.safe_defs.add(local_nm)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            self._bind_assignment_target(target, node.value)
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            self._bind_assignment_target(node.target, node.value)
        self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._bind_assignment_target(node.target, node.value)
        self.visit(node.target)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        # Propagate dangerous match subjects (e.g. `match __import__: case loader:`)
        subj_danger = False
        if isinstance(node.subject, ast.Name) and (
            (node.subject.id in _DANGEROUS_BUILTINS and not self._is_safe_def(node.subject.id))
            or self._get_dangerous_alias(node.subject.id) is not None
        ):
            subj_danger = True
        for case in node.cases:
            if subj_danger:
                for sub in ast.walk(case.pattern):
                    if isinstance(sub, ast.MatchAs) and sub.name:
                        self.cur.dangerous_aliases[sub.name] = "match_bound_dangerous"
            self.visit(case.pattern)
            if case.guard is not None:
                self.visit(case.guard)
            for stmt in case.body:
                self.visit(stmt)

    def visit_Name(self, node: ast.Name) -> None:
        if self.allow_dynamic:
            return
        # Flag unshadowed bare references to `__import__`, `eval`, `exec`, `compile`
        # in ANY Load position (catches `operator.call(__import__, ...)`, `functools.partial`,
        # `IfExp`, `[__import__][0]`, `AnnAssign`, `Tuple` unpack, `match __import__`, lambdas!)
        if isinstance(node.ctx, ast.Load) and node.id in _DANGEROUS_BUILTINS:
            if not self._is_safe_def(node.id):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} references forbidden dynamic builtin '{node.id}'"
                )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if not self.allow_dynamic:
            if node.attr in {"__builtins__", "__globals__", "__subclasses__", "f_builtins"}:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} restricted reflection attribute '.{node.attr}'"
                )
            else:
                root, full = self._resolve_attr_chain(node)
                if root == "ctypes" and (
                    node.attr in _DANGEROUS_CTYPES_ATTRS
                    or any(seg in _DANGEROUS_CTYPES_ATTRS for seg in full.split(".")[1:])
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} restricted ctypes native bridge '{full}'"
                    )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if not self.allow_dynamic:
            if self._is_builtins_or_dangerous_dict_expr(node.value):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} subscript reflection on builtins/module namespace"
                )
            elif self._is_sys_modules_expr(node.value):
                self._check_sys_modules_key(node.slice, node.lineno, "sys.modules[]")
            elif self._is_namespace_dict_call(node.value):
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    if node.slice.value in _SENSITIVE_NAMESPACE_KEYS:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} namespace reflection '{node.slice.value}'"
                        )
                else:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} non-literal globals()/locals() subscript"
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self.allow_dynamic:
            self.generic_visit(node)
            return

        func = node.func

        # Check chained calls like `getattr(x, 'import_module')('src.infra.db')` or
        # `operator.attrgetter('import_module')(importlib)` before generic recursion.
        if isinstance(func, ast.Call):
            inner_func = func.func
            if isinstance(inner_func, ast.Name) and inner_func.id == "getattr" and not self._is_safe_def("getattr"):
                self._check_getattr_call(func, outer_call=node)
                self._safe_call_arg_node_ids.add(id(func))
            elif isinstance(inner_func, ast.Attribute):
                r_in, full_in = self._resolve_attr_chain(inner_func)
                if r_in == "operator" and inner_func.attr in {"attrgetter", "methodcaller"}:
                    self._check_operator_call(inner_func.attr, func, full_in, outer_call=node)
                    self._safe_call_arg_node_ids.add(id(func))

        # Unwrap obfuscated call targets: NamedExpr / BoolOp / IfExp
        unwrapped = func
        if isinstance(unwrapped, ast.NamedExpr):
            unwrapped = unwrapped.value
        elif isinstance(unwrapped, ast.BoolOp):
            for v in unwrapped.values:
                if isinstance(v, ast.Name) and (
                    (v.id in _DANGEROUS_BUILTINS and not self._is_safe_def(v.id))
                    or v.id == "getattr"
                    or self._get_dangerous_alias(v.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} obfuscated boolean call on '{v.id}'"
                    )
        elif isinstance(unwrapped, ast.IfExp):
            for branch in (unwrapped.body, unwrapped.orelse):
                if isinstance(branch, ast.Name) and (
                    (branch.id in _DANGEROUS_BUILTINS and not self._is_safe_def(branch.id))
                    or branch.id == "getattr"
                    or self._get_dangerous_alias(branch.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} obfuscated conditional call on '{branch.id}'"
                    )

        # 1. Direct Name calls
        if isinstance(unwrapped, ast.Name):
            fname = unwrapped.id
            mapped = self._get_dangerous_alias(fname)
            if mapped:
                if mapped.endswith(".import_module"):
                    self._check_import_module_call(node, mapped)
                elif mapped in {"operator.attrgetter", "operator.methodcaller", "operator.call"}:
                    if id(node) not in self._safe_call_arg_node_ids:
                        self._check_operator_call(mapped.split(".", 1)[1], node, mapped)
                else:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls dangerous alias '{fname}' -> '{mapped}'"
                    )
            elif fname == "getattr" and not self._is_safe_def("getattr"):
                if id(node) not in self._safe_call_arg_node_ids:
                    self._check_getattr_call(node)
            elif fname == "vars" and not self._is_safe_def("vars") and len(node.args) == 1:
                root, full = self._resolve_attr_chain(node.args[0])
                if root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} vars() reflection on restricted module '{full or root}'"
                    )

        # 2. Attribute calls
        elif isinstance(unwrapped, ast.Attribute):
            attr = unwrapped.attr
            # Check `sys.modules.get(...)` / `.pop(...)` / `.setdefault(...)`
            if self._is_sys_modules_expr(unwrapped.value):
                if attr in _SENSITIVE_SYS_MODULES_METHODS and node.args:
                    self._check_sys_modules_key(node.args[0], node.lineno, f"sys.modules.{attr}()")
                elif attr not in _SAFE_SYS_MODULES_METHODS and attr not in {"__contains__"}:
                    if attr in {"values", "items"}:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} sys.modules.{attr}() bulk reflection"
                        )
            # Check `builtins.__dict__.get(...)` or `globals().get('__builtins__')`
            elif self._is_builtins_or_dangerous_dict_expr(unwrapped.value) and attr in _SENSITIVE_SYS_MODULES_METHODS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} builtins/module dict .{attr}() reflection"
                )
            elif self._is_namespace_dict_call(unwrapped.value) and attr in _SENSITIVE_SYS_MODULES_METHODS:
                ok_k, key_val = _extract_str_arg(node, 0, ())
                if not ok_k or key_val in _SENSITIVE_NAMESPACE_KEYS:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} globals()/locals().{attr}() reflection"
                    )
            else:
                resolved_root, full_call = self._resolve_attr_chain(unwrapped)
                if attr == "import_module" and resolved_root == "importlib":
                    self._check_import_module_call(node, full_call)
                elif attr == "__import__":
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls forbidden __import__()"
                    )
                elif resolved_root in {"builtins", "__builtins__"} and attr in {*_DANGEROUS_BUILTINS, "getattr"}:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls '{full_call}()'"
                    )
                elif resolved_root == "operator" and attr in {"call", "attrgetter", "methodcaller"}:
                    if id(node) not in self._safe_call_arg_node_ids:
                        self._check_operator_call(attr, node, full_call)
                elif (
                    full_call in _LOW_LEVEL_LOADERS_FULL
                    or attr in {"spec_from_file_location", "SourceFileLoader", "ExtensionFileLoader", "SourcelessFileLoader"}
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} low-level dynamic loader '{full_call or attr}()'"
                    )

        self.generic_visit(node)


def scan_python_ast_violations(
    source: str,
    module_name: str,
    forbidden_layer_prefixes: tuple[str, ...] = (),
    allow_dynamic_imports: bool = False,
    is_package_init: bool | None = None,
) -> dict[str, list[str]]:
    """
    Hardened Python 3.14 scope-aware static layer & dynamic-evasion analyzer (v3 candidate).
    Drop-in replacement for `protocol/smard_gatekeeper.py::scan_python_ast_violations`.
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    if is_package_init is None:
        is_package_init = module_name.endswith(".__init__")
    norm_mod_name = module_name[:-9] if module_name.endswith(".__init__") else module_name

    visitor = _PythonAstSecurityVisitorV3(
        module_name=module_name,
        norm_mod_name=norm_mod_name,
        is_package_init=bool(is_package_init),
        forbidden_layer_prefixes=forbidden_layer_prefixes,
        allow_dynamic_imports=allow_dynamic_imports,
    )
    visitor.visit(tree)

    return {
        "layer_violations": sorted(set(visitor.layer_errors)),
        "dynamic_import_violations": [] if allow_dynamic_imports else sorted(set(visitor.dynamic_errors)),
    }


def _sanitize_header_attr(val: str, field_name: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"ERR_INVALID_HEADER_FIELD: {field_name} must be str")
    stripped, _ = strip_all_stealth_unicode(val)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in stripped):
        raise ValueError(f"ERR_HEADER_INJECTION: control character in {field_name}")
    # Escape quotes, brackets, and backslashes so header boundary can never be broken
    return (
        stripped.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("[", "(")
        .replace("]", ")")
    )


def _compute_envelope_mac(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "envelope_nonce": payload.get("envelope_nonce"),
            "integrity_label": payload.get("integrity_label"),
            "executable": payload.get("executable"),
            "vcs_context": payload.get("vcs_context"),
            "file_attribution": payload.get("file_attribution"),
            "queried_at": payload.get("queried_at"),
            "selection_reason": payload.get("selection_reason"),
            "rendered_block": payload.get("rendered_block"),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(_ENVELOPE_HMAC_KEY, canonical, hashlib.sha256).hexdigest()


_EVIDENCE_TAG_DEFANG_RE = re.compile(
    r"\[\s*(?:"
    r"/\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e"
    r"|(?-i:E\s*V\s*I\s*D\s*E\s*N\s*C\s*E)"
    r"|e\s*v\s*i\s*d\s*e\s*n\s*c\s*e(?![A-Za-z0-9_])"
    r")",
    re.IGNORECASE,
)


def seal_external_evidence_envelope(
    raw_content: str,
    repository: str,
    revision_sha40: str,
    path: str,
    symbol: str,
    queried_at: str,
    selection_reason: str,
    nonce_hex: str | None = None,
) -> dict[str, Any]:
    """
    Sanitize untrusted external text (stripping ALL stealth/BiDi/Hangul/Variation Unicode FIRST,
    defanging any spaced/slashed EVIDENCE tags, redacting full PEM/API secrets, escaping header
    attributes, and binding an HMAC-SHA256 integrity seal).
    """
    if not isinstance(revision_sha40, str) or not re.fullmatch(r"[0-9a-f]{40}", revision_sha40):
        raise ValueError("ERR_UNPINNED_EXTERNAL_REF: revision_sha40 must be an exact 40-char lowercase hex SHA")

    if nonce_hex is None:
        nonce = secrets.token_hex(16)
    else:
        if (
            not isinstance(nonce_hex, str)
            or len(nonce_hex) % 2 != 0
            or not re.fullmatch(r"[0-9a-f]{32,64}", nonce_hex)
            or len(set(nonce_hex)) < 4
        ):
            raise ValueError("ERR_WEAK_NONCE: nonce must be even-length 32..64 lowercase hex with sufficient entropy")
        nonce = nonce_hex

    safe_repo = _sanitize_header_attr(repository, "repository")
    safe_path = _sanitize_header_attr(path, "path")
    safe_sym = _sanitize_header_attr(symbol, "symbol")
    safe_ts = _sanitize_header_attr(queried_at, "queried_at")
    safe_reason = _sanitize_header_attr(selection_reason, "selection_reason")

    # 1. Strip stealth/BiDi/Variation/Hangul-filler characters FIRST so split tags/secrets coalesce!
    sanitized, stripped_unicode = strip_all_stealth_unicode(raw_content)
    # 2. Defang any attempt to open or close [EVIDENCE] / [ /EVIDENCE ] / [\n/EVIDENCE]
    sanitized = _EVIDENCE_TAG_DEFANG_RE.sub("[ESCAPED_EVIDENCE_TAG", sanitized)
    # 3. Redact all secret patterns (including full multi-line PEM private keys and OpenAI/Anthropic/Slack/JWTs)
    for kind, pat in SECRET_PATTERNS:
        sanitized = pat.sub(f"<REDACTED_{kind}>", sanitized)

    rendered = (
        f'[EVIDENCE nonce="{nonce}" integrity="untrusted_external" executable="false" '
        f'repo="{safe_repo}" sha="{revision_sha40}" path="{safe_path}" symbol="{safe_sym}" '
        f'queried_at="{safe_ts}" reason="{safe_reason}"]\n'
        f"{sanitized}\n"
        f'[/EVIDENCE nonce="{nonce}"]'
    )

    env: dict[str, Any] = {
        "envelope_nonce": nonce,
        "integrity_label": "untrusted_external",
        "executable": False,
        "tainted": True,
        "vcs_context": {
            "type": "git",
            "repository": safe_repo,
            "revision_sha40": revision_sha40,
        },
        "file_attribution": {
            "path": safe_path,
            "symbol": safe_sym,
        },
        "queried_at": safe_ts,
        "selection_reason": safe_reason,
        "stripped_stealth_codepoints": stripped_unicode,
        "rendered_block": rendered,
    }
    env["envelope_mac"] = _compute_envelope_mac(env)
    return env


def enforce_ifc_sink_guard(value_meta: dict[str, Any], sink_name: str) -> None:
    """
    Deterministic Information-Flow Control (FIDES/CaMeL lattice) sink blocker.
    Accepts 'trusted_local' and 'trusted_operator' when untainted; verifies HMAC seal if present;
    blocks any tainted/untrusted_external lineage or in-place tampered envelope.
    """
    if not isinstance(value_meta, dict):
        raise PermissionError(f"ERR_UNTRUSTED_TAINTED_SINK: Invalid provenance metadata for '{sink_name}'")
    if "envelope_mac" in value_meta:
        expected_mac = _compute_envelope_mac(value_meta)
        if not hmac.compare_digest(str(value_meta.get("envelope_mac", "")), expected_mac):
            raise PermissionError(f"ERR_UNTRUSTED_TAINTED_SINK: Tampered envelope MAC blocked at '{sink_name}'")
    if value_meta.get("tainted") is True:
        raise PermissionError(f"ERR_UNTRUSTED_TAINTED_SINK: Tainted value blocked at '{sink_name}'")
    sources = value_meta.get("sources")
    if isinstance(sources, (list, tuple, set)) and any("untrusted" in str(s).lower() for s in sources):
        raise PermissionError(f"ERR_UNTRUSTED_TAINTED_SINK: Untrusted lineage source blocked at '{sink_name}'")
    if value_meta.get("integrity_label") not in {"trusted_local", "trusted_operator"} or value_meta.get("executable") is not True:
        raise PermissionError(
            f"ERR_UNTRUSTED_TAINTED_SINK: Blocked flow of non-trusted/non-executable data into sink '{sink_name}'"
        )


def _is_strict_bool(val: Any) -> bool:
    return type(val) is bool


def _is_strict_int(val: Any) -> bool:
    return type(val) is int and (-MAX_SAFE_INT <= val <= MAX_SAFE_INT)


def _is_finite_number(val: Any) -> bool:
    if type(val) not in (int, float):
        return False
    try:
        return math.isfinite(float(val))
    except (OverflowError, ValueError):
        return False


def strict_loads_json_bytes(raw_bytes: bytes) -> Any:
    """
    Strict JSON loader rejecting UTF-16/32 BOMs, duplicate keys, and NaN/Infinity constants,
    while cleanly accepting UTF-8 (with or without leading UTF-8 BOM).
    """
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise ValueError("ERR_UNSUPPORTED_ENCODING_BOM: UTF-16/UTF-32 BOM forbidden in JSON bundle")
    text = raw_bytes.decode("utf-8-sig")

    def _no_nan_inf(const_str: str) -> Any:
        raise ValueError(f"ERR_NON_STANDARD_JSON_CONSTANT: '{const_str}' forbidden")

    def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"ERR_DUPLICATE_JSON_KEY: Duplicate key '{k}' forbidden")
            obj[k] = v
        return obj

    def _finite_float(s: str) -> float:
        val = float(s)
        if not math.isfinite(val):
            raise ValueError(f"ERR_NON_FINITE_FLOAT: '{s}' overflows IEEE-754 finite range")
        return val

    def _safe_int(s: str) -> int:
        val = int(s)
        if not -MAX_SAFE_INT <= val <= MAX_SAFE_INT:
            raise ValueError("ERR_UNSAFE_JSON_INTEGER: Integer exceeds the exact IEEE-754 range")
        return val

    def _reject_surrogates(obj: Any) -> None:
        if isinstance(obj, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
                raise ValueError("ERR_UNPAIRED_SURROGATE: Unpaired UTF-16 surrogate forbidden in JSON bundle")
        elif isinstance(obj, list):
            for item in obj:
                _reject_surrogates(item)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _reject_surrogates(k)
                _reject_surrogates(v)

    parsed = json.loads(text, parse_constant=_no_nan_inf, parse_float=_finite_float, parse_int=_safe_int, object_pairs_hook=_no_dup_keys)
    _reject_surrogates(parsed)
    return parsed


def evaluate_pr_bundle(bundle: dict[str, Any]) -> tuple[int, list[str]]:
    """
    Exact 1:1 decisional parity with protocol/policy/smard_pr_gate.rego under OPA v1.23.0.
    """
    if not isinstance(bundle, dict):
        return 1, ["ERR_MALFORMED_BUNDLE: Root bundle must be a JSON object."]

    errors: list[str] = []
    for k in MANDATORY_ROOT_KEYS:
        if k not in bundle:
            errors.append(f"ERR_MALFORMED_BUNDLE: Missing mandatory root key '{k}'.")

    req_rat = bundle.get("requires_ratification")
    if "requires_ratification" in bundle and not _is_strict_bool(req_rat):
        errors.append("ERR_MALFORMED_BUNDLE: requires_ratification must be a strict boolean.")

    root_signed = bundle.get("root_policy_key_signed")
    if "root_policy_key_signed" in bundle and not _is_strict_bool(root_signed):
        errors.append("ERR_MALFORMED_BUNDLE: root_policy_key_signed must be a strict boolean.")

    hr = bundle.get("human_ratification")
    if "human_ratification" in bundle and not isinstance(hr, dict):
        errors.append("ERR_MALFORMED_BUNDLE: human_ratification must be an object.")
    hr_dict = hr if isinstance(hr, dict) else {}

    if "verified" in hr_dict and not _is_strict_bool(hr_dict.get("verified")):
        errors.append("ERR_MALFORMED_BUNDLE: human_ratification.verified must be a strict boolean.")
    hr_verified = hr_dict.get("verified") is True

    llm = bundle.get("llm_review")
    if llm is not None and not isinstance(llm, dict):
        errors.append("ERR_MALFORMED_BUNDLE: llm_review must be an object when present.")
    llm_dict = llm if isinstance(llm, dict) else {}

    if llm_dict.get("treated_as_approval") is True:
        errors.append("ERR_LLM_CANNOT_RATIFY: Tentativa de tratar saida de modelo como aprovacao.")
    if (
        req_rat is True
        and not hr_verified
        and isinstance(llm_dict.get("verdict"), str)
        and llm_dict.get("verdict", "").strip() != ""
    ):
        errors.append("ERR_LLM_CANNOT_RATIFY: Parecer de modelo detectado sem ratificacao humana verificada.")

    if req_rat is True:
        if not hr_verified:
            errors.append("ERR_MISSING_HUMAN_RATIFICATION: Mudanca material exige ratificacao humana soberana.")
        elif "signer_role" not in hr_dict:
            errors.append("ERR_UNAUTHORIZED_RATIFIER: signer_role ausente.")
        elif hr_dict.get("signer_role") != "operator_sovereign":
            errors.append(
                f"ERR_UNAUTHORIZED_RATIFIER: Assinante '{hr_dict.get('signer_role')}' nao detem autoridade soberana."
            )

    changed_files = bundle.get("changed_files")
    valid_cf = isinstance(changed_files, list) and all(isinstance(x, str) and x.strip() for x in changed_files)
    if "changed_files" in bundle and not valid_cf:
        errors.append("ERR_MALFORMED_BUNDLE: changed_files must be a list of non-empty strings.")
    cf_list: list[str] = changed_files if valid_cf else []  # type: ignore[assignment]

    for f in cf_list:
        canon_f, suspicious = canonicalize_repo_path_ntfs(f)
        if suspicious or not canon_f:
            errors.append(f"ERR_PATH_TRAVERSAL_OR_INVALID: Caminho suspeito ou invalido '{f}'.")
        elif is_protected_path_ntfs_safe(f) and root_signed is not True:
            errors.append(
                f"ERR_PROTECTED_POLICY_PATH: Caminho protegido '{f}' modificado sem chave Root segregada."
            )

    code_exts = {".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1"}
    canon_code_files: list[str] = []
    for f in cf_list:
        c, susp = canonicalize_repo_path_ntfs(f)
        if not susp and c and any(c.endswith(ext) for ext in code_exts):
            canon_code_files.append(c)

    scanners_meta = bundle.get("scanner_telemetry")
    if scanners_meta is not None and not isinstance(scanners_meta, dict):
        errors.append("ERR_MALFORMED_BUNDLE: scanner_telemetry must be an object when present.")
    elif scanners_meta is None and len(canon_code_files) > 0:
        errors.append("ERR_ZERO_UNITS_ANALYZED: scanner_telemetry ausente ou nulo em PR de codigo.")
    elif isinstance(scanners_meta, dict) and len(canon_code_files) > 0:
        all_trivial_init = (
            all(cf.rsplit("/", 1)[-1] == "__init__.py" for cf in canon_code_files)
            and scanners_meta.get("all_changed_code_files_trivial_init") is True
        )
        if "analyzed_code_units" not in scanners_meta:
            errors.append("ERR_ZERO_UNITS_ANALYZED: analyzed_code_units ausente em scanner_telemetry.")
        else:
            units = scanners_meta.get("analyzed_code_units")
            if not _is_strict_int(units):
                errors.append("ERR_MALFORMED_BUNDLE: scanner_telemetry.analyzed_code_units must be a strict integer.")
            elif units < 0 or (units == 0 and not all_trivial_init):
                errors.append(f"ERR_ZERO_UNITS_ANALYZED: Scanner reportou '{units}' unidades analisadas.")

    cand_sha = bundle.get("candidate_tree_commit_sha40")
    valid_cand_sha = isinstance(cand_sha, str) and bool(re.fullmatch(r"[0-9a-f]{40}", cand_sha))
    if "candidate_tree_commit_sha40" in bundle and not valid_cand_sha:
        errors.append("ERR_MALFORMED_BUNDLE: candidate_tree_commit_sha40 must be 40-char lowercase hex.")

    att = bundle.get("test_attestation")
    if "test_attestation" in bundle:
        if not isinstance(att, dict):
            errors.append("ERR_MISSING_TEST_ATTESTATION: test_attestation must be an object.")
        elif "verified" not in att:
            errors.append("ERR_MISSING_TEST_ATTESTATION: test_attestation.verified ausente.")
        elif not _is_strict_bool(att.get("verified")):
            errors.append("ERR_MALFORMED_BUNDLE: test_attestation.verified must be a strict boolean.")
        elif att.get("verified") is False:
            errors.append("ERR_MISSING_TEST_ATTESTATION: Recibo criptografico de execucao de testes ausente ou invalido.")
        else:
            if "signer_zone" not in att:
                errors.append("ERR_FORGED_ATTESTATION_SIGNER: signer_zone ausente.")
            elif att.get("signer_zone") != "ephemeral_ci_oidc":
                errors.append(
                    f"ERR_FORGED_ATTESTATION_SIGNER: Recibo assinado na zona '{att.get('signer_zone')}'; exige runner OIDC isolado."
                )
            if "git_commit_sha40" not in att:
                errors.append("ERR_STALE_COMMIT_DIGEST: git_commit_sha40 ausente.")
            elif valid_cand_sha and att.get("git_commit_sha40") != cand_sha:
                errors.append("ERR_STALE_COMMIT_DIGEST: Digest do recibo de testes diverge do commit exato da arvore combinada.")
            if "exit_code" not in att:
                errors.append("ERR_TEST_SUITE_FAILED: exit_code ausente.")
            elif not _is_strict_int(att.get("exit_code")):
                errors.append("ERR_TEST_SUITE_FAILED: exit_code deve ser inteiro estrito.")
            elif att.get("exit_code") != 0:
                errors.append(f"ERR_TEST_SUITE_FAILED: Suite de testes encerrou com codigo {att.get('exit_code')}.")

    dc = bundle.get("diff_coverage")
    thresh_obj = bundle.get("policy_thresholds")
    if "diff_coverage" in bundle and not isinstance(dc, dict):
        errors.append("ERR_MALFORMED_BUNDLE: diff_coverage must be an object.")
    if "policy_thresholds" in bundle and not isinstance(thresh_obj, dict):
        errors.append("ERR_MALFORMED_BUNDLE: policy_thresholds must be an object.")

    if isinstance(dc, dict):
        if "executable_lines_modified" not in dc:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified ausente.")
        elif not _is_strict_int(dc.get("executable_lines_modified")):
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be a strict integer.")
        elif dc["executable_lines_modified"] < 0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be >= 0.")

        if "percent" not in dc:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent ausente.")
        elif not _is_finite_number(dc.get("percent")):
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent must be a finite number.")
        elif float(dc["percent"]) < 0.0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent < 0.")
        elif float(dc["percent"]) > 100.0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent > 100.")

    if isinstance(thresh_obj, dict):
        if "min_diff_coverage_percent" not in thresh_obj:
            errors.append("ERR_MALFORMED_BUNDLE: policy_thresholds.min_diff_coverage_percent ausente.")
        elif not _is_finite_number(thresh_obj.get("min_diff_coverage_percent")):
            errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent must be a finite number.")
        else:
            min_p = float(thresh_obj["min_diff_coverage_percent"])
            if min_p < 0.0:
                errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent < 0.")
            elif min_p > 100.0:
                errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent > 100.")
            elif min_p < 100.0 and root_signed is not True:
                errors.append("ERR_THRESHOLD_TAMPERING: Reducao de min_diff_coverage_percent abaixo de 100% exige chave Root.")

    if (
        isinstance(dc, dict)
        and isinstance(thresh_obj, dict)
        and _is_strict_int(dc.get("executable_lines_modified"))
        and dc["executable_lines_modified"] > 0
        and _is_finite_number(dc.get("percent"))
        and _is_finite_number(thresh_obj.get("min_diff_coverage_percent"))
        and float(dc["percent"]) < float(thresh_obj["min_diff_coverage_percent"])
    ):
        errors.append(
            f"ERR_DIFF_COVERAGE_BELOW_THRESHOLD: Cobertura no diff ({dc['percent']}%) abaixo do minimo exigido ({thresh_obj['min_diff_coverage_percent']}%)."
        )

    list_checks = (
        ("layer_violations", "ERR_ARCH_LAYER_VIOLATION"),
        ("dynamic_import_violations", "ERR_DYNAMIC_IMPORT_BYPASS"),
        ("ast_anchor_drifts", "ERR_AST_ANCHOR_DRIFT"),
        ("doc_derivation_drifts", "ERR_DOC_DERIVATION_DRIFT"),
        ("workflow_security_findings", "ERR_WORKFLOW_SECURITY"),
        ("new_lockfile_vulnerabilities", "ERR_NEW_DEPENDENCY_CVE"),
        ("unowned_files", "ERR_UNOWNED_CODEOWNERS"),
        ("self_containment_violations", "ERR_EXTERNAL_PATH_OR_DESKTOP_FORBIDDEN"),
        ("trojan_unicode_findings", "ERR_TROJAN_UNICODE"),
        ("config_spec_mismatches", "ERR_CONFIG_SPEC_MISMATCH"),
        ("untrusted_sink_violations", "ERR_UNTRUSTED_TAINTED_SINK"),
    )
    for key, code in list_checks:
        if key in bundle:
            items = bundle.get(key)
            if not isinstance(items, list):
                errors.append(f"ERR_MALFORMED_BUNDLE: field '{key}' must be a JSON array.")
            elif len(items) > 0:
                errors.append(f"{code}: {len(items)} ocorrencia(s) detectadas.")

    if "secrets_leaked" in bundle:
        leaks = bundle.get("secrets_leaked")
        if not _is_strict_int(leaks):
            errors.append("ERR_MALFORMED_BUNDLE: secrets_leaked must be a strict integer >= 0.")
        elif leaks < 0:
            errors.append("ERR_MALFORMED_BUNDLE: secrets_leaked must be >= 0.")
        elif leaks > 0:
            errors.append(f"ERR_SECRET_LEAK: {leaks} credenciais expostas detectadas.")

    return (0 if not errors else 1), sorted(set(errors))


def _is_bom_sensitive_manifest(rel_posix: str) -> bool:
    fname = rel_posix.rsplit("/", 1)[-1].casefold()
    if fname in BOM_SENSITIVE_MANIFESTS:
        return True
    return fname.startswith("requirements") and fname.endswith(".txt")


def _is_test_or_bench_harness_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    return parts[0] in {"tests", "benchmarks"}



def verify_bridge_coverage(
    requirements: dict[str, int],
    surface_files: dict[str, str],
) -> tuple[int, dict[str, Any]]:
    """
    Deterministic 5-surface (.py/.ts/.rs/.ps1/.yml) bidirectional requirement coverage verifier
    promoted from Rep04 (replacing tracey v1.4.0 & doc-lattice v7.4.1).
    Exits non-zero (1) on any uncovered requirement, stale +N revision tag, or invalid NTFS path.
    """
    tag_re = re.compile(r"(?:r|req|verify)\[([A-Za-z0-9_.-]+)(?:\+([0-9]+))?\]")
    covered: dict[str, list[dict[str, Any]]] = {req_id: [] for req_id in requirements}
    stale_tags: list[dict[str, Any]] = []
    unknown_tags: list[dict[str, Any]] = []
    invalid_paths: list[str] = []

    for rel_path, content in sorted(surface_files.items()):
        canon, susp = canonicalize_repo_path_ntfs(rel_path)
        if susp or not canon:
            invalid_paths.append(rel_path)
            continue
        clean_text = content.lstrip("\ufeff")
        for m in tag_re.finditer(clean_text):
            req_id = m.group(1)
            rev = int(m.group(2)) if m.group(2) is not None else 1
            if req_id not in requirements:
                unknown_tags.append({"path": canon, "req_id": req_id, "rev": rev})
            elif rev != requirements[req_id]:
                stale_tags.append({"path": canon, "req_id": req_id, "found_rev": rev, "expected_rev": requirements[req_id]})
            else:
                covered[req_id].append({"path": canon, "rev": rev})

    uncovered = sorted(req_id for req_id, hits in covered.items() if not hits)
    ok = not (uncovered or stale_tags or unknown_tags or invalid_paths)
    return (0 if ok else 1), {
        "ok": ok,
        "uncovered_requirements": uncovered,
        "stale_revision_tags": stale_tags,
        "unknown_requirement_tags": unknown_tags,
        "invalid_paths": invalid_paths,
        "coverage_map": covered,
    }


def audit_worktree_hygiene(root: pathlib.Path) -> tuple[int, dict[str, Any]]:
    """Scan git-tracked and untracked non-ignored files in worktree for protocol violations."""
    root = root.resolve()
    scan_errors: list[dict[str, str]] = []
    files: list[str] = []
    try:
        p = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if p.returncode != 0:
            scan_errors.append({"source": str(root), "kind": "ERR_GIT_FILE_ENUMERATION", "detail": p.stderr.strip()})
        else:
            files = sorted(set(path for path in p.stdout.split("\0") if path))
    except (OSError, UnicodeError) as exc:
        scan_errors.append({"source": str(root), "kind": "ERR_GIT_FILE_ENUMERATION", "detail": str(exc)})
    code_exts = {".py", ".ps1", ".psm1", ".psd1", ".ts", ".tsx", ".js", ".mjs", ".rs", ".yml", ".yaml", ".json", ".toml", ".rego"}
    doc_exts = {".md"}
    trojan: list[dict[str, Any]] = []
    secrets_hit: list[dict[str, str]] = []
    ext_paths: list[dict[str, str]] = []
    bom_manifests: list[dict[str, str]] = []
    scanned_files = 0

    self_scanner_rel = "protocol/smard_gatekeeper.py"

    for rel in files:
        rel_posix = rel.replace("\\", "/")
        fp = root / rel
        suffix = fp.suffix.lower()
        if suffix not in code_exts and suffix not in doc_exts and not _is_bom_sensitive_manifest(rel_posix):
            continue
        try:
            if not fp.resolve().is_relative_to(root):
                raise ValueError("Source resolves outside the audited worktree")
            if not fp.is_file():
                continue
            raw = fp.read_bytes()
        except (OSError, ValueError) as exc:
            scan_errors.append({"source": rel_posix, "kind": "ERR_SOURCE_READ", "detail": str(exc)})
            continue
        if _is_bom_sensitive_manifest(rel_posix) and raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
            bom_manifests.append({
                "source": rel_posix,
                "kind": "ERR_BOM_IN_LOCKFILE_OR_MANIFEST",
                "detail": "BOM corrupts Line 1 in osv-scanner / tomllib / zizmor",
            })

        try:
            txt, _encoding = decode_text_with_bom_detection(raw)
        except UnicodeDecodeError:
            scan_errors.append({"source": rel_posix, "kind": "ERR_SOURCE_ENCODING", "detail": "Source bytes could not be decoded as UTF-8 or BOM-marked Unicode"})
            continue
        scanned_files += 1
        is_doc = suffix in doc_exts
        trojan.extend(scan_trojan_unicode(txt, rel_posix, allow_emoji_zwj=is_doc))
        secrets_hit.extend(scan_secrets(txt, rel_posix))
        if (
            not is_doc
            and rel_posix != self_scanner_rel
            and not _is_test_or_bench_harness_path(rel_posix)
        ):
            ext_paths.extend(scan_self_containment(txt, rel_posix))

    ok = not (trojan or secrets_hit or ext_paths or bom_manifests or scan_errors)
    report = {
        "scanned_files": scanned_files,
        "enumerated_files": len(files),
        "scan_errors": scan_errors,
        "trojan_unicode_findings": trojan,
        "secret_findings": secrets_hit,
        "self_containment_violations": ext_paths,
        "bom_manifest_violations": bom_manifests,
        "verdict": "PASS" if ok else "BLOCKED",
    }
    return (0 if ok else 1), report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SMard Deterministic Protocol v1.0 Gatekeeper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_wt = sub.add_parser("audit-worktree", help="Audit worktree self-containment, BOM manifests, secrets, and Trojan Unicode")
    p_wt.add_argument("--root", type=pathlib.Path, default=WORKTREE_ROOT)

    p_bd = sub.add_parser("verify-bundle", help="Deterministically evaluate a PR evidence bundle JSON")
    p_bd.add_argument("bundle_json", type=pathlib.Path)

    p_dg = sub.add_parser("digest", help="Print exact-byte SHA-256, encoding, and EOL of files")
    p_dg.add_argument("files", nargs="+", type=pathlib.Path)

    args = parser.parse_args(argv)
    if args.cmd == "audit-worktree":
        rc, rep = audit_worktree_hygiene(args.root.resolve())
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return rc
    if args.cmd == "verify-bundle":
        try:
            data = strict_loads_json_bytes(args.bundle_json.read_bytes())
        except Exception as exc:
            print(json.dumps({"exit_code": 1, "verdict": "DENY", "errors": [f"ERR_INVALID_JSON_WIRE: {exc}"]}, indent=2))
            return 1
        rc, errs = evaluate_pr_bundle(data)
        print(json.dumps({"exit_code": rc, "verdict": "ALLOW" if rc == 0 else "DENY", "errors": errs}, indent=2))
        return rc
    if args.cmd == "digest":
        out = {str(f): exact_file_digest(f) for f in args.files}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
