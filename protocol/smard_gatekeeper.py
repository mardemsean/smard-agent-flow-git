#!/usr/bin/env python3
"""
SMard Deterministic Protocol v1.0 — Core Gatekeeper & Single-Engine OPA Verifier (smard_gatekeeper.py).

Remediated architecture:
1. Single policy decision authority (`OPA v1.23.0`):
   - Retires competing Python/Cedar business-rule evaluators from production admission.
   - Enforces a 3-stage fail-closed linear pipeline:
     Stage 1: Strict RFC-8259 / I-JSON wire parser (`strict_loads_json_bytes`: forbids all float/exponent
              tokens, enforces `|int| <= 2^53 - 1`, rejects duplicate keys, NULs, unpaired surrogates,
              and UTF-16/UTF-32 BOMs).
     Stage 2: Self-contained Draft 2020-12 JSON Schema (`protocol/policy/smard_pr_bundle_2020_12.schema.json`)
              with strict `int` type checking, zero external URN `$ref`s, offline `referencing.Registry`,
              and NFC+NFKC Unicode normalization check on `changed_files`.
     Stage 3: `opa eval --strict --strict-builtin-errors --fail --capabilities capabilities.hermetic.json`
              loaded from `--trusted-root` (protected base branch), plus optional live Git repository
              cross-verification (`--repo` + `--base-ref`).
2. Fail-closed Worktree & Candidate-Tree Blob Hygiene (`audit-worktree`):
   - Checks Git exit codes (`!= 0` -> `BLOCKED`), uses NUL-delimited `-z` with `-c core.quotePath=false`,
     decodes filenames strictly as UTF-8 (`ERR_NON_UTF8_FILENAME`), blocks `120000` symlinks, `160000`
     gitlinks, and Windows NTFS junctions (`is_junction`), scans both candidate/staged Git blobs and
     working-tree files, detects 4-byte UTF-32 BOMs before 2-byte UTF-16 BOMs, scans dotfiles (`.env`,
     `CODEOWNERS`) and `tests/` without blanket self-containment exemptions, and reports exact
     `enumerated_files` vs `analyzed_files`.
3. Full 5-Surface Bidirectional Bridge Verifier (`verify-bridge`):
   - Rejects prohibited `.txt` files, enforces NTFS casefold collision checks, parses comment markers
     token-safely (`tokenize` for Python; string-aware comment scanner for TS/Rust/Pwsh/YAML), requires
     disjoint `impl` AND `verify` surface coverage, and verifies `seen:` ancestor SHA-256 digests.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import hmac
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tokenize
import unicodedata
from typing import Any

import jsonschema
import referencing

PROTOCOL_ROOT = pathlib.Path(__file__).resolve().parent
WORKTREE_ROOT = PROTOCOL_ROOT.parent
_ENVELOPE_HMAC_KEY = hashlib.sha256(b"SMARD-DETERMINISTIC-PROTOCOL-v1.0-ENVELOPE-SEAL").digest()

MAX_SAFE_INT: int = (2**53) - 1  # 9007199254740991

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
    ("PRIVATE_KEY_PEM", re.compile(r"\x2d{5}BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY\x2d{5}[\s\S]*?(?:\x2d{5}END (?:[A-Z0-9 ]+ )?PRIVATE KEY\x2d{5}|$)")),
    ("PGP_PRIVATE_KEY", re.compile(r"\x2d{5}BEGIN PGP PRIVATE KEY BLOCK\x2d{5}[\s\S]*?(?:\x2d{5}END PGP PRIVATE KEY BLOCK\x2d{5}|$)")),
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
    ".gitattributes",
    ".gitmodules",
    "capabilities.hermetic.json",
    "capabilities_hermetic.json",
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".gitlab/codeowners",
    ".gitea/codeowners",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".importlinter",
    "deny.toml",
    "rules.md",
    "methodology.md",
    "agents.md",
    "requirement-zero.md",
    "preflight-adr.md",
})
PROTECTED_FILENAMES: frozenset[str] = frozenset({
    ".gitattributes",
    ".gitmodules",
    "capabilities.hermetic.json",
    "capabilities_hermetic.json",
    "requirement-zero.md",
    "preflight-adr.md",
})

NTFS_SHORTNAME_SEG_RE = re.compile(r"^[a-z0-9_$#@!()'`^&{}%~-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&{}%~-]{1,3})?$")
WIN32_RESERVED_STEM_RE = re.compile(r"^(?:con|prn|aux|nul|conin\$|conout\$|clock\$|(?:com|lpt)(?:[0-9]|\u00b9|\u00b2|\u00b3))$")
NTFS_METADATA_STEM_RE = re.compile(r"^\$(?:mft|mftmirr|logfile|volume|attrdef|bitmap|boot|badclus|secure|upcase|extend|quota|objid|reparse)$")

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

CODE_SCAN_EXTS: frozenset[str] = frozenset({
    ".py", ".pyi", ".ps1", ".psm1", ".psd1", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts",
    ".rs", ".yml", ".yaml", ".json", ".jsonc", ".json5", ".toml", ".lock", ".rego", ".cedar", ".cedarschema",
    ".sh", ".bash", ".env", ".ini", ".cfg", ".conf", ".editorconfig", ".npmrc", ".xml", ".sql", ".graphql", ".proto",
})
DOC_SCAN_EXTS: frozenset[str] = frozenset({".md", ".cff"})
EXTENSIONLESS_TEXT_NAMES: frozenset[str] = frozenset({
    ".gitattributes", ".gitignore", ".gitmodules", ".importlinter", "codeowners", "dockerfile", "license",
})


def exact_file_digest(path: pathlib.Path) -> dict[str, Any]:
    """Compute exact-byte SHA-256 without EOL normalization, strictly validating UTF-8 encoding, BOM, and LF/CRLF."""
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
        enc = "UTF-16-OR-UTF-32-FORBIDDEN"
    else:
        body = raw[3:] if has_bom else raw
        try:
            body.decode("utf-8", errors="strict")
            enc = "UTF-8-BOM" if has_bom else "UTF-8"
        except UnicodeDecodeError:
            enc = "INVALID-UTF8"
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
        "encoding": enc,
        "eol": eol,
    }


def canonical_text_sha256(text: str) -> str:
    """Canonical text SHA-256 invariant to UTF-8 BOM and CRLF vs LF."""
    cleaned = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _is_emoji_codepoint(cp: int) -> bool:
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2194 <= cp <= 0x21AA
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
                findings.append({"source": source_name, "offset": idx, "codepoint": f"U+{cp:04X}", "kind": kind})
                break
    return findings


_MARKED_PLACEHOLDER_RE = re.compile(r"(?i)(?:EXAMPLE|DUMMY|PLACEHOLDER|REDACTED|FAKE_KEY|YOUR_TOKEN|SAMPLE_SECRET)")


def decode_text_with_bom_detection(raw_bytes: bytes) -> tuple[str, str]:
    """
    Decode UTF-32 LE/BE, UTF-16 LE/BE, or UTF-8 BOM bytes cleanly.
    Checks 4-byte UTF-32 BOMs BEFORE 2-byte UTF-16 BOMs so b'\\xff\\xfe\\x00\\x00' is never
    mis-decoded as UTF-16LE with injected NUL codepoints.
    """
    if raw_bytes.startswith(b"\xff\xfe\x00\x00"):
        return raw_bytes[4:].decode("utf-32-le", errors="replace"), "utf-32-le"
    if raw_bytes.startswith(b"\x00\x00\xfe\xff"):
        return raw_bytes[4:].decode("utf-32-be", errors="replace"), "utf-32-be"
    if raw_bytes.startswith(b"\xff\xfe"):
        return raw_bytes[2:].decode("utf-16-le", errors="replace"), "utf-16-le"
    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes[2:].decode("utf-16-be", errors="replace"), "utf-16-be"
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig", errors="replace"), "utf-8-bom"
    return raw_bytes.decode("utf-8"), "utf-8"


def _is_marked_placeholder(token: str) -> bool:
    return bool(_MARKED_PLACEHOLDER_RE.search(token))


def scan_secrets(text: str, source_name: str = "<memory>") -> list[dict[str, str]]:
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
    ext = pathlib.PurePosixPath(source_name.replace("\\", "/")).suffix.lower()
    kept: list[str] = []
    for line in text.splitlines():
        s = line.lstrip()
        if ext in {".py", ".ps1", ".psm1", ".psd1", ".yml", ".yaml", ".toml", ".rego"} and s.startswith("#"):
            continue
        if ext in {".ts", ".tsx", ".js", ".mjs", ".rs", ".cedar"} and s.startswith("//"):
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
    """Exact 1:1 parity with `smard_pr_gate.rego` `fold_unicode` and Windows 11 NTFS `$UpCase`."""
    s_greek = s.replace("\u03a3", "\u03c3").replace("\u03c2", "\u03c3")
    s0 = s_greek.replace("\u0130", "i").replace("\ua7ce", "g").replace("\ua7d2", "r").replace("\ua7d4", "s")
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
    r"""
    Exact 1:1 parity with `protocol/policy/smard_pr_gate.rego` path validator:
    rejects control chars, NTFS wildcards, ADS ':', URL-encoded traps, stealth/BiDi (`\p{Cf}` incl. U+061C),
    combining marks (NFD), fullwidth compatibility forms, leading/trailing/repeated slashes,
    leading/trailing spaces or trailing dots, Win32 reserved devices (`CON`, `CONIN$`, `CLOCK$`, `COM0..9¹²³`),
    NTFS metadata stems (`$Mft`, `$BitMap`), and 8.3 shortnames (`PROTOC~1`, `{ABCDE~1`).
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "", True
    if not unicodedata.is_normalized("NFC", rel_path) or not unicodedata.is_normalized("NFKC", rel_path):
        return "", True
    if re.search(r'[\x00-\x1f\x7f<>:"|?*]', rel_path):
        return "", True
    if re.search(r"(?i)%(?:25)?(?:2e|2f|5c|00|3a|20|7e)", rel_path):
        return "", True
    for ch in rel_path:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if cat in {"Cc", "Cf", "Zl", "Zp", "Mn", "Mc", "Me", "Co"}:
            return "", True
        if (
            cp in {0x00A0, 0x034F, 0x1680, 0x180E, 0x202F, 0x205F, 0x2800, 0x3000, 0x3002, 0x3164, 0xFFFD}
            or (0x115F <= cp <= 0x1160)
            or (0x17B4 <= cp <= 0x17B5)
            or (0x2000 <= cp <= 0x200A)
            or (0x2024 <= cp <= 0x2026)
            or (0xFB00 <= cp <= 0xFB06)
            or (0xFE00 <= cp <= 0xFE0F)
            or (0xFF00 <= cp <= 0xFFEF)
            or (0xE0000 <= cp <= 0xE01EF)
        ):
            return "", True

    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or "//" in norm:
        return "", True

    cleaned_parts: list[str] = []
    suspicious = False
    for seg in norm.split("/"):
        if seg in {"", ".", ".."} or seg.startswith(" "):
            return "", True
        folded = _fold_unicode_rego_compatible(seg)
        ntfs_clean = folded.rstrip(" .")
        if ntfs_clean != folded or not ntfs_clean:
            suspicious = True
        stem = ntfs_clean.split(".", 1)[0].rstrip(" ")
        if WIN32_RESERVED_STEM_RE.match(stem) or NTFS_METADATA_STEM_RE.match(stem) or _is_true_ntfs_shortname_seg(ntfs_clean):
            suspicious = True
        cleaned_parts.append(ntfs_clean)

    return "/".join(cleaned_parts), suspicious


def is_protected_path_ntfs_safe(rel_path: str) -> bool:
    canon, suspicious = canonicalize_repo_path_ntfs(rel_path)
    if suspicious or not canon:
        return True
    if canon in PROTECTED_EXACT:
        return True
    if canon.endswith((".rego", ".cedar", ".cedarschema")):
        return True
    fname = canon.rsplit("/", 1)[-1]
    if fname in PROTECTED_FILENAMES or fname.startswith(".dependency-cruiser."):
        return True
    return any(canon == pref.rstrip("/") or canon.startswith(pref) for pref in PROTECTED_PREFIXES)


# ---------------------------------------------------------------------------
# Python 3.14 Canonical AST SHA-256 Anchor & Layer/Dynamic Scanner (v3)
# ---------------------------------------------------------------------------

_DANGEROUS_BUILTINS: frozenset[str] = frozenset({"__import__", "eval", "exec", "compile"})
_DANGEROUS_MODULES: frozenset[str] = frozenset({
    "builtins", "importlib", "importlib.util", "importlib.machinery",
    "importlib._bootstrap", "importlib._bootstrap_external", "_frozen_importlib",
    "_frozen_importlib_external", "_imp", "pkgutil", "pydoc", "runpy",
    "operator", "zipimport", "code",
})
_ALWAYS_FORBIDDEN_REFLECTION_ATTRS: frozenset[str] = frozenset({
    "__import__", "__builtins__", "__subclasses__", "__globals__", "__loader__",
    "__spec__", "spec_from_file_location", "pythonapi", "f_builtins",
})
_DANGEROUS_MODULE_ATTRS: frozenset[str] = frozenset({
    "import_module", "__import__", "eval", "exec", "compile", "getattr",
    "locate", "resolve_name", "run_module", "run_path", "spec_from_file_location",
    "spec_from_loader", "SourceFileLoader", "ExtensionFileLoader", "SourcelessFileLoader",
    "LoadLibrary", "CDLL", "WinDLL", "OleDLL", "PyDLL", "cdll", "windll", "oledll",
    "pydll", "pythonapi", "LibraryLoader", "PYFUNCTYPE", "_getframe", "currentframe",
    "InteractiveInterpreter", "InteractiveConsole", "compile_command", "zipimporter",
})
_DANGEROUS_CTYPES_ATTRS: frozenset[str] = frozenset({
    "pythonapi", "PyDLL", "pydll", "CDLL", "cdll", "WinDLL", "windll", "OleDLL", "oledll", "LibraryLoader", "PYFUNCTYPE",
})
_SAFE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"keys"})
_SENSITIVE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"get", "pop", "setdefault"})
_DANGEROUS_SYS_MODULES_TARGETS: frozenset[str] = frozenset({
    "builtins", "importlib", "_imp", "_frozen_importlib", "_frozen_importlib_external",
    "ctypes", "code", "zipimport", "marshal", "runpy", "pkgutil", "pydoc",
})
_LOW_LEVEL_LOADERS_FULL: frozenset[str] = frozenset({
    "importlib.util.spec_from_file_location", "importlib.util.spec_from_loader",
    "importlib.util.module_from_spec", "importlib.machinery.SourceFileLoader",
    "importlib.machinery.ExtensionFileLoader", "importlib.machinery.SourcelessFileLoader",
    "pkgutil.resolve_name", "pydoc.locate", "runpy.run_module", "runpy.run_path",
    "zipimport.zipimporter", "code.InteractiveInterpreter", "code.InteractiveConsole",
    "code.compile_command", "sys._getframe", "inspect.currentframe",
    "_imp.create_builtin", "_imp.create_dynamic",
})
_NAMESPACE_CALLS: frozenset[str] = frozenset({"globals", "locals"})
_SENSITIVE_NAMESPACE_KEYS: frozenset[str] = frozenset({
    "__builtins__", "__import__", "eval", "exec", "compile", "importlib", "getattr", "ctypes",
})


def _is_typing_overload_decorator(dec: ast.expr) -> bool:
    return (isinstance(dec, ast.Name) and dec.id == "overload") or (
        isinstance(dec, ast.Attribute) and dec.attr == "overload"
    )


def _is_ellipsis_stmt(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


def _clean_symbol_body_for_hash_v3(body: list[ast.stmt], is_class: bool = False) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    for idx, stmt in enumerate(body):
        if idx == 0 and _is_docstring_stmt(stmt):
            continue
        if is_class and idx > 0 and _is_docstring_stmt(stmt) and isinstance(body[idx - 1], (ast.AnnAssign, ast.Assign, ast.TypeAlias)):
            continue
        if isinstance(stmt, ast.Pass) or _is_ellipsis_stmt(stmt):
            continue
        out.append(stmt)
    return out if out else [ast.Pass()]


def _decorator_role(dec: ast.expr, sym_leaf: str) -> str | None:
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
    leaf_hits = [(q, nodes) for q, nodes in collector.symbols.items() if q.rsplit(".", 1)[-1] == func_name]
    if len(leaf_hits) == 1:
        return leaf_hits[0]
    if len(leaf_hits) > 1:
        raise KeyError(f"Ambiguous unqualified symbol '{func_name}': matches {[q for q, _ in leaf_hits]}")
    raise KeyError(f"Symbol '{func_name}' not found in Python AST")


def canonical_python_function_ast_sha256(source: str, func_name: str) -> str:
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    collector = _QualnameCollectorV3()
    collector.visit(tree)

    resolved_qual, matches = _lookup_symbol_nodes(collector, func_name)
    sym_leaf = resolved_qual.rsplit(".", 1)[-1]
    non_overload = [
        n for n in matches
        if not (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_is_typing_overload_decorator(d) for d in n.decorator_list))
    ]
    effective = non_overload if non_overload else matches
    if len(effective) > 1 and not _is_legitimate_multi_def_family(effective, sym_leaf):
        raise ValueError(f"ERR_SHADOWED_DUPLICATE_SYMBOL: Multiple definitions of '{func_name}' in same scope")

    tree_copy = ast.parse(clean_src)
    copy_collector = _QualnameCollectorV3()
    copy_collector.visit(tree_copy)
    _, copy_matches = _lookup_symbol_nodes(copy_collector, func_name)
    non_ov_copy = [
        n for n in copy_matches
        if not (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_is_typing_overload_decorator(d) for d in n.decorator_list))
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


def _matches_forbidden_prefix(candidate: str, forbidden: tuple[str, ...]) -> bool:
    return any(candidate == bad or candidate.startswith(bad + ".") for bad in forbidden)


def _resolve_relative_module(current_module: str, level: int, mod: str | None, is_package_init: bool = False) -> tuple[str, bool]:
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
    __slots__ = ("safe_defs", "module_aliases", "dangerous_aliases", "sys_modules_aliases", "builtins_dict_aliases", "is_module")

    def __init__(self, *, is_module: bool = False) -> None:
        self.safe_defs: set[str] = set()
        self.module_aliases: dict[str, str] = {}
        self.dangerous_aliases: dict[str, str] = {}
        self.sys_modules_aliases: set[str] = set()
        self.builtins_dict_aliases: set[str] = set()
        self.is_module = is_module


class _PythonAstSecurityVisitorV3(ast.NodeVisitor):
    def __init__(self, module_name: str, norm_mod_name: str, is_package_init: bool, forbidden_layer_prefixes: tuple[str, ...], allow_dynamic_imports: bool) -> None:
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
        return any(name in frame.sys_modules_aliases for frame in reversed(self.scopes))

    def _is_builtins_dict_alias(self, name: str) -> bool:
        return any(name in frame.builtins_dict_aliases for frame in reversed(self.scopes))

    def _resolve_attr_chain(self, expr: ast.expr) -> tuple[str, str]:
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
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "vars" and len(expr.args) == 1:
            root, full = self._resolve_attr_chain(expr.args[0])
            return root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES
        return False

    def _is_namespace_dict_call(self, expr: ast.expr) -> bool:
        return isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in _NAMESPACE_CALLS and not self._is_safe_def(expr.func.id)

    def _is_module_receiver(self, expr: ast.expr) -> tuple[bool, str]:
        if isinstance(expr, ast.Name):
            if expr.id in {"builtins", "__builtins__"}:
                return True, expr.id
            mod = self._get_module_alias(expr.id)
            return (True, mod) if mod is not None else (False, "")
        if isinstance(expr, ast.Attribute):
            root, full = self._resolve_attr_chain(expr)
            if root:
                return True, full
        if isinstance(expr, ast.Subscript) and self._is_sys_modules_expr(expr.value):
            return True, "sys.modules"
        return False, ""

    def _bind_from_value(self, target_name: str, value: ast.expr) -> None:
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
            if root in _DANGEROUS_MODULES or full in _DANGEROUS_MODULES or (root == "ctypes" and value.attr in _DANGEROUS_CTYPES_ATTRS):
                self.cur.dangerous_aliases[target_name] = full
                return
        elif self._is_builtins_or_dangerous_dict_expr(value):
            self.cur.builtins_dict_aliases.add(target_name)
            return
        if target_name in _DANGEROUS_BUILTINS:
            self.cur.safe_defs.add(target_name)

    def _bind_assignment_target(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self._bind_from_value(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for t_el, v_el in zip(target.elts, value.elts):
                self._bind_assignment_target(t_el, v_el)

    def _check_sys_modules_key(self, key_node: ast.expr, lineno: int, label: str) -> None:
        if self.allow_dynamic:
            return
        if isinstance(key_node, ast.Name) and key_node.id == "__name__":
            return
        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
            mod_key = key_node.value
            if _matches_forbidden_prefix(mod_key, self.forbidden):
                self.layer_errors.append(f"{self.module_name}:{lineno} {label} accesses forbidden layer '{mod_key}'")
            elif mod_key in _DANGEROUS_SYS_MODULES_TARGETS or mod_key.startswith(("importlib.", "_frozen_importlib")):
                self.dynamic_errors.append(f"{self.module_name}:{lineno} {label} accesses restricted module '{mod_key}'")
            return
        self.dynamic_errors.append(f"{self.module_name}:{lineno} dynamic non-literal {label} lookup")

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
                    self.layer_errors.append(f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}', '{pkg_val}') violates layer")
            else:
                self.dynamic_errors.append(f"{self.module_name}:{call_node.lineno} relative {label}('{target_mod}') without literal package")
            return
        if _matches_forbidden_prefix(target_mod, self.forbidden):
            self.layer_errors.append(f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') violates layer")
        elif target_mod in _DANGEROUS_SYS_MODULES_TARGETS or target_mod.startswith(("importlib.", "_frozen_importlib")):
            self.dynamic_errors.append(f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') loads restricted module")

    def _check_getattr_call(self, node: ast.Call, outer_call: ast.Call | None = None) -> None:
        recv_is_mod, base_m = self._is_module_receiver(node.args[0]) if len(node.args) >= 1 else (False, "")
        ok_attr, attr_val = _extract_str_arg(node, 1, ())
        if not ok_attr:
            if recv_is_mod or any(isinstance(a, ast.Starred) for a in node.args):
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} non-literal getattr() on module/starred")
            return
        if attr_val in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS:
            self.dynamic_errors.append(f"{self.module_name}:{node.lineno} getattr() reflection on '{attr_val}'")
            return
        if recv_is_mod:
            if attr_val in _DANGEROUS_MODULE_ATTRS:
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} getattr() on module '{base_m}' for '{attr_val}'")
                return
            cand_m = f"{base_m}.{attr_val}".strip(".")
            if _matches_forbidden_prefix(cand_m, self.forbidden):
                self.layer_errors.append(f"{self.module_name}:{node.lineno} getattr() accesses forbidden submodule '{cand_m}'")
            return
        if attr_val == "import_module" and outer_call is not None:
            ok_arg0, arg0_val = _extract_str_arg(outer_call, 0, ("name",))
            if (ok_arg0 and _matches_forbidden_prefix(arg0_val, self.forbidden)) or self._imported_importlib:
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} invoked getattr(..., 'import_module')()")

    def visit_Module(self, node: ast.Module) -> None:
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._module_top_defs.setdefault(stmt.name, stmt.lineno)
        for stmt in node.body:
            self.visit(stmt)

    def _visit_function_common(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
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
        self.cur.safe_defs.add(node.name)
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
            as_name = alias.asname if alias.asname else alias.name.split(".", 1)[0]
            bound_mod = alias.name if alias.asname else as_name
            self.cur.module_aliases[as_name] = bound_mod
            if alias.name == "importlib" or alias.name.startswith("importlib."):
                self._imported_importlib = True
            if _matches_forbidden_prefix(alias.name, self.forbidden):
                self.layer_errors.append(f"{self.module_name}:{node.lineno} imports forbidden '{alias.name}'")
            elif not self.allow_dynamic and alias.name in {
                "importlib._bootstrap", "importlib._bootstrap_external", "_frozen_importlib", "_frozen_importlib_external", "_imp",
            }:
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} imports internal loader '{alias.name}'")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        resolved_base, escaped = _resolve_relative_module(self.norm_mod_name, node.level, node.module, self.is_package_init)
        if escaped:
            self.layer_errors.append(f"{self.module_name}:{node.lineno} relative import escapes package root")
        if resolved_base and _matches_forbidden_prefix(resolved_base, self.forbidden):
            self.layer_errors.append(f"{self.module_name}:{node.lineno} from-imports forbidden '{resolved_base}'")
        else:
            for alias in node.names:
                if alias.name == "*":
                    if any(bad.startswith(resolved_base + ".") for bad in self.forbidden if resolved_base):
                        self.layer_errors.append(f"{self.module_name}:{node.lineno} wildcard 'from {resolved_base} import *' exposes forbidden sublayer")
                    elif not self.allow_dynamic and resolved_base in _DANGEROUS_MODULES | {"ctypes"}:
                        self.dynamic_errors.append(f"{self.module_name}:{node.lineno} wildcard import from sensitive module '{resolved_base}'")
                    continue
                full_cand = f"{resolved_base}.{alias.name}".strip(".") if resolved_base else alias.name
                if _matches_forbidden_prefix(full_cand, self.forbidden):
                    self.layer_errors.append(f"{self.module_name}:{node.lineno} from-imports forbidden submodule '{full_cand}'")
        if resolved_base == "importlib" or resolved_base.startswith("importlib."):
            self._imported_importlib = True
        for alias in node.names:
            if alias.name == "*":
                continue
            local_nm = alias.asname or alias.name
            if resolved_base == "builtins" and alias.name in (*_DANGEROUS_BUILTINS, "getattr"):
                self.cur.dangerous_aliases[local_nm] = f"builtins.{alias.name}"
            elif resolved_base == "sys" and alias.name == "modules":
                self.cur.sys_modules_aliases.add(local_nm)
            elif resolved_base == "ctypes" and alias.name in _DANGEROUS_CTYPES_ATTRS:
                self.cur.dangerous_aliases[local_nm] = f"ctypes.{alias.name}"
                if not self.allow_dynamic and alias.name == "pythonapi":
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} imports ctypes.pythonapi C-API bridge")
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

    def visit_Name(self, node: ast.Name) -> None:
        if not self.allow_dynamic and isinstance(node.ctx, ast.Load) and node.id in _DANGEROUS_BUILTINS:
            if not self._is_safe_def(node.id):
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} references forbidden dynamic builtin '{node.id}'")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if not self.allow_dynamic:
            if node.attr in {"__builtins__", "__globals__", "__subclasses__", "f_builtins"}:
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} restricted reflection attribute '.{node.attr}'")
            else:
                root, full = self._resolve_attr_chain(node)
                if root == "ctypes" and (node.attr in _DANGEROUS_CTYPES_ATTRS or any(seg in _DANGEROUS_CTYPES_ATTRS for seg in full.split(".")[1:])):
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} restricted ctypes native bridge '{full}'")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if not self.allow_dynamic:
            if self._is_builtins_or_dangerous_dict_expr(node.value):
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} subscript reflection on builtins/module namespace")
            elif self._is_sys_modules_expr(node.value):
                self._check_sys_modules_key(node.slice, node.lineno, "sys.modules[]")
            elif self._is_namespace_dict_call(node.value):
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    if node.slice.value in _SENSITIVE_NAMESPACE_KEYS:
                        self.dynamic_errors.append(f"{self.module_name}:{node.lineno} namespace reflection '{node.slice.value}'")
                else:
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} non-literal globals()/locals() subscript")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self.allow_dynamic:
            self.generic_visit(node)
            return
        func = node.func
        if isinstance(func, ast.Call):
            inner_func = func.func
            if isinstance(inner_func, ast.Name) and inner_func.id == "getattr" and not self._is_safe_def("getattr"):
                self._check_getattr_call(func, outer_call=node)
                self._safe_call_arg_node_ids.add(id(func))
        unwrapped = func.value if isinstance(func, ast.NamedExpr) else func
        if isinstance(unwrapped, ast.Name):
            fname = unwrapped.id
            mapped = self._get_dangerous_alias(fname)
            if mapped:
                if mapped.endswith(".import_module"):
                    self._check_import_module_call(node, mapped)
                else:
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} calls dangerous alias '{fname}' -> '{mapped}'")
            elif fname == "getattr" and not self._is_safe_def("getattr") and id(node) not in self._safe_call_arg_node_ids:
                self._check_getattr_call(node)
        elif isinstance(unwrapped, ast.Attribute):
            attr = unwrapped.attr
            if self._is_sys_modules_expr(unwrapped.value):
                if attr in _SENSITIVE_SYS_MODULES_METHODS and node.args:
                    self._check_sys_modules_key(node.args[0], node.lineno, f"sys.modules.{attr}()")
                elif attr in {"values", "items"}:
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} sys.modules.{attr}() bulk reflection")
            elif self._is_builtins_or_dangerous_dict_expr(unwrapped.value) and attr in _SENSITIVE_SYS_MODULES_METHODS:
                self.dynamic_errors.append(f"{self.module_name}:{node.lineno} builtins/module dict .{attr}() reflection")
            else:
                resolved_root, full_call = self._resolve_attr_chain(unwrapped)
                if attr == "import_module" and resolved_root == "importlib":
                    self._check_import_module_call(node, full_call)
                elif attr == "__import__":
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} calls forbidden __import__()")
                elif resolved_root in {"builtins", "__builtins__"} and attr in {*_DANGEROUS_BUILTINS, "getattr"}:
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} calls '{full_call}()'")
                elif full_call in _LOW_LEVEL_LOADERS_FULL or attr in {"spec_from_file_location", "SourceFileLoader", "ExtensionFileLoader", "SourcelessFileLoader"}:
                    self.dynamic_errors.append(f"{self.module_name}:{node.lineno} low-level dynamic loader '{full_call or attr}()'")
        self.generic_visit(node)


def scan_python_ast_violations(
    source: str,
    module_name: str,
    forbidden_layer_prefixes: tuple[str, ...] = (),
    allow_dynamic_imports: bool = False,
    is_package_init: bool | None = None,
) -> dict[str, list[str]]:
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


# ---------------------------------------------------------------------------
# External Evidence Quarantine Envelope & IFC Sink Guard
# ---------------------------------------------------------------------------

def _sanitize_header_attr(val: str, field_name: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"ERR_INVALID_HEADER_FIELD: {field_name} must be str")
    stripped, _ = strip_all_stealth_unicode(val)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in stripped):
        raise ValueError(f"ERR_HEADER_INJECTION: control character in {field_name}")
    return stripped.replace("\\", "\\\\").replace('"', '\\"').replace("[", "(").replace("]", ")")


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
    r"\[\s*(?:/\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e|(?-i:E\s*V\s*I\s*D\s*E\s*N\s*C\s*E)|e\s*v\s*i\s*d\s*e\s*n\s*c\s*e(?![A-Za-z0-9_]))",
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
    vcs_type: str = "git",
) -> dict[str, Any]:
    if vcs_type not in {"git", "git_dirty_snapshot", "nongit_snapshot"}:
        raise ValueError(f"ERR_INVALID_VCS_TYPE: unsupported vcs_type {vcs_type!r}")
    if not isinstance(revision_sha40, str) or not re.fullmatch(r"[0-9a-f]{40}", revision_sha40):
        raise ValueError("ERR_UNPINNED_EXTERNAL_REF: revision_sha40 must be an exact 40-char lowercase hex SHA")
    if nonce_hex is None:
        nonce = secrets.token_hex(16)
    else:
        if not isinstance(nonce_hex, str) or len(nonce_hex) % 2 != 0 or not re.fullmatch(r"[0-9a-f]{32,64}", nonce_hex) or len(set(nonce_hex)) < 4:
            raise ValueError("ERR_WEAK_NONCE: nonce must be even-length 32..64 lowercase hex with sufficient entropy")
        nonce = nonce_hex

    safe_repo = _sanitize_header_attr(repository, "repository")
    safe_path = _sanitize_header_attr(path, "path")
    safe_sym = _sanitize_header_attr(symbol, "symbol")
    safe_ts = _sanitize_header_attr(queried_at, "queried_at")
    safe_reason = _sanitize_header_attr(selection_reason, "selection_reason")

    sanitized, stripped_unicode = strip_all_stealth_unicode(raw_content)
    sanitized = _EVIDENCE_TAG_DEFANG_RE.sub("[ESCAPED_EVIDENCE_TAG", sanitized)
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
        "vcs_context": {"type": vcs_type, "repository": safe_repo, "revision_sha40": revision_sha40},
        "file_attribution": {"path": safe_path, "symbol": safe_sym},
        "queried_at": safe_ts,
        "selection_reason": safe_reason,
        "stripped_stealth_codepoints": stripped_unicode,
        "rendered_block": rendered,
    }
    env["envelope_mac"] = _compute_envelope_mac(env)
    return env


def enforce_ifc_sink_guard(value_meta: dict[str, Any], sink_name: str) -> None:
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
        raise PermissionError(f"ERR_UNTRUSTED_TAINTED_SINK: Blocked flow of non-trusted/non-executable data into sink '{sink_name}'")


# ---------------------------------------------------------------------------
# Stage 1 & Stage 2 & Stage 3: Single-Authority OPA v1.23.0 Bundle Evaluation
# ---------------------------------------------------------------------------

def strict_loads_json_bytes(raw_bytes: bytes) -> Any:
    """
    Strict RFC-8259 / I-JSON wire loader:
    - Rejects empty payloads, NUL bytes, UTF-16/UTF-32 BOMs, duplicate keys, NaN/Infinity,
      ALL floating-point/exponent tokens (`parse_float` forbidden), integers outside
      `[-2^53+1, 2^53-1]`, and unpaired UTF-16 surrogates (`U+D800..U+DFFF`).
    """
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("ERR_EMPTY_JSON_WIRE: Empty JSON payload")
    if b"\x00" in raw_bytes:
        raise ValueError("ERR_NULL_BYTE_JSON_WIRE: NUL byte forbidden in JSON wire")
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

    def _forbid_float(s: str) -> Any:
        raise ValueError(f"ERR_FLOAT_TOKEN_FORBIDDEN: Floating-point/exponent token '{s}' forbidden; use rational integers")

    def _strict_safe_int(s: str) -> int:
        val = int(s)
        if not (-MAX_SAFE_INT <= val <= MAX_SAFE_INT):
            raise ValueError(f"ERR_UNSAFE_INTEGER_RANGE: Integer '{s}' exceeds RFC-7493 safe range |x| <= 2^53-1")
        return val

    def _reject_surrogates_and_nul(obj: Any) -> None:
        if isinstance(obj, str):
            for ch in obj:
                cp = ord(ch)
                if cp == 0x0000 or 0xD800 <= cp <= 0xDFFF:
                    raise ValueError("ERR_UNPAIRED_SURROGATE: Unpaired UTF-16 surrogate or NUL forbidden")
        elif isinstance(obj, list):
            for item in obj:
                _reject_surrogates_and_nul(item)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _reject_surrogates_and_nul(k)
                _reject_surrogates_and_nul(v)

    parsed = json.loads(
        text,
        parse_constant=_no_nan_inf,
        parse_float=_forbid_float,
        parse_int=_strict_safe_int,
        object_pairs_hook=_no_dup_keys,
    )
    _reject_surrogates_and_nul(parsed)
    return parsed


def build_strict_schema_validator(schema_path: pathlib.Path | None = None) -> Any:
    resolved_schema = schema_path or (PROTOCOL_ROOT / "policy/smard_pr_bundle_2020_12.schema.json")
    schema_obj = json.loads(resolved_schema.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema_obj)

    def _is_strict_int(_checker: Any, instance: Any) -> bool:
        return type(instance) is int and (-MAX_SAFE_INT <= instance <= MAX_SAFE_INT)

    def _is_strict_bool(_checker: Any, instance: Any) -> bool:
        return type(instance) is bool

    type_checker = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine_many(
        {"integer": _is_strict_int, "boolean": _is_strict_bool}
    )
    StrictValidatorCls = jsonschema.validators.extend(jsonschema.Draft202012Validator, type_checker=type_checker)

    def _forbid_remote_ref(uri: str) -> Any:
        raise RuntimeError(f"ERR_EXTERNAL_SCHEMA_REF_FORBIDDEN: External URN/URL resolution blocked for '{uri}'")

    offline_registry = referencing.Registry(retrieve=_forbid_remote_ref)
    return StrictValidatorCls(schema_obj, registry=offline_registry)


_build_strict_schema_validator = build_strict_schema_validator


def resolve_opa_binary(explicit_opa: pathlib.Path | None = None) -> pathlib.Path | None:
    if explicit_opa is not None:
        return explicit_opa if explicit_opa.is_file() else None
    env_opa = os.environ.get("SMARD_OPA_BIN")
    if env_opa:
        p = pathlib.Path(env_opa)
        if p.is_file():
            return p
    found = shutil.which("opa") or shutil.which("opa.exe")
    return pathlib.Path(found) if found else None


def verify_opa_binary_digest(opa_path: pathlib.Path, trusted_root: pathlib.Path) -> tuple[bool, str]:
    """Verify OPA binary SHA-256 against `trusted_root/protocol/toolchain.lock.json` BEFORE execution."""
    lock_p = trusted_root / "protocol/toolchain.lock.json"
    if not lock_p.is_file():
        return False, f"ERR_MISSING_TOOLCHAIN_LOCK: {lock_p}"
    try:
        lock_obj = json.loads(lock_p.read_text(encoding="utf-8"))
        allowed_shas: set[str] = set()
        opa_core = lock_obj.get("core_tcb_tools", {}).get("opa", {})
        rel_digests = opa_core.get("release_digests_sha256", {}) if isinstance(opa_core, dict) else {}
        if isinstance(rel_digests, dict):
            for v in rel_digests.values():
                if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{64}", v.strip()):
                    allowed_shas.add(v.strip().lower())
        opa_legacy = lock_obj.get("cli_binaries", {}).get("opa", {})
        if isinstance(opa_legacy, dict):
            for k in ("sha256_windows_amd64", "sha256_linux_amd64"):
                v = opa_legacy.get(k)
                if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{64}", v.strip()):
                    allowed_shas.add(v.strip().lower())
        if not allowed_shas:
            return False, "ERR_EMPTY_PINNED_OPA_DIGESTS_IN_LOCKFILE"
        actual_sha = hashlib.sha256(opa_path.read_bytes()).hexdigest().lower()
        if actual_sha not in allowed_shas:
            return False, f"ERR_UNVERIFIED_OPA_BINARY_DIGEST: {opa_path.name} sha256={actual_sha} not in {sorted(allowed_shas)}"
        return True, actual_sha
    except Exception as exc:
        return False, f"ERR_OPA_DIGEST_CHECK_FAILED: {exc}"


def verify_bundle_with_opa(
    raw_json_bytes: bytes,
    *,
    trusted_root: pathlib.Path = WORKTREE_ROOT,
    opa_bin: pathlib.Path | None = None,
    repo_root: pathlib.Path | None = None,
    base_ref: str | None = None,
    expected_repo: str | None = None,
    expected_base_sha40: str | None = None,
    expected_head_sha40: str | None = None,
    verify_opa_lock_digest: bool = True,
) -> tuple[int, list[str]]:
    """
    Execute the 3-stage fail-closed verification pipeline:
    1. Strict Wire Guard (`strict_loads_json_bytes`)
    2. Self-Contained Draft 2020-12 Schema + NFC/NFKC Path Check
    3. Sole Policy Engine: `opa eval --strict --strict-builtin-errors --fail --capabilities ...`
       with pre-exec OPA SHA-256 lockfile verification and independent Git/channel bindings.
    """
    try:
        bundle = strict_loads_json_bytes(raw_json_bytes)
    except Exception as exc:
        return 1, [f"ERR_INVALID_JSON_WIRE: {exc}"]

    if not isinstance(bundle, dict):
        return 1, ["ERR_MALFORMED_BUNDLE: Root bundle must be a JSON object."]

    schema_path = trusted_root / "protocol/policy/smard_pr_bundle_2020_12.schema.json"
    rego_path = trusted_root / "protocol/policy/smard_pr_gate.rego"
    caps_path = trusted_root / "protocol/policy/capabilities.hermetic.json"
    for req_p in (schema_path, rego_path, caps_path):
        if not req_p.is_file():
            return 1, [f"ERR_MISSING_TRUSTED_POLICY_ARTIFACT: {req_p}"]

    # Stage 2: Self-contained JSON Schema + NFC/NFKC path check
    schema_errors: list[str] = []
    try:
        validator = _build_strict_schema_validator(schema_path)
        for err in validator.iter_errors(bundle):
            loc = ".".join(str(p) for p in err.absolute_path) or "<root>"
            schema_errors.append(f"ERR_JSON_SCHEMA ({loc}): {err.message}")
    except Exception as exc:
        return 1, [f"ERR_SCHEMA_ENGINE_FAILURE: {exc}"]

    cf_raw = bundle.get("changed_files")
    if isinstance(cf_raw, list):
        for item in cf_raw:
            if isinstance(item, str):
                if not unicodedata.is_normalized("NFC", item) or not unicodedata.is_normalized("NFKC", item):
                    schema_errors.append(
                        f"ERR_PATH_NON_NFC_OR_NFKC: Path '{item}' violates canonical NFC/NFKC normalization."
                    )

    # Independent channel & live Git cross-verification
    git_errors: list[str] = []
    prov = bundle.get("bundle_provenance", {}) if isinstance(bundle.get("bundle_provenance"), dict) else {}
    cand_sha = str(bundle.get("candidate_tree_commit_sha40", "")).lower()
    base_sha = str(prov.get("base_commit_sha40", "")).lower()
    tree_sha = str(prov.get("candidate_tree_sha40", "")).lower()

    if expected_repo is not None and prov.get("repository") != expected_repo:
        git_errors.append(f"ERR_EXPECTED_REPOSITORY_MISMATCH: bundle={prov.get('repository')!r} != expected={expected_repo!r}")
    if expected_base_sha40 is not None and base_sha != expected_base_sha40.strip().lower():
        git_errors.append(f"ERR_EXPECTED_BASE_SHA_MISMATCH: bundle={base_sha!r} != expected={expected_base_sha40.strip().lower()!r}")
    if expected_head_sha40 is not None and cand_sha != expected_head_sha40.strip().lower():
        git_errors.append(f"ERR_EXPECTED_HEAD_SHA_MISMATCH: bundle={cand_sha!r} != expected={expected_head_sha40.strip().lower()!r}")

    if repo_root is not None:
        if base_ref is not None:
            p_base = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{base_ref}^{{commit}}"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            if p_base.returncode != 0:
                git_errors.append(f"ERR_INVALID_BASE_REF: Cannot resolve base_ref '{base_ref}' in Git.")
            elif p_base.stdout.strip().lower() != base_sha:
                git_errors.append(
                    f"ERR_BASE_COMMIT_MISMATCH: bundle base '{base_sha}' != resolved '{p_base.stdout.strip().lower()}'."
                )

        p_cand = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{cand_sha}^{{commit}}"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        if p_cand.returncode != 0:
            git_errors.append(f"ERR_UNKNOWN_GIT_COMMIT: Candidate commit '{cand_sha}' does not exist in repository.")
        else:
            p_tree = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{cand_sha}^{{tree}}"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            if p_tree.returncode != 0 or p_tree.stdout.strip().lower() != tree_sha:
                git_errors.append("ERR_CANDIDATE_TREE_MISMATCH: candidate_tree_sha40 does not match commit^{tree}.")

            p_bchk = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{base_sha}^{{commit}}"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            if p_bchk.returncode != 0:
                git_errors.append(f"ERR_UNKNOWN_BASE_COMMIT: Base commit '{base_sha}' does not exist in repository.")
            else:
                p_diff = subprocess.run(
                    [
                        "git", "-C", str(repo_root), "-c", "core.quotePath=false",
                        "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", base_sha, cand_sha,
                    ],
                    capture_output=True, check=False,
                )
                if p_diff.returncode != 0:
                    git_errors.append("ERR_GIT_DIFF_TREE_FAILED: Failed computing diff-tree between base and candidate.")
                else:
                    actual_cf: list[str] = []
                    for entry in p_diff.stdout.split(b"\x00"):
                        if entry:
                            try:
                                actual_cf.append(entry.decode("utf-8"))
                            except UnicodeDecodeError:
                                git_errors.append(f"ERR_NON_UTF8_FILENAME_IN_DIFF: {entry.hex()}")
                    if sorted(actual_cf) != sorted(cf_raw if isinstance(cf_raw, list) else []):
                        git_errors.append("ERR_CHANGED_FILES_GIT_MISMATCH: bundle changed_files diverges from Git diff-tree.")

        man_file = trusted_root / "protocol/release-manifest.json"
        if man_file.is_file():
            actual_man_sha = hashlib.sha256(man_file.read_bytes()).hexdigest()
            if prov.get("policy_manifest_sha256") != actual_man_sha:
                git_errors.append(
                    f"ERR_POLICY_MANIFEST_DIGEST_MISMATCH: bundle={prov.get('policy_manifest_sha256')} != trusted={actual_man_sha}"
                )

    # Stage 3: OPA v1.23.0 Sole Decision Authority (with pre-exec SHA-256 check)
    resolved_opa = resolve_opa_binary(opa_bin)
    if resolved_opa is None:
        return 1, sorted(set([*schema_errors, *git_errors, "ERR_OPA_BINARY_UNAVAILABLE: OPA CLI required for fail-closed decision."]))

    if verify_opa_lock_digest and (trusted_root / "protocol/toolchain.lock.json").is_file():
        ok_opa, opa_err = verify_opa_binary_digest(resolved_opa, trusted_root)
        if not ok_opa:
            return 1, sorted(set([*schema_errors, *git_errors, opa_err]))

    canonical_json = json.dumps(bundle, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    try:
        proc = subprocess.run(
            [
                str(resolved_opa),
                "eval",
                "--strict",
                "--strict-builtin-errors",
                "--fail",
                "--capabilities",
                str(caps_path),
                "--format",
                "json",
                "-d",
                str(rego_path),
                "-I",
                "data.smard.protocol.v1.decision",
            ],
            input=canonical_json,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
    except Exception as exc:
        return 1, sorted(set([*schema_errors, *git_errors, f"ERR_OPA_EXECUTION_ERROR: {exc}"]))

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return 1, sorted(set([*schema_errors, *git_errors, f"ERR_OPA_EVAL_FAILED (rc={proc.returncode}): {detail[:300]}"]))

    try:
        opa_out = json.loads(proc.stdout)
        exprs = opa_out.get("result", [{}])[0].get("expressions", [])
        if len(exprs) != 1 or not isinstance(exprs[0].get("value"), dict):
            return 1, sorted(set([*schema_errors, *git_errors, "ERR_OPA_UNDEFINED_DECISION: Decision expression missing or undefined."]))
        dec_val = exprs[0]["value"]
    except Exception as exc:
        return 1, sorted(set([*schema_errors, *git_errors, f"ERR_OPA_OUTPUT_PARSE_ERROR: {exc}"]))

    opa_allow = dec_val.get("allow") is True
    opa_denies = [str(m) for m in dec_val.get("deny", [])] if isinstance(dec_val.get("deny"), list) else ["ERR_OPA_MALFORMED_DENY_SET"]
    all_errors = sorted(set([*schema_errors, *git_errors, *opa_denies]))
    if not opa_allow or all_errors:
        if not all_errors:
            all_errors = ["ERR_POLICY_DEFAULT_DENY: OPA allow evaluated to false."]
        return 1, all_errors
    return 0, []


def admit_pr(
    *,
    trusted_root: pathlib.Path,
    candidate_repo: pathlib.Path,
    expected_repo: str,
    expected_base_sha: str,
    expected_head_sha: str,
    mode: str = "production",
    dsse_attestation_path: pathlib.Path | None = None,
    ratification_sig_path: pathlib.Path | None = None,
    root_policy_sig_path: pathlib.Path | None = None,
    opa_bin: pathlib.Path | None = None,
    out_bundle_path: pathlib.Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """
    End-to-end authenticated PR admission orchestrator (`A1` & `A2`):
    `trusted base/HEAD channel -> verified TCB -> authenticated collectors -> attestation checks -> OPA decision`.
    - In `mode="production"` (default): forbids `trusted_root == candidate_repo`, requires ratified TCB
      with detached Operator signature and non-empty Zone-2 & Zone-3 keys (`ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED`
      otherwise), verifies OPA binary digest, builds the authenticated bundle from `trusted_root` collectors,
      and evaluates OPA (`ADMISSION_ALLOW` vs `ADMISSION_DENY`).
    - In `mode="proposal-check"`: allows isolated proposal simulation (`admission_authorized` is ALWAYS `False`
      and NEVER emits `ADMISSION_ALLOW`).
    """
    if mode not in {"production", "proposal-check"}:
        return 2, {
            "exit_code": 2,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_INVALID_ADMISSION_MODE: {mode!r}"],
        }

    if not re.fullmatch(r"[0-9a-f]{40}", expected_base_sha.strip().lower()):
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_INVALID_EXPECTED_BASE_SHA: {expected_base_sha!r}"],
        }
    if not re.fullmatch(r"[0-9a-f]{40}", expected_head_sha.strip().lower()):
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_INVALID_EXPECTED_HEAD_SHA: {expected_head_sha!r}"],
        }

    if not trusted_root.exists() or not trusted_root.is_dir():
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_MISSING_TRUSTED_ROOT: {trusted_root}"],
        }
    if not candidate_repo.exists() or not candidate_repo.is_dir():
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_MISSING_CANDIDATE_REPO: {candidate_repo}"],
        }

    trusted_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(trusted_root)))
    cand_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(candidate_repo)))

    if mode == "production" and trusted_real == cand_real:
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_BLOCKED_SELF_CERTIFICATION",
            "admission_authorized": False,
            "mode": mode,
            "errors": ["ERR_CANDIDATE_AS_TRUSTED_ROOT_FORBIDDEN: Production admission cannot load TCB/verifiers from candidate checkout."],
        }

    if not (trusted_real / "protocol/release-manifest.json").is_file():
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED",
            "admission_authorized": False,
            "mode": mode,
            "errors": [
                "ERR_BOOTSTRAP_TCB_ABSENT_ON_BASE: Protected base does not yet contain ratified protocol/release-manifest.json; candidate self-certification is forbidden."
            ],
        }

    import verify_attestation as va
    import build_evidence_bundle as beb

    man_res = va.verify_tcb_release_manifest(
        trusted_real,
        require_operator_signature=(mode == "production"),
    )
    if not man_res.ok:
        verdict_code = (
            "ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED"
            if any(
                "ERR_NO_AUTHORIZED_OPERATOR_KEYS" in e
                or "ERR_MISSING_DETACHED_OPERATOR_SIGNATURE" in e
                or "ERR_RECEIPT_NOT_RATIFIED" in e
                for e in man_res.errors
            )
            else "ADMISSION_BLOCKED_TCB_INTEGRITY"
        )
        return 1, {
            "exit_code": 1,
            "verdict": verdict_code,
            "admission_authorized": False,
            "mode": mode,
            "errors": man_res.errors,
        }

    tp_path = trusted_real / "protocol/trust/trust-policy.json"
    try:
        tp_obj = json.loads(tp_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_BLOCKED_TCB_INTEGRITY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_TRUST_POLICY_READ_FAILED: {exc}"],
        }

    if mode == "production":
        z2_cfg = tp_obj.get("trust_zones", {}).get("zone_2_ephemeral_ci", {})
        z2_keys = z2_cfg.get("authorized_ci_ed25519_public_keys_hex", [])
        z3_keys = tp_obj.get("trust_zones", {}).get("zone_3_operator_sovereign", {}).get("authorized_public_keys_openssh", [])
        req_oidc = bool(z2_cfg.get("require_oidc_jwt", False))
        oidc_jwks = z2_cfg.get("oidc_jwks", [])
        if not z2_keys or not z3_keys or (req_oidc and not oidc_jwks):
            return 1, {
                "exit_code": 1,
                "verdict": "ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED",
                "admission_authorized": False,
                "mode": mode,
                "errors": [
                    "ERR_BOOTSTRAP_TRUST_ROOTS_UNCONFIGURED: Zone-2 CI keys, Zone-3 Operator keys, and (when require_oidc_jwt=true) oidc_jwks must all be configured for production admission."
                ],
            }

    resolved_opa = resolve_opa_binary(opa_bin)
    if resolved_opa is None:
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": ["ERR_OPA_BINARY_UNAVAILABLE"],
        }
    ok_opa_sha, opa_sha_or_err = verify_opa_binary_digest(resolved_opa, trusted_real)
    if not ok_opa_sha:
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_BLOCKED_TCB_INTEGRITY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [opa_sha_or_err],
        }

    base_sha_norm = expected_base_sha.strip().lower()
    head_sha_norm = expected_head_sha.strip().lower()

    try:
        bundle = beb.assemble_authenticated_pr_bundle(
            repo_root=cand_real,
            trusted_root=trusted_real,
            repository_slug=expected_repo,
            base_ref=base_sha_norm,
            candidate_ref=head_sha_norm,
            trusted_verifier_origin="protected_base_branch" if mode == "production" else "pinned_trusted_root",
            builder_identity="smard_authenticated_admission_v2" if mode == "production" else "smard_proposal_check_v2",
            dsse_attestation_path=dsse_attestation_path,
            ratification_sig_path=ratification_sig_path,
            root_policy_sig_path=root_policy_sig_path,
        )
    except Exception as exc:
        return 1, {
            "exit_code": 1,
            "verdict": "ADMISSION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "errors": [f"ERR_BUNDLE_ASSEMBLY_FAILED: {exc}"],
        }

    raw_bundle_bytes = (json.dumps(bundle, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if out_bundle_path is not None:
        out_bundle_path.parent.mkdir(parents=True, exist_ok=True)
        out_bundle_path.write_bytes(raw_bundle_bytes)

    rc, errs = verify_bundle_with_opa(
        raw_bundle_bytes,
        trusted_root=trusted_real,
        opa_bin=resolved_opa,
        repo_root=cand_real,
        base_ref=base_sha_norm,
        expected_repo=expected_repo,
        expected_base_sha40=base_sha_norm,
        expected_head_sha40=head_sha_norm,
        verify_opa_lock_digest=True,
    )

    if mode == "proposal-check":
        return rc, {
            "exit_code": rc,
            "verdict": "PROPOSAL_SIMULATION_PASS_NOT_PRODUCTION_ALLOW" if rc == 0 else "PROPOSAL_SIMULATION_DENY",
            "admission_authorized": False,
            "mode": mode,
            "expected_repo": expected_repo,
            "expected_base_sha": base_sha_norm,
            "expected_head_sha": head_sha_norm,
            "tcb_manifest_sha256": man_res.manifest_sha256,
            "opa_binary_sha256": opa_sha_or_err,
            "surface_collectors": bundle.get("surface_collectors", {}),
            "errors": errs,
        }

    return rc, {
        "exit_code": rc,
        "verdict": "ADMISSION_ALLOW" if rc == 0 else "ADMISSION_DENY",
        "admission_authorized": (rc == 0),
        "mode": mode,
        "expected_repo": expected_repo,
        "expected_base_sha": base_sha_norm,
        "expected_head_sha": head_sha_norm,
        "tcb_manifest_sha256": man_res.manifest_sha256,
        "opa_binary_sha256": opa_sha_or_err,
        "surface_collectors": bundle.get("surface_collectors", {}),
        "errors": errs,
    }


# ---------------------------------------------------------------------------
# Full 5-Surface Bidirectional Bridge Coverage Verifier
# ---------------------------------------------------------------------------

_BRIDGE_MARKER_RE = re.compile(
    r"^\s*r\[(?P<kind>impl|verify)\s+(?P<id>[A-Za-z0-9_.-]+)(?:\+(?P<ver>[0-9]+))?\]\s*$"
)
_ALLOWED_BRIDGE_EXTS: frozenset[str] = frozenset({
    ".py", ".ts", ".tsx", ".rs", ".ps1", ".psm1", ".psd1", ".yml", ".yaml",
})


def _extract_comment_bodies_by_ext(content: str, ext: str) -> list[str]:
    """Extract genuine comment text without matching `#` or `//` inside string literals."""
    clean = content.lstrip("\ufeff")
    comments: list[str] = []
    if ext == ".py":
        try:
            for tok in tokenize.generate_tokens(io.StringIO(clean).readline):
                if tok.type == tokenize.COMMENT:
                    comments.append(tok.string.lstrip("#").strip())
        except (tokenize.TokenError, IndentationError, SyntaxError):
            return []
        return comments

    if ext in {".ps1", ".psm1", ".psd1", ".yml", ".yaml"}:
        for line in clean.splitlines():
            s = line.strip()
            if s.startswith("#"):
                comments.append(s.lstrip("#").strip())
        return comments

    if ext in {".ts", ".tsx", ".rs"}:
        for line in clean.splitlines():
            s = line.strip()
            if s.startswith("//"):
                comments.append(s[2:].strip())
        return comments

    return []


def verify_bridge_coverage(
    requirements: dict[str, int],
    surface_files: dict[str, str],
    ancestor_docs: dict[str, tuple[str, str]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """
    Deterministic 5-surface (.py/.ts/.rs/.ps1/.yml) bidirectional requirement coverage verifier:
    - Rejects prohibited `.txt` artifacts (`ERR_FORBIDDEN_TXT_ARTIFACT`) and unsupported extensions.
    - Rejects NTFS case-colliding paths across `surface_files` (`ERR_NTFS_CASEFOLD_COLLISION`).
    - Extracts `# r[impl ID+N]` and `# r[verify ID+N]` strictly from real comment tokens/lines.
    - Requires BOTH `impl` (in production code surfaces) AND `verify` (in disjoint test/workflow surfaces).
    - Optionally verifies `ancestor_docs` (`doc_path -> (content_str, expected_sha256_prefix)`).
    """
    impl_hits: dict[str, list[dict[str, Any]]] = {req_id: [] for req_id in requirements}
    verify_hits: dict[str, list[dict[str, Any]]] = {req_id: [] for req_id in requirements}
    stale_tags: list[dict[str, Any]] = []
    unknown_tags: list[dict[str, Any]] = []
    invalid_paths: list[str] = []
    surface_errors: list[str] = []
    doc_drifts: list[str] = []
    seen_canon: dict[str, str] = {}

    for rel_path, content in sorted(surface_files.items()):
        canon, susp = canonicalize_repo_path_ntfs(rel_path)
        if susp or not canon:
            invalid_paths.append(rel_path)
            continue
        if canon in seen_canon and seen_canon[canon] != rel_path:
            surface_errors.append(f"ERR_NTFS_CASEFOLD_COLLISION: '{rel_path}' collides with '{seen_canon[canon]}'")
            continue
        seen_canon[canon] = rel_path

        ext = pathlib.PurePosixPath(canon).suffix.lower()
        if ext == ".txt":
            surface_errors.append(f"ERR_FORBIDDEN_TXT_ARTIFACT: '{rel_path}'")
            continue
        if ext not in _ALLOWED_BRIDGE_EXTS:
            surface_errors.append(f"ERR_UNSUPPORTED_SURFACE_EXTENSION: '{rel_path}'")
            continue

        is_verify_surface = (
            canon.startswith("tests/")
            or canon.startswith(".github/workflows/")
            or canon.endswith(("_test.rs", ".test.ts", ".test.tsx", ".tests.ps1"))
        )
        is_impl_surface = (
            not canon.startswith("tests/")
            and not canon.startswith("docs/")
            and not canon.endswith(("_test.rs", ".test.ts", ".test.tsx", ".tests.ps1"))
        )

        for c_body in _extract_comment_bodies_by_ext(content, ext):
            m = _BRIDGE_MARKER_RE.match(c_body)
            if not m:
                continue
            kind = m.group("kind")
            req_id = m.group("id")
            rev = int(m.group("ver")) if m.group("ver") is not None else 1
            if req_id not in requirements:
                unknown_tags.append({"path": canon, "kind": kind, "req_id": req_id, "rev": rev})
            elif rev != requirements[req_id]:
                stale_tags.append({"path": canon, "kind": kind, "req_id": req_id, "found_rev": rev, "expected_rev": requirements[req_id]})
            elif kind == "impl":
                if not is_impl_surface:
                    surface_errors.append(f"ERR_IMPL_TAG_IN_NON_IMPL_SURFACE: '{canon}' cannot satisfy impl[{req_id}]")
                else:
                    impl_hits[req_id].append({"path": canon, "rev": rev})
            elif kind == "verify":
                if not is_verify_surface:
                    surface_errors.append(f"ERR_VERIFY_TAG_IN_NON_VERIFY_SURFACE: '{canon}' cannot satisfy verify[{req_id}]")
                else:
                    verify_hits[req_id].append({"path": canon, "rev": rev})

    # Disjointness check: same file cannot self-certify both impl and verify for the same requirement
    for req_id in requirements:
        impl_paths = {h["path"] for h in impl_hits[req_id]}
        ver_paths = {h["path"] for h in verify_hits[req_id]}
        overlap = impl_paths & ver_paths
        if overlap:
            surface_errors.append(f"ERR_SELF_CERTIFYING_SURFACE: {sorted(overlap)} marked both impl and verify for '{req_id}'")

    if ancestor_docs:
        for doc_rel, (doc_text, seen_digest) in sorted(ancestor_docs.items()):
            actual_sha = canonical_text_sha256(doc_text)
            if not seen_digest or not actual_sha.startswith(seen_digest.lower()):
                doc_drifts.append(f"ERR_DOC_CONTENT_DRIFT: '{doc_rel}' expected prefix '{seen_digest}', got '{actual_sha[:32]}'")

    uncovered_impl = sorted(req_id for req_id, hits in impl_hits.items() if not hits)
    untested_verify = sorted(req_id for req_id, hits in verify_hits.items() if not hits)
    ok = not (uncovered_impl or untested_verify or stale_tags or unknown_tags or invalid_paths or surface_errors or doc_drifts)
    return (0 if ok else 1), {
        "ok": ok,
        "uncovered_requirements": uncovered_impl,
        "untested_requirements": untested_verify,
        "stale_revision_tags": stale_tags,
        "unknown_requirement_tags": unknown_tags,
        "invalid_paths": invalid_paths,
        "surface_errors": surface_errors,
        "doc_derivation_drifts": doc_drifts,
        "impl_coverage_map": impl_hits,
        "verify_coverage_map": verify_hits,
    }


# ---------------------------------------------------------------------------
# Fail-Closed Worktree & Candidate-Tree Blob Hygiene Scanner (`audit-worktree`)
# ---------------------------------------------------------------------------

def _is_bom_sensitive_manifest(rel_posix: str) -> bool:
    fname = rel_posix.rsplit("/", 1)[-1].casefold()
    if fname in BOM_SENSITIVE_MANIFESTS:
        return True
    return fname.startswith(("requirements", "constraints")) and fname.endswith(".txt")


def _should_scan_text_blob(rel_posix: str) -> tuple[bool, bool]:
    """Return (should_scan_as_text, is_doc_prose)."""
    p = pathlib.PurePosixPath(rel_posix)
    suffix = p.suffix.lower()
    fname_cf = p.name.casefold()
    if suffix in DOC_SCAN_EXTS:
        return True, True
    if suffix in CODE_SCAN_EXTS or _is_bom_sensitive_manifest(rel_posix):
        return True, False
    if fname_cf in EXTENSIONLESS_TEXT_NAMES or fname_cf.startswith(".env"):
        return True, False
    return False, False


def _strip_win32_verbatim(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def _scan_single_blob_bytes(
    raw: bytes,
    source_label: str,
    rel_posix: str,
    *,
    self_scanner_rel: str,
    trojan: list[dict[str, Any]],
    secrets_hit: list[dict[str, str]],
    ext_paths: list[dict[str, str]],
    bom_manifests: list[dict[str, str]],
    encoding_violations: list[dict[str, str]],
) -> bool:
    """Scan raw bytes of one blob/file; return True if decoded and analyzed as text."""
    if _is_bom_sensitive_manifest(rel_posix) and raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        bom_manifests.append({
            "source": source_label,
            "kind": "ERR_BOM_IN_LOCKFILE_OR_MANIFEST",
            "detail": "BOM corrupts lockfile/manifest parsers",
        })

    should_scan, is_doc = _should_scan_text_blob(rel_posix)
    has_utf16_32_bom = raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff"))
    if not should_scan and not has_utf16_32_bom:
        return False

    if has_utf16_32_bom:
        txt, enc_name = decode_text_with_bom_detection(raw)
        encoding_violations.append({
            "source": source_label,
            "kind": "ERR_UTF16_OR_UTF32_SOURCE_FORBIDDEN",
            "encoding": enc_name,
        })
    else:
        try:
            txt = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            encoding_violations.append({
                "source": source_label,
                "kind": "ERR_INVALID_UTF8_SOURCE",
                "detail": str(exc),
            })
            secrets_hit.extend(scan_secrets(raw.decode("latin-1"), source_label))
            return True

    trojan.extend(scan_trojan_unicode(txt, source_label, allow_emoji_zwj=is_doc))
    secrets_hit.extend(scan_secrets(txt, source_label))
    if not is_doc and rel_posix != self_scanner_rel:
        ext_paths.extend(scan_self_containment(txt, source_label))
    return True


def _read_git_blob(root_real: pathlib.Path, oid: str) -> bytes | None:
    p = subprocess.run(
        ["git", "-C", str(root_real), "cat-file", "blob", oid],
        capture_output=True,
        check=False,
    )
    return p.stdout if p.returncode == 0 else None


def audit_worktree_hygiene(
    root: pathlib.Path,
    *,
    commit_ref: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """
    Fail-closed hygiene scanner for worktrees and candidate Git trees (`--commit <ref>`).
    """
    git_errors: list[str] = []
    mode_and_symlink_violations: list[dict[str, str]] = []
    encoding_violations: list[dict[str, str]] = []
    trojan: list[dict[str, Any]] = []
    secrets_hit: list[dict[str, str]] = []
    ext_paths: list[dict[str, str]] = []
    bom_manifests: list[dict[str, str]] = []
    self_scanner_rel = "protocol/smard_gatekeeper.py"

    if not root.exists() or not root.is_dir():
        return 1, {
            "enumerated_files": 0,
            "analyzed_files": 0,
            "scanned_files": 0,
            "git_errors": [f"ERR_ROOT_NOT_DIRECTORY: {root}"],
            "mode_and_symlink_violations": [],
            "encoding_violations": [],
            "trojan_unicode_findings": [],
            "secret_findings": [],
            "self_containment_violations": [],
            "bom_manifest_violations": [],
            "verdict": "BLOCKED",
        }

    root_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(root)))
    root_cf = str(root_real).rstrip("\\/").casefold()

    # Check git repository validity first
    p_top = subprocess.run(
        ["git", "-C", str(root_real), "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if commit_ref is None and p_top.returncode != 0:
        err_msg = (p_top.stderr or p_top.stdout).strip()
        return 1, {
            "enumerated_files": 0,
            "analyzed_files": 0,
            "scanned_files": 0,
            "git_errors": [f"ERR_GIT_ENUMERATION_FAILED: rc={p_top.returncode} {err_msg}"],
            "mode_and_symlink_violations": [],
            "encoding_violations": [],
            "trojan_unicode_findings": [],
            "secret_findings": [],
            "self_containment_violations": [],
            "bom_manifest_violations": [],
            "verdict": "BLOCKED",
        }

    enumerated_paths: set[str] = set()
    analyzed_paths: set[str] = set()

    if commit_ref is not None:
        # Candidate Git commit tree mode: bind analysis strictly to immutable blobs of `commit_ref`
        p_tree = subprocess.run(
            ["git", "-C", str(root_real), "-c", "core.quotePath=false", "ls-tree", "-r", "-z", commit_ref],
            capture_output=True, check=False,
        )
        if p_tree.returncode != 0:
            err_msg = p_tree.stderr.decode("utf-8", errors="replace").strip()
            git_errors.append(f"ERR_GIT_LS_TREE_FAILED ({commit_ref}): rc={p_tree.returncode} {err_msg}")
        else:
            for rec in p_tree.stdout.split(b"\x00"):
                if not rec:
                    continue
                if b"\t" not in rec:
                    git_errors.append(f"ERR_MALFORMED_LS_TREE_RECORD: {rec.hex()}")
                    continue
                meta_b, path_b = rec.split(b"\t", 1)
                try:
                    rel_posix = path_b.decode("utf-8")
                    meta_parts = meta_b.decode("ascii").split()
                    mode, _obj_type, oid = meta_parts[0], meta_parts[1], meta_parts[2]
                except Exception:
                    encoding_violations.append({
                        "source": f"<non-utf8:{path_b.hex()}>",
                        "kind": "ERR_NON_UTF8_FILENAME",
                        "detail": "Non-UTF-8 path in candidate Git tree",
                    })
                    continue

                enumerated_paths.add(rel_posix)
                if mode in {"120000", "160000"}:
                    mode_and_symlink_violations.append({
                        "source": rel_posix,
                        "kind": "ERR_FORBIDDEN_GIT_MODE",
                        "mode": mode,
                    })
                    continue
                blob_raw = _read_git_blob(root_real, oid)
                if blob_raw is None:
                    git_errors.append(f"ERR_GIT_BLOB_UNREADABLE: {rel_posix} ({oid})")
                    continue
                if pathlib.PurePosixPath(rel_posix).name == ".gitkeep" and len(blob_raw) != 0:
                    mode_and_symlink_violations.append({
                        "source": rel_posix,
                        "kind": "ERR_NON_EMPTY_GITKEEP",
                        "detail": f"{len(blob_raw)} bytes",
                    })
                if _scan_single_blob_bytes(
                    blob_raw,
                    f"{commit_ref}:{rel_posix}",
                    rel_posix,
                    self_scanner_rel=self_scanner_rel,
                    trojan=trojan,
                    secrets_hit=secrets_hit,
                    ext_paths=ext_paths,
                    bom_manifests=bom_manifests,
                    encoding_violations=encoding_violations,
                ):
                    analyzed_paths.add(rel_posix)
    else:
        # Worktree + Staged Index + HEAD hygiene mode
        p_stage = subprocess.run(
            ["git", "-C", str(root_real), "-c", "core.quotePath=false", "ls-files", "-z", "--stage"],
            capture_output=True, check=False,
        )
        p_other = subprocess.run(
            ["git", "-C", str(root_real), "-c", "core.quotePath=false", "ls-files", "-z", "--others", "--exclude-standard"],
            capture_output=True, check=False,
        )
        if p_stage.returncode != 0 or p_other.returncode != 0:
            git_errors.append(f"ERR_GIT_LS_FILES_FAILED: stage_rc={p_stage.returncode} other_rc={p_other.returncode}")
        else:
            staged_entries: dict[str, tuple[str, str]] = {}
            for rec in p_stage.stdout.split(b"\x00"):
                if not rec:
                    continue
                if b"\t" not in rec:
                    git_errors.append(f"ERR_MALFORMED_LS_FILES_STAGE: {rec.hex()}")
                    continue
                meta_b, path_b = rec.split(b"\t", 1)
                try:
                    rel_posix = path_b.decode("utf-8").replace("\\", "/")
                    m_parts = meta_b.decode("ascii").split()
                    mode, oid = m_parts[0], m_parts[1]
                except Exception:
                    encoding_violations.append({
                        "source": f"<non-utf8:{path_b.hex()}>",
                        "kind": "ERR_NON_UTF8_FILENAME",
                        "detail": "Non-UTF-8 path in Git index",
                    })
                    continue
                staged_entries[rel_posix] = (mode, oid)
                enumerated_paths.add(rel_posix)

            # Also inspect committed HEAD blobs when HEAD exists (catches unstaged/index-masked HEAD anomalies)
            p_head_chk = subprocess.run(
                ["git", "-C", str(root_real), "rev-parse", "--verify", "HEAD^{commit}"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )
            if p_head_chk.returncode == 0:
                p_head_ls = subprocess.run(
                    ["git", "-C", str(root_real), "-c", "core.quotePath=false", "ls-tree", "-r", "-z", "HEAD"],
                    capture_output=True, check=False,
                )
                if p_head_ls.returncode == 0:
                    for rec_h in p_head_ls.stdout.split(b"\x00"):
                        if not rec_h or b"\t" not in rec_h:
                            continue
                        m_hb, p_hb = rec_h.split(b"\t", 1)
                        try:
                            rel_h = p_hb.decode("utf-8").replace("\\", "/")
                            mh_parts = m_hb.decode("ascii").split()
                            mode_h, oid_h = mh_parts[0], mh_parts[2]
                        except Exception:
                            continue
                        if mode_h in {"120000", "160000"}:
                            mode_and_symlink_violations.append({
                                "source": f"HEAD:{rel_h}",
                                "kind": "ERR_FORBIDDEN_GIT_MODE",
                                "mode": mode_h,
                            })
                            continue
                        if rel_h not in staged_entries or staged_entries[rel_h][1] != oid_h:
                            h_bytes = _read_git_blob(root_real, oid_h)
                            if h_bytes is not None:
                                _scan_single_blob_bytes(
                                    h_bytes,
                                    f"HEAD:{rel_h}",
                                    rel_h,
                                    self_scanner_rel=self_scanner_rel,
                                    trojan=trojan,
                                    secrets_hit=secrets_hit,
                                    ext_paths=ext_paths,
                                    bom_manifests=bom_manifests,
                                    encoding_violations=encoding_violations,
                                )

            untracked_paths: list[str] = []
            for path_b in p_other.stdout.split(b"\x00"):
                if not path_b:
                    continue
                try:
                    rel_posix = path_b.decode("utf-8").replace("\\", "/")
                except UnicodeDecodeError:
                    encoding_violations.append({
                        "source": f"<non-utf8:{path_b.hex()}>",
                        "kind": "ERR_NON_UTF8_FILENAME",
                        "detail": "Non-UTF-8 untracked filename",
                    })
                    continue
                untracked_paths.append(rel_posix)
                enumerated_paths.add(rel_posix)

            # 1. Inspect every staged entry (mode + staged blob + working-tree disk if differing)
            for rel_posix, (mode, oid) in sorted(staged_entries.items()):
                if mode in {"120000", "160000"}:
                    mode_and_symlink_violations.append({
                        "source": rel_posix,
                        "kind": "ERR_FORBIDDEN_GIT_MODE",
                        "mode": mode,
                    })
                    continue

                staged_bytes = _read_git_blob(root_real, oid)
                if staged_bytes is None:
                    git_errors.append(f"ERR_GIT_BLOB_UNREADABLE: {rel_posix} ({oid})")
                else:
                    if pathlib.PurePosixPath(rel_posix).name == ".gitkeep" and len(staged_bytes) != 0:
                        mode_and_symlink_violations.append({
                            "source": f"index:{rel_posix}",
                            "kind": "ERR_NON_EMPTY_GITKEEP",
                            "detail": f"{len(staged_bytes)} bytes",
                        })
                    if _scan_single_blob_bytes(
                        staged_bytes,
                        f"index:{rel_posix}",
                        rel_posix,
                        self_scanner_rel=self_scanner_rel,
                        trojan=trojan,
                        secrets_hit=secrets_hit,
                        ext_paths=ext_paths,
                        bom_manifests=bom_manifests,
                        encoding_violations=encoding_violations,
                    ):
                        analyzed_paths.add(rel_posix)

                # Also check working-tree path for symlinks/junctions and dirty disk divergence
                cursor = root_real
                reparse_hit = False
                for seg in rel_posix.split("/"):
                    cursor = cursor / seg
                    is_junc = hasattr(os.path, "isjunction") and os.path.isjunction(cursor)
                    if cursor.is_symlink() or is_junc:
                        mode_and_symlink_violations.append({
                            "source": rel_posix,
                            "kind": "ERR_SYMLINK_OR_JUNCTION_IN_WORKTREE",
                            "segment": seg,
                        })
                        reparse_hit = True
                        break
                if reparse_hit:
                    continue

                if cursor.is_file():
                    real_cur = _strip_win32_verbatim(os.path.realpath(cursor))
                    real_cf = real_cur.rstrip("\\/").casefold()
                    if real_cf != root_cf and not real_cf.startswith(root_cf + os.sep):
                        mode_and_symlink_violations.append({
                            "source": rel_posix,
                            "kind": "ERR_REALPATH_ESCAPES_WORKTREE",
                            "detail": pathlib.Path(real_cur).name,
                        })
                        continue
                    disk_bytes = cursor.read_bytes()
                    if pathlib.PurePosixPath(rel_posix).name == ".gitkeep" and len(disk_bytes) != 0:
                        mode_and_symlink_violations.append({
                            "source": rel_posix,
                            "kind": "ERR_NON_EMPTY_GITKEEP",
                            "detail": f"{len(disk_bytes)} bytes",
                        })
                    if staged_bytes is None or disk_bytes != staged_bytes:
                        if _scan_single_blob_bytes(
                            disk_bytes,
                            rel_posix,
                            rel_posix,
                            self_scanner_rel=self_scanner_rel,
                            trojan=trojan,
                            secrets_hit=secrets_hit,
                            ext_paths=ext_paths,
                            bom_manifests=bom_manifests,
                            encoding_violations=encoding_violations,
                        ):
                            analyzed_paths.add(rel_posix)

            # 2. Inspect untracked non-ignored files (walking parent prefixes to catch NTFS junctions!)
            for rel_posix in sorted(untracked_paths):
                cursor = root_real
                reparse_hit = False
                for seg in rel_posix.split("/"):
                    cursor = cursor / seg
                    is_junc = hasattr(os.path, "isjunction") and os.path.isjunction(cursor)
                    if cursor.is_symlink() or is_junc:
                        mode_and_symlink_violations.append({
                            "source": rel_posix,
                            "kind": "ERR_SYMLINK_OR_JUNCTION_IN_WORKTREE",
                            "segment": seg,
                        })
                        reparse_hit = True
                        break
                if reparse_hit:
                    continue
                if not cursor.is_file():
                    git_errors.append(f"ERR_UNREADABLE_ENUMERATED_PATH: {rel_posix}")
                    continue
                real_cur = _strip_win32_verbatim(os.path.realpath(cursor))
                real_cf = real_cur.rstrip("\\/").casefold()
                if real_cf != root_cf and not real_cf.startswith(root_cf + os.sep):
                    mode_and_symlink_violations.append({
                        "source": rel_posix,
                        "kind": "ERR_REALPATH_ESCAPES_WORKTREE",
                        "detail": pathlib.Path(real_cur).name,
                    })
                    continue
                disk_bytes = cursor.read_bytes()
                if pathlib.PurePosixPath(rel_posix).name == ".gitkeep" and len(disk_bytes) != 0:
                    mode_and_symlink_violations.append({
                        "source": rel_posix,
                        "kind": "ERR_NON_EMPTY_GITKEEP",
                        "detail": f"{len(disk_bytes)} bytes",
                    })
                if _scan_single_blob_bytes(
                    disk_bytes,
                    rel_posix,
                    rel_posix,
                    self_scanner_rel=self_scanner_rel,
                    trojan=trojan,
                    secrets_hit=secrets_hit,
                    ext_paths=ext_paths,
                    bom_manifests=bom_manifests,
                    encoding_violations=encoding_violations,
                ):
                    analyzed_paths.add(rel_posix)

    # NTFS casefold leaf-vs-leaf and leaf-vs-directory collision check across enumerated paths
    seen_cf_files: dict[str, str] = {}
    seen_cf_dirs: dict[str, str] = {}
    for rel_p in sorted(enumerated_paths):
        parts_cf = [_fold_unicode_rego_compatible(s).rstrip(" .") for s in rel_p.split("/") if s]
        if not parts_cf:
            continue
        full_cf = "/".join(parts_cf)
        if full_cf in seen_cf_files and seen_cf_files[full_cf] != rel_p:
            mode_and_symlink_violations.append({
                "source": rel_p,
                "kind": "ERR_NTFS_CASE_OR_PREFIX_COLLISION",
                "detail": f"collides with {seen_cf_files[full_cf]}",
            })
        if full_cf in seen_cf_dirs:
            mode_and_symlink_violations.append({
                "source": rel_p,
                "kind": "ERR_NTFS_CASE_OR_PREFIX_COLLISION",
                "detail": f"leaf collides with directory of {seen_cf_dirs[full_cf]}",
            })
        for depth in range(1, len(parts_cf)):
            d_cf = "/".join(parts_cf[:depth])
            if d_cf in seen_cf_files:
                mode_and_symlink_violations.append({
                    "source": rel_p,
                    "kind": "ERR_NTFS_CASE_OR_PREFIX_COLLISION",
                    "detail": f"directory '{d_cf}' collides with leaf {seen_cf_files[d_cf]}",
                })
            seen_cf_dirs.setdefault(d_cf, rel_p)
        seen_cf_files[full_cf] = rel_p

    ok = not (
        git_errors
        or mode_and_symlink_violations
        or encoding_violations
        or trojan
        or secrets_hit
        or ext_paths
        or bom_manifests
    )
    report = {
        "enumerated_files": len(enumerated_paths),
        "analyzed_files": len(analyzed_paths),
        "scanned_files": len(analyzed_paths),
        "git_errors": git_errors,
        "mode_and_symlink_violations": mode_and_symlink_violations,
        "encoding_violations": encoding_violations,
        "trojan_unicode_findings": trojan,
        "secret_findings": secrets_hit,
        "self_containment_violations": ext_paths,
        "bom_manifest_violations": bom_manifests,
        "verdict": "PASS" if ok else "BLOCKED",
    }
    return (0 if ok else 1), report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SMard Deterministic Protocol v1.0 Gatekeeper (Single-Engine OPA)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_wt = sub.add_parser("audit-worktree", help="Audit worktree or candidate Git tree blobs fail-closed")
    p_wt.add_argument("--root", type=pathlib.Path, default=WORKTREE_ROOT)
    p_wt.add_argument("--commit", type=str, default=None, help="Audit immutable blobs of exact candidate Git commit/tree")

    p_ap = sub.add_parser("admit-pr", help="Authenticated end-to-end PR admission pipeline (base/HEAD -> TCB -> collectors -> OPA)")
    p_ap.add_argument("--trusted-root", type=pathlib.Path, required=True)
    p_ap.add_argument("--candidate-repo", type=pathlib.Path, required=True)
    p_ap.add_argument("--expected-repo", type=str, required=True)
    p_ap.add_argument("--expected-base-sha", type=str, required=True)
    p_ap.add_argument("--expected-head-sha", type=str, required=True)
    p_ap.add_argument("--mode", choices=["production", "proposal-check"], default="production")
    p_ap.add_argument("--dsse-attestation", type=pathlib.Path, default=None)
    p_ap.add_argument("--ratification-sig", type=pathlib.Path, default=None)
    p_ap.add_argument("--root-policy-sig", type=pathlib.Path, default=None)
    p_ap.add_argument("--opa-bin", type=pathlib.Path, default=None)
    p_ap.add_argument("--out-bundle", type=pathlib.Path, default=None)

    p_bd = sub.add_parser("verify-bundle", help="Offline policy fixture evaluator (requires --policy-fixture-only; never authorizes PR admission)")
    p_bd.add_argument("bundle_json", type=pathlib.Path)
    p_bd.add_argument("--policy-fixture-only", action="store_true", help="Acknowledge offline policy fixture evaluation (admission_authorized=false)")
    p_bd.add_argument("--trusted-root", type=pathlib.Path, default=WORKTREE_ROOT)
    p_bd.add_argument("--opa-bin", type=pathlib.Path, default=None)
    p_bd.add_argument("--repo", type=pathlib.Path, default=None, help="Live Git repository to cross-verify commits/diff")
    p_bd.add_argument("--base-ref", type=str, default=None, help="Protected base ref to cross-verify diff-tree")

    p_dg = sub.add_parser("digest", help="Print exact-byte SHA-256, encoding, and EOL of files")
    p_dg.add_argument("files", nargs="+", type=pathlib.Path)

    args = parser.parse_args(argv)
    if args.cmd == "audit-worktree":
        rc, rep = audit_worktree_hygiene(args.root, commit_ref=args.commit)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return rc
    if args.cmd == "admit-pr":
        rc, rep = admit_pr(
            trusted_root=args.trusted_root,
            candidate_repo=args.candidate_repo,
            expected_repo=args.expected_repo,
            expected_base_sha=args.expected_base_sha,
            expected_head_sha=args.expected_head_sha,
            mode=args.mode,
            dsse_attestation_path=args.dsse_attestation,
            ratification_sig_path=args.ratification_sig,
            root_policy_sig_path=args.root_policy_sig,
            opa_bin=args.opa_bin,
            out_bundle_path=args.out_bundle,
        )
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return rc
    if args.cmd == "verify-bundle":
        if not args.policy_fixture_only:
            print(
                json.dumps(
                    {
                        "exit_code": 2,
                        "verdict": "DENY",
                        "admission_authorized": False,
                        "errors": [
                            "ERR_UNAUTHENTICATED_BUNDLE_CLI_FORBIDDEN: Raw JSON bundle CLI cannot authorize PR admission; use 'admit-pr' or pass '--policy-fixture-only' for offline policy unit tests."
                        ],
                    },
                    indent=2,
                )
            )
            return 2
        try:
            raw_bytes = args.bundle_json.read_bytes()
        except OSError as exc:
            print(json.dumps({"exit_code": 1, "verdict": "DENY", "admission_authorized": False, "errors": [f"ERR_BUNDLE_IO: {exc}"]}, indent=2))
            return 1
        rc, errs = verify_bundle_with_opa(
            raw_bytes,
            trusted_root=args.trusted_root.resolve(),
            opa_bin=args.opa_bin,
            repo_root=args.repo.resolve() if args.repo else None,
            base_ref=args.base_ref,
        )
        print(
            json.dumps(
                {
                    "exit_code": rc,
                    "verdict": "POLICY_FIXTURE_ALLOW" if rc == 0 else "DENY",
                    "admission_authorized": False,
                    "errors": errs,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return rc
    if args.cmd == "digest":
        out = {str(f): exact_file_digest(f) for f in args.files}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
