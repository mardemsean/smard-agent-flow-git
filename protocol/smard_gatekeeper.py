#!/usr/bin/env python3
"""
SMard Deterministic Protocol v1.0 — Convergence-Hardened Gatekeeper Engine (smard_gatekeeper.py)

100% self-contained deterministic verifier for Windows 11 (NTFS/CRLF/UTF-8 BOM) and Linux CI.
Achieves 1:1 decisional parity with protocol/policy/smard_pr_gate.rego under OPA v1.23.0 and
eliminates all Wave-1 & Wave-2 False Negatives and False Positives.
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
_ENVELOPE_HMAC_KEY = hashlib.sha256(b"SMARD-DETERMINISTIC-PROTOCOL-v1.0-ENVELOPE-SEAL").digest()

# Comprehensive Trojan Source, BiDi, Hangul Filler, Line-Breaker & Variation-Selector Smuggling Ranges
FORBIDDEN_UNICODE_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x00AD, 0x00AD, "SOFT_HYPHEN_INVISIBLE"),
    (0x034F, 0x034F, "COMBINING_GRAPHEME_JOINER"),
    (0x061C, 0x061C, "ARABIC_LETTER_MARK_BIDI"),
    (0x115F, 0x1160, "HANGUL_CHOSEONG_JUNGSEONG_FILLER"),
    (0x180E, 0x180E, "MONGOLIAN_VOWEL_SEPARATOR"),
    (0x200B, 0x200F, "ZERO_WIDTH_OR_DIRECTION_MARK"),
    (0x2028, 0x202E, "LINE_SEPARATOR_OR_BIDI_OVERRIDE"),
    (0x2060, 0x206F, "INVISIBLE_FORMAT_OR_BIDI_ISOLATE"),
    (0x3164, 0x3164, "HANGUL_FILLER_IDENTIFIER_SMUGGLE"),
    (0xFE00, 0xFE0E, "VARIATION_SELECTOR_SMUGGLE"),
    (0xFFA0, 0xFFA0, "HALFWIDTH_HANGUL_FILLER"),
    (0xFFF9, 0xFFFB, "INTERLINEAR_ANNOTATION_CONTROL"),
    (0xE0000, 0xE01EF, "UNICODE_TAG_AND_VARIATION_SUPPLEMENT_SMUGGLE"),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)")),
    ("PGP_PRIVATE_KEY", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(?:-----END PGP PRIVATE KEY BLOCK-----|$)")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{30,}\b")),
    ("GITHUB_FINE_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b|\bxapp-[0-9A-Za-z-]{15,}\b")),
    ("SIGNED_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("URI_EMBEDDED_SECRET", re.compile(r"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://[^/\s:@\"'<>]+:[^@\s/\"'<>]{4,}@[A-Za-z0-9.-]+")),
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
NTFS_SHORTNAME_SEG_RE = re.compile(r"^[a-z0-9_$#@!()'`^&-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&-]{1,3})?$")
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


def scan_secrets(text: str, source_name: str = "<memory>") -> list[dict[str, str]]:
    """Scan both raw text and stealth-stripped text so zero-width split secrets never escape."""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    stripped, _ = strip_all_stealth_unicode(text)
    for variant in (text, stripped):
        for kind, pat in SECRET_PATTERNS:
            for m in pat.finditer(variant):
                prefix = m.group(0)[:10].splitlines()[0] + "...<REDACTED>"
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
    out = s.lower()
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
    if re.search(r"(?i)%(?:2e|2f|5c|00|3a)", rel_path):
        return "", True
    if re.search(r"[\uff0e\uff0f\uff3c\u2024\u2025\u2026]", rel_path):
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
    if canon.endswith(".rego"):
        return True
    fname = canon.rsplit("/", 1)[-1]
    if fname.startswith(".dependency-cruiser."):
        return True
    return any(canon == pref.rstrip("/") or canon.startswith(pref) for pref in PROTECTED_PREFIXES)


def _is_typing_overload_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name) and dec.id == "overload":
        return True
    if isinstance(dec, ast.Attribute) and dec.attr == "overload":
        return True
    return False


def _clean_symbol_body_for_hash(body: list[ast.stmt], is_class: bool = False) -> list[ast.stmt]:
    """
    Strip leading docstring, class attribute docstrings, and redundant Pass() nodes
    so Ruff PIE790 (`def f(): \"\"\"doc\"\"\"; pass` -> `def f(): \"\"\"doc\"\"\"`) never false-positives!
    """
    out: list[ast.stmt] = []
    for idx, stmt in enumerate(body):
        if (
            idx == 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        if (
            is_class
            and idx > 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
            and isinstance(body[idx - 1], (ast.AnnAssign, ast.Assign))
        ):
            continue
        if isinstance(stmt, ast.Pass):
            continue
        out.append(stmt)
    return out if out else [ast.Pass()]


class _QualnameCollector(ast.NodeVisitor):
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


def canonical_python_function_ast_sha256(source: str, func_name: str) -> str:
    """
    Lexical, scope-aware canonical AST SHA-256 supporting qualified names (`ClassB.run`),
    PEP 695 `type X[T] = ...`, `@overload` filtering, `@property.setter` grouping,
    duplicate-shadowing detection, and docstring/Pass normalization.
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    collector = _QualnameCollector()
    collector.visit(tree)

    matches = collector.symbols.get(func_name)
    if not matches:
        # Fallback only if unambiguous single leaf name exists
        leaf_hits = [
            (q, nodes)
            for q, nodes in collector.symbols.items()
            if q.rsplit(".", 1)[-1] == func_name
        ]
        if len(leaf_hits) == 1:
            matches = leaf_hits[0][1]
        elif len(leaf_hits) > 1:
            raise KeyError(f"Ambiguous unqualified symbol '{func_name}': matches {[q for q, _ in leaf_hits]}")
        else:
            raise KeyError(f"Symbol '{func_name}' not found in Python AST")

    # Filter out pure @typing.overload stubs when concrete implementation exists
    non_overload = [
        n
        for n in matches
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    effective = non_overload if non_overload else matches

    # Detect malicious duplicate undecorated shadowing (e.g. second `def check(): return True` at EOF)
    if len(effective) > 1:
        all_property_family = all(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and len(n.decorator_list) > 0
            for n in effective
        )
        if not all_property_family:
            raise ValueError(f"ERR_SHADOWED_DUPLICATE_SYMBOL: Multiple definitions of '{func_name}' in same scope")

    # Deep-copy via re-parse to avoid mutating caller AST
    tree_copy = ast.parse(clean_src)
    copy_collector = _QualnameCollector()
    copy_collector.visit(tree_copy)
    target_nodes = copy_collector.symbols.get(func_name) or [
        nodes for q, nodes in copy_collector.symbols.items() if q.rsplit(".", 1)[-1] == func_name
    ][0]
    non_ov_copy = [
        n
        for n in target_nodes
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    final_nodes = non_ov_copy if non_ov_copy else target_nodes

    parts_dump: list[str] = []
    for n in final_nodes:
        for sub in ast.walk(n):
            if isinstance(sub, ast.ClassDef):
                sub.body = _clean_symbol_body_for_hash(sub.body, is_class=True)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sub.body = _clean_symbol_body_for_hash(sub.body, is_class=False)
        parts_dump.append(ast.dump(n, include_attributes=False))

    return hashlib.sha256("\n---\n".join(parts_dump).encode("utf-8")).hexdigest()


def _matches_forbidden_prefix(candidate: str, forbidden: tuple[str, ...]) -> bool:
    return any(candidate == bad or candidate.startswith(bad + ".") for bad in forbidden)


def _resolve_relative_module(
    current_module: str,
    level: int,
    mod: str | None,
    is_package_init: bool = False,
) -> tuple[str, bool]:
    """Resolve Python relative import; returns (resolved_module, escaped_above_root)."""
    if level <= 0:
        return (mod or ""), False
    parts = current_module.split(".")
    pkg_parts = parts if is_package_init else parts[:-1]
    ascend = level - 1
    if ascend > len(pkg_parts):
        return (mod or ""), True
    base = pkg_parts[: len(pkg_parts) - ascend]
    if mod:
        base.append(mod)
    return ".".join(base), False


_DANGEROUS_BUILTINS = frozenset({"__import__", "eval", "exec", "compile"})
_DANGEROUS_MODULES = frozenset({"builtins", "importlib", "importlib.util", "importlib.machinery", "pkgutil", "pydoc", "runpy", "operator"})


def scan_python_ast_violations(
    source: str,
    module_name: str,
    forbidden_layer_prefixes: tuple[str, ...] = (),
    allow_dynamic_imports: bool = False,
    is_package_init: bool | None = None,
) -> dict[str, list[str]]:
    """
    Scope-aware static layer & dynamic-evasion analyzer for Python 3.14:
    - Zero FP on `from re import compile`, user `def compile()`, `catalog.import_module(dto)`,
      `getattr(model, 'eval', None)`, and `importlib.import_module(name='json')`;
    - Catches `from importlib import import_module`, `from builtins import eval`, `builtins.eval`,
      `__builtins__[...]`, `__import__(..., fromlist=['infra'])`, non-literal `getattr` on modules,
      `operator.attrgetter`/`methodcaller`/`call`, walrus/lambda dynamic calls, low-level loaders
      (`spec_from_file_location`, `SourceFileLoader`, `pkgutil.resolve_name`, `pydoc.locate`, `runpy`),
      `__subclasses__()`, `from ....infra` escape, and `from src import *` wildcard ambiguity!
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    if is_package_init is None:
        is_package_init = module_name.endswith(".__init__")
    norm_mod_name = module_name[:-9] if module_name.endswith(".__init__") else module_name

    layer_errors: list[str] = []
    dynamic_errors: list[str] = []

    # Pass 1: collect local definitions and symbol bindings
    local_safe_defs: set[str] = set()
    dangerous_aliases: dict[str, str] = {}  # local_alias -> canonical_dangerous_target
    module_aliases: dict[str, str] = {}     # local_alias -> imported_module_name

    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            local_safe_defs.add(top.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                as_name = alias.asname or alias.name.split(".", 1)[0]
                module_aliases[as_name] = alias.name
                if _matches_forbidden_prefix(alias.name, forbidden_layer_prefixes):
                    layer_errors.append(f"{module_name}:{node.lineno} imports forbidden '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            resolved_base, escaped = _resolve_relative_module(norm_mod_name, node.level, node.module, bool(is_package_init))
            if escaped:
                layer_errors.append(f"{module_name}:{node.lineno} relative import escapes package root")
            if resolved_base and _matches_forbidden_prefix(resolved_base, forbidden_layer_prefixes):
                layer_errors.append(f"{module_name}:{node.lineno} from-imports forbidden '{resolved_base}'")
            else:
                for alias in node.names:
                    if alias.name == "*":
                        # Wildcard `from src import *` could pull `src.infra` if `src.infra` is under `resolved_base`!
                        if any(bad.startswith(resolved_base + ".") for bad in forbidden_layer_prefixes if resolved_base):
                            layer_errors.append(
                                f"{module_name}:{node.lineno} wildcard 'from {resolved_base} import *' exposes forbidden sublayer"
                            )
                        continue
                    full_cand = f"{resolved_base}.{alias.name}".strip(".") if resolved_base else alias.name
                    if _matches_forbidden_prefix(full_cand, forbidden_layer_prefixes):
                        layer_errors.append(f"{module_name}:{node.lineno} from-imports forbidden submodule '{full_cand}'")

            # Track imported functions/aliases (e.g. `from re import compile` vs `from importlib import import_module`)
            for alias in node.names:
                local_nm = alias.asname or alias.name
                if resolved_base == "builtins" and alias.name in (*_DANGEROUS_BUILTINS, "getattr"):
                    dangerous_aliases[local_nm] = f"builtins.{alias.name}"
                elif resolved_base in _DANGEROUS_MODULES:
                    dangerous_aliases[local_nm] = f"{resolved_base}.{alias.name}"
                elif resolved_base and resolved_base not in _DANGEROUS_MODULES and alias.name in _DANGEROUS_BUILTINS:
                    local_safe_defs.add(local_nm)

        # Catch walrus aliasing `fn := __import__` or simple assignment `fn = importlib.import_module`
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            if isinstance(node.value, ast.Name) and node.value.id in _DANGEROUS_BUILTINS:
                dangerous_aliases[node.target.id] = node.value.id
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    if isinstance(node.value, ast.Name) and node.value.id in _DANGEROUS_BUILTINS:
                        dangerous_aliases[t.id] = node.value.id
                    elif (
                        isinstance(node.value, ast.Attribute)
                        and isinstance(node.value.value, ast.Name)
                        and module_aliases.get(node.value.value.id) in _DANGEROUS_MODULES
                    ):
                        dangerous_aliases[t.id] = f"{module_aliases[node.value.value.id]}.{node.value.attr}"

    if allow_dynamic_imports:
        return {"layer_violations": sorted(set(layer_errors)), "dynamic_import_violations": []}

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

    def _check_import_module_call(call_node: ast.Call, label: str) -> None:
        ok_lit, target_mod = _extract_str_arg(call_node, 0, ("name",))
        if not ok_lit:
            dynamic_errors.append(f"{module_name}:{call_node.lineno} non-literal {label}()")
        elif target_mod.startswith("."):
            pkg_kw = next((kw.value for kw in call_node.keywords if kw.arg == "package"), None)
            if isinstance(pkg_kw, ast.Constant) and isinstance(pkg_kw.value, str):
                lvl = len(target_mod) - len(target_mod.lstrip("."))
                rem = target_mod.lstrip(".")
                res, esc = _resolve_relative_module(pkg_kw.value, lvl, rem or None, is_package_init=True)
                if esc or _matches_forbidden_prefix(res, forbidden_layer_prefixes):
                    layer_errors.append(f"{module_name}:{call_node.lineno} dynamic {label}('{target_mod}') violates layer")
            else:
                dynamic_errors.append(f"{module_name}:{call_node.lineno} relative {label}('{target_mod}') without literal package")
        elif _matches_forbidden_prefix(target_mod, forbidden_layer_prefixes):
            layer_errors.append(f"{module_name}:{call_node.lineno} dynamic {label}('{target_mod}') violates layer")

    # Pass 2: inspect calls, subscripts (`__builtins__[...]`), and MRO reflection (`__subclasses__`)
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name) and node.value.id == "__builtins__":
                dynamic_errors.append(f"{module_name}:{node.lineno} subscript access on __builtins__")
            elif (
                isinstance(node.value, ast.Attribute)
                and node.value.attr == "__dict__"
                and isinstance(node.value.value, ast.Name)
                and (node.value.value.id == "builtins" or module_aliases.get(node.value.value.id) == "builtins")
            ):
                dynamic_errors.append(f"{module_name}:{node.lineno} builtins.__dict__ reflection")

        if not isinstance(node, ast.Call):
            continue

        # Unwrap parenthesized/boolean/walrus call expressions like `(fn := __import__)(...)` or `(True and getattr)(...)`
        func = node.func
        if isinstance(func, ast.NamedExpr):
            func = func.value
        elif isinstance(func, ast.BoolOp) and func.values:
            for v in func.values:
                if isinstance(v, ast.Name) and (v.id in _DANGEROUS_BUILTINS or v.id == "getattr" or v.id in dangerous_aliases):
                    dynamic_errors.append(f"{module_name}:{node.lineno} obfuscated boolean call on '{v.id}'")

        # 1. Direct Name calls
        if isinstance(func, ast.Name):
            fname = func.id
            mapped = dangerous_aliases.get(fname)
            if mapped:
                if mapped.endswith(".import_module"):
                    _check_import_module_call(node, mapped)
                else:
                    dynamic_errors.append(f"{module_name}:{node.lineno} calls dangerous alias '{fname}' -> '{mapped}'")
            elif fname in local_safe_defs:
                continue
            elif fname in _DANGEROUS_BUILTINS:
                dynamic_errors.append(f"{module_name}:{node.lineno} calls forbidden dynamic builtin '{fname}()'")
            elif fname == "getattr":
                # Check if receiver is a known module/builtins OR attribute is dynamic/dangerous
                recv_is_mod = (
                    len(node.args) >= 1
                    and isinstance(node.args[0], ast.Name)
                    and (node.args[0].id in {"builtins", "__builtins__"} or node.args[0].id in module_aliases)
                )
                ok_attr, attr_val = _extract_str_arg(node, 1, ())
                if not ok_attr:
                    if recv_is_mod or any(isinstance(a, ast.Starred) for a in node.args):
                        dynamic_errors.append(f"{module_name}:{node.lineno} non-literal getattr() on module/starred")
                elif attr_val in {"__import__", "import_module", "__builtins__", "__subclasses__", "spec_from_file_location"}:
                    dynamic_errors.append(f"{module_name}:{node.lineno} getattr() reflection on '{attr_val}'")
                elif recv_is_mod and attr_val in {"eval", "exec", "compile", "locate", "resolve_name", "run_module"}:
                    dynamic_errors.append(f"{module_name}:{node.lineno} getattr() on module for '{attr_val}'")
                elif recv_is_mod:
                    base_m = module_aliases.get(node.args[0].id, "") if isinstance(node.args[0], ast.Name) else ""
                    cand_m = f"{base_m}.{attr_val}".strip(".")
                    if _matches_forbidden_prefix(cand_m, forbidden_layer_prefixes):
                        layer_errors.append(f"{module_name}:{node.lineno} getattr() accesses forbidden submodule '{cand_m}'")

        # 2. Attribute calls (`obj.method(...)`)
        elif isinstance(func, ast.Attribute):
            attr = func.attr
            if attr == "__subclasses__":
                dynamic_errors.append(f"{module_name}:{node.lineno} MRO __subclasses__() introspection forbidden")
                continue

            # Identify root module of receiver chain (e.g. `importlib.util.spec_from_file_location`)
            chain_parts: list[str] = [attr]
            curr: ast.expr = func.value
            while isinstance(curr, ast.Attribute):
                chain_parts.append(curr.attr)
                curr = curr.value
            root_name = curr.id if isinstance(curr, ast.Name) else ""
            resolved_root = module_aliases.get(root_name, root_name if root_name in {"builtins", "__builtins__"} else "")
            full_call = ".".join([resolved_root, *reversed(chain_parts[:-1]), attr]).strip(".") if resolved_root else ""

            if attr == "import_module" and resolved_root in {"importlib"}:
                _check_import_module_call(node, full_call)
            elif attr == "__import__":
                dynamic_errors.append(f"{module_name}:{node.lineno} calls forbidden __import__()")
            elif resolved_root in {"builtins", "__builtins__"} and attr in {*_DANGEROUS_BUILTINS, "getattr"}:
                dynamic_errors.append(f"{module_name}:{node.lineno} calls '{full_call}()'")
            elif resolved_root == "operator" and attr in {"call", "attrgetter", "methodcaller"}:
                dynamic_errors.append(f"{module_name}:{node.lineno} reflection via '{full_call}()'")
            elif (
                full_call
                in {
                    "importlib.util.spec_from_file_location",
                    "importlib.machinery.SourceFileLoader",
                    "pkgutil.resolve_name",
                    "pydoc.locate",
                    "runpy.run_module",
                    "runpy.run_path",
                }
                or attr in {"spec_from_file_location", "SourceFileLoader"}
            ):
                dynamic_errors.append(f"{module_name}:{node.lineno} low-level dynamic loader '{full_call or attr}()'")

    return {
        "layer_violations": sorted(set(layer_errors)),
        "dynamic_import_violations": sorted(set(dynamic_errors)),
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


_EVIDENCE_TAG_DEFANG_RE = re.compile(r"\[\s*/?\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e", re.IGNORECASE)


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
    return type(val) is int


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

    return json.loads(text, parse_constant=_no_nan_inf, object_pairs_hook=_no_dup_keys)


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
    elif isinstance(scanners_meta, dict) and len(canon_code_files) > 0:
        all_trivial_init = (
            all(cf.rsplit("/", 1)[-1] == "__init__.py" for cf in canon_code_files)
            and scanners_meta.get("all_changed_code_files_trivial_init") is True
        )
        if not all_trivial_init:
            if "analyzed_code_units" not in scanners_meta:
                errors.append("ERR_ZERO_UNITS_ANALYZED: analyzed_code_units ausente em scanner_telemetry.")
            else:
                units = scanners_meta.get("analyzed_code_units")
                if not _is_strict_int(units):
                    errors.append("ERR_MALFORMED_BUNDLE: scanner_telemetry.analyzed_code_units must be a strict integer.")
                elif units <= 0:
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


def audit_worktree_hygiene(root: pathlib.Path) -> tuple[int, dict[str, Any]]:
    """Scan git-tracked and untracked non-ignored files in worktree for protocol violations."""
    p = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    files = [line.strip() for line in p.stdout.splitlines() if line.strip()]
    code_exts = {".py", ".ps1", ".psm1", ".psd1", ".ts", ".tsx", ".js", ".mjs", ".rs", ".yml", ".yaml", ".json", ".toml", ".rego"}
    doc_exts = {".md"}
    trojan: list[dict[str, Any]] = []
    secrets_hit: list[dict[str, str]] = []
    ext_paths: list[dict[str, str]] = []
    bom_manifests: list[dict[str, str]] = []

    self_scanner_rel = "protocol/smard_gatekeeper.py"

    for rel in sorted(files):
        rel_posix = rel.replace("\\", "/")
        fp = root / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        if _is_bom_sensitive_manifest(rel_posix) and raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
            bom_manifests.append({
                "source": rel_posix,
                "kind": "ERR_BOM_IN_LOCKFILE_OR_MANIFEST",
                "detail": "BOM corrupts Line 1 in osv-scanner / tomllib / zizmor",
            })

        suffix = fp.suffix.lower()
        if suffix not in code_exts and suffix not in doc_exts and not _is_bom_sensitive_manifest(rel_posix):
            continue
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        is_doc = suffix in doc_exts
        trojan.extend(scan_trojan_unicode(txt, rel_posix, allow_emoji_zwj=is_doc))
        secrets_hit.extend(scan_secrets(txt, rel_posix))
        if (
            not is_doc
            and rel_posix != self_scanner_rel
            and not _is_test_or_bench_harness_path(rel_posix)
        ):
            ext_paths.extend(scan_self_containment(txt, rel_posix))

    ok = not (trojan or secrets_hit or ext_paths or bom_manifests)
    report = {
        "scanned_files": len(files),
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
