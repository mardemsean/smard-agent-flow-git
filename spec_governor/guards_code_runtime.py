"""
Deterministic code-quality and runtime-governance validators for SMard-Agent-Flow v0.9.0.

Purpose:
  Enforce the F6-a through F7-c antepilot contracts covering SOTA human comments,
  AST/structural function length ceilings, absence of mutable global state, hook
  banner sanitization, BUS-D preflight ordering, and Carbon sovereignty checks.

Architectural Boundary:
  Pure Python 3.12+ standard library validator sharing GuardVerdict from sibling
  guards_doc_ui.py via safe non-symlink sibling loading. Performs zero writes or I/O.

Invariants:
  - Every module-level binding is immutable (Final, frozenset, tuple, or compiled Pattern).
  - Every function stays within 50 effective executable AST lines (excluding docstrings).
  - Validation fails closed with stable machine-readable diagnostic codes.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import sys
from pathlib import Path
from typing import Any, Final


def _load_guard_verdict_cls() -> type[Any]:
    """Load GuardVerdict from sibling guards_doc_ui.py without following symlinks."""
    cached = sys.modules.get("spec_governor.guards_doc_ui")
    if cached is not None and hasattr(cached, "GuardVerdict"):
        return cached.GuardVerdict
    sibling = Path(__file__).resolve().parent / "guards_doc_ui.py"
    if os.path.islink(sibling) or not sibling.is_file():
        raise RuntimeError(f"Refusing to load missing or symlinked sibling {sibling}")
    spec = importlib.util.spec_from_file_location("spec_governor.guards_doc_ui", sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot create module spec for {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.guards_doc_ui"] = mod
    spec.loader.exec_module(mod)
    return mod.GuardVerdict


GuardVerdict: Final[type[Any]] = _load_guard_verdict_cls()

_HEADER_PURPOSE_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:purpose|finalidade|prop[oó]sito|boundary|fronteira|contract|contrato)\b",
    re.IGNORECASE,
)
_HEADER_INVARIANT_RE: Final[re.Pattern[str]] = re.compile(r"invarian", re.IGNORECASE)
_GENERATED_RE: Final[re.Pattern[str]] = re.compile(r"(?:@generated|DO\s+NOT\s+EDIT)", re.IGNORECASE)
_HANDOFF_RE: Final[re.Pattern[str]] = re.compile(r"\bhandoff\b", re.IGNORECASE)
_TOPIC_ATTR_RE: Final[re.Pattern[str]] = re.compile(
    r"""data-handshake-topic\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_CARBON_RE: Final[re.Pattern[str]] = re.compile(r"\bcarbon\b", re.IGNORECASE)
_CARBON_LOW_RE: Final[re.Pattern[str]] = re.compile(r"carbon[\s\-_(]*low\b", re.IGNORECASE)
_CARBON_DENY_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:n[aã]o|never|don'?t|do\s+not|jamais|sem|proibid[oa]|no)\b[^.!?\n]*\bcarbon\b",
    re.IGNORECASE,
)
_CARBON_AUTH_VERB_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:autorizo|autorizado|use|usar|prosseguir|prossiga|rode|rodar|execute|executar"
    r"|lance|lan[cç]ar|dispare|disparar|ative|ativar|mude\s+para|troque\s+para"
    r"|allow|enable|run|proceed|authorize|switch\s+to|launch)\b",
    re.IGNORECASE,
)
_SENTENCE_SEG_RE: Final[re.Pattern[str]] = re.compile(r"[^.!?\n]+[.!?\n]*")
_RUST_DENY_DOCS_RE: Final[re.Pattern[str]] = re.compile(r"#!\[\s*deny\s*\(\s*missing_docs\s*\)\s*\]")
_RUST_PUB_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|enum|trait)\s+(\w+)"
)
_JS_EXPORT_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class)\s+(\w+)"
)
_RUST_FN_RE: Final[re.Pattern[str]] = re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*[<(]")
_JS_FN_RE: Final[re.Pattern[str]] = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(")
_RUST_MUT_GLOBAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\bstatic\s+mut\b|\bstruct\s+(?:AppState|GlobalState)\b)"
)
_JS_MUT_GLOBAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:window|globalThis)\.[A-Za-z_$][\w$]*\s*="
    r"|\b(?:let|var|const)\s+(?:appState|globalState|AppState|GlobalState)\b"
    r"|\bclass\s+(?:AppState|GlobalState)\b)"
)
_MUTABLE_CTOR_NAMES: Final[frozenset[str]] = frozenset(
    {"dict", "list", "set", "defaultdict", "Counter", "deque", "bytearray", "AppState", "GlobalState"}
)
_FORBIDDEN_STATE_NAMES: Final[frozenset[str]] = frozenset({"AppState", "GlobalState"})


def _normalize_lang(lang: str) -> str:
    """Map common language aliases onto canonical python, rust, or js identifiers."""
    low = (lang or "python").strip().lower()
    if low in ("py", "python"):
        return "python"
    if low in ("rs", "rust"):
        return "rust"
    if low in ("js", "javascript", "ts", "typescript"):
        return "js"
    return low


def _extract_leading_comment_block(lines: list[str]) -> str:
    """Extract contiguous top-of-file //, //!, or /* ... */ comment text."""
    buf: list[str] = []
    in_block = False
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            if buf and not in_block:
                break
            continue
        if not buf and not in_block and (stripped.startswith("#![") or stripped.startswith("#!")):
            continue
        if in_block:
            buf.append(stripped)
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith(("//", "/*")):
            buf.append(stripped)
            if stripped.startswith("/*") and "*/" not in stripped:
                in_block = True
            continue
        break
    return "\n".join(buf)


def _check_python_f6a(code_text: str) -> list[str]:
    """Check Python module docstring and public function/class docstrings."""
    try:
        tree = ast.parse(code_text)
    except SyntaxError as exc:
        return [f"Python syntax error: {exc.msg}."]
    errors: list[str] = []
    header = ast.get_docstring(tree) or ""
    if not (_HEADER_PURPOSE_RE.search(header) and _HEADER_INVARIANT_RE.search(header)):
        errors.append("Module docstring must document purpose/boundary and invariants.")
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_") and not ast.get_docstring(node):
                errors.append(f"Public symbol '{node.name}' lacks a contract docstring.")
    return errors


def _has_preceding_doc(lines: list[str], idx: int, prefix: str) -> bool:
    """Return True if a doc-comment sits above line idx (skipping Rust attributes)."""
    pos = idx - 1
    while pos >= 0:
        cur = lines[pos].strip()
        if not cur or (prefix == "///" and cur.startswith("#[")):
            pos -= 1
            continue
        return cur.startswith(prefix) or cur.endswith("*/")
    return False


def _check_clike_f6a(code_text: str, lang: str, is_crate_root: bool) -> list[str]:
    """Check Rust or JS/TS header comments, public docs, and crate-root missing_docs."""
    lines = code_text.splitlines()
    errors: list[str] = []
    header = _extract_leading_comment_block(lines)
    if not (_HEADER_PURPOSE_RE.search(header) and _HEADER_INVARIANT_RE.search(header)):
        errors.append("Top-of-file comment must document purpose/boundary and invariants.")
    if lang == "rust" and is_crate_root and not _RUST_DENY_DOCS_RE.search(code_text):
        errors.append("Rust crate root must include #![deny(missing_docs)].")
    pattern = _RUST_PUB_RE if lang == "rust" else _JS_EXPORT_RE
    doc_prefix = "///" if lang == "rust" else "/**"
    for idx, line in enumerate(lines):
        match = pattern.match(line)
        if match and not _has_preceding_doc(lines, idx, doc_prefix):
            errors.append(f"Public symbol '{match.group(1)}' lacks a doc comment.")
    return errors


def validate_f6a_sota_human_comments(
    code_text: str,
    lang: str = "python",
    *,
    is_crate_root: bool = False,
    filename: str = "",
) -> GuardVerdict:
    """Verify SOTA human-oriented header comments and public interface docs.

    Args:
      code_text: Source code text to inspect.
      lang: Language identifier (python, rust, javascript, typescript).
      is_crate_root: True for Rust crate roots requiring #![deny(missing_docs)].
      filename: Optional relative filename used to detect lib.rs or main.rs.

    Returns:
      GuardVerdict failing with F6A_MISSING_SOTA_COMMENTS when documentation is absent.
    """
    canon = _normalize_lang(lang)
    crate_root = is_crate_root or Path(filename).name in ("lib.rs", "main.rs")
    if canon == "python":
        errors = _check_python_f6a(code_text)
    elif canon in ("rust", "js"):
        errors = _check_clike_f6a(code_text, canon, crate_root)
    else:
        errors = [f"Unsupported language for F6-a check: {lang}."]
    if errors:
        return GuardVerdict(ok=False, code="F6A_MISSING_SOTA_COMMENTS", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")


def _python_effective_body_lines(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]) -> int:
    """Count non-blank, non-comment executable lines owned directly by fn_node."""
    body = fn_node.body
    start_idx = 1 if (
        body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ) else 0
    excluded: set[int] = set()
    active: set[int] = set()
    stack: list[ast.AST] = list(body[start_idx:])
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            end = cur.end_lineno or cur.lineno
            excluded.update(range(cur.lineno, end + 1))
            continue
        if isinstance(cur, ast.stmt):
            end = cur.end_lineno or cur.lineno
            active.update(range(cur.lineno, end + 1))
        stack.extend(ast.iter_child_nodes(cur))
    count = 0
    for lineno in sorted(active - excluded):
        if 1 <= lineno <= len(lines):
            stripped = lines[lineno - 1].strip()
            if stripped and not stripped.startswith("#"):
                count += 1
    return count


def _strip_clike_comments(code_text: str) -> list[str]:
    """Strip // and /* */ comments line-by-line while preserving string literals and lines."""
    out: list[str] = []
    in_block = False
    for raw in code_text.splitlines():
        buf: list[str] = []
        i, quote = 0, ""
        while i < len(raw):
            ch, pair = raw[i], raw[i : i + 2]
            if in_block:
                in_block = pair != "*/"
                i += 2 if not in_block else 1
                continue
            if quote:
                buf.append(ch)
                if ch == "\\" and i + 1 < len(raw):
                    buf.append(raw[i + 1])
                    i += 2
                    continue
                quote = "" if ch == quote else quote
                i += 1
                continue
            if pair == "//":
                break
            if pair == "/*":
                in_block = True
                i += 2
                continue
            if ch in ('"', "'"):
                quote = ch
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def _check_clike_fn_loc(code_text: str, lang: str, max_effective_lines: int) -> list[str]:
    """Measure effective non-blank non-comment lines inside braced Rust or JS/TS functions."""
    stripped_lines = _strip_clike_comments(code_text)
    pat = _RUST_FN_RE if lang == "rust" else _JS_FN_RE
    errors: list[str] = []
    idx = 0
    while idx < len(stripped_lines):
        match = pat.search(stripped_lines[idx])
        if not match:
            idx += 1
            continue
        name = match.group(1)
        depth = 0
        started = False
        effective = 0
        cur = idx
        while cur < len(stripped_lines):
            line = stripped_lines[cur]
            if "{" in line:
                started = True
            depth += line.count("{") - line.count("}")
            if line.strip():
                effective += 1
            cur += 1
            if started and depth <= 0:
                break
        if effective > max_effective_lines:
            errors.append(f"Function '{name}' has {effective} effective lines (ceiling {max_effective_lines}).")
        idx = max(cur, idx + 1)
    return errors


def validate_f6b_function_loc_ast(
    code_text: str,
    lang: str = "python",
    max_effective_lines: int = 50,
) -> GuardVerdict:
    """Enforce the per-function effective-line ceiling across Python, Rust, and JS/TS.

    Args:
      code_text: Source code text to measure.
      lang: Language identifier (python, rust, javascript, typescript).
      max_effective_lines: Maximum effective lines allowed per function (default 50).

    Returns:
      GuardVerdict failing with F6B_FUNCTION_LOC_EXCEEDED if any function exceeds the ceiling.
    """
    head = "\n".join(code_text.splitlines()[:15])
    if _GENERATED_RE.search(head):
        return GuardVerdict(ok=True, code="OK")
    canon = _normalize_lang(lang)
    if canon == "python":
        try:
            tree = ast.parse(code_text)
        except SyntaxError as exc:
            return GuardVerdict(ok=False, code="F6B_FUNCTION_LOC_EXCEEDED", errors=(f"Syntax error: {exc.msg}.",))
        lines = code_text.splitlines()
        errors = [
            f"Function '{node.name}' has {loc} effective lines (ceiling {max_effective_lines})."
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and (loc := _python_effective_body_lines(node, lines)) > max_effective_lines
        ]
    elif canon in ("rust", "js"):
        errors = _check_clike_fn_loc(code_text, canon, max_effective_lines)
    else:
        errors = [f"Unsupported language for F6-b check: {lang}."]
    if errors:
        return GuardVerdict(ok=False, code="F6B_FUNCTION_LOC_EXCEEDED", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")


def _is_mutable_python_expr(expr: ast.expr | None) -> bool:
    """Return True when a module-level RHS expression constructs mutable state."""
    if expr is None:
        return False
    if isinstance(expr, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)):
        return True
    if isinstance(expr, ast.Call):
        func = expr.func
        name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
        if name in _MUTABLE_CTOR_NAMES:
            return True
    return False


def _is_final_annotation(ann: ast.expr | None) -> bool:
    """Return True when a type annotation declares typing.Final."""
    if isinstance(ann, ast.Name):
        return ann.id == "Final"
    if isinstance(ann, ast.Subscript):
        base = ann.value
        return (isinstance(base, ast.Name) and base.id == "Final") or (
            isinstance(base, ast.Attribute) and base.attr == "Final"
        )
    return False


def _check_python_f6c(code_text: str) -> list[str]:
    """Inspect Python AST for AppState, global declarations, and mutable module bindings."""
    try:
        tree = ast.parse(code_text)
    except SyntaxError as exc:
        return [f"Python syntax error: {exc.msg}."]
    errors: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            errors.append(f"Forbidden global declaration for {', '.join(node.names)}.")
        elif isinstance(node, ast.ClassDef) and node.name in _FORBIDDEN_STATE_NAMES:
            errors.append(f"Forbidden generic state container class '{node.name}'.")
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
            if any(name in _FORBIDDEN_STATE_NAMES for name in targets) or _is_mutable_python_expr(stmt.value):
                errors.append(f"Mutable module-level global assignment: {', '.join(targets) or '<target>'}.")
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            is_bad = name in _FORBIDDEN_STATE_NAMES or _is_mutable_python_expr(stmt.value)
            if is_bad and (not _is_final_annotation(stmt.annotation) or isinstance(stmt.value, (ast.Dict, ast.List, ast.Set))):
                errors.append(f"Mutable module-level global binding '{name}'.")
    return errors


def validate_f6c_no_mutable_globals(code_text: str, lang: str = "python") -> GuardVerdict:
    """Reject mutable global variables and generic AppState containers.

    Args:
      code_text: Source code text to inspect.
      lang: Language identifier (python, rust, javascript, typescript).

    Returns:
      GuardVerdict failing with F6C_MUTABLE_GLOBAL_STATE when mutable globals exist.
    """
    canon = _normalize_lang(lang)
    if canon == "python":
        errors = _check_python_f6c(code_text)
    elif canon == "rust":
        clean = "\n".join(_strip_clike_comments(code_text))
        hits = _RUST_MUT_GLOBAL_RE.findall(clean)
        errors = [f"Forbidden Rust mutable global construct: {h}." for h in hits]
    elif canon == "js":
        clean = "\n".join(_strip_clike_comments(code_text))
        hits = _JS_MUT_GLOBAL_RE.findall(clean)
        errors = [f"Forbidden JS/TS mutable global construct: {h}." for h in hits]
    else:
        errors = [f"Unsupported language for F6-c check: {lang}."]
    if errors:
        return GuardVerdict(ok=False, code="F6C_MUTABLE_GLOBAL_STATE", errors=tuple(errors))
    return GuardVerdict(ok=True, code="OK")


def validate_f7a_hook_banner_sanitization(
    text: str,
    *,
    is_continuity_artifact: bool = False,
) -> GuardVerdict:
    """Block leaked handoff vocabulary inside visible hook banners.

    Args:
      text: Hook banner text or continuity document content.
      is_continuity_artifact: True only when validating the actual continuity file.

    Returns:
      GuardVerdict failing with F7A_HANDOFF_VOCAB_LEAK on non-continuity banners.
    """
    if is_continuity_artifact or not _HANDOFF_RE.search(text):
        return GuardVerdict(ok=True, code="OK")
    return GuardVerdict(
        ok=False,
        code="F7A_HANDOFF_VOCAB_LEAK",
        errors=("Hook banners must not leak 'handoff' vocabulary outside continuity artifacts.",),
    )


def _topic_matches(entry: Any, topic: str, session_id: str) -> bool:
    """Check whether a bus_state list entry matches topic and optional session_id."""
    if isinstance(entry, str):
        raw = entry.strip()
        return raw == topic or (bool(session_id) and raw == f"{session_id}:{topic}")
    if isinstance(entry, dict):
        key = str(entry.get("topic_key") or entry.get("topic") or "").strip()
        if key != topic:
            return False
        rec_session = str(entry.get("session_id") or "").strip()
        return not (session_id and rec_session and rec_session != session_id)
    return False


def _is_topic_ratified(ratified: Any, topic: str) -> bool:
    """Return True if topic exists in dict- or list-shaped ratified_topics."""
    if isinstance(ratified, dict):
        return topic in ratified
    if isinstance(ratified, (list, tuple, set, frozenset)):
        return any(_topic_matches(item, topic, "") for item in ratified)
    return False


def _has_preflight_record(checks: Any, topic: str, session_id: str) -> bool:
    """Return True if topic has a matching dict- or list-shaped BUS-D preflight record."""
    if isinstance(checks, dict):
        if topic not in checks:
            return False
        entry = checks[topic]
        if session_id and isinstance(entry, dict):
            sessions = entry.get("sessions")
            if isinstance(sessions, (list, tuple, set, frozenset)) and len(sessions) > 0:
                return session_id in sessions
            rec_session = str(entry.get("session_id") or "").strip()
            if rec_session:
                return rec_session == session_id
        return True
    if isinstance(checks, (list, tuple, set, frozenset)):
        return any(_topic_matches(item, topic, session_id) for item in checks)
    return False


def _has_explicit_carbon_authorization(prompt: str, model_re: re.Pattern[str]) -> bool:
    """Require an affirmative, non-interrogative, non-negated command authorizing model_re."""
    for raw_seg in _SENTENCE_SEG_RE.findall(prompt or ""):
        seg = raw_seg.strip()
        if not seg or seg.rstrip().endswith("?"):
            continue
        if not model_re.search(seg) or _CARBON_DENY_RE.search(seg):
            continue
        if _CARBON_AUTH_VERB_RE.search(seg):
            return True
    return False


def validate_f7b_busd_preflight_order(
    menu_html: str,
    bus_state: dict[str, Any],
    session_id: str = "",
) -> GuardVerdict:
    """Enforce BUS-D preflight execution and non-duplication before HTML menu emission.

    Args:
      menu_html: Decision menu HTML expected to carry data-handshake-topic.
      bus_state: Parsed handshake state with ratified_topics and busd_preflight_checks.
      session_id: Optional session identifier used when scoping preflight entries.

    Returns:
      GuardVerdict failing with F7B_DUPLICATE_RATIFIED_TOPIC or F7B_MISSING_PREFLIGHT_ORDER.
    """
    match = _TOPIC_ATTR_RE.search(menu_html)
    topic = match.group(1).strip() if match else ""
    if not topic:
        return GuardVerdict(
            ok=False,
            code="F7B_MISSING_PREFLIGHT_ORDER",
            errors=("Menu HTML must declare a non-empty data-handshake-topic attribute.",),
        )
    ratified = bus_state.get("ratified_topics") if isinstance(bus_state, dict) else None
    if _is_topic_ratified(ratified, topic):
        return GuardVerdict(
            ok=False,
            code="F7B_DUPLICATE_RATIFIED_TOPIC",
            errors=(f"Topic '{topic}' is already ratified; duplicate menu blocked by BUS-D.",),
        )
    checks = bus_state.get("busd_preflight_checks") if isinstance(bus_state, dict) else None
    if not _has_preflight_record(checks, topic, session_id):
        return GuardVerdict(
            ok=False,
            code="F7B_MISSING_PREFLIGHT_ORDER",
            errors=(f"Topic '{topic}' lacks a prior BUS-D preflight check record.",),
        )
    return GuardVerdict(ok=True, code="OK")


def validate_f7c_carbon_sovereignty(
    active_model: str,
    operator_prompt: str,
    *,
    requested_subagent_model: str = "",
    is_subagent: bool = False,
) -> GuardVerdict:
    """Block unauthorized Carbon subagents and unapproved Carbon (Low) main chat turns.

    Args:
      active_model: Identifier of the model currently handling the turn.
      operator_prompt: Exact latest human operator prompt text.
      requested_subagent_model: Model requested for a delegated subagent, if any.
      is_subagent: True when evaluating a non-interactive batch subagent execution.

    Returns:
      GuardVerdict failing with F7C_UNAUTHORIZED_CARBON_SUBAGENT or F7C_MAIN_CHAT_CARBON_LOW_BLOCKED.
    """
    prompt = operator_prompt or ""
    if requested_subagent_model and _CARBON_RE.search(requested_subagent_model):
        if not _has_explicit_carbon_authorization(prompt, _CARBON_RE):
            return GuardVerdict(
                ok=False,
                code="F7C_UNAUTHORIZED_CARBON_SUBAGENT",
                errors=("Agents cannot launch Carbon subagents without explicit operator command.",),
            )
    if not is_subagent and _CARBON_LOW_RE.search(active_model or ""):
        if not _has_explicit_carbon_authorization(prompt, _CARBON_LOW_RE):
            return GuardVerdict(
                ok=False,
                code="F7C_MAIN_CHAT_CARBON_LOW_BLOCKED",
                errors=("Main interactive chat on Carbon (Low) is blocked pending explicit human command.",),
            )
    return GuardVerdict(ok=True, code="OK")
