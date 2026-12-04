r"""
Cross-Language Contract & Dependency Scanner Guard (protocol/guards/contract_guard.py).

Remediated guarantees (C09 + A6 + OSV Residuals):
1. Propagates scanner errors (`proc.returncode not in (0, 1)`, `TimeoutExpired`, `OSError`, or
   malformed/non-object JSON output even on `rc=0`) fail-closed (`rc=2`) in BOTH single-file and
   directory modes, preserving the informative tail diagnostic line from `osv-scanner`.
2. Executes `osv-scanner` with `cwd=str(stage_dir)` and relative `-L` specifiers
   (`-L requirements.txt:<name>` for `constraints*.txt`, `-L <name>` otherwise), closing both the
   Windows `C:\...` colon-splitting failure and the `constraints-*.txt` `rc=127` extractor failure,
   after deterministic PEP 508 syntax validation on `requirements*.txt` and `constraints*.txt`.
3. Enforces balanced-token semantic Rust <-> `.pyi` (PyO3) and Rust <-> `.d.ts` (NAPI-RS) signature,
   type, arity, optionality, default, and async parity (covering nested generics `Vec<T>`, `Option<T>`,
   `Result<T, E>`, `HashMap<K, V>`, tuples `(A, B)`, slices `&str`/`&[u8]`, skipped `Python<'_>`/`Env`
   context parameters, `#[pyo3(name = ..., signature = (...))]`, `#[napi(js_name = ...)]`, and failing
   closed on unmapped/unexported custom Rust types).
4. Executes real native Rust verification (`cargo check --offline` staged into a temporary directory
   when `Cargo.toml` is present so the target worktree is never dirtied, or `rustc --edition 2021
   --crate-type lib` on standalone `.rs` surfaces), plus consumer type-checkers (`pyright`/`pyrefly`
   and `tsc`), failing closed (`rc=2`) whenever required configs or binaries are unavailable, using
   `sys.platform == "win32"` + `Path(sys.executable).resolve().parent` instead of filesystem heuristics,
   and reporting explicit `verification_level` and `native_rust_compiled` metadata.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

SCANNABLE_EXACT_LOCKFILES: frozenset[str] = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
})
SYNTAX_MANIFESTS: frozenset[str] = frozenset({
    "package.json",
    "pyproject.toml",
    "cargo.toml",
})

_SKIP_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
})

_PEP508_REQ_RE = re.compile(
    r"^"
    r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"(?:\[\s*[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\s*,\s*[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)*\s*\])?"
    r"\s*"
    r"(?:"
    r"@\s*https?://[^\s;#]+"
    r"|"
    r"(?:\(\s*)?"
    r"(?:(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9*+!._-]+(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9*+!._-]+)*)?"
    r"(?:\s*\))?"
    r")"
    r"(?:\s*;\s*[^#]+)?"
    r"$"
)
_PIP_ALLOWED_REQ_FLAGS: tuple[str, ...] = (
    "-r ", "--requirement ", "--requirement=",
    "-c ", "--constraint ", "--constraint=",
    "-i ", "--index-url ", "--index-url=",
    "--extra-index-url ", "--extra-index-url=",
    "--find-links ", "--find-links=", "-f ",
    "--trusted-host ", "--trusted-host=",
    "--no-binary ", "--no-binary=",
    "--only-binary ", "--only-binary=",
    "--prefer-binary", "--pre", "--no-index",
)

RUST_INT_TYPES: frozenset[str] = frozenset({
    "u8", "u16", "u32", "u64", "u128", "usize",
    "i8", "i16", "i32", "i64", "i128", "isize",
    "NonZeroU8", "NonZeroU16", "NonZeroU32", "NonZeroU64", "NonZeroU128", "NonZeroUsize",
    "NonZeroI8", "NonZeroI16", "NonZeroI32", "NonZeroI64", "NonZeroI128", "NonZeroIsize",
})
RUST_FLOAT_TYPES: frozenset[str] = frozenset({"f32", "f64"})
RUST_NAPI_NUMBER_TYPES: frozenset[str] = frozenset({
    "u8", "u16", "u32", "i8", "i16", "i32", "i64", "usize", "isize", "f32", "f64",
})
RUST_NAPI_BIGINT_TYPES: frozenset[str] = frozenset({
    "u64", "i128", "u128", "BigInt", "napi::bindgen_prelude::BigInt",
})
RUST_STR_TYPES: frozenset[str] = frozenset({
    "String", "&str", "str", "&String", "Cow<str>", "char",
    "PathBuf", "&Path", "std::path::PathBuf", "&std::path::Path",
})


def _is_pip_req_or_constraint_name(fname_cf: str) -> tuple[bool, bool]:
    if not fname_cf.endswith(".txt"):
        return False, False
    if fname_cf.startswith("constraints"):
        return True, True
    if fname_cf.startswith("requirements"):
        return True, False
    return False, False


def is_scannable_lockfile(path: pathlib.Path) -> bool:
    low = path.name.casefold()
    if low in SCANNABLE_EXACT_LOCKFILES:
        return True
    is_pip, _ = _is_pip_req_or_constraint_name(low)
    return is_pip


def is_manifest_or_lockfile(path: pathlib.Path) -> bool:
    return is_scannable_lockfile(path) or (path.name.casefold() in SYNTAX_MANIFESTS)


def _validate_pip_requirements_syntax(txt: str, *, is_constraints: bool) -> str | None:
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_lineno = 1
    for lineno, raw_line in enumerate(txt.splitlines(), start=1):
        line = raw_line
        if line.lstrip().startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", line)
        if not buf:
            start_lineno = lineno
        if line.endswith("\\"):
            buf += line[:-1].strip() + " "
            continue
        buf += line.strip()
        if buf.strip():
            logical_lines.append((start_lineno, buf.strip()))
        buf = ""
    if buf.strip():
        return f"pip_unterminated_line_continuation:line_{start_lineno}"

    for lineno, entry in logical_lines:
        cleaned = re.sub(r"(?:\s+|^)--hash(?:=|\s+)[A-Za-z0-9:_-]+", "", entry).strip()
        if not cleaned:
            continue
        if cleaned.startswith("-"):
            if cleaned.startswith(("-e ", "--editable ", "--editable=")):
                if is_constraints:
                    return f"pip_editable_forbidden_in_constraints:line_{lineno}"
                continue
            if is_constraints and cleaned.startswith(("-r ", "--requirement ", "--requirement=")):
                return f"pip_requirement_include_forbidden_in_constraints:line_{lineno}"
            if any(cleaned == fl.strip() or cleaned.startswith(fl) for fl in _PIP_ALLOWED_REQ_FLAGS):
                continue
            return f"pip_unsupported_or_malformed_option:line_{lineno}"
        if not _PEP508_REQ_RE.match(cleaned):
            return f"pep508_syntax_error:line_{lineno}:{cleaned[:60]}"
    return None


def _validate_manifest_syntax(raw_no_bom: bytes, fname_cf: str) -> str | None:
    if b"\x00" in raw_no_bom:
        return "nul_byte_forbidden"
    try:
        txt = raw_no_bom.decode("utf-8")
    except UnicodeDecodeError as exc:
        return f"utf8_decode_error:{exc}"
    if fname_cf.endswith(".json"):
        try:
            parsed = json.loads(txt)
            if not isinstance(parsed, dict):
                return "json_root_not_object"
        except Exception as exc:
            return f"json_error:{exc}"
    elif fname_cf.endswith(".toml") or fname_cf in {"poetry.lock", "uv.lock", "cargo.lock"}:
        try:
            tomllib.loads(txt)
        except Exception as exc:
            return f"toml_error:{exc}"
    else:
        is_pip, is_constraints = _is_pip_req_or_constraint_name(fname_cf)
        if is_pip:
            return _validate_pip_requirements_syntax(txt, is_constraints=is_constraints)
    return None


def _extract_osv_vulns_strict(stdout_text: str) -> tuple[list[str], str | None]:
    if not stdout_text or not stdout_text.strip():
        return [], "osv_empty_json_stdout"
    try:
        data = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        return [], f"osv_invalid_json:{exc.msg}"
    if not isinstance(data, dict):
        return [], "osv_json_root_not_object"
    if "results" not in data:
        return [], "osv_json_missing_results_key"
    results = data["results"]
    if results is None:
        results = []
    if not isinstance(results, list):
        return [], "osv_json_invalid_results_list"

    vulns: list[str] = []
    for res in results:
        if not isinstance(res, dict):
            return [], "osv_json_invalid_result_entry"
        packages = res.get("packages", [])
        if packages is None:
            packages = []
        if not isinstance(packages, list):
            return [], "osv_json_invalid_packages_list"
        for pkg in packages:
            if not isinstance(pkg, dict):
                return [], "osv_json_invalid_package_entry"
            pkg_vulns = pkg.get("vulnerabilities", [])
            if pkg_vulns is None:
                pkg_vulns = []
            if not isinstance(pkg_vulns, list):
                return [], "osv_json_invalid_vulnerabilities_list"
            for v in pkg_vulns:
                if not isinstance(v, dict):
                    return [], "osv_json_invalid_vulnerability_entry"
                vid = v.get("id")
                if isinstance(vid, str) and vid.strip():
                    vulns.append(vid.strip())
    return sorted(set(vulns)), None


def _summarize_osv_error_output(stderr_text: str, stdout_text: str, returncode: int) -> str:
    raw = (stderr_text or stdout_text).strip()
    if not raw:
        return f"exit_{returncode}"
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    meaningful = [
        ln
        for ln in lines
        if not ln.startswith(("Starting filesystem walk", "End status:", "Scanned "))
    ]
    chosen = meaningful[-1] if meaningful else lines[-1]
    return chosen[:240]


def verify_lockfile_or_manifest(
    target: pathlib.Path,
    *,
    osv_bin: pathlib.Path | None = None,
    run_osv: bool = True,
    offline_or_no_resolve: bool = False,
    policy: str = "strict_worktree",
    osv_timeout_s: float = 30.0,
) -> dict[str, Any]:
    """
    Validate manifest/lockfile BOM hygiene, syntax, and `osv-scanner` CVE/extractor status
    with 100% parity between single-file mode and directory mode (fail-closed on any scanner error).
    """
    if not target.exists():
        return {
            "returncode": 2,
            "bom_files": [],
            "parse_errors": [f"{target}:not_found"],
            "scanner_errors": [],
            "cves_detected": [],
        }

    resolved_osv: pathlib.Path | None = None
    if run_osv:
        if osv_bin is not None:
            resolved_osv = osv_bin if osv_bin.is_file() else None
        else:
            found = shutil.which("osv-scanner") or shutil.which("osv-scanner.exe")
            resolved_osv = pathlib.Path(found) if found else None
        if resolved_osv is None:
            return {
                "returncode": 2,
                "bom_files": [],
                "parse_errors": [],
                "scanner_errors": ["ERR_OSV_BINARY_UNAVAILABLE"],
                "cves_detected": [],
            }

    files_to_check: list[tuple[str, pathlib.Path]] = []
    if target.is_file():
        files_to_check.append((target.name, target))
    else:
        for child in sorted(target.rglob("*")):
            if any(part in _SKIP_DIR_NAMES for part in child.relative_to(target).parts[:-1]):
                continue
            if child.is_file() and is_manifest_or_lockfile(child):
                files_to_check.append((child.relative_to(target).as_posix(), child))

    if not files_to_check:
        return {
            "returncode": 2,
            "bom_files": [],
            "parse_errors": [],
            "scanner_errors": ["ERR_ZERO_LOCKFILES_OR_MANIFESTS_FOUND"],
            "cves_detected": [],
        }

    bom_files: list[str] = []
    parse_errors: list[str] = []
    scanner_errors: list[str] = []
    cves_detected: list[str] = []

    with tempfile.TemporaryDirectory(prefix="smard_lock_norm_") as td:
        td_path = pathlib.Path(td)
        for idx, (rel_label, fp) in enumerate(files_to_check):
            raw = fp.read_bytes()
            if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
                bom_files.append(rel_label)
                parse_errors.append(f"{rel_label}:utf16_or_utf32_bom_forbidden")
                continue
            if raw.startswith(b"\xef\xbb\xbf"):
                bom_files.append(rel_label)
                clean_bytes = raw[3:]
            else:
                clean_bytes = raw

            fname_cf = fp.name.casefold()
            syn_err = _validate_manifest_syntax(clean_bytes, fname_cf)
            if syn_err is not None:
                parse_errors.append(f"{rel_label}:{syn_err}")
                continue

            if run_osv and resolved_osv is not None and is_scannable_lockfile(fp):
                stage_dir = td_path / f"item_{idx}"
                stage_dir.mkdir(parents=True, exist_ok=True)
                norm_p = stage_dir / fp.name
                norm_p.write_bytes(clean_bytes)

                _, is_constraints = _is_pip_req_or_constraint_name(fname_cf)
                lock_arg = f"requirements.txt:{norm_p.name}" if is_constraints else norm_p.name
                cmd = [str(resolved_osv), "scan", "source", "-L", lock_arg, "--format", "json"]
                if offline_or_no_resolve:
                    cmd.append("--no-resolve")
                try:
                    proc = subprocess.run(
                        cmd,
                        cwd=str(stage_dir),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=osv_timeout_s,
                        check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    scanner_errors.append(f"{rel_label}:osv_timeout:{exc.timeout}s")
                    continue
                except OSError as exc:
                    scanner_errors.append(f"{rel_label}:osv_exec_error:{exc}")
                    continue

                if proc.returncode not in (0, 1):
                    msg = _summarize_osv_error_output(proc.stderr, proc.stdout, proc.returncode)
                    scanner_errors.append(f"{rel_label}:osv_rc_{proc.returncode}:{msg}")
                else:
                    file_cves, json_err = _extract_osv_vulns_strict(proc.stdout)
                    if json_err is not None:
                        scanner_errors.append(f"{rel_label}:{json_err}")
                    else:
                        cves_detected.extend(file_cves)
                        if proc.returncode == 1 and not file_cves:
                            scanner_errors.append(f"{rel_label}:osv_rc_1_unparsed_vuln_output")

    if parse_errors or scanner_errors or (policy == "strict_worktree" and bom_files):
        rc = 2
    elif cves_detected:
        rc = 1
    else:
        rc = 0

    return {
        "returncode": rc,
        "bom_files": bom_files,
        "parse_errors": parse_errors,
        "scanner_errors": scanner_errors,
        "cves_detected": sorted(set(cves_detected)),
    }


# ===========================================================================
# Balanced-Token Rust / PyO3 / NAPI-RS Signature & Type Parity Engine
# ===========================================================================


def _strip_comments_preserving_strings(src: str) -> str:
    """Strip `//` and nested `/* ... */` comments in Rust/TS while preserving strings, raw strings, and lifetimes."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in {"r", "b"} and i + 1 < n:
            raw_start = i + 1 if ch == "r" else (i + 2 if (src[i + 1] == "r" and i + 2 < n) else -1)
            if raw_start != -1:
                hashes = 0
                j = raw_start
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    closing = '"' + ("#" * hashes)
                    end_q = src.find(closing, j + 1)
                    if end_q == -1:
                        out.append(src[i:])
                        break
                    out.append(src[i : end_q + len(closing)])
                    i = end_q + len(closing)
                    continue
        if ch in {'"', "'"}:
            if ch == "'":
                if i + 1 < n and src[i + 1] == "\\":
                    end_c = src.find("'", i + 3)
                    if end_c != -1 and end_c - i <= 8:
                        out.append(src[i : end_c + 1])
                        i = end_c + 1
                        continue
                elif i + 2 < n and src[i + 2] == "'":
                    out.append(src[i : i + 3])
                    i += 3
                    continue
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
            while i < n:
                c2 = src[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    out.append(src[i])
                elif c2 == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _consume_balanced(src: str, start_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Return inner substring between balanced `open_ch`..`close_ch` and the index after `close_ch`."""
    assert src[start_idx] == open_ch
    depth = 1
    i = start_idx + 1
    n = len(src)
    in_quote: str | None = None
    while i < n and depth > 0:
        ch = src[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == '"':
            in_quote = '"'
            i += 1
            continue
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                end_c = src.find("'", i + 3)
                if end_c != -1 and end_c - i <= 8:
                    i = end_c + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'":
                i += 3
                continue
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return src[start_idx + 1 : i], i + 1
        i += 1
    return src[start_idx + 1 :], n


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split `text` by `sep` only at paren/angle/bracket/brace/quote depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    d_paren = 0
    d_angle = 0
    d_brack = 0
    d_brace = 0
    in_quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                buf.append(text[i])
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == '"':
            in_quote = '"'
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            if i + 2 < n and text[i + 2] == "'":
                buf.append(text[i : i + 3])
                i += 3
                continue
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            d_paren += 1
        elif ch == ")" and d_paren > 0:
            d_paren -= 1
        elif ch == "<":
            d_angle += 1
        elif ch == ">" and d_angle > 0 and not (i > 0 and text[i - 1] == "-"):
            d_angle -= 1
        elif ch == "[":
            d_brack += 1
        elif ch == "]" and d_brack > 0:
            d_brack -= 1
        elif ch == "{":
            d_brace += 1
        elif ch == "}" and d_brace > 0:
            d_brace -= 1

        if (
            d_paren == 0
            and d_angle == 0
            and d_brack == 0
            and d_brace == 0
            and text.startswith(sep, i)
        ):
            parts.append("".join(buf).strip())
            buf = []
            i += len(sep)
            continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_top_level_char(src: str, start_idx: int, target_ch: str) -> int:
    """Find `target_ch` starting at `start_idx` while ignoring `<...>`, `(...)`, `[...]` interiors."""
    d_paren = 0
    d_angle = 0
    d_brack = 0
    i = start_idx
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == target_ch and d_paren == 0 and d_angle == 0 and d_brack == 0:
            return i
        if ch == "(":
            d_paren += 1
        elif ch == ")" and d_paren > 0:
            d_paren -= 1
        elif ch == "<":
            d_angle += 1
        elif ch == ">" and d_angle > 0 and not (i > 0 and src[i - 1] == "-"):
            d_angle -= 1
        elif ch == "[":
            d_brack += 1
        elif ch == "]" and d_brack > 0:
            d_brack -= 1
        i += 1
    return -1


def _snake_to_camel(ident: str) -> str:
    """Official NAPI-RS `snake_case -> camelCase` identifier conversion."""
    stripped = ident.strip("_")
    if not stripped:
        return ident
    if "_" not in stripped:
        return stripped[0].lower() + stripped[1:]
    segments = [seg for seg in stripped.split("_") if seg]
    head = segments[0].lower()
    tail = "".join(
        seg[0].upper() + seg[1:].lower() if seg.isupper() else seg[0].upper() + seg[1:]
        for seg in segments[1:]
    )
    return head + tail


@dataclass(frozen=True)
class RustParam:
    name: str
    rust_type: str


@dataclass(frozen=True)
class PyO3SigParam:
    name: str
    posonly: bool = False
    kwonly: bool = False
    has_default: bool = False
    is_vararg: bool = False
    is_kwarg: bool = False


@dataclass
class ExtractedRustItem:
    kind: str  # "fn" | "struct" | "enum" | "impl"
    name: str
    is_pub: bool
    is_async: bool
    is_unsafe: bool
    attrs: list[str]
    params: list[RustParam] = field(default_factory=list)
    return_type: str = "()"
    fields: list[tuple[str, str, list[str], bool]] = field(default_factory=list)
    variants: list[tuple[str, list[str]]] = field(default_factory=list)
    methods: list[ExtractedRustItem] = field(default_factory=list)
    has_self: bool = False


_ITEM_HEAD_RE = re.compile(
    r"""^\s*(?P<pub>pub(?:\([^)]*\))?\s+)?(?P<const>const\s+)?(?P<async>async\s+)?(?P<unsafe>unsafe\s+)?(?P<extern>extern\s+(?:"[^"]+"\s+)?)?(?P<kw>fn|struct|enum|impl|mod)\b""",
    re.DOTALL,
)


def _is_injected_ffi_context_type(ptype: str) -> bool:
    norm = re.sub(r"\s+", " ", ptype.strip())
    if re.match(r"^(?:&\s*(?:'[A-Za-z0-9_]+\s+)?)?(?:pyo3::)?Python(?:\s*<[^>]*>)?$", norm):
        return True
    if re.match(r"^&\s*(?:'[A-Za-z0-9_]+\s+)?(?:pyo3::)?(?:Bound\s*<[^,>]+,\s*(?:pyo3::types::)?PyType\s*>|(?:pyo3::types::)?PyType)$", norm):
        return True
    if norm in {
        "Env",
        "&Env",
        "napi::Env",
        "&napi::Env",
        "napi::bindgen_prelude::Env",
        "This",
        "napi::bindgen_prelude::This",
    }:
        return True
    if re.match(r"^(?:napi::bindgen_prelude::)?(?:This|Reference)\s*<.*>$", norm):
        return True
    return False


def _parse_rust_params(raw_params: str) -> tuple[bool, list[RustParam]]:
    has_self = False
    params: list[RustParam] = []
    for tok in _split_top_level(raw_params, ","):
        p = tok.strip()
        if not p:
            continue
        while p.startswith("#["):
            _, next_i = _consume_balanced(p, 1, "[", "]")
            p = p[next_i:].strip()
        if (
            p in {"self", "&self", "&mut self", "mut self"}
            or re.match(r"^&\s*'[A-Za-z0-9_]+\s+(?:mut\s+)?self$", p)
            or re.match(r"^(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*:\s*(?:&\s*)?(?:pyo3::)?(?:PyRef|PyRefMut|Bound\s*<[^,>]+,\s*Self\s*>)\b", p)
        ):
            has_self = True
            continue
        if ":" not in p:
            continue
        pname, ptype = p.split(":", 1)
        pname_clean = re.sub(r"^mut\s+", "", pname.strip()).strip()
        ptype_clean = ptype.strip()
        if _is_injected_ffi_context_type(ptype_clean):
            continue
        params.append(RustParam(name=pname_clean, rust_type=ptype_clean))
    return has_self, params


def _parse_struct_fields(body: str) -> list[tuple[str, str, list[str], bool]]:
    fields: list[tuple[str, str, list[str], bool]] = []
    i = 0
    n = len(body)
    pending_attrs: list[str] = []
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if body.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(body, i + 1, "[", "]")
            pending_attrs.append(attr_inner.strip())
            i = next_i
            continue
        comma_idx = _find_top_level_char(body, i, ",")
        end_idx = n if comma_idx == -1 else comma_idx
        chunk = body[i:end_idx].strip()
        if ":" in chunk:
            fhead, ftype = chunk.split(":", 1)
            fhead_s = fhead.strip()
            is_pub = fhead_s.startswith("pub ") or fhead_s.startswith("pub(")
            fname = re.sub(r"^pub(?:\([^)]*\))?\s+", "", fhead_s).strip()
            fields.append((fname, ftype.strip(), list(pending_attrs), is_pub))
        pending_attrs.clear()
        i = end_idx + 1
    return fields


def _parse_enum_variants(body: str) -> list[tuple[str, list[str]]]:
    variants: list[tuple[str, list[str]]] = []
    i = 0
    n = len(body)
    pending_attrs: list[str] = []
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if body.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(body, i + 1, "[", "]")
            pending_attrs.append(attr_inner.strip())
            i = next_i
            continue
        comma_idx = _find_top_level_char(body, i, ",")
        end_idx = n if comma_idx == -1 else comma_idx
        chunk = body[i:end_idx].strip()
        if chunk:
            vname = chunk.split("=", 1)[0].split("(", 1)[0].split("{", 1)[0].strip()
            if vname:
                variants.append((vname, list(pending_attrs)))
        pending_attrs.clear()
        i = end_idx + 1
    return variants


def _attr_leaf_name(attr_str: str) -> str:
    head = attr_str.strip().split("(", 1)[0].split("=", 1)[0].strip()
    return head.rsplit("::", 1)[-1].strip()


def _expand_cfg_attrs(attrs: list[str]) -> list[str]:
    expanded: list[str] = []
    for raw_a in attrs:
        s = raw_a.strip()
        if _attr_leaf_name(s) == "cfg_attr" and "(" in s and s.endswith(")"):
            open_i = s.find("(")
            inner, end_i = _consume_balanced(s, open_i, "(", ")")
            if end_i == len(s):
                parts = _split_top_level(inner, ",")
                if len(parts) >= 2:
                    expanded.extend(_expand_cfg_attrs(parts[1:]))
                    continue
        expanded.append(s)
    return expanded


def extract_rust_items(rust_src: str) -> list[ExtractedRustItem]:
    """Parse Rust functions, structs, enums, impl blocks, and inline `mod` blocks with stacked attributes."""
    cleaned = _strip_comments_preserving_strings(rust_src)
    return _extract_rust_items_cleaned(cleaned)


def _extract_rust_items_cleaned(cleaned: str) -> list[ExtractedRustItem]:
    items: list[ExtractedRustItem] = []
    i = 0
    n = len(cleaned)
    pending_attrs: list[str] = []

    while i < n:
        while i < n and cleaned[i].isspace():
            i += 1
        if i >= n:
            break
        if cleaned.startswith("#![", i):
            _, i = _consume_balanced(cleaned, i + 2, "[", "]")
            continue
        if cleaned.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(cleaned, i + 1, "[", "]")
            pending_attrs.extend(_expand_cfg_attrs([attr_inner.strip()]))
            i = next_i
            continue

        m = _ITEM_HEAD_RE.match(cleaned[i:])
        if not m:
            brace_pos = cleaned.find("{", i)
            semi_pos = cleaned.find(";", i)
            if semi_pos != -1 and (brace_pos == -1 or semi_pos < brace_pos):
                i = semi_pos + 1
            elif brace_pos != -1:
                _, i = _consume_balanced(cleaned, brace_pos, "{", "}")
            else:
                break
            pending_attrs.clear()
            continue

        kw = m.group("kw")
        is_pub = bool(m.group("pub"))
        is_async = bool(m.group("async"))
        is_unsafe = bool(m.group("unsafe"))
        cursor = i + m.end()

        if kw == "mod":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            cursor += nm_m.end()
            brace_idx = cleaned.find("{", cursor)
            semi_idx = cleaned.find(";", cursor)
            if semi_idx != -1 and (brace_idx == -1 or semi_idx < brace_idx):
                pending_attrs.clear()
                i = semi_idx + 1
                continue
            if brace_idx == -1:
                break
            mod_body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            items.extend(_extract_rust_items_cleaned(mod_body))
            pending_attrs.clear()
            i = next_i
            continue

        if kw == "fn":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            fn_name = nm_m.group(1)
            cursor += nm_m.end()
            while cursor < n and cleaned[cursor].isspace():
                cursor += 1
            if cursor < n and cleaned[cursor] == "<":
                _, cursor = _consume_balanced(cleaned, cursor, "<", ">")
            paren_idx = cleaned.find("(", cursor)
            if paren_idx == -1:
                break
            raw_params, cursor = _consume_balanced(cleaned, paren_idx, "(", ")")
            brace_idx = _find_top_level_char(cleaned, cursor, "{")
            semi_idx = _find_top_level_char(cleaned, cursor, ";")
            if semi_idx != -1 and (brace_idx == -1 or semi_idx < brace_idx):
                pending_attrs.clear()
                i = semi_idx + 1
                continue
            if brace_idx == -1:
                break
            ret_segment = cleaned[cursor:brace_idx].strip()
            ret_type = "()"
            if ret_segment.startswith("->"):
                after_arrow = ret_segment[2:].strip()
                where_parts = re.split(r"\bwhere\b", after_arrow, maxsplit=1)
                ret_type = where_parts[0].strip() or "()"
            _, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            has_self, parsed_params = _parse_rust_params(raw_params)
            items.append(
                ExtractedRustItem(
                    kind="fn",
                    name=fn_name,
                    is_pub=is_pub,
                    is_async=is_async,
                    is_unsafe=is_unsafe,
                    attrs=list(pending_attrs),
                    params=parsed_params,
                    return_type=ret_type,
                    has_self=has_self,
                )
            )
            pending_attrs.clear()
            i = next_i

        elif kw == "struct":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            st_name = nm_m.group(1)
            cursor += nm_m.end()
            while cursor < n and cleaned[cursor].isspace():
                cursor += 1
            if cursor < n and cleaned[cursor] == "<":
                _, cursor = _consume_balanced(cleaned, cursor, "<", ">")
            brace_idx = _find_top_level_char(cleaned, cursor, "{")
            semi_idx = _find_top_level_char(cleaned, cursor, ";")
            if semi_idx != -1 and (brace_idx == -1 or semi_idx < brace_idx):
                items.append(
                    ExtractedRustItem(
                        kind="struct",
                        name=st_name,
                        is_pub=is_pub,
                        is_async=False,
                        is_unsafe=False,
                        attrs=list(pending_attrs),
                    )
                )
                pending_attrs.clear()
                i = semi_idx + 1
            elif brace_idx != -1:
                body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
                items.append(
                    ExtractedRustItem(
                        kind="struct",
                        name=st_name,
                        is_pub=is_pub,
                        is_async=False,
                        is_unsafe=False,
                        attrs=list(pending_attrs),
                        fields=_parse_struct_fields(body),
                    )
                )
                pending_attrs.clear()
                i = next_i
            else:
                break

        elif kw == "enum":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            en_name = nm_m.group(1)
            cursor += nm_m.end()
            brace_idx = _find_top_level_char(cleaned, cursor, "{")
            if brace_idx == -1:
                break
            body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            items.append(
                ExtractedRustItem(
                    kind="enum",
                    name=en_name,
                    is_pub=is_pub,
                    is_async=False,
                    is_unsafe=False,
                    attrs=list(pending_attrs),
                    variants=_parse_enum_variants(body),
                )
            )
            pending_attrs.clear()
            i = next_i

        elif kw == "impl":
            while cursor < n and cleaned[cursor].isspace():
                cursor += 1
            if cursor < n and cleaned[cursor] == "<":
                _, cursor = _consume_balanced(cleaned, cursor, "<", ">")
            brace_idx = _find_top_level_char(cleaned, cursor, "{")
            if brace_idx == -1:
                break
            impl_target_raw = cleaned[cursor:brace_idx].strip()
            if " for " in impl_target_raw:
                impl_target = impl_target_raw.split(" for ", 1)[1].strip()
            else:
                impl_target = impl_target_raw
            impl_target = impl_target.split("<", 1)[0].split("where", 1)[0].strip()
            body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            sub_methods = [sub for sub in _extract_rust_items_cleaned(body) if sub.kind == "fn"]
            items.append(
                ExtractedRustItem(
                    kind="impl",
                    name=impl_target,
                    is_pub=is_pub,
                    is_async=False,
                    is_unsafe=False,
                    attrs=list(pending_attrs),
                    methods=sub_methods,
                )
            )
            pending_attrs.clear()
            i = next_i

    return items


def _has_attr_prefix(attrs: list[str], names: tuple[str, ...]) -> bool:
    return any(_attr_leaf_name(a) in names for a in attrs)


def _extract_attr_string_kv(attrs: list[str], target_macros: tuple[str, ...], key: str) -> str | None:
    pat = re.compile(rf'\b{re.escape(key)}\s*=\s*"([^"]+)"')
    for a in attrs:
        if _attr_leaf_name(a) in target_macros:
            mm = pat.search(a)
            if mm:
                return mm.group(1)
    return None


def _has_attr_flag(attrs: list[str], target_macros: tuple[str, ...], flag: str) -> bool:
    pat = re.compile(rf"\b{re.escape(flag)}\b")
    for a in attrs:
        if _attr_leaf_name(a) in target_macros:
            idx = a.find("(")
            if idx != -1 and pat.search(a[idx:]):
                return True
    return False


def _extract_pyo3_signature(attrs: list[str]) -> list[PyO3SigParam] | None:
    for a in attrs:
        if _attr_leaf_name(a) not in {"pyo3", "pyfunction", "new"}:
            continue
        m = re.search(r"\bsignature\s*=\s*\(", a)
        if not m:
            continue
        open_idx = m.end() - 1
        sig_inner, _ = _consume_balanced(a, open_idx, "(", ")")
        tokens = _split_top_level(sig_inner, ",")
        raw_entries: list[PyO3SigParam] = []
        kwonly_mode = False
        slash_index: int | None = None

        for tok in tokens:
            t = tok.strip()
            if not t:
                continue
            if t == "/":
                slash_index = len(raw_entries)
                continue
            if t == "*":
                kwonly_mode = True
                continue
            if t.startswith("**"):
                raw_entries.append(PyO3SigParam(name=t[2:].strip(), is_kwarg=True))
                continue
            if t.startswith("*"):
                raw_entries.append(PyO3SigParam(name=t[1:].strip(), is_vararg=True))
                kwonly_mode = True
                continue
            if "=" in t:
                pname = t.split("=", 1)[0].strip()
                raw_entries.append(PyO3SigParam(name=pname, kwonly=kwonly_mode, has_default=True))
            else:
                raw_entries.append(PyO3SigParam(name=t, kwonly=kwonly_mode, has_default=False))

        if slash_index is not None:
            raw_entries = [
                PyO3SigParam(
                    name=e.name,
                    posonly=(idx < slash_index),
                    kwonly=e.kwonly,
                    has_default=e.has_default,
                    is_vararg=e.is_vararg,
                    is_kwarg=e.is_kwarg,
                )
                for idx, e in enumerate(raw_entries)
            ]
        return raw_entries
    return None


def _normalize_rust_ref_and_lifetimes(rust_type: str) -> str:
    t = rust_type.strip()
    t = re.sub(r"^&\s*(?:'[A-Za-z0-9_]+\s+)?(?:mut\s+)?", "&", t)
    t = re.sub(r"\bCow\s*<\s*'[A-Za-z0-9_]+\s*,\s*", "Cow<", t)
    return t


def _unwrap_outer_generic_args(rust_type: str, prefixes: tuple[str, ...]) -> list[str] | None:
    t = rust_type.strip()
    for pref in prefixes:
        if t.startswith(f"{pref}<") and t.endswith(">"):
            inner, end_i = _consume_balanced(t, len(pref), "<", ">")
            if end_i == len(t):
                return _split_top_level(inner, ",")
    return None


def rust_type_to_py_canonical(rust_type: str, class_rename_map: dict[str, str]) -> str:
    t = _normalize_rust_ref_and_lifetimes(rust_type)

    res_args = _unwrap_outer_generic_args(
        t,
        ("PyResult", "pyo3::PyResult", "Result", "std::result::Result", "core::result::Result", "anyhow::Result", "Py", "pyo3::Py"),
    )
    if res_args:
        return rust_type_to_py_canonical(res_args[0], class_rename_map)

    bound_m = re.match(r"^&?(?:pyo3::)?Bound\s*<[^,>]+,\s*(.+)\s*>$", t)
    if bound_m:
        inner_b = bound_m.group(1).strip()
        if inner_b in {"PyBytes", "pyo3::types::PyBytes"}:
            return "bytes"
        if inner_b in {"PyAny", "pyo3::types::PyAny"}:
            return "Any"
        return rust_type_to_py_canonical(inner_b, class_rename_map)

    if t in RUST_INT_TYPES:
        return "int"
    if t in RUST_FLOAT_TYPES:
        return "float"
    if t == "bool":
        return "bool"
    if t in RUST_STR_TYPES:
        return "str"
    if t in {"&[u8]", "Cow<[u8]>", "PyBytes", "&PyBytes", "bytes::Bytes", "pyo3::backed::PyBackedBytes", "PyBackedBytes"}:
        return "bytes"
    if t in {"PyAny", "&PyAny", "PyObject", "pyo3::PyObject"}:
        return "Any"
    if t == "()":
        return "None"

    opt_args = _unwrap_outer_generic_args(t, ("Option", "std::option::Option", "core::option::Option"))
    if opt_args:
        inner_c = rust_type_to_py_canonical(opt_args[0], class_rename_map)
        return inner_c if inner_c.startswith("optional[") else f"optional[{inner_c}]"

    vec_args = _unwrap_outer_generic_args(t, ("Vec", "std::vec::Vec"))
    if vec_args:
        return f"list[{rust_type_to_py_canonical(vec_args[0], class_rename_map)}]"
    if t.startswith("&[") and t.endswith("]"):
        return f"list[{rust_type_to_py_canonical(t[2:-1], class_rename_map)}]"

    set_args = _unwrap_outer_generic_args(
        t, ("HashSet", "BTreeSet", "std::collections::HashSet", "std::collections::BTreeSet")
    )
    if set_args:
        return f"set[{rust_type_to_py_canonical(set_args[0], class_rename_map)}]"

    map_args = _unwrap_outer_generic_args(
        t, ("HashMap", "BTreeMap", "IndexMap", "std::collections::HashMap", "std::collections::BTreeMap")
    )
    if map_args and len(map_args) >= 2:
        k_c = rust_type_to_py_canonical(map_args[0], class_rename_map)
        v_c = rust_type_to_py_canonical(map_args[1], class_rename_map)
        return f"dict[{k_c},{v_c}]"

    if t.startswith("(") and t.endswith(")") and len(t) > 2:
        inner, end_i = _consume_balanced(t, 0, "(", ")")
        if end_i == len(t):
            elems = _split_top_level(inner, ",")
            return f"tuple[{','.join(rust_type_to_py_canonical(e, class_rename_map) for e in elems)}]"

    clean_ref = re.sub(r"^&", "", t).strip()
    if clean_ref in class_rename_map:
        return class_rename_map[clean_ref]
    return f"unmapped[{clean_ref}]"


def normalize_py_ast_type(node: ast.AST | None) -> str:
    if node is None:
        return "Any"
    if isinstance(node, ast.Constant):
        if node.value is None:
            return "None"
        if isinstance(node.value, str):
            try:
                sub_expr = ast.parse(node.value, mode="eval").body
                return normalize_py_ast_type(sub_expr)
            except SyntaxError:
                return node.value
        return str(node.value)
    if isinstance(node, ast.Name):
        if node.id in {"List", "Sequence"}:
            return "list"
        if node.id in {"Dict", "Mapping"}:
            return "dict"
        if node.id == "Tuple":
            return "tuple"
        if node.id in {"Set", "AbstractSet"}:
            return "set"
        return node.id
    if isinstance(node, ast.Attribute):
        if node.attr in {"List", "Sequence"}:
            return "list"
        if node.attr in {"Dict", "Mapping"}:
            return "dict"
        if node.attr == "Tuple":
            return "tuple"
        if node.attr in {"Set", "AbstractSet"}:
            return "set"
        return node.attr
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        def _flatten_bitor(n: ast.AST) -> list[str]:
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr):
                return _flatten_bitor(n.left) + _flatten_bitor(n.right)
            return [normalize_py_ast_type(n)]

        parts = _flatten_bitor(node)
        non_none = [p for p in parts if p != "None"]
        if len(non_none) == 1 and "None" in parts:
            return non_none[0] if non_none[0].startswith("optional[") else f"optional[{non_none[0]}]"
        return "|".join(sorted(set(parts)))
    if isinstance(node, ast.Subscript):
        base = normalize_py_ast_type(node.value)
        sl = node.slice
        if base == "Optional":
            inner_c = normalize_py_ast_type(sl)
            return inner_c if inner_c.startswith("optional[") else f"optional[{inner_c}]"
        if base == "Union" and isinstance(sl, ast.Tuple):
            parts = [normalize_py_ast_type(e) for e in sl.elts]
            non_none = [p for p in parts if p != "None"]
            if len(non_none) == 1 and "None" in parts:
                return non_none[0] if non_none[0].startswith("optional[") else f"optional[{non_none[0]}]"
            return "|".join(sorted(set(parts)))
        if base in {"list", "set"}:
            return f"{base}[{normalize_py_ast_type(sl)}]"
        if base == "dict" and isinstance(sl, ast.Tuple) and len(sl.elts) == 2:
            return f"dict[{normalize_py_ast_type(sl.elts[0])},{normalize_py_ast_type(sl.elts[1])}]"
        if base == "tuple":
            if isinstance(sl, ast.Tuple):
                return f"tuple[{','.join(normalize_py_ast_type(e) for e in sl.elts)}]"
            return f"tuple[{normalize_py_ast_type(sl)}]"
    return ast.unparse(node)


@dataclass
class ExpectedPyCallable:
    py_name: str
    params: list[tuple[str, str, bool, bool, bool]]
    return_type: str
    has_vararg: bool = False
    has_kwarg: bool = False
    is_async: bool = False
    kind: str = "function"


def _build_expected_py_callable(
    item: ExtractedRustItem,
    class_rename_map: dict[str, str],
    *,
    kind: str = "function",
    override_name: str | None = None,
) -> tuple[ExpectedPyCallable | None, list[str]]:
    errs: list[str] = []
    py_name = (
        override_name
        or _extract_attr_string_kv(item.attrs, ("pyo3", "pyfunction"), "name")
        or item.name
    )
    ret_canon = "None" if kind == "init" else rust_type_to_py_canonical(item.return_type, class_rename_map)

    sig_spec = _extract_pyo3_signature(item.attrs)
    param_by_name = {p.name: p for p in item.params}

    if sig_spec is not None:
        sig_named = [s for s in sig_spec if not s.is_vararg and not s.is_kwarg]
        for s in sig_named:
            if s.name not in param_by_name:
                errs.append(f"pyo3_signature_unknown_param:{py_name}:{s.name}")
        has_vararg = any(s.is_vararg for s in sig_spec)
        has_kwarg = any(s.is_kwarg for s in sig_spec)
        expected_names = {s.name for s in sig_spec}
        for rp in item.params:
            if rp.name not in expected_names:
                errs.append(f"pyo3_signature_missing_rust_param:{py_name}:{rp.name}")
        if errs:
            return None, errs

        out_params: list[tuple[str, str, bool, bool, bool]] = []
        for s in sig_named:
            rp = param_by_name[s.name]
            p_type = rust_type_to_py_canonical(rp.rust_type, class_rename_map)
            out_params.append((s.name, p_type, s.posonly, s.kwonly, s.has_default))
        return (
            ExpectedPyCallable(
                py_name=py_name,
                params=out_params,
                return_type=ret_canon,
                has_vararg=has_vararg,
                has_kwarg=has_kwarg,
                is_async=item.is_async,
                kind=kind,
            ),
            [],
        )

    n_params = len(item.params)
    trailing_opt_from = n_params
    while trailing_opt_from > 0 and _unwrap_outer_generic_args(
        _normalize_rust_ref_and_lifetimes(item.params[trailing_opt_from - 1].rust_type),
        ("Option", "std::option::Option", "core::option::Option"),
    ):
        trailing_opt_from -= 1
    for idx in range(trailing_opt_from):
        if _unwrap_outer_generic_args(
            _normalize_rust_ref_and_lifetimes(item.params[idx].rust_type),
            ("Option", "std::option::Option", "core::option::Option"),
        ):
            errs.append(f"pyo3_non_trailing_option_requires_signature_attr:{py_name}:{item.params[idx].name}")

    out_params = []
    for idx, rp in enumerate(item.params):
        p_type = rust_type_to_py_canonical(rp.rust_type, class_rename_map)
        has_def = idx >= trailing_opt_from
        out_params.append((rp.name, p_type, False, False, has_def))

    return (
        ExpectedPyCallable(
            py_name=py_name,
            params=out_params,
            return_type=ret_canon,
            is_async=item.is_async,
            kind=kind,
        ),
        errs,
    )


def _extract_pyi_callable_from_ast(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, *, is_method: bool = False
) -> ExpectedPyCallable:
    decos = {
        (d.id if isinstance(d, ast.Name) else (d.attr if isinstance(d, ast.Attribute) else ""))
        for d in fn_node.decorator_list
    }
    if fn_node.name == "__init__" and is_method:
        kind = "init"
    elif "property" in decos:
        kind = "property"
    elif "staticmethod" in decos:
        kind = "staticmethod"
    elif "classmethod" in decos:
        kind = "classmethod"
    elif is_method:
        kind = "method"
    else:
        kind = "function"

    args_obj = fn_node.args
    posonly = list(args_obj.posonlyargs)
    reg_args = list(args_obj.args)

    if kind in {"init", "method", "property", "classmethod"}:
        if posonly:
            posonly = posonly[1:]
        elif reg_args:
            reg_args = reg_args[1:]

    total_pos = posonly + reg_args
    default_start_idx = len(total_pos) - len(args_obj.defaults)

    parsed_params: list[tuple[str, str, bool, bool, bool]] = []
    for idx, arg in enumerate(total_pos):
        is_po = idx < len(posonly)
        has_def = idx >= default_start_idx
        parsed_params.append((arg.arg, normalize_py_ast_type(arg.annotation), is_po, False, has_def))

    for kw_arg, kw_def in zip(args_obj.kwonlyargs, args_obj.kw_defaults):
        parsed_params.append((kw_arg.arg, normalize_py_ast_type(kw_arg.annotation), False, True, kw_def is not None))

    return ExpectedPyCallable(
        py_name=fn_node.name,
        params=parsed_params,
        return_type=normalize_py_ast_type(fn_node.returns),
        has_vararg=args_obj.vararg is not None,
        has_kwarg=args_obj.kwarg is not None,
        is_async=isinstance(fn_node, ast.AsyncFunctionDef),
        kind=kind,
    )


def _compare_py_callables(label: str, exp: ExpectedPyCallable, act: ExpectedPyCallable, drifts: list[str]) -> None:
    if exp.kind != act.kind:
        drifts.append(f"pyo3_callable_kind_mismatch:{label}:{exp.kind}!={act.kind}")
        return
    if exp.is_async != act.is_async:
        drifts.append(f"pyo3_async_mismatch:{label}:rust_async={exp.is_async}_pyi_async={act.is_async}")
    if exp.return_type != act.return_type:
        drifts.append(f"pyo3_return_type_mismatch:{label}:{exp.return_type}!={act.return_type}")
    if exp.has_vararg != act.has_vararg or exp.has_kwarg != act.has_kwarg:
        drifts.append(f"pyo3_variadic_mismatch:{label}")
    if len(exp.params) != len(act.params):
        drifts.append(f"pyo3_arity_mismatch:{label}:expected_{len(exp.params)}_got_{len(act.params)}")
        return
    for idx, (ep, ap) in enumerate(zip(exp.params, act.params)):
        e_name, e_type, e_po, e_kwo, e_def = ep
        a_name, a_type, a_po, a_kwo, a_def = ap
        if not e_po and e_name != a_name:
            drifts.append(f"pyo3_param_name_mismatch:{label}[{idx}]:{e_name}!={a_name}")
        if e_po != a_po or e_kwo != a_kwo:
            drifts.append(f"pyo3_param_kind_mismatch:{label}.{e_name}:posonly/kwonly")
        if e_def != a_def:
            drifts.append(f"pyo3_param_default_mismatch:{label}.{e_name}:rust_default={e_def}_pyi_default={a_def}")
        if e_type != a_type:
            drifts.append(f"pyo3_param_type_mismatch:{label}.{e_name}:{e_type}!={a_type}")


def _verify_pyo3_stubs_ast(items: list[ExtractedRustItem], pyi_files: list[pathlib.Path]) -> list[str]:
    drifts: list[str] = []
    if not pyi_files:
        return ["missing_pyi_stub"]

    class_rename_map: dict[str, str] = {}
    pyclass_structs: dict[str, ExtractedRustItem] = {}
    for it in items:
        if it.kind in {"struct", "enum"} and _has_attr_prefix(it.attrs, ("pyclass",)):
            py_cls_name = _extract_attr_string_kv(it.attrs, ("pyclass", "pyo3"), "name") or it.name
            class_rename_map[it.name] = py_cls_name
            pyclass_structs[py_cls_name] = it

    expected_fns: dict[str, ExpectedPyCallable] = {}
    for it in items:
        if it.kind == "fn" and _has_attr_prefix(it.attrs, ("pyfunction",)):
            spec, errs = _build_expected_py_callable(it, class_rename_map, kind="function")
            drifts.extend(errs)
            if spec is not None:
                expected_fns[spec.py_name] = spec

    expected_classes_methods: dict[str, dict[str, ExpectedPyCallable]] = {c: {} for c in pyclass_structs}
    expected_classes_attrs: dict[str, dict[str, str]] = {c: {} for c in pyclass_structs}

    for py_cls_name, st_item in pyclass_structs.items():
        get_all = _has_attr_flag(st_item.attrs, ("pyclass",), "get_all")
        cls_map = {**class_rename_map, "Self": py_cls_name}
        for fname, ftype, fattrs, _fpub in st_item.fields:
            if get_all or _has_attr_flag(fattrs, ("pyo3",), "get"):
                f_py_name = _extract_attr_string_kv(fattrs, ("pyo3",), "name") or fname
                expected_classes_attrs[py_cls_name][f_py_name] = rust_type_to_py_canonical(ftype, cls_map)

    for it in items:
        if it.kind == "impl" and _has_attr_prefix(it.attrs, ("pymethods",)):
            py_cls_name = class_rename_map.get(it.name, it.name)
            cls_map = {**class_rename_map, "Self": py_cls_name}
            expected_classes_methods.setdefault(py_cls_name, {})
            expected_classes_attrs.setdefault(py_cls_name, {})
            for m in it.methods:
                if _has_attr_prefix(m.attrs, ("new",)):
                    spec, errs = _build_expected_py_callable(m, cls_map, kind="init", override_name="__init__")
                elif _has_attr_prefix(m.attrs, ("getter",)):
                    g_override = _extract_attr_string_kv(m.attrs, ("pyo3",), "name")
                    if g_override is None:
                        for ga in m.attrs:
                            gm = re.match(r"getter\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", ga.strip())
                            if gm:
                                g_override = gm.group(1)
                    prop_name = g_override or (m.name[4:] if m.name.startswith("get_") and len(m.name) > 4 else m.name)
                    spec, errs = _build_expected_py_callable(m, cls_map, kind="property", override_name=prop_name)
                elif _has_attr_prefix(m.attrs, ("staticmethod",)):
                    spec, errs = _build_expected_py_callable(m, cls_map, kind="staticmethod")
                elif _has_attr_prefix(m.attrs, ("classmethod",)):
                    spec, errs = _build_expected_py_callable(m, cls_map, kind="classmethod")
                else:
                    spec, errs = _build_expected_py_callable(m, cls_map, kind="method")
                drifts.extend(errs)
                if spec is not None:
                    expected_classes_methods[py_cls_name][spec.py_name] = spec

    actual_fns: dict[str, ExpectedPyCallable] = {}
    actual_classes_methods: dict[str, dict[str, ExpectedPyCallable]] = {}
    actual_classes_attrs: dict[str, dict[str, str]] = {}

    for pyi_f in pyi_files:
        try:
            pyi_src = pyi_f.read_text(encoding="utf-8-sig")
            pyi_tree = ast.parse(pyi_src, filename=pyi_f.name)
        except (UnicodeDecodeError, SyntaxError) as exc:
            drifts.append(f"pyi_parse_error:{pyi_f.name}:{exc}")
            continue

        for stmt in pyi_tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                c = _extract_pyi_callable_from_ast(stmt, is_method=False)
                actual_fns[c.py_name] = c
            elif isinstance(stmt, ast.ClassDef):
                cls_methods = actual_classes_methods.setdefault(stmt.name, {})
                cls_attrs = actual_classes_attrs.setdefault(stmt.name, {})
                for c_stmt in stmt.body:
                    if isinstance(c_stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        mc = _extract_pyi_callable_from_ast(c_stmt, is_method=True)
                        if mc.kind == "property":
                            cls_attrs[mc.py_name] = mc.return_type
                        cls_methods[mc.py_name] = mc
                    elif isinstance(c_stmt, ast.AnnAssign) and isinstance(c_stmt.target, ast.Name):
                        cls_attrs[c_stmt.target.id] = normalize_py_ast_type(c_stmt.annotation)

    for missing_fn in sorted(set(expected_fns) - set(actual_fns)):
        drifts.append(f"pyo3_missing_function_in_pyi:{missing_fn}")
    for extra_fn in sorted(set(actual_fns) - set(expected_fns)):
        drifts.append(f"pyo3_stale_extra_function_in_pyi:{extra_fn}")
    for common_fn in sorted(set(expected_fns) & set(actual_fns)):
        _compare_py_callables(common_fn, expected_fns[common_fn], actual_fns[common_fn], drifts)

    for missing_cls in sorted(set(expected_classes_methods) - set(actual_classes_methods)):
        drifts.append(f"pyo3_missing_class_in_pyi:{missing_cls}")
    for extra_cls in sorted(set(actual_classes_methods) - set(expected_classes_methods)):
        drifts.append(f"pyo3_stale_extra_class_in_pyi:{extra_cls}")

    for cls_name in sorted(set(expected_classes_methods) & set(actual_classes_methods)):
        e_meths = expected_classes_methods[cls_name]
        a_meths = actual_classes_methods[cls_name]
        e_attrs = expected_classes_attrs.get(cls_name, {})
        a_attrs = actual_classes_attrs.get(cls_name, {})

        for prop_k, prop_t in e_attrs.items():
            if prop_k not in a_attrs:
                drifts.append(f"pyo3_missing_class_attr_in_pyi:{cls_name}.{prop_k}")
            elif a_attrs[prop_k] != prop_t:
                drifts.append(f"pyo3_class_attr_type_mismatch:{cls_name}.{prop_k}:{prop_t}!={a_attrs[prop_k]}")

        non_prop_expected = {k: v for k, v in e_meths.items() if v.kind != "property"}
        non_prop_actual = {k: v for k, v in a_meths.items() if v.kind != "property"}

        for m_miss in sorted(set(non_prop_expected) - set(non_prop_actual)):
            drifts.append(f"pyo3_missing_method_in_pyi:{cls_name}.{m_miss}")
        for m_extra in sorted(set(non_prop_actual) - set(non_prop_expected)):
            drifts.append(f"pyo3_stale_extra_method_in_pyi:{cls_name}.{m_extra}")
        for m_common in sorted(set(non_prop_expected) & set(non_prop_actual)):
            _compare_py_callables(f"{cls_name}.{m_common}", non_prop_expected[m_common], non_prop_actual[m_common], drifts)

        for m_k, m_spec in e_meths.items():
            if m_spec.kind == "property":
                if m_k in a_meths and a_meths[m_k].kind == "property":
                    _compare_py_callables(f"{cls_name}.{m_k}", m_spec, a_meths[m_k], drifts)
                elif m_k in a_attrs:
                    if a_attrs[m_k] != m_spec.return_type:
                        drifts.append(f"pyo3_getter_type_mismatch:{cls_name}.{m_k}:{m_spec.return_type}!={a_attrs[m_k]}")
                else:
                    drifts.append(f"pyo3_missing_getter_in_pyi:{cls_name}.{m_k}")

    return drifts


@dataclass(frozen=True)
class TsTypeDecomposition:
    base_type: str
    has_null: bool
    has_undefined: bool


def normalize_ts_type_expr(raw_ts: str) -> TsTypeDecomposition:
    s = raw_ts.strip().rstrip(";").strip()
    while s.startswith("(") and s.endswith(")"):
        inner, end_i = _consume_balanced(s, 0, "(", ")")
        if end_i == len(s):
            s = inner.strip()
        else:
            break

    union_parts = [p.strip() for p in _split_top_level(s, "|") if p.strip()]
    has_null = "null" in union_parts
    has_undef = "undefined" in union_parts
    core_parts = [p for p in union_parts if p not in {"null", "undefined"}]

    if not core_parts:
        return TsTypeDecomposition(base_type="void", has_null=has_null, has_undefined=has_undef)

    if len(core_parts) == 1:
        c = core_parts[0].strip()
        if c.startswith("readonly "):
            c = c[len("readonly ") :].strip()
        while c.startswith("(") and c.endswith(")"):
            inner, end_i = _consume_balanced(c, 0, "(", ")")
            if end_i == len(c):
                c = inner.strip()
            else:
                break
        if c.endswith("[]"):
            elem = normalize_ts_type_expr(c[:-2])
            return TsTypeDecomposition(base_type=f"array[{elem.base_type}]", has_null=has_null, has_undefined=has_undef)
        for arr_pref in ("Array<", "ReadonlyArray<"):
            if c.startswith(arr_pref) and c.endswith(">"):
                inner, end_i = _consume_balanced(c, len(arr_pref) - 1, "<", ">")
                if end_i == len(c):
                    elem = normalize_ts_type_expr(inner)
                    return TsTypeDecomposition(
                        base_type=f"array[{elem.base_type}]", has_null=has_null, has_undefined=has_undef
                    )
        if c.startswith("[") and c.endswith("]"):
            inner, end_i = _consume_balanced(c, 0, "[", "]")
            if end_i == len(c):
                elems = [normalize_ts_type_expr(e.split(":", 1)[-1] if ":" in e and not e.strip().startswith("[") else e).base_type for e in _split_top_level(inner, ",")]
                return TsTypeDecomposition(
                    base_type=f"tuple[{','.join(elems)}]", has_null=has_null, has_undefined=has_undef
                )
        if c.startswith("Promise<") and c.endswith(">"):
            inner, end_i = _consume_balanced(c, len("Promise"), "<", ">")
            if end_i == len(c):
                return TsTypeDecomposition(base_type=f"Promise<{inner.strip()}>", has_null=has_null, has_undefined=has_undef)
        if c.startswith("Record<") and c.endswith(">"):
            inner, end_i = _consume_balanced(c, len("Record"), "<", ">")
            if end_i == len(c):
                kv = _split_top_level(inner, ",")
                if len(kv) == 2:
                    k_d = normalize_ts_type_expr(kv[0])
                    v_d = normalize_ts_type_expr(kv[1])
                    return TsTypeDecomposition(
                        base_type=f"record[{k_d.base_type},{v_d.base_type}]",
                        has_null=has_null,
                        has_undefined=has_undef,
                    )
        if c == "Uint8Array":
            c = "Buffer"
        return TsTypeDecomposition(base_type=c, has_null=has_null, has_undefined=has_undef)

    norm_cores = [normalize_ts_type_expr(p).base_type for p in core_parts]
    return TsTypeDecomposition(base_type="|".join(sorted(norm_cores)), has_null=has_null, has_undefined=has_undef)


def rust_type_to_napi_spec(rust_type: str, type_rename_map: dict[str, str]) -> tuple[bool, str]:
    """Return `(is_option, canonical_base_ts_type)` for a Rust NAPI-RS type."""
    t = _normalize_rust_ref_and_lifetimes(rust_type)

    res_args = _unwrap_outer_generic_args(
        t, ("napi::Result", "Result", "std::result::Result", "core::result::Result", "anyhow::Result")
    )
    if res_args:
        return rust_type_to_napi_spec(res_args[0], type_rename_map)

    opt_args = _unwrap_outer_generic_args(t, ("Option", "std::option::Option", "core::option::Option"))
    if opt_args:
        _, inner_base = rust_type_to_napi_spec(opt_args[0], type_rename_map)
        return True, inner_base

    prom_args = _unwrap_outer_generic_args(t, ("Promise", "napi::bindgen_prelude::Promise"))
    if prom_args:
        _, inner_base = rust_type_to_napi_spec(prom_args[0], type_rename_map)
        return False, f"Promise<{inner_base}>"

    if t in RUST_NAPI_NUMBER_TYPES:
        return False, "number"
    if t in RUST_NAPI_BIGINT_TYPES:
        return False, "bigint"
    if t == "bool":
        return False, "boolean"
    if t in RUST_STR_TYPES:
        return False, "string"
    if t in {"Buffer", "napi::bindgen_prelude::Buffer", "&[u8]", "Cow<[u8]>", "Uint8Array", "napi::bindgen_prelude::Uint8Array"}:
        return False, "Buffer"
    if t == "()":
        return False, "void"
    if t in {"Unknown", "JsUnknown", "napi::JsUnknown"}:
        return False, "unknown"

    vec_args = _unwrap_outer_generic_args(t, ("Vec", "std::vec::Vec"))
    if vec_args:
        _, elem_base = rust_type_to_napi_spec(vec_args[0], type_rename_map)
        return False, f"array[{elem_base}]"
    if t.startswith("&[") and t.endswith("]"):
        _, elem_base = rust_type_to_napi_spec(t[2:-1], type_rename_map)
        return False, f"array[{elem_base}]"

    map_args = _unwrap_outer_generic_args(
        t, ("HashMap", "BTreeMap", "IndexMap", "std::collections::HashMap", "std::collections::BTreeMap")
    )
    if map_args and len(map_args) >= 2:
        _, k_b = rust_type_to_napi_spec(map_args[0], type_rename_map)
        _, v_b = rust_type_to_napi_spec(map_args[1], type_rename_map)
        return False, f"record[{k_b},{v_b}]"

    if t.startswith("(") and t.endswith(")") and len(t) > 2:
        inner, end_i = _consume_balanced(t, 0, "(", ")")
        if end_i == len(t):
            elems = [rust_type_to_napi_spec(e, type_rename_map)[1] for e in _split_top_level(inner, ",")]
            return False, f"tuple[{','.join(elems)}]"

    clean_ref = re.sub(r"^&", "", t).strip()
    if clean_ref in type_rename_map:
        return False, type_rename_map[clean_ref]
    return False, f"unmapped[{clean_ref}]"


def _parse_dts_params(raw_params: str) -> list[tuple[str, bool, TsTypeDecomposition]]:
    out: list[tuple[str, bool, TsTypeDecomposition]] = []
    for tok in _split_top_level(raw_params, ","):
        p = tok.strip()
        if not p or ":" not in p:
            continue
        pname, ptype = p.split(":", 1)
        pname_s = pname.strip()
        has_q = pname_s.endswith("?")
        if has_q:
            pname_s = pname_s[:-1].strip()
        out.append((pname_s, has_q, normalize_ts_type_expr(ptype)))
    return out


def _read_ts_type_until_terminator(cleaned: str, start_idx: int) -> tuple[str, int]:
    """Read a TypeScript return/field type until `;` or newline at bracket/paren/angle/brace depth 0."""
    d_paren = 0
    d_angle = 0
    d_brack = 0
    d_brace = 0
    i = start_idx
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if d_paren == 0 and d_angle == 0 and d_brack == 0 and d_brace == 0 and ch in {";", "\n"}:
            return cleaned[start_idx:i].strip(), i + 1
        if ch == "(":
            d_paren += 1
        elif ch == ")" and d_paren > 0:
            d_paren -= 1
        elif ch == "<":
            d_angle += 1
        elif ch == ">" and d_angle > 0 and not (i > 0 and cleaned[i - 1] == "="):
            d_angle -= 1
        elif ch == "[":
            d_brack += 1
        elif ch == "]" and d_brack > 0:
            d_brack -= 1
        elif ch == "{":
            d_brace += 1
        elif ch == "}" and d_brace > 0:
            d_brace -= 1
        i += 1
    return cleaned[start_idx:].strip(), n


def _parse_dts_surface(dts_src: str) -> dict[str, Any]:
    cleaned = _strip_comments_preserving_strings(dts_src)
    functions: dict[str, tuple[list[tuple[str, bool, TsTypeDecomposition]], str]] = {}
    interfaces: dict[str, list[tuple[str, bool, TsTypeDecomposition]]] = {}
    enums: dict[str, set[str]] = {}
    classes: dict[str, dict[str, Any]] = {}

    fn_head_re = re.compile(r"(?:export\s+(?:declare\s+)?|declare\s+)function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
    pos = 0
    while True:
        m = fn_head_re.search(cleaned, pos)
        if not m:
            break
        fname = m.group(1)
        raw_params, after_paren = _consume_balanced(cleaned, m.end() - 1, "(", ")")
        colon_idx = cleaned.find(":", after_paren)
        if colon_idx == -1:
            pos = after_paren
            continue
        ret_str, next_pos = _read_ts_type_until_terminator(cleaned, colon_idx + 1)
        functions[fname] = (_parse_dts_params(raw_params), ret_str)
        pos = next_pos

    iface_re = re.compile(r"(?:export\s+(?:declare\s+)?|declare\s+)interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in iface_re.finditer(cleaned):
        iname = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        fields: list[tuple[str, bool, TsTypeDecomposition]] = []
        for raw_ln in re.split(r"[;\n]", body):
            ln = raw_ln.strip()
            if not ln or ":" not in ln:
                continue
            ln = re.sub(r"^readonly\s+", "", ln).strip()
            fk, fv = ln.split(":", 1)
            fk_s = fk.strip()
            has_q = fk_s.endswith("?")
            if has_q:
                fk_s = fk_s[:-1].strip()
            fields.append((fk_s, has_q, normalize_ts_type_expr(fv)))
        interfaces[iname] = fields

    enum_re = re.compile(r"(?:export\s+(?:declare\s+)?|declare\s+)(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in enum_re.finditer(cleaned):
        ename = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        vals: set[str] = set()
        for entry in _split_top_level(body, ","):
            e_s = entry.strip()
            if not e_s:
                continue
            if "=" in e_s:
                rhs = e_s.split("=", 1)[1].strip().strip("\"'")
                lhs = e_s.split("=", 1)[0].strip()
                vals.add(rhs or lhs)
            else:
                vals.add(e_s)
        enums[ename] = vals

    type_union_re = re.compile(r"export\s+type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+);?")
    for m in type_union_re.finditer(cleaned):
        tname = m.group(1)
        parts = [p.strip().strip("\"'") for p in _split_top_level(m.group(2), "|") if p.strip()]
        if parts:
            enums[tname] = set(parts)

    cls_re = re.compile(r"(?:export\s+(?:declare\s+)?|declare\s+)class\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in cls_re.finditer(cleaned):
        cname = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        c_info: dict[str, Any] = {"ctor": None, "methods": {}, "getters": {}}
        for raw_ln in re.split(r"[;\n]", body):
            ln = raw_ln.strip()
            if not ln:
                continue
            cm = re.match(r"^constructor\s*\(", ln)
            if cm:
                c_params, _ = _consume_balanced(ln, cm.end() - 1, "(", ")")
                c_info["ctor"] = _parse_dts_params(c_params)
                continue
            gm = re.match(
                r"^(?:get\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)|readonly\s+([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*(.+)$",
                ln,
            )
            if gm:
                gname = gm.group(1) or gm.group(2)
                c_info["getters"][gname] = gm.group(3).strip()
                continue
            mm = re.match(r"^(static\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", ln)
            if mm:
                is_static = bool(mm.group(1))
                mname = mm.group(2)
                m_params, after_p = _consume_balanced(ln, mm.end() - 1, "(", ")")
                c_idx = ln.find(":", after_p)
                if c_idx != -1:
                    c_info["methods"][mname] = (is_static, _parse_dts_params(m_params), ln[c_idx + 1 :].strip())
        classes[cname] = c_info

    return {"functions": functions, "interfaces": interfaces, "enums": enums, "classes": classes}


def _check_napi_param_or_field_type(
    ctx: str,
    rust_is_opt: bool,
    rust_base: str,
    ts_has_q: bool,
    ts_dec: TsTypeDecomposition,
    drifts: list[str],
) -> None:
    ts_optional_or_nullable = ts_has_q or ts_dec.has_null or ts_dec.has_undefined
    if rust_is_opt and not ts_optional_or_nullable:
        drifts.append(f"napi_option_missing_optional_or_null_in_dts:{ctx}")
    elif not rust_is_opt and ts_optional_or_nullable:
        drifts.append(f"napi_required_marked_optional_or_nullable_in_dts:{ctx}")
    if ts_dec.base_type != rust_base:
        drifts.append(f"napi_type_mismatch:{ctx}:{rust_base}!={ts_dec.base_type}")


def _check_napi_return_type(
    ctx: str,
    is_async: bool,
    rust_is_opt: bool,
    rust_base: str,
    raw_ts_ret: str,
    drifts: list[str],
) -> None:
    outer_dec = normalize_ts_type_expr(raw_ts_ret)
    if is_async:
        if not (outer_dec.base_type.startswith("Promise<") and outer_dec.base_type.endswith(">")):
            drifts.append(f"napi_async_missing_promise_return:{ctx}:{raw_ts_ret}")
            return
        if outer_dec.has_null or outer_dec.has_undefined:
            drifts.append(f"napi_async_promise_outer_nullable:{ctx}")
        inner_raw = outer_dec.base_type[len("Promise<") : -1]
        target_dec = normalize_ts_type_expr(inner_raw)
    else:
        if outer_dec.base_type.startswith("Promise<") and not rust_base.startswith("Promise<"):
            drifts.append(f"napi_sync_unexpected_promise_return:{ctx}:{raw_ts_ret}")
            return
        target_dec = outer_dec

    if rust_is_opt:
        if not target_dec.has_null:
            drifts.append(f"napi_option_return_missing_null:{ctx}:{raw_ts_ret}")
    else:
        if target_dec.has_null or target_dec.has_undefined:
            drifts.append(f"napi_non_option_return_marked_nullable:{ctx}:{raw_ts_ret}")

    if target_dec.base_type != rust_base:
        drifts.append(f"napi_return_type_mismatch:{ctx}:{rust_base}!={target_dec.base_type}")


def _verify_napi_stubs(items: list[ExtractedRustItem], dts_files: list[pathlib.Path]) -> list[str]:
    drifts: list[str] = []
    if not dts_files:
        return ["missing_dts_stub"]

    merged_functions: dict[str, Any] = {}
    merged_interfaces: dict[str, Any] = {}
    merged_enums: dict[str, Any] = {}
    merged_classes: dict[str, Any] = {}

    for dts_f in dts_files:
        try:
            dts_src = dts_f.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            drifts.append(f"dts_decode_error:{dts_f.name}:{exc}")
            continue
        parsed = _parse_dts_surface(dts_src)
        merged_functions.update(parsed["functions"])
        merged_interfaces.update(parsed["interfaces"])
        merged_enums.update(parsed["enums"])
        merged_classes.update(parsed["classes"])

    type_rename_map: dict[str, str] = {}
    napi_objects: dict[str, ExtractedRustItem] = {}
    napi_classes: dict[str, ExtractedRustItem] = {}
    napi_enums: dict[str, ExtractedRustItem] = {}

    for it in items:
        if not _has_attr_prefix(it.attrs, ("napi",)):
            continue
        js_nm = _extract_attr_string_kv(it.attrs, ("napi",), "js_name") or it.name
        if it.kind == "struct":
            type_rename_map[it.name] = js_nm
            if _has_attr_flag(it.attrs, ("napi",), "object"):
                napi_objects[js_nm] = it
            else:
                napi_classes[js_nm] = it
        elif it.kind == "enum":
            type_rename_map[it.name] = js_nm
            napi_enums[js_nm] = it

    expected_fns: dict[str, ExtractedRustItem] = {}
    for it in items:
        if it.kind == "fn" and _has_attr_prefix(it.attrs, ("napi",)):
            js_fn_name = _extract_attr_string_kv(it.attrs, ("napi",), "js_name") or _snake_to_camel(it.name)
            expected_fns[js_fn_name] = it

    for miss_fn in sorted(set(expected_fns) - set(merged_functions)):
        drifts.append(f"napi_missing_function_in_dts:{miss_fn}")
    for extra_fn in sorted(set(merged_functions) - set(expected_fns)):
        drifts.append(f"napi_stale_or_uncamelcased_function_in_dts:{extra_fn}")

    for fn_name in sorted(set(expected_fns) & set(merged_functions)):
        r_fn = expected_fns[fn_name]
        a_params, a_ret = merged_functions[fn_name]
        if len(r_fn.params) != len(a_params):
            drifts.append(f"napi_arity_mismatch:{fn_name}:expected_{len(r_fn.params)}_got_{len(a_params)}")
        else:
            for idx, (rp, ap) in enumerate(zip(r_fn.params, a_params)):
                r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, type_rename_map)
                _ap_name, ap_q, ap_dec = ap
                _check_napi_param_or_field_type(f"{fn_name}[{idx}:{rp.name}]", r_opt, r_base, ap_q, ap_dec, drifts)

        ret_opt, ret_base = rust_type_to_napi_spec(r_fn.return_type, type_rename_map)
        _check_napi_return_type(fn_name, r_fn.is_async, ret_opt, ret_base, a_ret, drifts)

    for miss_if in sorted(set(napi_objects) - set(merged_interfaces)):
        drifts.append(f"napi_missing_object_interface_in_dts:{miss_if}")
    for extra_if in sorted(set(merged_interfaces) - set(napi_objects)):
        drifts.append(f"napi_stale_extra_interface_in_dts:{extra_if}")

    for if_name in sorted(set(napi_objects) & set(merged_interfaces)):
        st = napi_objects[if_name]
        exp_fields: dict[str, tuple[bool, str]] = {}
        for fname, ftype, fattrs, fpub in st.fields:
            if not fpub:
                continue
            f_js = _extract_attr_string_kv(fattrs, ("napi",), "js_name") or _snake_to_camel(fname)
            exp_fields[f_js] = rust_type_to_napi_spec(ftype, type_rename_map)

        act_fields = {f_n: (f_q, f_dec) for f_n, f_q, f_dec in merged_interfaces[if_name]}
        for mf in sorted(set(exp_fields) - set(act_fields)):
            drifts.append(f"napi_missing_object_field_in_dts:{if_name}.{mf}")
        for ef in sorted(set(act_fields) - set(exp_fields)):
            drifts.append(f"napi_stale_or_uncamelcased_object_field_in_dts:{if_name}.{ef}")
        for cf in sorted(set(exp_fields) & set(act_fields)):
            r_opt, r_base = exp_fields[cf]
            a_q, a_dec = act_fields[cf]
            _check_napi_param_or_field_type(f"{if_name}.{cf}", r_opt, r_base, a_q, a_dec, drifts)

    for miss_en in sorted(set(napi_enums) - set(merged_enums)):
        drifts.append(f"napi_missing_enum_in_dts:{miss_en}")
    for en_name in sorted(set(napi_enums) & set(merged_enums)):
        en_item = napi_enums[en_name]
        exp_vals = {_extract_attr_string_kv(vattrs, ("napi",), "value") or vname for vname, vattrs in en_item.variants}
        if exp_vals != merged_enums[en_name]:
            drifts.append(f"napi_enum_variants_mismatch:{en_name}:{sorted(exp_vals)}!={sorted(merged_enums[en_name])}")

    for miss_cls in sorted(set(napi_classes) - set(merged_classes)):
        drifts.append(f"napi_missing_class_in_dts:{miss_cls}")

    for it in items:
        if it.kind == "impl" and _has_attr_prefix(it.attrs, ("napi",)):
            js_cls = type_rename_map.get(it.name, it.name)
            cls_map = {**type_rename_map, "Self": js_cls}
            if js_cls not in merged_classes:
                drifts.append(f"napi_missing_class_for_impl:{js_cls}")
                continue
            act_c = merged_classes[js_cls]
            for m in it.methods:
                if not _has_attr_prefix(m.attrs, ("napi",)):
                    continue
                if _has_attr_flag(m.attrs, ("napi",), "constructor"):
                    if act_c["ctor"] is None:
                        drifts.append(f"napi_missing_constructor:{js_cls}")
                    elif len(m.params) != len(act_c["ctor"]):
                        drifts.append(f"napi_ctor_arity_mismatch:{js_cls}")
                    else:
                        for idx, (rp, ap) in enumerate(zip(m.params, act_c["ctor"])):
                            r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, cls_map)
                            _check_napi_param_or_field_type(f"{js_cls}.constructor[{idx}]", r_opt, r_base, ap[1], ap[2], drifts)
                elif _has_attr_flag(m.attrs, ("napi",), "getter"):
                    g_nm = _extract_attr_string_kv(m.attrs, ("napi",), "js_name") or _snake_to_camel(m.name)
                    if g_nm not in act_c["getters"]:
                        drifts.append(f"napi_missing_getter:{js_cls}.{g_nm}")
                    else:
                        ret_opt, ret_base = rust_type_to_napi_spec(m.return_type, cls_map)
                        _check_napi_return_type(f"{js_cls}.{g_nm}", False, ret_opt, ret_base, act_c["getters"][g_nm], drifts)
                else:
                    is_factory = _has_attr_flag(m.attrs, ("napi",), "factory")
                    m_nm = _extract_attr_string_kv(m.attrs, ("napi",), "js_name") or _snake_to_camel(m.name)
                    if m_nm not in act_c["methods"]:
                        drifts.append(f"napi_missing_method:{js_cls}.{m_nm}")
                    else:
                        act_static, act_params, act_ret = act_c["methods"][m_nm]
                        exp_static = is_factory or (not m.has_self)
                        if exp_static != act_static:
                            drifts.append(f"napi_method_static_mismatch:{js_cls}.{m_nm}")
                        if len(m.params) != len(act_params):
                            drifts.append(f"napi_method_arity_mismatch:{js_cls}.{m_nm}")
                        else:
                            for idx, (rp, ap) in enumerate(zip(m.params, act_params)):
                                r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, cls_map)
                                _check_napi_param_or_field_type(f"{js_cls}.{m_nm}[{idx}]", r_opt, r_base, ap[1], ap[2], drifts)
                        ret_opt, ret_base = rust_type_to_napi_spec(m.return_type, cls_map)
                        _check_napi_return_type(f"{js_cls}.{m_nm}", m.is_async, ret_opt, ret_base, act_ret, drifts)

    return drifts


_EXTERNAL_PROC_MACROS: frozenset[str] = frozenset({
    "pyfunction",
    "pyclass",
    "pymethods",
    "pymodule",
    "pyo3",
    "new",
    "staticmethod",
    "classmethod",
    "getter",
    "setter",
    "napi",
})


def _prepare_standalone_rustc_source(rust_src: str) -> str:
    """Strip PyO3/NAPI proc-macro attributes and `use pyo3/napi` imports for standalone `rustc` typechecking."""
    cleaned = _strip_comments_preserving_strings(rust_src)
    cleaned_no_ext_use = re.sub(
        r"(?m)^\s*(?:pub\s+)?use\s+(?:pyo3|napi|napi_derive)(?:::[^;]+)?;\s*$",
        "",
        cleaned,
    )
    prelude = [
        "#![allow(dead_code, unused_variables, unused_imports, unused_mut, non_camel_case_types)]",
        "pub type PyErr = String;",
        "pub type PyResult<T> = std::result::Result<T, PyErr>;",
        "#[derive(Copy, Clone)] pub struct Python<'py>(pub std::marker::PhantomData<&'py ()>);",
        "pub struct Bound<'py, T: ?Sized>(pub std::marker::PhantomData<(&'py (), *const T)>);",
        "pub struct PyRef<'py, T: ?Sized>(pub std::marker::PhantomData<(&'py (), *const T)>);",
        "pub struct PyRefMut<'py, T: ?Sized>(pub std::marker::PhantomData<(&'py (), *mut T)>);",
        "pub struct PyAny; pub struct PyObject; pub struct PyType; pub struct PyModule;",
        "pub struct PyTuple; pub struct PyDict; pub struct PyBytes;",
        "pub type Env = napi::Env;",
        "pub type Buffer = Vec<u8>;",
        "pub type BigInt = i128;",
        "pub mod napi {",
        "    pub type Error = String;",
        "    pub type Result<T> = std::result::Result<T, Error>;",
        "    #[derive(Copy, Clone)] pub struct Env;",
        "    pub mod bindgen_prelude {",
        "        pub type Env = super::Env;",
        "        pub type Buffer = Vec<u8>;",
        "        pub type Uint8Array = Vec<u8>;",
        "        pub type BigInt = i128;",
        "        pub struct This;",
        "        pub struct Reference<T: ?Sized>(pub std::marker::PhantomData<*const T>);",
        "    }",
        "}",
        "",
    ]
    out: list[str] = list(prelude)
    i = 0
    n = len(cleaned_no_ext_use)
    while i < n:
        if cleaned_no_ext_use.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(cleaned_no_ext_use, i + 1, "[", "]")
            if _attr_leaf_name(attr_inner) in _EXTERNAL_PROC_MACROS:
                i = next_i
                continue
        out.append(cleaned_no_ext_use[i])
        i += 1
    return "".join(out)


def _stage_project_for_cargo(src_root: pathlib.Path, dst_root: pathlib.Path) -> None:
    def _ignore(_dir: str, entries: list[str]) -> set[str]:
        return {e for e in entries if e in _SKIP_DIR_NAMES}

    shutil.copytree(src_root, dst_root, ignore=_ignore, dirs_exist_ok=True)


def _run_native_rust_stage(
    project_root: pathlib.Path,
    rs_files: list[pathlib.Path],
    *,
    rustc_bin: pathlib.Path | None,
    cargo_bin: pathlib.Path | None,
    timeout_s: float,
) -> tuple[dict[str, Any], str | None]:
    cargo_manifests = sorted(
        p
        for p in project_root.rglob("Cargo.toml")
        if p.is_file() and not any(part in _SKIP_DIR_NAMES for part in p.relative_to(project_root).parts[:-1])
    )

    if cargo_manifests:
        resolved_cargo = cargo_bin
        if resolved_cargo is None:
            for nm in ("cargo.exe", "cargo") if sys.platform == "win32" else ("cargo",):
                wc = shutil.which(nm)
                if wc:
                    resolved_cargo = pathlib.Path(wc)
                    break
        if resolved_cargo is None or not resolved_cargo.is_file():
            return {"returncode": 2, "mode": "cargo", "diagnostics": "cargo binary unavailable"}, "missing_cargo_binary"

        with tempfile.TemporaryDirectory(prefix="smard_cargo_chk_") as td:
            td_path = pathlib.Path(td)
            stage_root = td_path / "workspace"
            target_dir = td_path / "target"
            _stage_project_for_cargo(project_root, stage_root)

            for manifest in cargo_manifests:
                rel_manifest = manifest.relative_to(project_root)
                staged_manifest = stage_root / rel_manifest
                cmd = [
                    str(resolved_cargo),
                    "check",
                    "--offline",
                    "--manifest-path",
                    str(staged_manifest),
                    "--target-dir",
                    str(target_dir),
                ]
                if (staged_manifest.parent / "Cargo.lock").is_file():
                    cmd.append("--locked")
                try:
                    proc = subprocess.run(
                        cmd,
                        cwd=str(staged_manifest.parent),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout_s,
                        check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    return (
                        {"returncode": 2, "mode": "cargo", "diagnostics": f"cargo check timed out after {exc.timeout}s"},
                        "cargo_exec_timeout",
                    )
                except OSError as exc:
                    return {"returncode": 2, "mode": "cargo", "diagnostics": str(exc)}, "cargo_exec_error"

                if proc.returncode != 0:
                    diag = (proc.stderr + "\n" + proc.stdout).strip()
                    low_diag = diag.lower()
                    if "linker `" in low_diag and "not found" in low_diag:
                        return (
                            {"returncode": 2, "mode": "cargo", "diagnostics": diag[:500]},
                            "cargo_linker_unavailable",
                        )
                    if (
                        "no matching package named" in low_diag
                        or "--offline was specified" in low_diag
                        or "failed to get `" in low_diag
                        or "failed to select a version" in low_diag
                    ):
                        return (
                            {"returncode": 2, "mode": "cargo", "diagnostics": diag[:500]},
                            "cargo_offline_dependency_unavailable",
                        )
                    return {"returncode": proc.returncode, "mode": "cargo", "diagnostics": diag[:500]}, "rust_compile_failed"

        return {"returncode": 0, "mode": "cargo", "diagnostics": ""}, None

    resolved_rustc = rustc_bin
    if resolved_rustc is None:
        for nm in ("rustc.exe", "rustc") if sys.platform == "win32" else ("rustc",):
            wr = shutil.which(nm)
            if wr:
                resolved_rustc = pathlib.Path(wr)
                break
    if resolved_rustc is None or not resolved_rustc.is_file():
        return {"returncode": 2, "mode": "rustc", "diagnostics": "rustc binary unavailable"}, "missing_rustc_binary"

    with tempfile.TemporaryDirectory(prefix="smard_rustc_chk_") as td:
        td_path = pathlib.Path(td)
        out_dir = td_path / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, rsf in enumerate(rs_files):
            sanitized = _prepare_standalone_rustc_source(rsf.read_text(encoding="utf-8-sig"))
            staged_rs = td_path / f"unit_{idx}.rs"
            staged_rs.write_text(sanitized, encoding="utf-8")
            cmd = [
                str(resolved_rustc),
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--emit=metadata",
                str(staged_rs),
                "--out-dir",
                str(out_dir),
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(td_path),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                return (
                    {"returncode": 2, "mode": "rustc", "diagnostics": f"rustc timed out after {exc.timeout}s"},
                    "rustc_exec_timeout",
                )
            except OSError as exc:
                return {"returncode": 2, "mode": "rustc", "diagnostics": str(exc)}, "rustc_exec_error"

            if proc.returncode != 0:
                return (
                    {"returncode": proc.returncode, "mode": "rustc", "diagnostics": (proc.stderr + proc.stdout)[:500]},
                    "rust_compile_failed",
                )

    return {"returncode": 0, "mode": "rustc", "diagnostics": ""}, None


def _has_pyproject_pyright_section(project_root: pathlib.Path) -> bool:
    pp = project_root / "pyproject.toml"
    if not pp.is_file():
        return False
    try:
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
        return isinstance(data.get("tool", {}).get("pyright"), dict)
    except Exception:
        return False


def _resolve_python_typechecker(explicit: pathlib.Path | None) -> pathlib.Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    exe_name = "pyrefly.exe" if sys.platform == "win32" else "pyrefly"
    if sys.executable:
        sibling = pathlib.Path(sys.executable).resolve().parent / exe_name
        if sibling.is_file():
            return sibling
    cand_names = ("pyright.cmd", "pyright", "pyrefly.exe", "pyrefly") if sys.platform == "win32" else ("pyright", "pyrefly")
    for cand_name in cand_names:
        w = shutil.which(cand_name)
        if w:
            return pathlib.Path(w)
    which_py = shutil.which("python")
    if which_py:
        fallback = pathlib.Path(which_py).resolve().parent / exe_name
        if fallback.is_file():
            return fallback
    return None


def verify_ffi_contract_guard(
    project_root: pathlib.Path,
    *,
    run_typecheckers: bool = True,
    run_rust_check: bool = True,
    py_typechecker_bin: pathlib.Path | None = None,
    tsc_bin: pathlib.Path | None = None,
    rustc_bin: pathlib.Path | None = None,
    cargo_bin: pathlib.Path | None = None,
    tool_timeout_s: float = 60.0,
) -> dict[str, Any]:
    """
    Fail-closed cross-language PyO3 / NAPI-RS contract, native build, & consumer verifier:
    - Parses balanced-token Rust `#[pyfunction]`/`#[pyclass]`/`#[pymethods]` and `#[napi]` items
      and verifies exact symbol, type, arity, optionality, default, and async parity against
      `.pyi` AST and `.d.ts` declarations (failing closed on unmapped/unexported custom types).
    - Runs native Rust verification (`cargo check --offline` staged into a temp dir when `Cargo.toml`
      exists, or `rustc --edition 2021 --crate-type lib` otherwise) when `run_rust_check=True`.
    - Runs Python (`pyright`/`pyrefly`) and TypeScript (`tsc`) consumer typecheckers when
      `run_typecheckers=True`, failing closed (`returncode=2`) whenever required configs or binaries
      are absent, and explicitly reporting `verification_level` and `native_rust_compiled`.
    """
    if not project_root.exists():
        return {
            "returncode": 2,
            "failures": ["ERR_PROJECT_ROOT_NOT_FOUND"],
            "stages": {},
            "native_rust_compiled": False,
            "verification_level": "failed_closed",
        }

    failures: list[str] = []
    stages: dict[str, Any] = {}

    def _not_ignored(p: pathlib.Path) -> bool:
        return not any(part in _SKIP_DIR_NAMES for part in p.relative_to(project_root).parts[:-1])

    rs_files = sorted(p for p in project_root.rglob("*.rs") if p.is_file() and _not_ignored(p))
    pyi_files = sorted(p for p in project_root.rglob("*.pyi") if p.is_file() and _not_ignored(p))
    dts_files = sorted(p for p in project_root.rglob("*.d.ts") if p.is_file() and _not_ignored(p))

    all_items: list[ExtractedRustItem] = []
    for rsf in rs_files:
        try:
            txt = rsf.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            return {
                "returncode": 2,
                "failures": [f"rust_utf8_decode_error:{rsf.name}:{exc}"],
                "stages": {},
                "native_rust_compiled": False,
                "verification_level": "failed_closed",
            }
        all_items.extend(extract_rust_items(txt))

    has_pyo3_rust = any(
        _has_attr_prefix(it.attrs, ("pyfunction", "pyclass", "pymethods", "pyo3")) for it in all_items
    )
    has_napi_rust = any(_has_attr_prefix(it.attrs, ("napi",)) for it in all_items)

    has_pyo3 = bool(has_pyo3_rust or pyi_files)
    has_napi = bool(has_napi_rust or dts_files)
    if not has_pyo3 and not has_napi:
        return {
            "returncode": 2,
            "failures": ["ERR_NO_FFI_SURFACES_FOUND"],
            "stages": {},
            "native_rust_compiled": False,
            "verification_level": "failed_closed",
        }

    if run_rust_check and rs_files:
        rust_stage, rust_fail = _run_native_rust_stage(
            project_root,
            rs_files,
            rustc_bin=rustc_bin,
            cargo_bin=cargo_bin,
            timeout_s=tool_timeout_s,
        )
        stages["rust_check"] = rust_stage
        if rust_fail is not None:
            failures.append(rust_fail)
    elif run_rust_check and not rs_files:
        failures.append("missing_rust_ffi_sources")
        stages["rust_check"] = {"returncode": 1, "mode": "none", "diagnostics": "No .rs FFI source files found"}

    if has_pyo3:
        drifts = _verify_pyo3_stubs_ast(all_items, pyi_files)
        stages["pyo3_stub_parity"] = {"drifts": drifts}
        if drifts or not pyi_files:
            failures.append("pyo3_stub_drift")

        if run_typecheckers:
            pyright_cfg = project_root / "pyrightconfig.json"
            has_py_cfg = pyright_cfg.is_file() or _has_pyproject_pyright_section(project_root)
            if not has_py_cfg:
                failures.append("missing_pyrightconfig_json")
                stages["python_typecheck"] = {
                    "returncode": 2,
                    "diagnostics": "Missing required pyrightconfig.json or [tool.pyright]",
                }
            else:
                resolved_py_tc = _resolve_python_typechecker(py_typechecker_bin)
                if resolved_py_tc is None or not resolved_py_tc.is_file():
                    failures.append("missing_python_typechecker_binary")
                    stages["python_typecheck"] = {"returncode": 2, "diagnostics": "pyright/pyrefly binary unavailable"}
                else:
                    is_pyrefly = "pyrefly" in resolved_py_tc.name.lower()
                    cmd = (
                        [
                            str(resolved_py_tc),
                            "check",
                            "--preset",
                            "strict",
                            "--use-ignore-files=false",
                            str(project_root),
                        ]
                        if is_pyrefly
                        else [str(resolved_py_tc), "-p", str(pyright_cfg if pyright_cfg.is_file() else project_root)]
                    )
                    try:
                        proc = subprocess.run(
                            cmd,
                            cwd=str(project_root),
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=tool_timeout_s,
                            check=False,
                        )
                        stages["python_typecheck"] = {
                            "returncode": proc.returncode,
                            "diagnostics": (proc.stdout + proc.stderr)[:400],
                        }
                        if proc.returncode != 0:
                            failures.append("pyright_consumer_type_mismatch")
                    except subprocess.TimeoutExpired as exc:
                        failures.append("python_typechecker_exec_timeout")
                        stages["python_typecheck"] = {
                            "returncode": 2,
                            "diagnostics": f"python typechecker timed out after {exc.timeout}s",
                        }
                    except OSError as exc:
                        failures.append("python_typechecker_exec_error")
                        stages["python_typecheck"] = {"returncode": 2, "diagnostics": str(exc)}

    if has_napi:
        drifts_ts = _verify_napi_stubs(all_items, dts_files)
        stages["napi_stub_parity"] = {"drifts": drifts_ts}
        if drifts_ts or not dts_files:
            failures.append("napi_stub_drift")

        if run_typecheckers:
            ts_cfg = project_root / "tsconfig.json"
            if not ts_cfg.is_file():
                failures.append("missing_tsconfig_json")
                stages["tsc"] = {"returncode": 2, "diagnostics": "Missing required tsconfig.json"}
            else:
                resolved_tsc = tsc_bin
                if resolved_tsc is None:
                    cand_ts_names = ("tsc.cmd", "tsc") if sys.platform == "win32" else ("tsc",)
                    for cand_ts in cand_ts_names:
                        wt = shutil.which(cand_ts)
                        if wt:
                            resolved_tsc = pathlib.Path(wt)
                            break
                if resolved_tsc is None or not resolved_tsc.is_file():
                    failures.append("missing_tsc_binary")
                    stages["tsc"] = {"returncode": 2, "diagnostics": "tsc binary unavailable"}
                else:
                    try:
                        proc_ts = subprocess.run(
                            [str(resolved_tsc), "-p", str(ts_cfg), "--noEmit", "--pretty", "false"],
                            cwd=str(project_root),
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=tool_timeout_s,
                            check=False,
                        )
                        stages["tsc"] = {
                            "returncode": proc_ts.returncode,
                            "diagnostics": (proc_ts.stdout + proc_ts.stderr)[:400],
                        }
                        if proc_ts.returncode != 0:
                            failures.append("tsc_consumer_type_mismatch")
                    except subprocess.TimeoutExpired as exc:
                        failures.append("tsc_exec_timeout")
                        stages["tsc"] = {"returncode": 2, "diagnostics": f"tsc timed out after {exc.timeout}s"}
                    except OSError as exc:
                        failures.append("tsc_exec_error")
                        stages["tsc"] = {"returncode": 2, "diagnostics": str(exc)}

    infra_codes = {
        "missing_pyrightconfig_json",
        "missing_python_typechecker_binary",
        "python_typechecker_exec_error",
        "python_typechecker_exec_timeout",
        "missing_tsconfig_json",
        "missing_tsc_binary",
        "tsc_exec_error",
        "tsc_exec_timeout",
        "missing_rustc_binary",
        "rustc_exec_error",
        "rustc_exec_timeout",
        "missing_cargo_binary",
        "cargo_exec_error",
        "cargo_exec_timeout",
        "cargo_linker_unavailable",
        "cargo_offline_dependency_unavailable",
    }
    if any(f in infra_codes for f in failures):
        rc = 2
    elif failures:
        rc = 1
    else:
        rc = 0

    rust_mode = stages.get("rust_check", {}).get("mode", "none")
    native_compiled = bool(run_rust_check and stages.get("rust_check", {}).get("returncode") == 0 and rust_mode in {"cargo", "rustc"})
    if rc != 0:
        ver_level = "failed_closed"
    elif native_compiled and rust_mode == "cargo" and run_typecheckers:
        ver_level = "full_cargo_check_and_stub_and_consumer"
    elif native_compiled and rust_mode == "rustc" and run_typecheckers:
        ver_level = "standalone_rustc_and_stub_and_consumer"
    elif native_compiled:
        ver_level = f"rust_{rust_mode}_and_stub_only"
    elif run_typecheckers:
        ver_level = "static_signature_and_consumer_only"
    else:
        ver_level = "static_signature_only"

    return {
        "returncode": rc,
        "failures": failures,
        "stages": stages,
        "native_rust_compiled": native_compiled,
        "verification_level": ver_level,
    }
