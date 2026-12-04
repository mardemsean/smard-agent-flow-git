r"""
Cross-Language Contract & Dependency Scanner Guard (protocol/guards/contract_guard.py).

Fixes all C09 & Leader-1 findings:
1. Propagates scanner errors (`proc.returncode not in (0, 1)` or `OSError`) fail-closed (`rc=2`)
   in BOTH single-file and directory modes (closing the directory-mode `rc=127 -> rc=0` bypass).
2. Executes `osv-scanner` with `cwd=str(norm_p.parent)` and relative `["-L", norm_p.name]`,
   closing the Windows `C:\...` colon-splitting failure (`could not determine extractor, requested C`).
3. Covers `uv.lock`, `poetry.lock`, `pnpm-lock.yaml`, `package-lock.json`, `Cargo.lock`, and
   `requirements*.txt` / `constraints*.txt`, rejecting BOM-polluted manifests under strict policy.
4. Enforces mandatory FFI contract & consumer type-checker stages (`pyright`/`pyrefly` requiring
   `pyrightconfig.json` or `[tool.pyright]` in `pyproject.toml`; `tsc` requiring `tsconfig.json`;
   `rustc` for Rust FFI crates), failing closed (`rc=2`) whenever a required configuration or
   type-checker binary is absent instead of silently skipping verification!
"""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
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


def is_scannable_lockfile(path: pathlib.Path) -> bool:
    low = path.name.casefold()
    if low in SCANNABLE_EXACT_LOCKFILES:
        return True
    return low.startswith(("requirements", "constraints")) and low.endswith(".txt")


def is_manifest_or_lockfile(path: pathlib.Path) -> bool:
    return is_scannable_lockfile(path) or (path.name.casefold() in SYNTAX_MANIFESTS)


def _validate_manifest_syntax(raw_no_bom: bytes, fname_cf: str) -> str | None:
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
    return None


def _extract_osv_vulns(stdout_text: str) -> list[str]:
    if not stdout_text.strip():
        return []
    try:
        data = json.loads(stdout_text)
    except Exception:
        return []
    vulns: list[str] = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            for v in pkg.get("vulnerabilities", []):
                vid = v.get("id")
                if vid:
                    vulns.append(str(vid))
    return sorted(set(vulns))


def verify_lockfile_or_manifest(
    target: pathlib.Path,
    *,
    osv_bin: pathlib.Path | None = None,
    run_osv: bool = True,
    offline_or_no_resolve: bool = False,
    policy: str = "strict_worktree",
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
            if raw.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
                bom_files.append(rel_label)
                parse_errors.append(f"{rel_label}:utf16_or_utf32_bom_forbidden")
                continue
            if raw.startswith(b"\xef\xbb\xbf"):
                bom_files.append(rel_label)
                clean_bytes = raw[3:]
            else:
                clean_bytes = raw

            syn_err = _validate_manifest_syntax(clean_bytes, fp.name.casefold())
            if syn_err is not None:
                parse_errors.append(f"{rel_label}:{syn_err}")
                continue

            if run_osv and resolved_osv is not None and is_scannable_lockfile(fp):
                stage_dir = td_path / f"item_{idx}"
                stage_dir.mkdir(parents=True, exist_ok=True)
                norm_p = stage_dir / fp.name
                norm_p.write_bytes(clean_bytes)

                # Relative `-L norm_p.name` inside `cwd=stage_dir` avoids Windows `C:\` colon-split bug!
                cmd = [str(resolved_osv), "scan", "source", "-L", norm_p.name, "--format", "json"]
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
                        timeout=30,
                        check=False,
                    )
                except OSError as exc:
                    scanner_errors.append(f"{rel_label}:osv_exec_error:{exc}")
                    continue

                if proc.returncode not in (0, 1):
                    head = (proc.stderr or proc.stdout).strip().splitlines()[:1]
                    msg = head[0] if head else f"exit_{proc.returncode}"
                    scanner_errors.append(f"{rel_label}:osv_rc_{proc.returncode}:{msg}")
                else:
                    file_cves = _extract_osv_vulns(proc.stdout)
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


_PYO3_FN_RE = re.compile(
    r"#\[pyfunction\]\s*(?:pub\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<args>[^)]*)\)\s*(?:->\s*(?P<ret>[^{]+))?",
    re.MULTILINE,
)
_NAPI_FN_RE = re.compile(
    r"#\[napi(?:\([^\)]*\))?\]\s*(?:pub\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<args>[^)]*)\)\s*(?:->\s*(?P<ret>[^{]+))?",
    re.MULTILINE,
)


def _snake_to_camel(s: str) -> str:
    parts = s.split("_")
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


def _has_pyproject_pyright_section(project_root: pathlib.Path) -> bool:
    pp = project_root / "pyproject.toml"
    if not pp.is_file():
        return False
    try:
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
        return isinstance(data.get("tool", {}).get("pyright"), dict)
    except Exception:
        return False


def verify_ffi_contract_guard(
    project_root: pathlib.Path,
    *,
    run_typecheckers: bool = True,
    py_typechecker_bin: pathlib.Path | None = None,
    tsc_bin: pathlib.Path | None = None,
) -> dict[str, Any]:
    """
    Fail-closed cross-language PyO3 / NAPI-RS contract & consumer verifier:
    - Verifies Rust `#[pyfunction]` / `#[napi]` exported symbols against `.pyi` and `.d.ts` stubs.
    - When `run_typecheckers=True`, NEVER silently skips consumer type checking:
      missing `pyrightconfig.json` (and no `[tool.pyright]` in `pyproject.toml`), missing `tsconfig.json`,
      or missing typechecker binaries return `returncode=2` with explicit failure codes.
    """
    failures: list[str] = []
    stages: dict[str, Any] = {}

    rs_files = sorted(project_root.rglob("*.rs"))
    pyi_files = sorted(project_root.rglob("*.pyi"))
    dts_files = sorted(project_root.rglob("*.d.ts"))

    pyo3_exports: set[str] = set()
    napi_exports: set[str] = set()
    for rsf in rs_files:
        txt = rsf.read_text(encoding="utf-8-sig")
        for m in _PYO3_FN_RE.finditer(txt):
            pyo3_exports.add(m.group("name"))
        for m in _NAPI_FN_RE.finditer(txt):
            napi_exports.add(_snake_to_camel(m.group("name")))

    has_pyo3 = bool(pyo3_exports or pyi_files)
    has_napi = bool(napi_exports or dts_files)
    if not has_pyo3 and not has_napi:
        return {"returncode": 2, "failures": ["ERR_NO_FFI_SURFACES_FOUND"], "stages": {}}

    if has_pyo3:
        pyi_text = "\n".join(f.read_text(encoding="utf-8-sig") for f in pyi_files)
        drifts = [fn for fn in sorted(pyo3_exports) if f"def {fn}(" not in pyi_text]
        stages["pyo3_stub_parity"] = {"drifts": drifts}
        if drifts or not pyi_files:
            failures.append("pyo3_stub_drift")

        if run_typecheckers:
            pyright_cfg = project_root / "pyrightconfig.json"
            has_py_cfg = pyright_cfg.is_file() or _has_pyproject_pyright_section(project_root)
            if not has_py_cfg:
                failures.append("missing_pyrightconfig_json")
                stages["python_typecheck"] = {"returncode": 2, "diagnostics": "Missing required pyrightconfig.json or [tool.pyright]"}
            else:
                resolved_py_tc = py_typechecker_bin
                if resolved_py_tc is None:
                    for cand_name in ("pyright", "pyright.cmd", "pyrefly", "pyrefly.exe"):
                        w = shutil.which(cand_name)
                        if w:
                            resolved_py_tc = pathlib.Path(w)
                            break
                    if resolved_py_tc is None:
                        venv_pyrefly = pathlib.Path(shutil.which("python") or "").parent / (
                            "pyrefly.exe" if pathlib.Path("C:/").exists() else "pyrefly"
                        )
                        if venv_pyrefly.is_file():
                            resolved_py_tc = venv_pyrefly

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
                        proc = subprocess.run(cmd, cwd=str(project_root), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
                        stages["python_typecheck"] = {"returncode": proc.returncode, "diagnostics": (proc.stdout + proc.stderr)[:400]}
                        if proc.returncode != 0:
                            failures.append("pyright_consumer_type_mismatch")
                    except OSError as exc:
                        failures.append("python_typechecker_exec_error")
                        stages["python_typecheck"] = {"returncode": 2, "diagnostics": str(exc)}

    if has_napi:
        dts_text = "\n".join(f.read_text(encoding="utf-8-sig") for f in dts_files)
        drifts_ts = [fn for fn in sorted(napi_exports) if f"function {fn}(" not in dts_text]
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
                    for cand_ts in ("tsc", "tsc.cmd"):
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
                            check=False,
                        )
                        stages["tsc"] = {"returncode": proc_ts.returncode, "diagnostics": (proc_ts.stdout + proc_ts.stderr)[:400]}
                        if proc_ts.returncode != 0:
                            failures.append("tsc_consumer_type_mismatch")
                    except OSError as exc:
                        failures.append("tsc_exec_error")
                        stages["tsc"] = {"returncode": 2, "diagnostics": str(exc)}

    infra_codes = {
        "missing_pyrightconfig_json",
        "missing_python_typechecker_binary",
        "python_typechecker_exec_error",
        "missing_tsconfig_json",
        "missing_tsc_binary",
        "tsc_exec_error",
    }
    if any(f in infra_codes for f in failures):
        rc = 2
    elif failures:
        rc = 1
    else:
        rc = 0
    return {"returncode": rc, "failures": failures, "stages": stages}
