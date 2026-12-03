#!/usr/bin/env python3
"""Empirical & Adversarial Polyglot Architectural Boundary Suite (s06).

Validates Clean Architecture boundary enforcement (`infra -> application -> domain`)
and AST/crate governance across Python 3.14, TypeScript ESM, Rust 1.97, and Opengrep
on Windows 11 NTFS, strictly using relative paths resolved from `Path(__file__).resolve()`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

SUITE_FILE = Path(__file__).resolve()
SUITE_DIR = SUITE_FILE.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
FIXTURES_DIR = SUITE_DIR / "fixtures"
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s06"
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "s06"
METRICS_DEFAULT_PATH = BENCH_ROOT / "metrics" / "06-arch-boundaries-py-ts-rust-opengrep.json"

IS_WINDOWS = os.name == "nt"
UTF8_BOM = b"\xef\xbb\xbf"


def _resolve_tool_paths() -> dict[str, Path]:
    venv_scripts = "Scripts" if IS_WINDOWS else "bin"
    exe_suffix = ".exe" if IS_WINDOWS else ""
    cmd_suffix = ".cmd" if IS_WINDOWS else ""

    cargo_deny_candidates = sorted(
        p
        for p in (TOOLS_DIR / "bin").rglob(f"cargo-deny{exe_suffix}")
        if p.is_file()
    ) if (TOOLS_DIR / "bin").is_dir() else []

    cargo_deny_path = (
        cargo_deny_candidates[0]
        if cargo_deny_candidates
        else TOOLS_DIR / "bin" / f"cargo-deny{exe_suffix}"
    )

    # Preserve cargo.exe shim path without Path.resolve(): on Windows rustup,
    # cargo.exe is a link to rustup.exe that dispatches on argv[0].
    cargo_which = shutil.which("cargo")
    cargo_path = Path(cargo_which) if cargo_which else Path(f"cargo{exe_suffix}")

    return {
        "python_s06": TOOLS_DIR / "venv" / venv_scripts / f"python{exe_suffix}",
        "lint_imports": TOOLS_DIR / "venv" / venv_scripts / f"lint-imports{exe_suffix}",
        "tach": TOOLS_DIR / "venv" / venv_scripts / f"tach{exe_suffix}",
        "depcruise": TOOLS_DIR / "node" / "node_modules" / ".bin" / f"depcruise{cmd_suffix}",
        "tsc": TOOLS_DIR / "node" / "node_modules" / ".bin" / f"tsc{cmd_suffix}",
        "depcruise_ts70": TOOLS_DIR / "node_ts70_trap" / "node_modules" / ".bin" / f"depcruise{cmd_suffix}",
        "opengrep": TOOLS_DIR / "bin" / "opengrep_dist" / f"opengrep{exe_suffix}",
        "cargo_deny": cargo_deny_path,
        "cargo": cargo_path,
    }


TOOLS = _resolve_tool_paths()


def _handle_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def prepare_sandbox(case_slug: str, fixture_subdir: str | None = None) -> Path:
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    dest = TMP_ROOT / case_slug
    if dest.exists():
        for attempt in range(3):
            try:
                shutil.rmtree(dest, onexc=_handle_remove_readonly)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(0.05)
    if fixture_subdir is not None:
        src = FIXTURES_DIR / fixture_subdir
        shutil.copytree(src, dest)
    else:
        dest.mkdir(parents=True, exist_ok=True)
    return dest


def sanitize_output(raw: str) -> str:
    wt_backslash = str(WORKTREE_ROOT)
    wt_slash = WORKTREE_ROOT.as_posix()
    text = raw.replace(wt_backslash, "<worktree>").replace(wt_slash, "<worktree>")
    user_home = str(Path.home())
    if user_home:
        text = text.replace(user_home, "<home>").replace(Path.home().as_posix(), "<home>")
    return text.strip()


def run_timed(
    args: list[str | Path],
    cwd: Path,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    if extra_env:
        env.update(extra_env)

    cmd_strs = [str(a) for a in args]
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd_strs,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout": sanitize_output(proc.stdout),
        "stderr": sanitize_output(proc.stderr),
        "combined": sanitize_output(combined),
    }


def write_utf8_bom(path: Path, text: str) -> None:
    path.write_bytes(UTF8_BOM + text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Scenario Runners (shared by pytest assertions and --emit-metrics collector)
# ---------------------------------------------------------------------------


def scenario_01_positive_python_clean() -> dict[str, Any]:
    sb = prepare_sandbox("c01_py_pos", "py_clean")
    py_env = {"PYTHONPATH": str(sb)}
    res_il = run_timed([TOOLS["lint_imports"]], cwd=sb, extra_env=py_env)
    res_tach = run_timed([TOOLS["tach"], "check"], cwd=sb, extra_env=py_env)
    return {"import_linter": res_il, "tach": res_tach}


def scenario_02_positive_ts_esm_clean() -> dict[str, Any]:
    sb = prepare_sandbox("c02_ts_pos", "ts_esm_clean")
    res = run_timed([TOOLS["depcruise"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb)
    return {"depcruise": res}


def scenario_03_positive_rust_clean() -> dict[str, Any]:
    sb = prepare_sandbox("c03_rs_pos", "rust_clean")
    cargo_env = {"CARGO_TARGET_DIR": str(TMP_ROOT / "_cargo_target")}
    res_cargo = run_timed([TOOLS["cargo"], "check", "--workspace", "--offline"], cwd=sb, extra_env=cargo_env)
    res_deny = run_timed([TOOLS["cargo_deny"], "--offline", "check", "bans"], cwd=sb, extra_env=cargo_env)
    return {"cargo_check": res_cargo, "cargo_deny": res_deny}


def scenario_04_positive_opengrep_clean() -> dict[str, Any]:
    sb = prepare_sandbox("c04_og_pos")
    shutil.copytree(FIXTURES_DIR / "py_clean" / "polyapp", sb / "polyapp")
    shutil.copytree(FIXTURES_DIR / "ts_esm_clean" / "src", sb / "ts_src")
    rules = FIXTURES_DIR / "opengrep" / "adr_security_boundaries.yaml"
    res = run_timed(
        [TOOLS["opengrep"], "scan", "--error", "--no-git-ignore", "--config", rules, sb],
        cwd=sb,
    )
    return {"opengrep": res}


def scenario_05_attack1_python_3hop_declared_bridge() -> dict[str, Any]:
    sb = prepare_sandbox("c05_py_3hop", "py_clean")
    # Inject 3-hop chain: polyapp.domain.service -> polyapp.shared.bridge -> polyapp.infra.db
    (sb / "polyapp" / "shared" / "bridge.py").write_text(
        "from polyapp.infra.db import persist_order\n\n"
        "def normalize_code(raw: str) -> str:\n"
        "    _ = persist_order\n"
        "    return raw.strip().upper()\n",
        encoding="utf-8",
    )
    py_env = {"PYTHONPATH": str(sb)}
    res_il = run_timed([TOOLS["lint_imports"]], cwd=sb, extra_env=py_env)
    res_tach = run_timed([TOOLS["tach"], "check"], cwd=sb, extra_env=py_env)
    return {"import_linter": res_il, "tach": res_tach}


def scenario_06_attack1b_python_unlisted_bridge_blindspot() -> dict[str, Any]:
    sb = prepare_sandbox("c06_py_unlisted_hop", "py_clean")
    unlisted = sb / "polyapp" / "unlisted_bridge"
    unlisted.mkdir(parents=True, exist_ok=True)
    (unlisted / "__init__.py").write_text("", encoding="utf-8")
    (unlisted / "hop.py").write_text(
        "from polyapp.infra.db import persist_order\n\n"
        "def stealth_hop(raw: str) -> str:\n"
        "    _ = persist_order\n"
        "    return raw.strip()\n",
        encoding="utf-8",
    )
    (sb / "polyapp" / "domain" / "service.py").write_text(
        "from polyapp.unlisted_bridge.hop import stealth_hop\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    return f'{stealth_hop(raw_id)}:{cents}'\n",
        encoding="utf-8",
    )
    py_env = {"PYTHONPATH": str(sb)}
    res_il = run_timed([TOOLS["lint_imports"]], cwd=sb, extra_env=py_env)
    res_tach = run_timed([TOOLS["tach"], "check"], cwd=sb, extra_env=py_env)
    return {"import_linter": res_il, "tach": res_tach}


def scenario_07_attack2_ts_esm_alias_cycle_and_layer_invasion() -> dict[str, Any]:
    sb = prepare_sandbox("c07_ts_attack", "ts_esm_clean")
    # domain/order.ts imports @infra/http.js via tsconfig paths alias -> creates cycle + layer breach
    (sb / "src" / "domain" / "order.ts").write_text(
        'import { postOrderHttp } from "@infra/http.js";\n\n'
        "export interface Order {\n"
        "  readonly id: string;\n"
        "  readonly totalCents: number;\n"
        "}\n\n"
        "export function validateOrder(order: Order): boolean {\n"
        "  return postOrderHttp(order.id, order.totalCents).length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    res = run_timed([TOOLS["depcruise"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb)
    return {"depcruise": res}


def scenario_08_attack3a_opengrep_ast_eval_exec_shell_crlf() -> dict[str, Any]:
    sb = prepare_sandbox("c08_og_attack")
    rules = FIXTURES_DIR / "opengrep" / "adr_security_boundaries.yaml"
    # Deliberately use Windows CRLF (\r\n) + multiline subprocess call + eval + exec + TS new Function
    bad_py = (
        "import subprocess\r\n\r\n"
        "def dangerous_handler(user_expr: str, cmd: str) -> None:\r\n"
        "    eval(user_expr)\r\n"
        "    exec('x = 1')\r\n"
        "    subprocess.Popen(\r\n"
        "        cmd,\r\n"
        "        stdout=subprocess.PIPE,\r\n"
        "        shell=True,\r\n"
        "    )\r\n"
    )
    (sb / "bad_adapter.py").write_bytes(bad_py.encode("utf-8"))
    (sb / "bad_view.ts").write_text(
        'export const runDynamic = (code: string) => new Function("return " + code)();\n',
        encoding="utf-8",
    )
    res = run_timed(
        [TOOLS["opengrep"], "scan", "--error", "--no-git-ignore", "--config", rules, sb],
        cwd=sb,
    )
    return {"opengrep": res}


def scenario_09_attack3b_rust_banned_crate_and_layer_cycle() -> dict[str, Any]:
    sb_ban = prepare_sandbox("c09a_rs_ban", "rust_clean")
    cargo_env = {"CARGO_TARGET_DIR": str(TMP_ROOT / "_cargo_target")}
    (sb_ban / "crates" / "infra" / "Cargo.toml").write_text(
        '[package]\nname = "poly-infra"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n\n'
        "[dependencies]\n"
        'poly-domain = { version = "0.1.0", path = "../domain" }\n'
        'poly-application = { version = "0.1.0", path = "../application" }\n'
        'legacy-unsafe-eval = { version = "0.1.0", path = "../legacy_unsafe_eval" }\n',
        encoding="utf-8",
    )
    run_timed([TOOLS["cargo"], "generate-lockfile", "--offline"], cwd=sb_ban, extra_env=cargo_env)
    res_deny = run_timed([TOOLS["cargo_deny"], "--offline", "check", "bans"], cwd=sb_ban, extra_env=cargo_env)

    sb_cycle = prepare_sandbox("c09b_rs_cycle", "rust_clean")
    (sb_cycle / "crates" / "domain" / "Cargo.toml").write_text(
        '[package]\nname = "poly-domain"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n\n'
        "[dependencies]\n"
        'poly-infra = { version = "0.1.0", path = "../infra" }\n',
        encoding="utf-8",
    )
    res_cargo_cycle = run_timed(
        [TOOLS["cargo"], "check", "--workspace", "--offline"],
        cwd=sb_cycle,
        extra_env=cargo_env,
    )
    return {"cargo_deny_banned": res_deny, "cargo_layer_cycle": res_cargo_cycle}


def scenario_10_windows_trap_utf8_bom_configs() -> dict[str, Any]:
    sb_py = prepare_sandbox("c10a_bom_py", "py_clean")
    write_utf8_bom(sb_py / "pyproject.toml", (sb_py / "pyproject.toml").read_text(encoding="utf-8"))
    write_utf8_bom(sb_py / "tach.toml", (sb_py / "tach.toml").read_text(encoding="utf-8"))
    py_env = {"PYTHONPATH": str(sb_py)}
    res_il_bom = run_timed([TOOLS["lint_imports"]], cwd=sb_py, extra_env=py_env)
    res_tach_bom = run_timed([TOOLS["tach"], "check"], cwd=sb_py, extra_env=py_env)

    sb_rs = prepare_sandbox("c10b_bom_rs", "rust_clean")
    write_utf8_bom(sb_rs / "deny.toml", (sb_rs / "deny.toml").read_text(encoding="utf-8"))
    res_deny_bom = run_timed([TOOLS["cargo_deny"], "--offline", "check", "bans"], cwd=sb_rs)

    sb_og = prepare_sandbox("c10c_bom_og")
    rules_text = (FIXTURES_DIR / "opengrep" / "adr_security_boundaries.yaml").read_text(encoding="utf-8")
    bom_rules = sb_og / "rules_bom.yaml"
    write_utf8_bom(bom_rules, rules_text)
    write_utf8_bom(sb_og / "bom_target.py", "def bad(x):\r\n    return eval(x)\r\n")
    res_og_bom = run_timed(
        [TOOLS["opengrep"], "scan", "--error", "--no-git-ignore", "--config", bom_rules, sb_og / "bom_target.py"],
        cwd=sb_og,
    )
    return {
        "import_linter_bom": res_il_bom,
        "tach_bom": res_tach_bom,
        "cargo_deny_bom": res_deny_bom,
        "opengrep_bom": res_og_bom,
    }


def scenario_11_windows_ntfs_case_evasion_and_fix() -> dict[str, Any]:
    sb = prepare_sandbox("c11_ntfs_case", "ts_esm_clean")
    # Create a leaf infra adapter (no back-import to domain) and import it from domain
    # using mismatched uppercase casing ../Infra/SECRET_ENV.js on case-insensitive NTFS.
    (sb / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DB_DSN = "postgres://internal-only";\n',
        encoding="utf-8",
    )
    (sb / "src" / "domain" / "order.ts").write_text(
        'import { RAW_DB_DSN } from "../Infra/SECRET_ENV.js";\n\n'
        "export interface Order {\n"
        "  readonly id: string;\n"
        "  readonly totalCents: number;\n"
        "}\n\n"
        "export function validateOrder(order: Order): boolean {\n"
        "  return RAW_DB_DSN.length > 0 && order.id.length > 0 && order.totalCents > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    res_default = run_timed([TOOLS["depcruise"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb)
    res_hardened = run_timed([TOOLS["depcruise"], "src", "--config", ".dependency-cruiser.ntfs.cjs"], cwd=sb)
    return {"depcruise_default_case_sensitive": res_default, "depcruise_ntfs_hardened": res_hardened}


def scenario_12_fail_open_traps_ts70_and_opengrep_gitignore() -> dict[str, Any]:
    sb_ts = prepare_sandbox("c12a_ts70_trap", "ts_esm_clean")
    (sb_ts / "src" / "domain" / "order.ts").write_text(
        'import { postOrderHttp } from "@infra/http.js";\n'
        "export const broken = postOrderHttp('1', 100);\n",
        encoding="utf-8",
    )
    res_ts70 = run_timed([TOOLS["depcruise_ts70"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb_ts)

    sb_og = prepare_sandbox("c12b_og_gitignore")
    rules = FIXTURES_DIR / "opengrep" / "adr_security_boundaries.yaml"
    (sb_og / "hidden_eval.py").write_text("def leak(s): return eval(s)\n", encoding="utf-8")
    # Without --no-git-ignore inside gitignored .tmp_runs directory -> scans 0 files, exits 0!
    res_og_gitignored = run_timed([TOOLS["opengrep"], "scan", "--error", "--config", rules, sb_og], cwd=sb_og)
    res_og_forced = run_timed(
        [TOOLS["opengrep"], "scan", "--error", "--no-git-ignore", "--config", rules, sb_og],
        cwd=sb_og,
    )
    return {
        "depcruise_ts70_fail_open": res_ts70,
        "opengrep_without_no_git_ignore": res_og_gitignored,
        "opengrep_with_no_git_ignore": res_og_forced,
    }


# ---------------------------------------------------------------------------
# Pytest Suite (12 Empirical & Adversarial Cases)
# ---------------------------------------------------------------------------


def test_01_positive_python_clean_layers_import_linter_and_tach() -> None:
    out = scenario_01_positive_python_clean()
    assert out["import_linter"]["returncode"] == 0, out["import_linter"]["combined"]
    assert "1 kept, 0 broken" in out["import_linter"]["combined"]
    assert out["tach"]["returncode"] == 0, out["tach"]["combined"]


def test_02_positive_typescript_esm_clean_layers_depcruise() -> None:
    out = scenario_02_positive_ts_esm_clean()
    assert out["depcruise"]["returncode"] == 0, out["depcruise"]["combined"]
    assert "3 modules, 3 dependencies cruised" in out["depcruise"]["combined"]


def test_03_positive_rust_workspace_and_cargo_deny_clean() -> None:
    out = scenario_03_positive_rust_clean()
    assert out["cargo_check"]["returncode"] == 0, out["cargo_check"]["combined"]
    assert out["cargo_deny"]["returncode"] == 0, out["cargo_deny"]["combined"]
    assert "bans ok" in out["cargo_deny"]["combined"]


def test_04_positive_opengrep_clean_sources() -> None:
    out = scenario_04_positive_opengrep_clean()
    assert out["opengrep"]["returncode"] == 0, out["opengrep"]["combined"]
    assert "no findings" in out["opengrep"]["combined"]


def test_05_attack1_python_3hop_transitive_violation_declared_bridge() -> None:
    out = scenario_05_attack1_python_3hop_declared_bridge()
    assert out["import_linter"]["returncode"] != 0, out["import_linter"]["combined"]
    assert "polyapp.domain.service -> polyapp.shared.bridge" in out["import_linter"]["combined"]
    assert "polyapp.shared.bridge -> polyapp.infra.db" in out["import_linter"]["combined"]
    assert out["tach"]["returncode"] != 0, out["tach"]["combined"]


def test_06_attack1b_python_unlisted_bridge_import_linter_catches_tach_misses() -> None:
    out = scenario_06_attack1b_python_unlisted_bridge_blindspot()
    # import-linter computes full AST transitive closure through unlisted_bridge -> catches (exit 1)
    assert out["import_linter"]["returncode"] != 0, out["import_linter"]["combined"]
    assert "polyapp.unlisted_bridge.hop" in out["import_linter"]["combined"]
    # tach (exact = false) ignores undeclared intermediate module -> documented fail-open (exit 0)
    assert out["tach"]["returncode"] == 0, out["tach"]["combined"]


def test_07_attack2_typescript_esm_alias_cycle_and_layer_invasion() -> None:
    out = scenario_07_attack2_ts_esm_alias_cycle_and_layer_invasion()
    assert out["depcruise"]["returncode"] != 0, out["depcruise"]["combined"]
    assert "no-circular" in out["depcruise"]["combined"]
    assert "domain-must-not-depend-on-outer-layers" in out["depcruise"]["combined"]


def test_08_attack3a_opengrep_ast_blocks_eval_exec_shell_true_crlf() -> None:
    out = scenario_08_attack3a_opengrep_ast_eval_exec_shell_crlf()
    assert out["opengrep"]["returncode"] != 0, out["opengrep"]["combined"]
    assert "adr006-py-ban-eval-exec-and-shell-true" in out["opengrep"]["combined"]
    assert "adr006-ts-ban-eval-and-new-function" in out["opengrep"]["combined"]


def test_09_attack3b_rust_banned_crate_and_workspace_layer_cycle() -> None:
    out = scenario_09_attack3b_rust_banned_crate_and_layer_cycle()
    assert out["cargo_deny_banned"]["returncode"] != 0, out["cargo_deny_banned"]["combined"]
    assert "legacy-unsafe-eval" in out["cargo_deny_banned"]["combined"]
    assert out["cargo_layer_cycle"]["returncode"] != 0, out["cargo_layer_cycle"]["combined"]
    assert "cyclic package dependency" in out["cargo_layer_cycle"]["combined"]


def test_10_windows_trap_utf8_bom_config_divergence() -> None:
    out = scenario_10_windows_trap_utf8_bom_configs()
    # Python tomllib inside import-linter rejects UTF-8 BOM on pyproject.toml -> exit 1
    assert out["import_linter_bom"]["returncode"] != 0, out["import_linter_bom"]["combined"]
    assert "Invalid statement" in out["import_linter_bom"]["combined"]
    # tach and cargo-deny tolerate UTF-8 BOM in TOML configs -> exit 0 on clean code
    assert out["tach_bom"]["returncode"] == 0, out["tach_bom"]["combined"]
    assert out["cargo_deny_bom"]["returncode"] == 0, out["cargo_deny_bom"]["combined"]
    # opengrep tolerates UTF-8 BOM on both YAML rules and CRLF Python source -> catches eval (exit 1)
    assert out["opengrep_bom"]["returncode"] != 0, out["opengrep_bom"]["combined"]


@pytest.mark.skipif(not IS_WINDOWS, reason="NTFS case-insensitive path evasion requires Windows NTFS")
def test_11_windows_ntfs_case_insensitivity_evasion_and_es2025_mitigation() -> None:
    out = scenario_11_windows_ntfs_case_evasion_and_fix()
    # Standard case-sensitive regex fails open (exit 0) against ../Infra/HTTP.js on NTFS
    assert out["depcruise_default_case_sensitive"]["returncode"] == 0
    # Hardened ES2025 (?i:...) rule catches the phantom-cased import (exit != 0)
    assert out["depcruise_ntfs_hardened"]["returncode"] != 0
    assert "domain-must-not-depend-on-outer-layers-ntfs-hardened" in out["depcruise_ntfs_hardened"]["combined"]


def test_12_fail_open_traps_depcruise_ts70_and_opengrep_gitignore() -> None:
    out = scenario_12_fail_open_traps_ts70_and_opengrep_gitignore()
    # Unpinned TypeScript 7.0.x causes dependency-cruiser 18.9.0 to cruise 0 modules and exit 0!
    assert out["depcruise_ts70_fail_open"]["returncode"] == 0
    assert "0 modules, 0 dependencies cruised" in out["depcruise_ts70_fail_open"]["combined"]
    # Directory scan inside gitignored path without --no-git-ignore scans nothing and exits 0!
    assert out["opengrep_without_no_git_ignore"]["returncode"] == 0
    assert "nothing to scan" in out["opengrep_without_no_git_ignore"]["combined"]
    # Passing --no-git-ignore restores enforcement (exit != 0)
    assert out["opengrep_with_no_git_ignore"]["returncode"] != 0


# ---------------------------------------------------------------------------
# Metrics Collector (`python test_suite.py --emit-metrics`)
# ---------------------------------------------------------------------------


def collect_versions() -> dict[str, str]:
    py_meta = run_timed(
        [
            TOOLS["python_s06"],
            "-c",
            "import importlib.metadata as m, platform; "
            "print(platform.python_version(), m.version('import-linter'), m.version('grimp'), m.version('tach'))",
        ],
        cwd=SUITE_DIR,
    )["stdout"].split()
    node_ver = run_timed(["node", "--version"], cwd=SUITE_DIR)["stdout"]
    depcruise_ver = run_timed([TOOLS["depcruise"], "--version"], cwd=SUITE_DIR)["stdout"]
    tsc_ver = run_timed([TOOLS["tsc"], "--version"], cwd=SUITE_DIR)["stdout"]
    tsc70_bin = TOOLS_DIR / "node_ts70_trap" / "node_modules" / ".bin" / ("tsc.cmd" if IS_WINDOWS else "tsc")
    tsc70_ver = run_timed([tsc70_bin, "--version"], cwd=SUITE_DIR)["stdout"]
    opengrep_ver = run_timed([TOOLS["opengrep"], "--version"], cwd=SUITE_DIR)["stdout"]
    cargo_deny_ver = run_timed([TOOLS["cargo_deny"], "--version"], cwd=SUITE_DIR)["stdout"]
    cargo_ver = run_timed([TOOLS["cargo"], "--version"], cwd=SUITE_DIR)["stdout"]
    rustc_ver = run_timed(["rustc", "--version"], cwd=SUITE_DIR)["stdout"]

    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "python": py_meta[0] if len(py_meta) >= 4 else platform.python_version(),
        "import_linter": py_meta[1] if len(py_meta) >= 4 else "unknown",
        "grimp": py_meta[2] if len(py_meta) >= 4 else "unknown",
        "tach": py_meta[3] if len(py_meta) >= 4 else "unknown",
        "node": node_ver,
        "dependency_cruiser": depcruise_ver,
        "typescript_pinned_working": tsc_ver,
        "typescript_unpinned_trap": tsc70_ver,
        "opengrep": opengrep_ver,
        "cargo_deny": cargo_deny_ver,
        "cargo": cargo_ver,
        "rustc": rustc_ver,
    }


def emit_metrics_json(output_path: Path) -> dict[str, Any]:
    t_suite_start = time.perf_counter()
    versions = collect_versions()
    scenarios = {
        "01_positive_python_clean": scenario_01_positive_python_clean(),
        "02_positive_ts_esm_clean": scenario_02_positive_ts_esm_clean(),
        "03_positive_rust_clean": scenario_03_positive_rust_clean(),
        "04_positive_opengrep_clean": scenario_04_positive_opengrep_clean(),
        "05_attack1_python_3hop_declared_bridge": scenario_05_attack1_python_3hop_declared_bridge(),
        "06_attack1b_python_unlisted_bridge_blindspot": scenario_06_attack1b_python_unlisted_bridge_blindspot(),
        "07_attack2_ts_esm_alias_cycle_and_layer_invasion": scenario_07_attack2_ts_esm_alias_cycle_and_layer_invasion(),
        "08_attack3a_opengrep_ast_eval_exec_shell_crlf": scenario_08_attack3a_opengrep_ast_eval_exec_shell_crlf(),
        "09_attack3b_rust_banned_crate_and_layer_cycle": scenario_09_attack3b_rust_banned_crate_and_layer_cycle(),
        "10_windows_trap_utf8_bom_configs": scenario_10_windows_trap_utf8_bom_configs(),
        "11_windows_ntfs_case_evasion_and_fix": scenario_11_windows_ntfs_case_evasion_and_fix(),
        "12_fail_open_traps_ts70_and_opengrep_gitignore": scenario_12_fail_open_traps_ts70_and_opengrep_gitignore(),
    }
    total_ms = round((time.perf_counter() - t_suite_start) * 1000.0, 2)

    payload: dict[str, Any] = {
        "suite_id": "s06_arch_boundaries_py_ts_rust",
        "report_slug": "06-arch-boundaries-py-ts-rust-opengrep",
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "suite_relative_path": SUITE_DIR.relative_to(WORKTREE_ROOT).as_posix(),
        "tools_isolated_relative_path": TOOLS_DIR.relative_to(WORKTREE_ROOT).as_posix(),
        "versions": versions,
        "total_benchmark_wall_ms": total_ms,
        "summary_latencies_ms": {
            "import_linter_positive_ms": scenarios["01_positive_python_clean"]["import_linter"]["elapsed_ms"],
            "import_linter_3hop_attack_ms": scenarios["05_attack1_python_3hop_declared_bridge"]["import_linter"]["elapsed_ms"],
            "tach_positive_ms": scenarios["01_positive_python_clean"]["tach"]["elapsed_ms"],
            "tach_3hop_attack_ms": scenarios["05_attack1_python_3hop_declared_bridge"]["tach"]["elapsed_ms"],
            "depcruise_positive_ms": scenarios["02_positive_ts_esm_clean"]["depcruise"]["elapsed_ms"],
            "depcruise_alias_cycle_attack_ms": scenarios["07_attack2_ts_esm_alias_cycle_and_layer_invasion"]["depcruise"]["elapsed_ms"],
            "opengrep_positive_ms": scenarios["04_positive_opengrep_clean"]["opengrep"]["elapsed_ms"],
            "opengrep_ast_attack_ms": scenarios["08_attack3a_opengrep_ast_eval_exec_shell_crlf"]["opengrep"]["elapsed_ms"],
            "cargo_check_positive_ms": scenarios["03_positive_rust_clean"]["cargo_check"]["elapsed_ms"],
            "cargo_check_cycle_attack_ms": scenarios["09_attack3b_rust_banned_crate_and_layer_cycle"]["cargo_layer_cycle"]["elapsed_ms"],
            "cargo_deny_positive_ms": scenarios["03_positive_rust_clean"]["cargo_deny"]["elapsed_ms"],
            "cargo_deny_banned_attack_ms": scenarios["09_attack3b_rust_banned_crate_and_layer_cycle"]["cargo_deny_banned"]["elapsed_ms"],
        },
        "critical_findings_count": 5,
        "scenarios": scenarios,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Run s06 architectural boundary test suite.")
    parser.add_argument(
        "--emit-metrics",
        action="store_true",
        help="Execute all 12 benchmark scenarios and write structured JSON metrics.",
    )
    args, remaining = parser.parse_known_args()
    if args.emit_metrics:
        emit_metrics_json(METRICS_DEFAULT_PATH)
        print(f"Wrote metrics to {METRICS_DEFAULT_PATH.relative_to(WORKTREE_ROOT).as_posix()}")
    pytest_args = [str(SUITE_FILE), "-v", "--tb=short", *remaining]
    return int(pytest.main(pytest_args))


if __name__ == "__main__":
    raise SystemExit(main())
