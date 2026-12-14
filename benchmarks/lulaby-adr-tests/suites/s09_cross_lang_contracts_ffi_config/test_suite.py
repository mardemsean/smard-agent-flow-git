#!/usr/bin/env python3
"""Empirical & adversarial test suite for Suite 09 (s09_cross_lang_contracts_ffi_config).

Covers all 4 structural blind spots on Windows 11 (NTFS, Python 3.14, Rust 1.97, Node 26 / TS 7):
1. Cross-service HTTP/OpenAPI contract drift (tufin/oasdiff v1.41.0 + BOM/CLI traps).
2. Cross-language FFI contract drift (Rust <-> Python .pyi / TypeScript .d.ts + rustc/tsc/pyright).
3. Multi-artifact configuration drift ('8080 vs 8888' across SPEC.md, config.py AST, docker-compose.yml, .env.example, config.schema.json).
4. Dynamic dispatch governance (Python AST + Python 3.14 sys.addaudithook runtime enforcement + NTFS case-spoofing).

100% self-contained: resolves every path relatively via Path(__file__).resolve().
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from verify_config_contract import verify_config_directory  # noqa: E402
from verify_dynamic_dispatch import (  # noqa: E402
    audit_ast_directory,
    resolve_python_bin,
    run_runtime_audited_pytest,
    verify_dynamic_dispatch,
)
from verify_ffi_contract import (  # noqa: E402
    DEFAULT_PYRIGHT_BIN,
    DEFAULT_TSC_BIN,
    generate_bindings,
    verify_ffi_project,
)
from verify_openapi_contract import (  # noqa: E402
    DEFAULT_OASDIFF_BIN,
    get_oasdiff_version,
    run_oasdiff_breaking,
)

BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
FIXTURES_DIR = SUITE_DIR / "fixtures"
TMP_SUITE_ROOT = BENCH_ROOT / ".tmp_runs" / "s09"


def _make_scratch_dir(prefix: str) -> Path:
    TMP_SUITE_ROOT.mkdir(parents=True, exist_ok=True)
    target = TMP_SUITE_ROOT / f"{prefix}_{time.time_ns()}"
    target.mkdir(parents=True, exist_ok=True)
    return target


def _rel_worktree(path: Path) -> str:
    return path.resolve().relative_to(WORKTREE_ROOT).as_posix()


def _cmd_version(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else "unknown"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ============================================================================
# BLIND SPOT 1: OpenAPI Cross-Service Contract Drift (tufin/oasdiff v1.41.0)
# ============================================================================


def test_bs1_openapi_compatible_addition_passes() -> None:
    oas_dir = FIXTURES_DIR / "openapi"
    res = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml",
        oas_dir / "orders_v1_compatible.yaml",
        fail_on="ERR",
    )
    assert res["returncode"] == 0, f"Compatible OpenAPI change failed: {res}"
    assert res["issue_count"] == 0


def test_bs1_openapi_breaking_removed_required_property_blocks() -> None:
    oas_dir = FIXTURES_DIR / "openapi"
    res = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml",
        oas_dir / "orders_v1_breaking_remove_required.yaml",
        fail_on="ERR",
    )
    assert res["returncode"] != 0, "Expected non-zero exit when removing required response field total_cents"
    assert res["issue_count"] >= 1
    assert any("property" in issue_id for issue_id in res["issue_ids"])


def test_bs1_openapi_breaking_type_change_and_required_request_blocks() -> None:
    oas_dir = FIXTURES_DIR / "openapi"
    res = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml",
        oas_dir / "orders_v1_breaking_type_change.yaml",
        fail_on="ERR",
    )
    assert res["returncode"] != 0, "Expected non-zero exit on integer->string type change + new required request prop"
    assert "response-property-type-changed" in res["issue_ids"]


def test_bs1_openapi_cli_trap_without_fail_on_exits_zero() -> None:
    """Prove empirically that bare `oasdiff breaking` without `--fail-on` returns 0 despite breaking errors."""
    oas_dir = FIXTURES_DIR / "openapi"
    res_unprotected = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml",
        oas_dir / "orders_v1_breaking_type_change.yaml",
        fail_on=None,
    )
    assert res_unprotected["issue_count"] >= 2
    assert res_unprotected["returncode"] == 0, (
        "Unexpected upstream change: oasdiff without --fail-on returned non-zero"
    )


def test_bs1_windows_bom_and_crlf_edge_cases() -> None:
    scratch = _make_scratch_dir("bs1_bom")
    try:
        base_text = (FIXTURES_DIR / "openapi" / "orders_v1_base.yaml").read_text(encoding="utf-8")
        compat_text = (FIXTURES_DIR / "openapi" / "orders_v1_compatible.yaml").read_text(encoding="utf-8")

        crlf_bom_spec = scratch / "orders_crlf_utf8bom.yaml"
        crlf_bom_spec.write_bytes(b"\xef\xbb\xbf" + compat_text.replace("\n", "\r\n").encode("utf-8"))

        res_utf8_bom = run_oasdiff_breaking(
            FIXTURES_DIR / "openapi" / "orders_v1_base.yaml",
            crlf_bom_spec,
            fail_on="ERR",
        )
        assert res_utf8_bom["returncode"] == 0

        # Windows PowerShell 5.1 Out-File default UTF-16LE BOM trap
        utf16_spec = scratch / "orders_utf16le.yaml"
        utf16_spec.write_bytes(b"\xff\xfe" + base_text.encode("utf-16-le"))

        res_raw_oasdiff = run_oasdiff_breaking(
            FIXTURES_DIR / "openapi" / "orders_v1_base.yaml",
            utf16_spec,
            fail_on="ERR",
            reject_utf16=False,
        )
        assert res_raw_oasdiff["returncode"] == 0

        res_guarded = run_oasdiff_breaking(
            FIXTURES_DIR / "openapi" / "orders_v1_base.yaml",
            utf16_spec,
            fail_on="ERR",
            reject_utf16=True,
        )
        assert res_guarded["returncode"] == 2
        assert res_guarded["issues"][0]["id"] == "utf16_bom_detected"
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ============================================================================
# BLIND SPOT 2: Cross-Language FFI Drift (Rust <-> TS .d.ts / Python .pyi)
# ============================================================================


def test_bs2_ffi_aligned_contract_passes_all_four_stages() -> None:
    res = verify_ffi_project(FIXTURES_DIR / "ffi")
    assert res["returncode"] == 0, f"Aligned FFI baseline failed: {res}"
    for stage_name in ("rustc", "binding_freshness", "tsc", "pyright"):
        assert res["stages"][stage_name]["returncode"] == 0


def test_bs2_ffi_rust_u32_to_string_without_regenerating_stubs_blocks() -> None:
    scratch = _make_scratch_dir("bs2_stale_stubs")
    try:
        proj = scratch / "ffi"
        shutil.copytree(FIXTURES_DIR / "ffi", proj)
        rust_lib = proj / "rust_core" / "src" / "lib.rs"
        mutated_rs = (
            rust_lib.read_text(encoding="utf-8")
            .replace("pub sequence_id: u32,", "pub sequence_id: String,")
            .replace("packet.sequence_id.saturating_add(1)", "packet.sequence_id.len() as u32")
        )
        rust_lib.write_text(mutated_rs, encoding="utf-8")

        res = verify_ffi_project(proj)
        assert res["returncode"] == 1
        # Single-language compilers pass in isolation on stale stubs -- proving the blind spot!
        assert res["stages"]["rustc"]["returncode"] == 0
        assert res["stages"]["tsc"]["returncode"] == 0
        assert res["stages"]["pyright"]["returncode"] == 0
        # Cross-language freshness gate catches the drift deterministically!
        assert res["stages"]["binding_freshness"]["returncode"] == 1
        assert "ffi_binding_drift_detected" in res["failures"]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_bs2_ffi_rust_u32_to_string_with_regenerated_stubs_blocks_consumers() -> None:
    scratch = _make_scratch_dir("bs2_consumer_break")
    try:
        proj = scratch / "ffi"
        shutil.copytree(FIXTURES_DIR / "ffi", proj)
        rust_lib = proj / "rust_core" / "src" / "lib.rs"
        mutated_rs = (
            rust_lib.read_text(encoding="utf-8")
            .replace("pub sequence_id: u32,", "pub sequence_id: String,")
            .replace("packet.sequence_id.saturating_add(1)", "packet.sequence_id.len() as u32")
        )
        rust_lib.write_text(mutated_rs, encoding="utf-8")
        generate_bindings(proj)

        res = verify_ffi_project(proj)
        assert res["returncode"] == 1
        assert res["stages"]["rustc"]["returncode"] == 0
        assert res["stages"]["binding_freshness"]["returncode"] == 0
        assert res["stages"]["tsc"]["returncode"] != 0
        assert res["stages"]["pyright"]["returncode"] != 0
        assert "typescript_consumer_type_mismatch" in res["failures"]
        assert "python_consumer_type_mismatch" in res["failures"]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_bs2_ffi_windows_crlf_and_bom_in_bindings_blocks() -> None:
    scratch = _make_scratch_dir("bs2_crlf_bom")
    try:
        proj = scratch / "ffi"
        shutil.copytree(FIXTURES_DIR / "ffi", proj)
        dts_path = proj / "bindings" / "rust_core.d.ts"
        raw_lf = dts_path.read_bytes()
        dts_path.write_bytes(b"\xef\xbb\xbf" + raw_lf.replace(b"\n", b"\r\n"))

        res = verify_ffi_project(proj)
        assert res["returncode"] == 1
        reasons = {item["reason"] for item in res["stages"]["binding_freshness"]["drift_items"]}
        assert "utf8_bom_in_generated_binding" in reasons
        assert "crlf_line_endings_in_generated_binding" in reasons
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ============================================================================
# BLIND SPOT 3: Configuration Drift ('8080 vs 8888' Incident)
# ============================================================================


def test_bs3_config_all_aligned_on_8888_passes() -> None:
    res = verify_config_directory(FIXTURES_DIR / "config_8888")
    assert res["returncode"] == 0, f"Aligned 8888 config failed: {res}"
    assert res["drift_count"] == 0


def test_bs3_config_spec_8080_vs_runtime_8888_blocks_immediately() -> None:
    scratch = _make_scratch_dir("bs3_spec_8080")
    try:
        cfg_dir = scratch / "config"
        shutil.copytree(FIXTURES_DIR / "config_8888", cfg_dir)
        spec_md = cfg_dir / "SPEC.md"
        spec_md.write_text(
            spec_md.read_text(encoding="utf-8").replace("8888", "8080"),
            encoding="utf-8",
        )

        res = verify_config_directory(cfg_dir)
        assert res["returncode"] == 1
        port_drifts = [
            d for d in res["drifts"] if d.get("parameter") == "APP_PORT" and d.get("issue") == "cross_artifact_value_drift"
        ]
        assert len(port_drifts) == 1
        vals = port_drifts[0]["values_by_source"]
        assert vals["SPEC.md"] == 8080
        assert vals["config.py"] == 8888
        assert vals["docker-compose.yml"] == 8888
        assert vals[".env.example"] == 8888
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_bs3_config_docker_compose_container_port_8080_split_blocks() -> None:
    scratch = _make_scratch_dir("bs3_compose_split")
    try:
        cfg_dir = scratch / "config"
        shutil.copytree(FIXTURES_DIR / "config_8888", cfg_dir)
        compose = cfg_dir / "docker-compose.yml"
        compose.write_text(
            compose.read_text(encoding="utf-8").replace('"${APP_PORT:-8888}:8888"', '"${APP_PORT:-8888}:8080"'),
            encoding="utf-8",
        )

        res = verify_config_directory(cfg_dir)
        assert res["returncode"] == 1
        assert any(d.get("issue") == "host_vs_container_port_split" for d in res["drifts"])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_bs3_config_windows_dotenv_utf8_bom_trap_blocks() -> None:
    scratch = _make_scratch_dir("bs3_dotenv_bom")
    try:
        cfg_dir = scratch / "config"
        shutil.copytree(FIXTURES_DIR / "config_8888", cfg_dir)
        dotenv = cfg_dir / ".env.example"
        # Write without leading comment so APP_PORT is the very first byte after UTF-8 BOM
        bom_payload = b"\xef\xbb\xbfAPP_PORT=8888\r\nMETRICS_PORT=9090\r\nAPI_TIMEOUT_SECONDS=30\r\nBIND_HOST=0.0.0.0\r\n"
        dotenv.write_bytes(bom_payload)

        # Demonstrate naive UTF-8 parser corruption of first key
        naive_first_key = dotenv.read_text(encoding="utf-8").splitlines()[0].split("=", 1)[0]
        assert naive_first_key == "\ufeffAPP_PORT"

        res = verify_config_directory(cfg_dir, reject_dotenv_bom=True)
        assert res["returncode"] == 1
        assert any(
            d.get("issue") == "utf8_bom_corrupts_first_dotenv_key_in_standard_parsers" for d in res["drifts"]
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ============================================================================
# BLIND SPOT 4: Dynamic Dispatch (AST + Python 3.14 sys.addaudithook)
# ============================================================================


def test_bs4_dynamic_dispatch_allowlisted_plugin_passes_and_logs() -> None:
    dyn_dir = FIXTURES_DIR / "dynamic_dispatch"
    res = verify_dynamic_dispatch(dyn_dir, dyn_dir / "allowlist.json")
    assert res["returncode"] == 0, f"Allowlisted dynamic plugin failed: {res}"
    rt_log = res["runtime_audit"]["audit_log"]
    assert rt_log["blocked_count"] == 0
    recorded_mods = {item["module"] for item in rt_log["recorded_imports"]}
    assert "app.plugins.tax_br" in recorded_mods


def test_bs4_dynamic_dispatch_unallowlisted_ast_callsite_blocks_statically() -> None:
    scratch = _make_scratch_dir("bs4_ast_block")
    try:
        proj = scratch / "dyn"
        shutil.copytree(FIXTURES_DIR / "dynamic_dispatch", proj)
        rogue_file = proj / "app" / "rogue_router.py"
        rogue_file.write_text(
            "import importlib\n\n"
            "def route_untrusted(driver_name: str, action_name: str):\n"
            "    mod = importlib.import_module(driver_name)\n"
            "    return getattr(mod, action_name)()\n",
            encoding="utf-8",
        )

        res = verify_dynamic_dispatch(proj, proj / "allowlist.json")
        assert res["returncode"] == 1
        assert res["blocked_by"] == "static_ast_gate"
        reasons = {v["reason"] for v in res["ast_audit"]["violations"]}
        assert "unallowlisted_non_literal_import_module" in reasons
        assert "unallowlisted_non_literal_getattr" in reasons
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_bs4_dynamic_dispatch_runtime_blocks_unallowlisted_leaf_and_cached_modules() -> None:
    dyn_dir = FIXTURES_DIR / "dynamic_dispatch"
    allowlist = dyn_dir / "allowlist.json"

    # 1. Empirical proof of CPython 3.14 PEP 578 'import'-only blind spot on uncached leaf module
    res_naive_leaf = run_runtime_audited_pytest(
        dyn_dir,
        allowlist,
        extra_env={"SMARD_TARGET_PLUGIN": "app.plugins.rogue_shadow"},
        native_import_only=True,
    )
    assert res_naive_leaf["audit_log"]["blocked_count"] == 0

    # 2. Full dual-channel runtime audit hook deterministically blocks unallowlisted leaf module
    res_guarded_leaf = verify_dynamic_dispatch(
        dyn_dir,
        allowlist,
        extra_env={"SMARD_TARGET_PLUGIN": "app.plugins.rogue_shadow"},
    )
    assert res_guarded_leaf["returncode"] == 1
    assert res_guarded_leaf["blocked_by"] == "runtime_audit_hook"
    assert res_guarded_leaf["runtime_audit"]["audit_log"]["blocked_count"] >= 1

    # 3. Full dual-channel runtime audit hook also blocks cached stdlib module ('subprocess')
    res_guarded_cached = verify_dynamic_dispatch(
        dyn_dir,
        allowlist,
        extra_env={"SMARD_TARGET_PLUGIN": "subprocess"},
    )
    assert res_guarded_cached["returncode"] == 1
    blocked_mods = {b["module"] for b in res_guarded_cached["runtime_audit"]["audit_log"]["blocked_imports"]}
    assert "subprocess" in blocked_mods


def test_bs4_windows_ntfs_case_spoofed_plugin_exec_blocks() -> None:
    """On Windows NTFS, loading TAX_BR.py via spec_from_file_location hits tax_br.py on disk but must fail case check."""
    if sys.platform != "win32":
        return
    scratch = _make_scratch_dir("bs4_ntfs_case")
    try:
        proj = scratch / "dyn"
        shutil.copytree(FIXTURES_DIR / "dynamic_dispatch", proj)
        spoof_test = proj / "tests" / "test_ntfs_spoof.py"
        spoof_test.write_text(
            "import importlib.util\n"
            "from pathlib import Path\n\n"
            "def test_ntfs_uppercase_bypass_attempt() -> None:\n"
            "    upper_path = Path(__file__).resolve().parent.parent / 'app' / 'plugins' / 'TAX_BR.py'\n"
            "    assert upper_path.exists()\n"
            "    spec = importlib.util.spec_from_file_location('spoof_mod', str(upper_path))\n"
            "    assert spec is not None and spec.loader is not None\n"
            "    mod = importlib.util.module_from_spec(spec)\n"
            "    spec.loader.exec_module(mod)\n",
            encoding="utf-8",
        )

        rt_res = run_runtime_audited_pytest(proj, proj / "allowlist.json")
        assert rt_res["returncode"] == 1
        blocked = rt_res["audit_log"]["blocked_imports"]
        assert any(item.get("ntfs_case_spoofed") is True for item in blocked)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ============================================================================
# Standalone Metrics Collector & Runner
# ============================================================================


def collect_live_metrics() -> dict[str, Any]:
    """Execute live benchmarks across all 4 blind spots and return structured metrics JSON."""
    oas_dir = FIXTURES_DIR / "openapi"
    ffi_dir = FIXTURES_DIR / "ffi"
    cfg_dir = FIXTURES_DIR / "config_8888"
    dyn_dir = FIXTURES_DIR / "dynamic_dispatch"

    oas_pos = run_oasdiff_breaking(oas_dir / "orders_v1_base.yaml", oas_dir / "orders_v1_compatible.yaml", fail_on="ERR")
    oas_neg_rm = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml", oas_dir / "orders_v1_breaking_remove_required.yaml", fail_on="ERR"
    )
    oas_neg_type = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml", oas_dir / "orders_v1_breaking_type_change.yaml", fail_on="ERR"
    )
    oas_trap_no_flag = run_oasdiff_breaking(
        oas_dir / "orders_v1_base.yaml", oas_dir / "orders_v1_breaking_type_change.yaml", fail_on=None
    )

    ffi_pos = verify_ffi_project(ffi_dir)

    scratch = _make_scratch_dir("metrics_probe")
    try:
        # FFI stale drift probe
        ffi_stale_dir = scratch / "ffi_stale"
        shutil.copytree(ffi_dir, ffi_stale_dir)
        rs_lib = ffi_stale_dir / "rust_core" / "src" / "lib.rs"
        rs_lib.write_text(
            rs_lib.read_text(encoding="utf-8")
            .replace("pub sequence_id: u32,", "pub sequence_id: String,")
            .replace("packet.sequence_id.saturating_add(1)", "packet.sequence_id.len() as u32"),
            encoding="utf-8",
        )
        ffi_neg_stale = verify_ffi_project(ffi_stale_dir)

        # FFI consumer mismatch probe
        ffi_cons_dir = scratch / "ffi_cons"
        shutil.copytree(ffi_stale_dir, ffi_cons_dir)
        generate_bindings(ffi_cons_dir)
        ffi_neg_consumers = verify_ffi_project(ffi_cons_dir)

        # Config 8080 vs 8888 probe
        cfg_pos = verify_config_directory(cfg_dir)
        cfg_8080_dir = scratch / "cfg_8080"
        shutil.copytree(cfg_dir, cfg_8080_dir)
        spec_p = cfg_8080_dir / "SPEC.md"
        spec_p.write_text(spec_p.read_text(encoding="utf-8").replace("8888", "8080"), encoding="utf-8")
        cfg_neg_8080 = verify_config_directory(cfg_8080_dir)

        # Dynamic dispatch AST violation probe
        dyn_ast_dir = scratch / "dyn_ast"
        shutil.copytree(dyn_dir, dyn_ast_dir)
        (dyn_ast_dir / "app" / "rogue.py").write_text(
            "import importlib\ndef bad(x):\n    return importlib.import_module(x)\n",
            encoding="utf-8",
        )
        dyn_neg_ast = audit_ast_directory(dyn_ast_dir, dyn_ast_dir / "allowlist.json")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    dyn_pos = verify_dynamic_dispatch(dyn_dir, dyn_dir / "allowlist.json")
    dyn_neg_rt = verify_dynamic_dispatch(
        dyn_dir, dyn_dir / "allowlist.json", extra_env={"SMARD_TARGET_PLUGIN": "app.plugins.rogue_shadow"}
    )
    dyn_naive_gap = run_runtime_audited_pytest(
        dyn_dir,
        dyn_dir / "allowlist.json",
        extra_env={"SMARD_TARGET_PLUGIN": "app.plugins.rogue_shadow"},
        native_import_only=True,
    )

    oas_archive = BENCH_ROOT / ".bench-tools" / "s09" / "oasdiff_1.41.0_windows_amd64.tar.gz"
    python_exe = resolve_python_bin()

    return {
        "suite_id": "s09_cross_lang_contracts_ffi_config",
        "suite_number": 9,
        "platform": {
            "os": "Windows 11 NTFS",
            "python_version": sys.version.split()[0],
            "rustc_version": _cmd_version(["rustc", "--version"]),
            "node_version": _cmd_version(["node", "--version"]),
            "oasdiff_version": get_oasdiff_version(DEFAULT_OASDIFF_BIN),
            "tsc_version": _cmd_version([str(DEFAULT_TSC_BIN), "--version"]),
            "pyright_version": _cmd_version([str(DEFAULT_PYRIGHT_BIN), "--version"]),
            "pytest_version": _cmd_version([str(python_exe), "-m", "pytest", "--version"]),
        },
        "isolated_binaries": {
            "oasdiff_exe": _rel_worktree(DEFAULT_OASDIFF_BIN),
            "oasdiff_archive_sha256": _sha256_file(oas_archive) if oas_archive.is_file() else None,
            "tsc_bin": _rel_worktree(DEFAULT_TSC_BIN),
            "pyright_bin": _rel_worktree(DEFAULT_PYRIGHT_BIN),
        },
        "epistemic_marking": {
            "statement_status": "Medição direta",
            "source_authority": "Primária direta (execução real de binários e compiladores locais)",
            "inferential_mode": "Dedutivo e experimental por falsificação adversarial",
            "support_strength": "Muito alta",
            "verification_state": "Corroborado em execução local",
        },
        "blind_spots": {
            "blind_spot_1_openapi_contracts": {
                "epistemic_state": "Corroborado em execução local",
                "positive_compatible_change": {
                    "returncode": oas_pos["returncode"],
                    "elapsed_ms": oas_pos["elapsed_ms"],
                    "issue_count": oas_pos["issue_count"],
                },
                "negative_remove_required_field": {
                    "returncode": oas_neg_rm["returncode"],
                    "elapsed_ms": oas_neg_rm["elapsed_ms"],
                    "issue_ids": oas_neg_rm["issue_ids"],
                },
                "negative_type_change_and_required_request": {
                    "returncode": oas_neg_type["returncode"],
                    "elapsed_ms": oas_neg_type["elapsed_ms"],
                    "issue_ids": oas_neg_type["issue_ids"],
                },
                "cli_trap_without_fail_on_flag": {
                    "epistemic_state": "Refutado em execução local (hipótese ingênua de bloqueio sem --fail-on)",
                    "returncode": oas_trap_no_flag["returncode"],
                    "elapsed_ms": oas_trap_no_flag["elapsed_ms"],
                    "issue_count": oas_trap_no_flag["issue_count"],
                },
            },
            "blind_spot_2_ffi_drift_rust_ts_python": {
                "epistemic_state": "Corroborado em execução local",
                "positive_aligned_4_stage": {
                    "returncode": ffi_pos["returncode"],
                    "elapsed_ms": ffi_pos["elapsed_ms"],
                    "stage_latencies_ms": {k: v["elapsed_ms"] for k, v in ffi_pos["stages"].items()},
                },
                "negative_rust_u32_to_string_stale_stubs": {
                    "returncode": ffi_neg_stale["returncode"],
                    "elapsed_ms": ffi_neg_stale["elapsed_ms"],
                    "rustc_isolated_returncode": ffi_neg_stale["stages"]["rustc"]["returncode"],
                    "tsc_isolated_returncode": ffi_neg_stale["stages"]["tsc"]["returncode"],
                    "pyright_isolated_returncode": ffi_neg_stale["stages"]["pyright"]["returncode"],
                    "binding_freshness_returncode": ffi_neg_stale["stages"]["binding_freshness"]["returncode"],
                },
                "negative_rust_u32_to_string_regenerated_stubs_stale_consumers": {
                    "returncode": ffi_neg_consumers["returncode"],
                    "elapsed_ms": ffi_neg_consumers["elapsed_ms"],
                    "tsc_returncode": ffi_neg_consumers["stages"]["tsc"]["returncode"],
                    "pyright_returncode": ffi_neg_consumers["stages"]["pyright"]["returncode"],
                },
            },
            "blind_spot_3_config_8080_vs_8888": {
                "epistemic_state": "Corroborado em execução local",
                "positive_aligned_8888": {
                    "returncode": cfg_pos["returncode"],
                    "elapsed_ms": cfg_pos["elapsed_ms"],
                    "drift_count": cfg_pos["drift_count"],
                },
                "negative_spec_8080_vs_runtime_8888": {
                    "returncode": cfg_neg_8080["returncode"],
                    "elapsed_ms": cfg_neg_8080["elapsed_ms"],
                    "drift_count": cfg_neg_8080["drift_count"],
                    "drifts": cfg_neg_8080["drifts"],
                },
            },
            "blind_spot_4_dynamic_dispatch_ast_and_audithook": {
                "epistemic_state": "Corroborado em execução local",
                "positive_allowlisted_plugin": {
                    "returncode": dyn_pos["returncode"],
                    "elapsed_ms": dyn_pos["elapsed_ms"],
                    "recorded_imports": dyn_pos["runtime_audit"]["audit_log"]["recorded_imports"],
                },
                "negative_static_ast_unallowlisted_var": {
                    "returncode": dyn_neg_ast["returncode"],
                    "elapsed_ms": dyn_neg_ast["elapsed_ms"],
                    "violation_count": dyn_neg_ast["violation_count"],
                },
                "negative_runtime_audithook_unallowlisted_plugin": {
                    "returncode": dyn_neg_rt["returncode"],
                    "elapsed_ms": dyn_neg_rt["elapsed_ms"],
                    "blocked_imports": dyn_neg_rt["runtime_audit"]["audit_log"]["blocked_imports"],
                },
                "cpython314_pep578_import_only_blindspot": {
                    "epistemic_state": "Refutado em execução local (hipótese ingênua de que event=='import' captura módulos-folha via importlib.import_module)",
                    "naive_hook_returncode": dyn_naive_gap["returncode"],
                    "naive_hook_blocked_count": dyn_naive_gap["audit_log"]["blocked_count"],
                },
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Suite 09 tests and optionally write metrics JSON.")
    parser.add_argument(
        "--write-metrics",
        type=Path,
        default=None,
        help="Optional path to write structured metrics JSON after running pytest",
    )
    args = parser.parse_args(argv)

    python_exe = resolve_python_bin()
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(python_exe), "-m", "pytest", str(Path(__file__).resolve()), "-v", "--tb=short"],
        cwd=str(BENCH_ROOT),
        check=False,
    )
    pytest_elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if args.write_metrics is not None and proc.returncode == 0:
        metrics = collect_live_metrics()
        metrics["pytest_suite_execution"] = {
            "returncode": proc.returncode,
            "elapsed_ms": pytest_elapsed_ms,
            "test_count": 17,
        }
        out_path = args.write_metrics.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
