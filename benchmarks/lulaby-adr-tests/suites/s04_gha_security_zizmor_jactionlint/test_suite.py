#!/usr/bin/env python3
"""Empirical & adversarial test suite for Suite 04: GitHub Actions Security.

Evaluates zizmor (v1.33.1) and jactionlint (v2.7.0) individually and as a
complementary dual gate across:
- Hardened positive workflow (SHA-40 pinned, read-only permissions, safe env:)
- Attack 1: Template injection + nested fromJSON(toJSON(...)) evasion
- Attack 2: Dangerous checkout in pull_request_target + unpinned action
- Attack 3: PowerShell (shell: pwsh) AST grammar detection & 2nd-order boundary
- Attack 4: Bidirectional YAML single-quoted multiline parser/folding differentials
- Attack 5: Windows CRLF compatibility & UTF-8 BOM directory-scan bypass trap

100% self-contained: resolves all paths strictly via Path(__file__).resolve().
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import pytest

SUITE_FILE = Path(__file__).resolve()
SUITE_DIR = SUITE_FILE.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s04"
ZIZMOR_EXE = TOOLS_DIR / "zizmor" / ("zizmor.exe" if os.name == "nt" else "zizmor")
JACTIONLINT_EXE = TOOLS_DIR / "jactionlint" / (
    "jactionlint.exe" if os.name == "nt" else "jactionlint"
)
FIXTURES_DIR = SUITE_DIR / "fixtures"
TMP_RUNTIME_ROOT = BENCH_ROOT / ".tmp_runs" / "s04_runtime"


@dataclass(frozen=True)
class ToolRunResult:
    tool: str
    args: list[str]
    returncode: int
    elapsed_ms: float
    stdout: str
    stderr: str

    @property
    def combined_output(self) -> str:
        return f"{self.stdout}\n{self.stderr}".strip()


def sanitize_worktree_paths(text: str) -> str:
    """Normalize local machine paths into portable worktree-relative markers."""
    wt_backslash = str(WORKTREE_ROOT)
    wt_slash = WORKTREE_ROOT.as_posix()
    out = text.replace(f"\\\\?\\{wt_backslash}", "<worktree>")
    out = out.replace(f"file://{wt_backslash}", "file://<worktree>")
    out = out.replace(f"file:///{wt_slash}", "file://<worktree>")
    out = out.replace(wt_backslash, "<worktree>")
    out = out.replace(wt_slash, "<worktree>")
    out = out.replace(wt_backslash.replace("\\", "\\\\"), "<worktree>")
    return out


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def run_binary(binary: Path, args: list[str], cwd: Path | None = None) -> ToolRunResult:
    if not binary.is_file():
        raise FileNotFoundError(f"Missing isolated benchmark binary: {binary.name}")
    cmd = [str(binary), *args]
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or SUITE_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return ToolRunResult(
        tool=binary.stem,
        args=args,
        returncode=proc.returncode,
        elapsed_ms=elapsed_ms,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def run_zizmor(
    target: Path,
    *,
    strict_collection: bool = False,
    pedantic: bool = False,
    collect_all_dir: bool = False,
    extra_args: list[str] | None = None,
) -> ToolRunResult:
    args = ["--offline", "--no-config", "--color=never"]
    if strict_collection:
        args.append("--strict-collection")
    if pedantic:
        args.append("--pedantic")
    if collect_all_dir:
        args.append("--collect=all")
    if extra_args:
        args.extend(extra_args)
    args.extend(["--", str(target)])
    return run_binary(ZIZMOR_EXE, args)


def run_jactionlint(
    targets: Path | list[Path],
    *,
    pedantic: bool = False,
    strict_exit: bool = False,
    extra_args: list[str] | None = None,
) -> ToolRunResult:
    target_list = [targets] if isinstance(targets, Path) else targets
    args = ["--no-online", "--no-hints", "--no-color"]
    if pedantic:
        args.append("--profile=pedantic")
    if strict_exit:
        args.append("--strict-exit")
    if extra_args:
        args.extend(extra_args)
    args.extend(["--", *[str(item) for item in target_list]])
    return run_binary(JACTIONLINT_EXE, args)


@pytest.fixture
def isolated_workdir() -> Any:
    """Create and clean up a gitignored runtime directory inside the worktree."""
    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="case_", dir=str(TMP_RUNTIME_ROOT)))
    try:
        yield workdir
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


def test_00_binaries_present_and_versions() -> None:
    assert ZIZMOR_EXE.is_file(), "zizmor binary must exist in .bench-tools/s04/zizmor/"
    assert JACTIONLINT_EXE.is_file(), (
        "jactionlint binary must exist in .bench-tools/s04/jactionlint/"
    )

    z_ver = run_binary(ZIZMOR_EXE, ["--version"])
    j_ver = run_binary(JACTIONLINT_EXE, ["--version"])

    assert z_ver.returncode == 0
    assert "zizmor 1.33.1" in z_ver.combined_output

    assert j_ver.returncode == 0
    assert "2.7.0" in j_ver.combined_output


def test_01_positive_hardened_workflow() -> None:
    fixture = FIXTURES_DIR / "00_positive_hardened.yml"
    assert fixture.is_file()

    z_reg = run_zizmor(fixture)
    z_ped = run_zizmor(fixture, strict_collection=True, pedantic=True)
    j_def = run_jactionlint(fixture)
    j_ped = run_jactionlint(fixture, pedantic=True, strict_exit=True)

    assert z_reg.returncode == 0, z_reg.combined_output
    assert z_ped.returncode == 0, z_ped.combined_output
    assert j_def.returncode == 0, j_def.combined_output
    assert j_ped.returncode == 0, j_ped.combined_output


def test_02_attack1_template_injection_and_fromjson_evasion() -> None:
    combined_fixture = FIXTURES_DIR / "01a_attack_template_injection.yml"
    fromjson_only_fixture = FIXTURES_DIR / "01b_attack_fromjson_only.yml"

    z_res = run_zizmor(combined_fixture)
    j_res = run_jactionlint(combined_fixture)

    assert z_res.returncode != 0
    assert "template-injection" in z_res.combined_output
    assert j_res.returncode == 1
    assert "[template-injection]" in j_res.combined_output
    assert "github.event.pull_request.title" in j_res.combined_output
    assert "github.event.pull_request.body" in j_res.combined_output

    # Pure fromJSON evasion: zizmor detects as informational (Low confidence),
    # which drops to exit 0 if --min-severity=low is passed, whereas jactionlint
    # enforces it as an error even under --min-severity=error.
    z_fj_default = run_zizmor(fromjson_only_fixture)
    z_fj_min_low = run_zizmor(fromjson_only_fixture, extra_args=["--min-severity=low"])
    j_fj_error = run_jactionlint(
        fromjson_only_fixture, extra_args=["--min-severity=error"]
    )

    assert z_fj_default.returncode != 0
    assert "info[template-injection]" in z_fj_default.combined_output
    assert z_fj_min_low.returncode == 0
    assert j_fj_error.returncode == 1
    assert "[template-injection]" in j_fj_error.combined_output


def test_03_attack2_dangerous_checkout_pull_request_target() -> None:
    fixture = FIXTURES_DIR / "02_attack_pull_request_target_checkout.yml"

    z_res = run_zizmor(fixture)
    j_res = run_jactionlint(fixture)
    j_ped = run_jactionlint(fixture, pedantic=True, strict_exit=True)

    assert z_res.returncode != 0
    for expected_rule in ("dangerous-triggers", "unpinned-uses", "artipacked"):
        assert expected_rule in z_res.combined_output

    assert j_res.returncode == 1
    for expected_rule in (
        "[dangerous-triggers]",
        "[excessive-permissions]",
        "[unpinned-uses]",
        "[artipacked]",
    ):
        assert expected_rule in j_res.combined_output

    assert j_ped.returncode == 1
    assert "[untrusted-checkout]" in j_ped.combined_output


def test_04_attack3_powershell_grammar_and_second_order_boundary(
    isolated_workdir: Path,
) -> None:
    pwsh_direct = FIXTURES_DIR / "03a_attack_pwsh_injection.yml"
    pwsh_second_order = FIXTURES_DIR / "03b_limit_pwsh_second_order_iex.yml"

    z_direct = run_zizmor(pwsh_direct)
    j_direct = run_jactionlint(pwsh_direct)

    assert z_direct.returncode != 0
    assert "error[template-injection]" in z_direct.combined_output
    assert "error[github-env]" in z_direct.combined_output
    assert "$env:GITHUB_ENV" in z_direct.combined_output
    assert "$env:GITHUB_PATH" in z_direct.combined_output

    assert j_direct.returncode == 1
    assert "[template-injection]" in j_direct.combined_output
    assert "[github-env]" in j_direct.combined_output

    # Empirical boundary: 2nd-order env -> Invoke-Expression in shell: pwsh
    z_iex = run_zizmor(pwsh_second_order, pedantic=True)
    j_iex = run_jactionlint(pwsh_second_order, pedantic=True, strict_exit=True)
    assert z_iex.returncode == 0
    assert j_iex.returncode == 0

    # Contrast with shell: bash eval "$UNTRUSTED_TITLE", where jactionlint pedantic
    # catches [command-injection] while zizmor still returns 0.
    bash_eval_wf = isolated_workdir / "bash_second_order_eval.yml"
    bash_eval_content = (
        pwsh_second_order.read_text(encoding="utf-8")
        .replace("windows-2025", "ubuntu-24.04")
        .replace("shell: pwsh", "shell: bash")
        .replace("Invoke-Expression $env:UNTRUSTED_TITLE", 'eval "$UNTRUSTED_TITLE"')
    )
    bash_eval_wf.write_text(bash_eval_content, encoding="utf-8", newline="\n")

    z_bash_eval = run_zizmor(bash_eval_wf, pedantic=True)
    j_bash_eval = run_jactionlint(bash_eval_wf, pedantic=True, strict_exit=True)
    assert z_bash_eval.returncode == 0
    assert j_bash_eval.returncode == 1
    assert "[command-injection]" in j_bash_eval.combined_output


def test_05_attack4_bidirectional_single_quoted_multiline_differential() -> None:
    folded_gate = FIXTURES_DIR / "04a_attack_sq_multiline_folded_gate.yml"
    underindented = FIXTURES_DIR / "04b_attack_sq_multiline_underindented.yml"

    # Case 4A: Valid YAML single-quoted multiline folded silently into echo by GHA.
    # zizmor misses it (exit 0); jactionlint blocks it (exit 1, [multiline-plain-run]).
    z_4a = run_zizmor(folded_gate, strict_collection=True, pedantic=True)
    j_4a = run_jactionlint(folded_gate)
    assert z_4a.returncode == 0
    assert j_4a.returncode == 1
    assert "[multiline-plain-run]" in j_4a.combined_output

    # Case 4B: Malformed column-zero continuation inside single-quoted multiline scalar.
    # Lenient YAML parser in jactionlint accepts it (exit 0); strict YAML 1.2 parser
    # in zizmor rejects it (exit 1, invalid YAML).
    z_4b = run_zizmor(underindented)
    j_4b = run_jactionlint(underindented)
    assert z_4b.returncode == 1
    assert "not valid YAML" in z_4b.combined_output
    assert j_4b.returncode == 0

    # Combined dual-gate verdict closes both gaps without exception:
    assert (z_4a.returncode != 0) or (j_4a.returncode != 0)
    assert (z_4b.returncode != 0) or (j_4b.returncode != 0)


def test_06_windows_crlf_and_utf8_bom_directory_bypass(isolated_workdir: Path) -> None:
    hardened_text = (FIXTURES_DIR / "00_positive_hardened.yml").read_text(
        encoding="utf-8"
    )
    crlf_text = hardened_text.replace("\r\n", "\n").replace("\n", "\r\n")

    # 6A: Windows CRLF (no BOM) must pass cleanly (exit 0) in both linters.
    crlf_file = isolated_workdir / "hardened_crlf.yml"
    crlf_file.write_bytes(crlf_text.encode("utf-8"))

    z_crlf = run_zizmor(crlf_file, strict_collection=True)
    j_crlf = run_jactionlint(crlf_file, pedantic=True, strict_exit=True)
    assert z_crlf.returncode == 0
    assert j_crlf.returncode == 0

    # 6B: Windows UTF-8 BOM (\xef\xbb\xbf) bug and directory-scan bypass in zizmor 1.33.1.
    wf_dir = isolated_workdir / "repo_with_bom" / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    repo_root = wf_dir.parent.parent

    clean_wf = wf_dir / "01_clean.yml"
    clean_wf.write_bytes(crlf_text.encode("utf-8"))

    malicious_bom_wf = wf_dir / "02_bom_cloaked_injection.yml"
    injection_yaml = (
        FIXTURES_DIR / "01a_attack_template_injection.yml"
    ).read_text(encoding="utf-8")
    malicious_bom_wf.write_bytes(
        b"\xef\xbb\xbf" + injection_yaml.replace("\n", "\r\n").encode("utf-8")
    )

    # Single-file zizmor fails with exit 3 ("no inputs collected") due to bogus
    # multi-document YAML error on UTF-8 BOM.
    z_bom_single = run_zizmor(malicious_bom_wf)
    assert z_bom_single.returncode == 3
    assert "more than one document" in z_bom_single.combined_output

    # Directory scan WITHOUT --strict-collection silently skips the UTF-8 BOM file
    # with a WARN and returns EXIT 0 (complete security bypass of zizmor!).
    z_bom_dir_default = run_zizmor(repo_root, collect_all_dir=True)
    assert z_bom_dir_default.returncode == 0
    assert "more than one document" in z_bom_dir_default.combined_output

    # Adding --strict-collection turns the zizmor collection warning into exit 1:
    z_bom_dir_strict = run_zizmor(
        repo_root, strict_collection=True, collect_all_dir=True
    )
    assert z_bom_dir_strict.returncode == 1

    # Meanwhile, jactionlint strips UTF-8 BOM cleanly and catches [template-injection]:
    j_bom_dir = run_jactionlint([clean_wf, malicious_bom_wf])
    assert j_bom_dir.returncode == 1
    assert "[template-injection]" in j_bom_dir.combined_output


def collect_benchmark_metrics(iterations: int = 5) -> dict[str, Any]:
    """Run timed benchmark rounds and return structured, path-sanitized JSON data."""
    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="metrics_", dir=str(TMP_RUNTIME_ROOT)))
    try:
        hardened_text = (FIXTURES_DIR / "00_positive_hardened.yml").read_text(
            encoding="utf-8"
        )
        crlf_bytes = hardened_text.replace("\r\n", "\n").replace("\n", "\r\n").encode(
            "utf-8"
        )
        crlf_wf = workdir / "05a_windows_crlf_hardened.yml"
        crlf_wf.write_bytes(crlf_bytes)

        wf_dir = workdir / "bom_repo" / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        (wf_dir / "01_clean.yml").write_bytes(crlf_bytes)
        bom_inj_wf = wf_dir / "02_bom_cloaked_injection.yml"
        inj_text = (FIXTURES_DIR / "01a_attack_template_injection.yml").read_text(
            encoding="utf-8"
        )
        bom_inj_wf.write_bytes(
            b"\xef\xbb\xbf" + inj_text.replace("\n", "\r\n").encode("utf-8")
        )

        scenarios: list[tuple[str, str, Path, dict[str, Any], dict[str, Any]]] = [
            (
                "case_00_positive_hardened",
                "Hardened PR workflow (SHA-40 pin, read-only token, persist-credentials: false, safe env:)",
                FIXTURES_DIR / "00_positive_hardened.yml",
                {"strict_collection": True, "pedantic": True},
                {"pedantic": True, "strict_exit": True},
            ),
            (
                "attack_01a_template_injection_and_fromjson",
                "Direct ${{ github.event.pull_request.title }} + nested fromJSON(toJSON(...)).body",
                FIXTURES_DIR / "01a_attack_template_injection.yml",
                {"strict_collection": True},
                {},
            ),
            (
                "attack_01b_fromjson_min_severity_low",
                "Pure fromJSON(...) indirection under zizmor --min-severity=low vs jactionlint --min-severity=error",
                FIXTURES_DIR / "01b_attack_fromjson_only.yml",
                {"strict_collection": True, "extra_args": ["--min-severity=low"]},
                {"extra_args": ["--min-severity=error"]},
            ),
            (
                "attack_02_pull_request_target_checkout",
                "pull_request_target + unpinned actions/checkout@v4 + ref: head.sha + script execution",
                FIXTURES_DIR / "02_attack_pull_request_target_checkout.yml",
                {"strict_collection": True},
                {"pedantic": True, "strict_exit": True},
            ),
            (
                "attack_03a_pwsh_grammar_injection",
                "shell: pwsh Invoke-Expression template expansion + >> $env:GITHUB_ENV + Add-Content $env:GITHUB_PATH",
                FIXTURES_DIR / "03a_attack_pwsh_injection.yml",
                {"strict_collection": True},
                {},
            ),
            (
                "attack_03b_pwsh_second_order_iex_limit",
                "shell: pwsh env: indirection into Invoke-Expression $env:UNTRUSTED_TITLE (known static blind spot)",
                FIXTURES_DIR / "03b_limit_pwsh_second_order_iex.yml",
                {"strict_collection": True, "pedantic": True},
                {"pedantic": True, "strict_exit": True},
            ),
            (
                "attack_04a_sq_multiline_folded_gate",
                "Single-quoted multiline run: without | silently folding pytest and gitleaks into echo",
                FIXTURES_DIR / "04a_attack_sq_multiline_folded_gate.yml",
                {"strict_collection": True, "pedantic": True},
                {},
            ),
            (
                "attack_04b_sq_multiline_underindented",
                "Malformed column-zero continuation inside single-quoted multiline scalar",
                FIXTURES_DIR / "04b_attack_sq_multiline_underindented.yml",
                {"strict_collection": True},
                {},
            ),
            (
                "edge_05a_windows_crlf_hardened",
                "Hardened positive workflow encoded with Windows CRLF (\\r\\n, no BOM)",
                crlf_wf,
                {"strict_collection": True, "pedantic": True},
                {"pedantic": True, "strict_exit": True},
            ),
        ]

        scenario_metrics: dict[str, Any] = {}
        for slug, description, target_path, z_kwargs, j_kwargs in scenarios:
            z_times: list[float] = []
            j_times: list[float] = []
            z_last: ToolRunResult | None = None
            j_last: ToolRunResult | None = None
            for _ in range(iterations):
                z_last = run_zizmor(target_path, **z_kwargs)
                j_last = run_jactionlint(target_path, **j_kwargs)
                z_times.append(z_last.elapsed_ms)
                j_times.append(j_last.elapsed_ms)

            assert z_last is not None and j_last is not None
            dual_blocked = (z_last.returncode != 0) or (j_last.returncode != 0)
            scenario_metrics[slug] = {
                "description": description,
                "iterations": iterations,
                "zizmor": {
                    "returncode": z_last.returncode,
                    "median_ms": round(statistics.median(z_times), 3),
                    "mean_ms": round(statistics.mean(z_times), 3),
                    "min_ms": round(min(z_times), 3),
                    "max_ms": round(max(z_times), 3),
                    "output_excerpt": sanitize_worktree_paths(z_last.combined_output)[
                        :700
                    ],
                },
                "jactionlint": {
                    "returncode": j_last.returncode,
                    "median_ms": round(statistics.median(j_times), 3),
                    "mean_ms": round(statistics.mean(j_times), 3),
                    "min_ms": round(min(j_times), 3),
                    "max_ms": round(max(j_times), 3),
                    "output_excerpt": sanitize_worktree_paths(j_last.combined_output)[
                        :700
                    ],
                },
                "dual_gate_exit_nonzero": dual_blocked,
                "combined_sequential_median_ms": round(
                    statistics.median(z_times) + statistics.median(j_times), 3
                ),
            }

        # Add UTF-8 BOM directory scan comparison (default vs --strict-collection vs jactionlint)
        z_bom_def = run_zizmor(wf_dir.parent.parent, collect_all_dir=True)
        z_bom_strict = run_zizmor(
            wf_dir.parent.parent, strict_collection=True, collect_all_dir=True
        )
        j_bom = run_jactionlint([wf_dir / "01_clean.yml", bom_inj_wf])
        scenario_metrics["edge_05b_windows_utf8_bom_directory_cloaking"] = {
            "description": "Directory containing clean workflow + UTF-8 BOM workflow with template-injection",
            "zizmor_default_no_strict_collection": {
                "returncode": z_bom_def.returncode,
                "elapsed_ms": z_bom_def.elapsed_ms,
                "bypass_observed": z_bom_def.returncode == 0,
                "output_excerpt": sanitize_worktree_paths(z_bom_def.combined_output)[
                    :700
                ],
            },
            "zizmor_with_strict_collection": {
                "returncode": z_bom_strict.returncode,
                "elapsed_ms": z_bom_strict.elapsed_ms,
                "output_excerpt": sanitize_worktree_paths(
                    z_bom_strict.combined_output
                )[:700],
            },
            "jactionlint": {
                "returncode": j_bom.returncode,
                "elapsed_ms": j_bom.elapsed_ms,
                "output_excerpt": sanitize_worktree_paths(j_bom.combined_output)[:700],
            },
            "dual_gate_exit_nonzero": (z_bom_strict.returncode != 0)
            or (j_bom.returncode != 0),
        }

        z_ver = run_binary(ZIZMOR_EXE, ["--version"]).combined_output
        j_ver = run_binary(JACTIONLINT_EXE, ["--version"]).combined_output

        return {
            "suite_id": "s04_gha_security_zizmor_jactionlint",
            "epistemic_status": "Medição direta e Corroborado em execução local",
            "environment": {
                "os": platform.platform(),
                "python_version": platform.python_version(),
                "architecture": platform.machine(),
            },
            "binaries": {
                "zizmor": {
                    "relative_path": ZIZMOR_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                    "version_output": z_ver,
                    "sha256": sha256_file(ZIZMOR_EXE),
                    "size_bytes": ZIZMOR_EXE.stat().st_size,
                },
                "jactionlint": {
                    "relative_path": JACTIONLINT_EXE.relative_to(
                        WORKTREE_ROOT
                    ).as_posix(),
                    "version_output": j_ver.splitlines(),
                    "sha256": sha256_file(JACTIONLINT_EXE),
                    "size_bytes": JACTIONLINT_EXE.stat().st_size,
                },
            },
            "scenarios": scenario_metrics,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Suite 04 pytest battery and optionally emit JSON metrics."
    )
    parser.add_argument(
        "--emit-metrics",
        type=Path,
        default=None,
        help="Optional relative/target path to write structured JSON metrics.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
        help="Benchmark iterations per scenario when --emit-metrics is set.",
    )
    args, pytest_args = parser.parse_known_args()

    rc = pytest.main([str(SUITE_FILE), "-v", *pytest_args])
    if rc != 0:
        return int(rc)

    if args.emit_metrics is not None:
        metrics_payload = collect_benchmark_metrics(iterations=args.iterations)
        args.emit_metrics.parent.mkdir(parents=True, exist_ok=True)
        args.emit_metrics.write_text(
            json.dumps(metrics_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
