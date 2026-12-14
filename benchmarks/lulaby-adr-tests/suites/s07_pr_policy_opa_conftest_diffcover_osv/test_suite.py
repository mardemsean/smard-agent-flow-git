"""Empirical and adversarial verification suite for Suite 07:
OPA capabilities lock, Conftest Rego PR gate, diff-cover hunk-level XML/LCOV gates,
CODEOWNERS ownership enforcement, and differential osv-scanner lockfile scanning on Windows 11.

Run via pytest or directly with python test_suite.py.
All paths are resolved via Path(__file__).resolve() with zero external path dependencies.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

import pytest

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import gate_helpers as gh  # noqa: E402


def _rmtree_ntfs_safe(target: Path) -> None:
    """Remove directory trees containing read-only NTFS .git/objects files on Windows 11."""
    def _onexc(func: Callable[..., Any], fpath: str, _exc: BaseException) -> None:
        os.chmod(fpath, stat.S_IWRITE)
        func(fpath)

    if target.exists():
        shutil.rmtree(target, onexc=_onexc)


@pytest.fixture(scope="module")
def suite_tmp_root() -> Any:
    root = Path(tempfile.mkdtemp(prefix="s07_pytest_"))
    try:
        yield root
    finally:
        _rmtree_ntfs_safe(root)


@pytest.fixture(scope="module")
def fixture_data() -> dict[str, Any]:
    data_path = gh.FIXTURES_DIR / "pr_bundles_and_locks.json"
    return json.loads(data_path.read_text(encoding="utf-8"))


def _init_diffcover_git_repo(repo_dir: Path) -> None:
    """Create a baseline git repo with 27 Python statements (25 covered, 2 uncovered) and TypeScript baseline."""
    _rmtree_ntfs_safe(repo_dir)
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "tests").mkdir(parents=True)
    (repo_dir / "web").mkdir(parents=True)

    for git_args in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.email", "s07-bench@smard.local"],
        ["git", "config", "user.name", "SMard Suite 07"],
        ["git", "config", "core.autocrlf", "false"],
    ):
        res = gh.run_timed(git_args, cwd=repo_dir)
        assert res.returncode == 0, res.stderr

    (repo_dir / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath = ["."]\n',
        encoding="utf-8",
    )
    (repo_dir / "src" / "__init__.py").write_text("", encoding="utf-8")

    # 27 statements on main: 25 executed by baseline test, 2 uncovered sentinel lines.
    # When PR adds 3 statements inside compute_quorum (2 executed, 1 raise ValueError missed):
    # Global coverage = (25 + 2) / (27 + 3) = 27 / 30 = 90.0% exact;
    # Diff hunk coverage = 2 / 3 = 66.67% (66.7%).
    baseline_lines = ["def compute_quorum(votes: int) -> int:"]
    baseline_lines.append("    acc = votes + 1")
    for idx in range(2, 23):
        baseline_lines.append(f"    acc = acc + {idx}")
    baseline_lines.extend(
        [
            "    if votes == -999999:",
            "        acc = 0",
            "        return -1",
            "    return acc",
        ]
    )
    (repo_dir / "src" / "ledger.py").write_text(
        "\n".join(baseline_lines) + "\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "test_ledger.py").write_text(
        "from src.ledger import compute_quorum\n\n"
        "def test_compute_quorum_baseline() -> None:\n"
        "    assert compute_quorum(0) == 253\n",
        encoding="utf-8",
    )
    (repo_dir / "web" / "gate.ts").write_text(
        "export function normalizeQuorum(v: number): number {\n"
        "  const base = Math.max(0, v);\n"
        "  return base;\n"
        "}\n",
        encoding="utf-8",
    )

    assert gh.run_timed(["git", "add", "."], cwd=repo_dir).returncode == 0
    assert (
        gh.run_timed(["git", "commit", "-m", "chore: baseline 27 statements"], cwd=repo_dir).returncode
        == 0
    )


def test_00_toolchain_versions_and_sha256_integrity() -> None:
    assert gh.OPA_EXE.is_file(), "opa.exe missing in .bench-tools/s07"
    assert gh.CONFTEST_EXE.is_file(), "conftest.exe missing in .bench-tools/s07"
    assert gh.OSV_SCANNER_EXE.is_file(), "osv-scanner.exe missing in .bench-tools/s07"
    assert gh.DIFF_COVER_EXE.is_file(), "diff-cover.exe missing in .bench-tools/s07/venv"

    opa_ver = gh.run_timed([gh.OPA_EXE, "version"])
    assert opa_ver.returncode == 0
    assert "Version: 1.23.0" in opa_ver.stdout

    conftest_ver = gh.run_timed([gh.CONFTEST_EXE, "--version"])
    assert conftest_ver.returncode == 0
    assert "Conftest: 0.71.1" in conftest_ver.stdout

    osv_ver = gh.run_timed([gh.OSV_SCANNER_EXE, "--version"])
    assert osv_ver.returncode == 0
    assert "2.7.1" in osv_ver.stdout

    dc_ver = gh.run_timed([gh.DIFF_COVER_EXE, "--version"])
    assert dc_ver.returncode == 0
    assert "diff-cover 11.0.5" in dc_ver.stdout

    # Verify SHA-256 digests against upstream release checksum manifests
    opa_sha_expected = (gh.TOOLS_DIR / "opa_windows_amd64.exe.sha256").read_text(encoding="utf-8").split()[0]
    assert gh.sha256_file(gh.OPA_EXE) == opa_sha_expected

    conftest_sums = (gh.TOOLS_DIR / "checksums.txt").read_text(encoding="utf-8")
    zip_hash = gh.sha256_file(gh.TOOLS_DIR / "conftest_0.71.1_Windows_x86_64.zip")
    assert f"{zip_hash}  conftest_0.71.1_Windows_x86_64.zip" in conftest_sums

    osv_sums = (gh.TOOLS_DIR / "osv-scanner_SHA256SUMS").read_text(encoding="utf-8")
    osv_hash = gh.sha256_file(gh.OSV_SCANNER_EXE)
    assert f"{osv_hash}  osv-scanner_windows_amd64.exe" in osv_sums


def test_01a_opa_capabilities_lock_blocks_http_time_dns_runtime() -> None:
    """Proof 1 (Negative): capabilities_hermetic.json strips non-deterministic/network builtins
    and causes immediate compile-time failure under opa check --strict and conftest test.
    """
    caps = json.loads(gh.CAPABILITIES_HERMETIC_PATH.read_text(encoding="utf-8"))
    builtin_names = {b["name"] for b in caps["builtins"]}
    assert builtin_names.isdisjoint(gh.FORBIDDEN_OPA_BUILTINS)
    assert len(builtin_names) >= 200

    adversarial_cases = [
        ("adversarial_exfil_http.rego", "http.send"),
        ("adversarial_nondet_time.rego", "time.now_ns"),
        ("adversarial_dns_runtime.rego", "net.lookup_ip_addr"),
    ]
    for filename, expected_symbol in adversarial_cases:
        policy_path = gh.POLICIES_DIR / filename
        res = gh.run_timed(
            [
                gh.OPA_EXE,
                "check",
                policy_path,
                "--capabilities",
                gh.CAPABILITIES_HERMETIC_PATH,
                "--strict",
            ]
        )
        assert res.returncode != 0, f"{filename} unexpectedly compiled under hermetic capabilities"
        combined = f"{res.stdout}\n{res.stderr}"
        assert "rego_type_error" in combined
        assert expected_symbol in combined

    # Also verify Conftest rejects http.send policy when locked with capabilities_hermetic.json
    conftest_res = gh.run_timed(
        [
            gh.CONFTEST_EXE,
            "test",
            gh.FIXTURES_DIR / "pr_bundles_and_locks.json",
            "--policy",
            gh.POLICIES_DIR / "adversarial_exfil_http.rego",
            "--namespace",
            "pr_gate",
            "--capabilities",
            gh.CAPABILITIES_HERMETIC_PATH,
        ]
    )
    assert conftest_res.returncode != 0
    assert "http.send" in f"{conftest_res.stdout}\n{conftest_res.stderr}"


def test_01b_pure_pr_gate_rego_compiles_and_evaluates_deterministically(
    suite_tmp_root: Path,
    fixture_data: dict[str, Any],
) -> None:
    """Proof 1 (Positive): Pure pr_gate.rego compiles with 0 warnings/errors under --strict
    and evaluates identically across repeated runs.
    """
    check_res = gh.run_timed(
        [
            gh.OPA_EXE,
            "check",
            gh.PR_GATE_REGO,
            "--capabilities",
            gh.CAPABILITIES_HERMETIC_PATH,
            "--strict",
        ]
    )
    assert check_res.returncode == 0, check_res.stderr
    assert check_res.stdout.strip() == ""

    input_path = suite_tmp_root / "positive_bundle.json"
    input_path.write_text(
        json.dumps(fixture_data["bundles"]["positive_ratified"], indent=2),
        encoding="utf-8",
    )

    outputs: list[str] = []
    for _ in range(2):
        eval_res = gh.run_timed(
            [
                gh.OPA_EXE,
                "eval",
                "--data",
                gh.PR_GATE_REGO,
                "--input",
                input_path,
                "--capabilities",
                gh.CAPABILITIES_HERMETIC_PATH,
                "--format",
                "json",
                "data.pr_gate",
            ]
        )
        assert eval_res.returncode == 0, eval_res.stderr
        outputs.append(eval_res.stdout)

    assert outputs[0] == outputs[1]
    parsed = json.loads(outputs[0])["result"][0]["expressions"][0]["value"]
    assert parsed["allow"] is True
    assert parsed["deny"] == []


def test_02a_diff_cover_fails_66_7_pct_hunk_despite_90_pct_global_and_pytest_pass(
    suite_tmp_root: Path,
) -> None:
    """Proof 2 (Negative): Global coverage is 90% (27/30) and pytest passes (exit 0),
    but PR hunk leaves 1 raise ValueError branch uncovered (2/3 = 66.67% / 66.7%) ->
    diff-cover --fail-under=100 returns exit 1 for XML and exit 1 for LCOV separately,
    and raises ValueError if XML + LCOV are mixed in a single call.
    """
    repo_dir = suite_tmp_root / "repo_diffcover_neg"
    _init_diffcover_git_repo(repo_dir)

    assert gh.run_timed(["git", "checkout", "-b", "feat/partial-hunk"], cwd=repo_dir).returncode == 0

    # Insert 3 new executable statements into compute_quorum: 2 covered, 1 raise ValueError missed -> 2/3 = 66.67%
    ledger_src = (repo_dir / "src" / "ledger.py").read_text(encoding="utf-8").splitlines()
    injected = (
        [ledger_src[0]]
        + [
            "    if votes < -100:",
            '        raise ValueError("negative quorum threshold breached")',
            "    votes = abs(votes)",
        ]
        + ledger_src[1:]
    )
    (repo_dir / "src" / "ledger.py").write_text("\n".join(injected) + "\n", encoding="utf-8")

    # Insert 3 executable statements in web/gate.ts: 2 covered, 1 throw missed -> 2/3 = 66.67%
    (repo_dir / "web" / "gate.ts").write_text(
        "export function normalizeQuorum(v: number): number {\n"
        "  if (!Number.isFinite(v)) {\n"
        '    throw new Error("non-finite quorum");\n'
        "  }\n"
        "  v = Math.trunc(v);\n"
        "  const base = Math.max(0, v);\n"
        "  return base;\n"
        "}\n",
        encoding="utf-8",
    )

    assert gh.run_timed(["git", "add", "."], cwd=repo_dir).returncode == 0
    assert (
        gh.run_timed(["git", "commit", "-m", "feat: add guard with untested raise ValueError"], cwd=repo_dir).returncode
        == 0
    )

    pytest_res = gh.run_timed(
        [
            gh.S07_PYTHON_EXE,
            "-m",
            "pytest",
            "--cov=src",
            "--cov-report=xml:coverage.xml",
            "--cov-report=term-missing",
        ],
        cwd=repo_dir,
    )
    assert pytest_res.returncode == 0, pytest_res.stdout
    assert re.search(r"TOTAL\s+30\s+3\s+90%", pytest_res.stdout), pytest_res.stdout

    xml_dc = gh.run_timed(
        [
            gh.DIFF_COVER_EXE,
            "coverage.xml",
            "--compare-branch=main",
            "--fail-under=100",
            "--show-uncovered",
            "--total-percent-float",
        ],
        cwd=repo_dir,
    )
    assert xml_dc.returncode == 1
    xml_out = f"{xml_dc.stdout}\n{xml_dc.stderr}"
    assert "66.67%" in xml_out
    assert "Failure. Coverage is below 100%." in xml_out

    # Write LCOV report for TypeScript web/gate.ts (lines 2, 5 covered; line 3 uncovered -> 2/3 = 66.67%)
    (repo_dir / "lcov.info").write_text(
        "TN:\n"
        "SF:web/gate.ts\n"
        "DA:2,1\n"
        "DA:3,0\n"
        "DA:5,1\n"
        "DA:6,1\n"
        "DA:7,1\n"
        "LF:5\n"
        "LH:4\n"
        "end_of_record\n",
        encoding="utf-8",
    )

    lcov_dc = gh.run_timed(
        [
            gh.DIFF_COVER_EXE,
            "lcov.info",
            "--compare-branch=main",
            "--fail-under=100",
            "--show-uncovered",
            "--total-percent-float",
        ],
        cwd=repo_dir,
    )
    assert lcov_dc.returncode == 1
    lcov_out = f"{lcov_dc.stdout}\n{lcov_dc.stderr}"
    assert "66.67%" in lcov_out

    # Empirical proof of why XML + LCOV MUST run in separate invocations (diff_cover_tool.py:302)
    mixed_dc = gh.run_timed(
        [
            gh.DIFF_COVER_EXE,
            "coverage.xml",
            "lcov.info",
            "--compare-branch=main",
            "--fail-under=100",
        ],
        cwd=repo_dir,
    )
    assert mixed_dc.returncode == 1
    assert "Mixing LCov and XML reports is not supported yet" in f"{mixed_dc.stdout}\n{mixed_dc.stderr}"


def test_02b_diff_cover_passes_100_pct_xml_and_lcov_plus_crlf_resilience(
    suite_tmp_root: Path,
) -> None:
    """Proof 2 (Positive + Windows CRLF Edge Case): Covering the negative raise ValueError branch
    brings diff coverage to 100.0% in both XML (Python) and LCOV (TypeScript) even with CRLF line endings.
    """
    repo_dir = suite_tmp_root / "repo_diffcover_pos"
    _init_diffcover_git_repo(repo_dir)
    assert gh.run_timed(["git", "checkout", "-b", "feat/full-hunk-crlf"], cwd=repo_dir).returncode == 0

    ledger_src = (repo_dir / "src" / "ledger.py").read_text(encoding="utf-8").splitlines()
    injected = (
        [ledger_src[0]]
        + [
            "    if votes < -100:",
            '        raise ValueError("negative quorum threshold breached")',
            "    votes = abs(votes)",
        ]
        + ledger_src[1:]
    )
    # Write with explicit Windows CRLF bytes to verify NTFS/CRLF resilience in git diff + diff-cover
    (repo_dir / "src" / "ledger.py").write_bytes(("\r\n".join(injected) + "\r\n").encode("utf-8"))
    (repo_dir / "tests" / "test_ledger.py").write_bytes(
        (
            "import pytest\r\n"
            "from src.ledger import compute_quorum\r\n\r\n"
            "def test_compute_quorum_baseline() -> None:\r\n"
            "    assert compute_quorum(0) == 253\r\n\r\n"
            "def test_compute_quorum_rejects_below_threshold() -> None:\r\n"
            "    with pytest.raises(ValueError, match='threshold breached'):\r\n"
            "        compute_quorum(-101)\r\n"
        ).encode("utf-8")
    )
    (repo_dir / "web" / "gate.ts").write_bytes(
        (
            "export function normalizeQuorum(v: number): number {\r\n"
            "  if (!Number.isFinite(v)) {\r\n"
            '    throw new Error("non-finite quorum");\r\n'
            "  }\r\n"
            "  const scaled = v * 1;\r\n"
            "  const base = Math.max(0, scaled);\r\n"
            "  return base;\r\n"
            "}\r\n"
        ).encode("utf-8")
    )

    assert gh.run_timed(["git", "add", "."], cwd=repo_dir).returncode == 0
    assert gh.run_timed(["git", "commit", "-m", "feat: 100% covered hunk with CRLF"], cwd=repo_dir).returncode == 0

    pytest_res = gh.run_timed(
        [gh.S07_PYTHON_EXE, "-m", "pytest", "--cov=src", "--cov-report=xml:coverage.xml"],
        cwd=repo_dir,
    )
    assert pytest_res.returncode == 0

    xml_dc = gh.run_timed(
        [
            gh.DIFF_COVER_EXE,
            "coverage.xml",
            "--compare-branch=main",
            "--fail-under=100",
            "--total-percent-float",
        ],
        cwd=repo_dir,
    )
    assert xml_dc.returncode == 0, f"{xml_dc.stdout}\n{xml_dc.stderr}"
    assert "100.0%" in xml_dc.stdout

    (repo_dir / "lcov.info").write_bytes(
        (
            "TN:\r\nSF:web/gate.ts\r\nDA:2,1\r\nDA:3,1\r\nDA:5,1\r\nDA:6,1\r\nDA:7,1\r\nLF:5\r\nLH:5\r\nend_of_record\r\n"
        ).encode("utf-8")
    )
    lcov_dc = gh.run_timed(
        [
            gh.DIFF_COVER_EXE,
            "lcov.info",
            "--compare-branch=main",
            "--fail-under=100",
            "--total-percent-float",
        ],
        cwd=repo_dir,
    )
    assert lcov_dc.returncode == 0, f"{lcov_dc.stdout}\n{lcov_dc.stderr}"
    assert "100.0%" in lcov_dc.stdout


def test_03a_rego_blocks_llm_lgtm_unowned_files_and_unratified_policy_edits(
    suite_tmp_root: Path,
    fixture_data: dict[str, Any],
) -> None:
    """Proof 3 (Negative): Even when llm_review == 'LGTM' and pytest_exit == 0, Conftest and OPA
    fail closed (exit != 0) when human_ratified is false, ratified_by is a bot, codeowners_unowned
    is non-empty, or policy files are modified without root key signature.
    """
    negative_expectations = [
        ("negative_llm_only_unratified", "HUMAN_RATIFICATION_REQUIRED"),
        ("negative_bot_self_ratified", "LLM_OR_BOT_SELF_RATIFICATION_FORBIDDEN"),
        ("negative_unowned_file", "CODEOWNERS_UNOWNED_FILES"),
        ("negative_policy_modified_without_root_key", "ROOT_KEY_SIGNATURE_REQUIRED"),
    ]

    for bundle_key, expected_code in negative_expectations:
        bundle_path = suite_tmp_root / f"{bundle_key}.json"
        bundle_path.write_text(
            json.dumps(fixture_data["bundles"][bundle_key], indent=2),
            encoding="utf-8",
        )

        cf_res = gh.run_timed(
            [
                gh.CONFTEST_EXE,
                "test",
                bundle_path,
                "--policy",
                gh.PR_GATE_REGO,
                "--namespace",
                "pr_gate",
                "--capabilities",
                gh.CAPABILITIES_HERMETIC_PATH,
                "--no-color",
            ]
        )
        assert cf_res.returncode != 0, f"Conftest unexpectedly passed {bundle_key}"
        assert expected_code in f"{cf_res.stdout}\n{cf_res.stderr}"

        opa_res = gh.run_timed(
            [
                gh.OPA_EXE,
                "eval",
                "--fail-defined",
                "--data",
                gh.PR_GATE_REGO,
                "--input",
                bundle_path,
                "--capabilities",
                gh.CAPABILITIES_HERMETIC_PATH,
                "data.pr_gate.deny[_]",
            ]
        )
        assert opa_res.returncode != 0, f"OPA --fail-defined unexpectedly passed {bundle_key}"


def test_03b_rego_allows_human_ratified_pr_and_hardens_codeowners_windows_traps(
    suite_tmp_root: Path,
    fixture_data: dict[str, Any],
) -> None:
    """Proof 3 (Positive + Windows Traps): Ratified bundle passes Conftest (exit 0), and
    strict CODEOWNERS evaluator prevents UTF-8 BOM silent rule loss and Windows backslash mismatches.
    """
    pos_path = suite_tmp_root / "positive_ratified_conftest.json"
    pos_path.write_text(
        json.dumps(fixture_data["bundles"]["positive_ratified"], indent=2),
        encoding="utf-8",
    )
    cf_pos = gh.run_timed(
        [
            gh.CONFTEST_EXE,
            "test",
            pos_path,
            "--policy",
            gh.PR_GATE_REGO,
            "--namespace",
            "pr_gate",
            "--capabilities",
            gh.CAPABILITIES_HERMETIC_PATH,
            "--no-color",
        ]
    )
    assert cf_pos.returncode == 0, f"{cf_pos.stdout}\n{cf_pos.stderr}"

    canonical_co = gh.FIXTURES_DIR / "CODEOWNERS"
    # Windows backslash path normalized cleanly to match src/ledger/**
    win_owned = gh.evaluate_codeowners_strict(
        canonical_co,
        modified_files=[r"src\ledger\quorum.py", r"web\gate.ts"],
        approved_owners={"@smard-ledger-owners", "@smard-frontend-owners"},
    )
    assert win_owned["ok"] is True
    assert win_owned["unowned_files"] == []

    # Unowned path src/new.py detected deterministically
    unowned_check = gh.evaluate_codeowners_strict(
        canonical_co,
        modified_files=["src/new.py"],
    )
    assert unowned_check["ok"] is False
    assert unowned_check["unowned_files"] == ["src/new.py"]

    # Windows UTF-8 BOM trap: raw CodeOwners silently loses Line 1, whereas strict helper fails closed
    bom_co = suite_tmp_root / "BOM_CODEOWNERS"
    bom_co.write_bytes(gh.UTF8_BOM + b"src/core/** @smard-core-maintainers\r\n")

    codeowners_cls = gh.load_s07_codeowners_cls()
    raw_matches = codeowners_cls(bom_co.read_text(encoding="utf-8")).of("src/core/engine.py")
    assert raw_matches == [], "Expected raw CodeOwners without BOM stripping to silently miss line 1"

    strict_bom = gh.evaluate_codeowners_strict(bom_co, modified_files=["src/core/engine.py"])
    assert strict_bom["ok"] is False
    assert strict_bom["bom_detected"] is True


def test_04_osv_scanner_differential_lockfiles_and_utf8_bom_fail_open_trap(
    suite_tmp_root: Path,
    fixture_data: dict[str, Any],
) -> None:
    """Proof 4 (Positive + Negative + Windows UTF-8 BOM Fail-Open Discovery):
    1. Clean requirements.txt and package-lock.json return exit 0.
    2. Vulnerable requirements.txt (requests==2.19.0, Jinja2==2.10) and package-lock.json (lodash@4.17.15)
       return exit 1 and fail differential_osv_gate.
    3. Proves real osv-scanner v2.7.1 bug: UTF-8 BOM on requirements.txt silently skips Line 1 CVEs (exit 0!),
       and proves scan_lockfile_hermetic() closes this fail-open bypass (exit 2).
    """
    osv_dir = suite_tmp_root / "osv_cases"
    (osv_dir / "py_clean").mkdir(parents=True)
    (osv_dir / "py_vuln").mkdir(parents=True)
    (osv_dir / "npm_clean").mkdir(parents=True)
    (osv_dir / "npm_vuln").mkdir(parents=True)
    (osv_dir / "py_bom_trap").mkdir(parents=True)
    (osv_dir / "npm_bom_trap").mkdir(parents=True)

    py_clean_req = osv_dir / "py_clean" / "requirements.txt"
    py_vuln_req = osv_dir / "py_vuln" / "requirements.txt"
    py_clean_req.write_text("iniconfig==2.3.0\npluggy==1.5.0\n", encoding="utf-8")
    py_vuln_req.write_text("iniconfig==2.3.0\npluggy==1.5.0\nrequests==2.19.0\nJinja2==2.10\n", encoding="utf-8")

    clean_py_scan = gh.scan_lockfile_hermetic(py_clean_req, no_resolve=True)
    assert clean_py_scan["returncode"] == 0
    assert len(clean_py_scan["vulns"]) == 0

    vuln_py_scan = gh.scan_lockfile_hermetic(py_vuln_req, no_resolve=True)
    assert vuln_py_scan["returncode"] == 1
    assert len(vuln_py_scan["vulns"]) >= 5

    py_diff = gh.differential_osv_gate(py_clean_req, py_vuln_req, no_resolve=True)
    assert py_diff["gate_exit"] == 1
    assert len(py_diff["new_vulns"]) >= 5

    py_same_diff = gh.differential_osv_gate(py_clean_req, py_clean_req, no_resolve=True)
    assert py_same_diff["gate_exit"] == 0
    assert py_same_diff["new_vulns"] == []

    # npm package-lock.json differential check
    npm_clean_lock = osv_dir / "npm_clean" / "package-lock.json"
    npm_vuln_lock = osv_dir / "npm_vuln" / "package-lock.json"
    npm_clean_lock.write_text(json.dumps(fixture_data["clean"], indent=2), encoding="utf-8")
    npm_vuln_lock.write_text(json.dumps(fixture_data["vulnerable"], indent=2), encoding="utf-8")

    npm_clean_scan = gh.scan_lockfile_hermetic(npm_clean_lock, no_resolve=True)
    assert npm_clean_scan["returncode"] == 0

    npm_diff = gh.differential_osv_gate(npm_clean_lock, npm_vuln_lock, no_resolve=True)
    assert npm_diff["gate_exit"] == 1
    assert any(v["package"] == "lodash" for v in npm_diff["new_vulns"])

    # Windows UTF-8 BOM Trap on requirements.txt:
    # Raw osv-scanner v2.7.1 silently drops Line 1 (\ufeffrequests==2.19.0) and exits 0!
    py_bom_req = osv_dir / "py_bom_trap" / "requirements.txt"
    py_bom_req.write_bytes(gh.UTF8_BOM + b"requests==2.19.0\r\niniconfig==2.3.0\r\n")

    raw_bom_osv = gh.run_timed(
        [gh.OSV_SCANNER_EXE, "scan", "source", "-L", py_bom_req, "--no-resolve", "--format", "json"]
    )
    assert raw_bom_osv.returncode == 0, "Expected osv-scanner v2.7.1 fail-open bug on BOM line 1"
    assert gh.extract_osv_vuln_tuples(raw_bom_osv.stdout) == set()

    # Hermetic wrapper catches UTF-8 BOM fail-closed (exit 2)
    guarded_bom = gh.scan_lockfile_hermetic(py_bom_req, no_resolve=True)
    assert guarded_bom["ok"] is False
    assert guarded_bom["returncode"] == 2
    assert guarded_bom["bom_detected"] is True

    # Contrast with UTF-8 BOM package-lock.json where raw osv-scanner exits 127 (extraction error)
    npm_bom_lock = osv_dir / "npm_bom_trap" / "package-lock.json"
    npm_bom_lock.write_bytes(gh.UTF8_BOM + json.dumps(fixture_data["vulnerable"]).encode("utf-8"))
    raw_bom_npm = gh.run_timed([gh.OSV_SCANNER_EXE, "scan", "source", "-L", npm_bom_lock, "--format", "json"])
    assert raw_bom_npm.returncode == 127


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v"]))
