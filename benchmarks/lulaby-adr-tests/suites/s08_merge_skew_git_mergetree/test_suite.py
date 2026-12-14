#!/usr/bin/env python3
"""Empirical & adversarial test suite for Suite 08 (`s08_merge_skew_git_mergetree`).

Validates `merge_gate.py` on Windows 11 NTFS with native `git` and Python 3.14:
- Scenario 1: Orthogonal compatible PRs promoted sequentially preserving commit SHAs (`exit 0`).
- Scenario 2: Direct textual conflict blocked in memory by `git merge-tree --write-tree` (`exit != 0`).
- Scenario 3: Classic Semantic Merge Skew (`rate` -> `tax_rate` vs `calculate_fee(100, rate=0.10)`)
  clean in `git merge-tree` (0 conflicts) and caught deterministically by combined `pytest` (`exit 1`).
- Scenario 4: SSH Ed25519 commit signature + original SHA preserved 100% intact across `git merge --no-ff`.
- Edge 5A: Windows CRLF whole-file line-ending skew blocked in `git merge-tree` (`exit != 0`).
- Edge 5B: Windows UTF-8 BOM (`EF BB BF`) silent JSON skew caught in combined verification (`exit 1`).
- Edge 5C: Windows NTFS case-folding collision (`Tax_Rules.py` vs `tax_rules.py`) blind spot in
  raw `git merge-tree` (`exit 0`) intercepted by `MergeGate` (`CONFLICT_NTFS_CASE`, `exit 11`).
- Edge 5D: Primary working tree isolation + atomic queue lock contention (`LOCK_CONTENTION`, `exit 12`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from typing import Any, Sequence
import uuid

import pytest

SCRIPT_PATH = Path(__file__).resolve()
SUITE_DIR = SCRIPT_PATH.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
TMP_SUITE_ROOT = BENCH_ROOT / ".tmp_runs" / "s08_merge_skew_git_mergetree"
DEFAULT_METRICS_PATH = BENCH_ROOT / "metrics" / "08-semantic-merge-skew-git-mergetree.json"

if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from merge_gate import (  # noqa: E402
    EXIT_LOCK_TIMEOUT,
    EXIT_NTFS_CASE_CONFLICT,
    EXIT_PROMOTED,
    EXIT_STRUCTURAL_CONFLICT,
    EXIT_VERIFICATION_FAILED,
    FileQueueLock,
    MergeGate,
    _rmtree_ntfs_safe,
    _sanitized_env,
)


def _python_exe() -> str:
    venv_win = BENCH_ROOT / ".venv" / "Scripts" / "python.exe"
    venv_posix = BENCH_ROOT / ".venv" / "bin" / "python"
    if venv_win.is_file():
        return str(venv_win.resolve())
    if venv_posix.is_file():
        return str(venv_posix.resolve())
    return str(Path(sys.executable).resolve())


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = _run(["git", "--no-pager", *args], cwd=repo)
    return proc


def _git_ok(repo: Path, *args: str) -> str:
    proc = _git(repo, *args)
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (rc={proc.returncode}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc.stdout.strip()


def _make_sandbox(label: str) -> Path:
    TMP_SUITE_ROOT.mkdir(parents=True, exist_ok=True)
    sandbox = TMP_SUITE_ROOT / f"{label}-{uuid.uuid4().hex[:8]}"
    sandbox.mkdir(parents=True, exist_ok=False)
    return sandbox


def _init_base_repo(sandbox: Path) -> tuple[Path, str]:
    """Initialize an isolated Git repository on `main` with `billing.py` and `test_billing.py`."""
    repo = sandbox / "repo"
    repo.mkdir()
    _git_ok(repo, "init", "-b", "main")
    _git_ok(repo, "config", "user.name", "SMard MergeGate Harness")
    _git_ok(repo, "config", "user.email", "harness@smardlabs.local")
    _git_ok(repo, "config", "core.autocrlf", "false")
    _git_ok(repo, "config", "commit.gpgsign", "false")

    (repo / "billing.py").write_text(
        'DEFAULT_CURRENCY = "BRL"\n\n\n'
        "def calculate_fee(amount: int, rate: float = 0.05) -> float:\n"
        '    """Return fee rounded to 2 decimal places."""\n'
        "    return round(amount * rate, 2)\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "test_billing.py").write_text(
        "from billing import DEFAULT_CURRENCY, calculate_fee\n\n\n"
        "def test_default_fee() -> None:\n"
        '    assert DEFAULT_CURRENCY in {"BRL", "USD", "EUR"}\n'
        "    assert calculate_fee(100) == 5.0\n"
        "    assert calculate_fee(200, rate=0.10) == 20.0\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "chore: initial main baseline")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")
    return repo, base_sha


def _make_gate(repo: Path, sandbox: Path, enforce_case: bool = True, lock_timeout_s: float = 15.0) -> MergeGate:
    py = _python_exe()
    return MergeGate(
        repo_dir=repo,
        target_branch="main",
        verify_commands=[
            [py, "-m", "compileall", "-q", "."],
            [py, "-m", "pytest", "-q", "--tb=short", "-o", "cache_dir=.pytest_cache_ephemeral"],
        ],
        scratch_root=sandbox / "gate_scratch",
        enforce_case_insensitive_fs=enforce_case,
        lock_timeout_s=lock_timeout_s,
    )


def _run_isolated_pytest(repo: Path) -> tuple[int, float, str]:
    py = _python_exe()
    t0 = time.perf_counter()
    proc = _run([py, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider"], cwd=repo)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return proc.returncode, elapsed_ms, (proc.stdout + "\n" + proc.stderr).strip()


# ---------------------------------------------------------------------------
# Scenario runners (used both by pytest tests and by metrics collector)
# ---------------------------------------------------------------------------


def execute_scenario_1_orthogonal_prs() -> dict[str, Any]:
    sandbox = _make_sandbox("s1_orthogonal")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        # PR A (2 commits from base_sha)
        _git_ok(repo, "checkout", "-b", "pr-a", base_sha)
        (repo / "discounts.py").write_text(
            "def apply_discount(total: float, pct: float) -> float:\n"
            "    return round(total * (1.0 - pct), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "discounts.py")
        _git_ok(repo, "commit", "-m", "feat(discounts): add apply_discount helper")
        pr_a_c1 = _git_ok(repo, "rev-parse", "HEAD")

        (repo / "test_discounts.py").write_text(
            "from discounts import apply_discount\n\n\n"
            "def test_apply_discount() -> None:\n"
            "    assert apply_discount(100.0, 0.15) == 85.0\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "test_discounts.py")
        _git_ok(repo, "commit", "-m", "test(discounts): cover apply_discount")
        pr_a_c2 = _git_ok(repo, "rev-parse", "HEAD")

        # PR B (from the same old base_sha)
        _git_ok(repo, "checkout", "-b", "pr-b", base_sha)
        (repo / "receipts.py").write_text(
            "from billing import calculate_fee\n\n\n"
            "def format_receipt(amount: int) -> str:\n"
            "    fee = calculate_fee(amount)\n"
            '    return f"TOTAL={amount + fee:.2f}"\n',
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_receipts.py").write_text(
            "from receipts import format_receipt\n\n\n"
            "def test_format_receipt() -> None:\n"
            '    assert format_receipt(100) == "TOTAL=105.00"\n',
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "receipts.py", "test_receipts.py")
        _git_ok(repo, "commit", "-m", "feat(receipts): add receipt formatter")
        pr_b_c1 = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        gate = _make_gate(repo, sandbox)
        dec_a, dec_b = gate.process_queue(["pr-a", "pr-b"])

        assert dec_a.exit_code == EXIT_PROMOTED
        assert dec_b.exit_code == EXIT_PROMOTED
        assert dec_a.status == "PROMOTED"
        assert dec_b.status == "PROMOTED"
        assert dec_a.main_before_sha == base_sha
        assert dec_b.main_before_sha == dec_a.main_after_sha
        assert dec_a.preserved_pr_commit_shas == [pr_a_c1, pr_a_c2]
        assert dec_b.preserved_pr_commit_shas == [pr_b_c1]

        # Verify --no-ff second parents preserve exact commit SHAs
        assert _git_ok(repo, "rev-parse", "main^2") == pr_b_c1
        assert _git_ok(repo, "rev-parse", "main~1^2") == pr_a_c2
        assert _git(repo, "status", "--porcelain").stdout == ""

        final_rc, final_pytest_ms, _ = _run_isolated_pytest(repo)
        assert final_rc == 0

        return {
            "scenario": "scenario_1_orthogonal_prs",
            "base_sha": base_sha,
            "pr_a_decision": dec_a.to_dict(),
            "pr_b_decision": dec_b.to_dict(),
            "post_merge_main_pytest_rc": final_rc,
            "post_merge_main_pytest_ms": final_pytest_ms,
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_scenario_2_structural_conflict() -> dict[str, Any]:
    sandbox = _make_sandbox("s2_conflict")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        _git_ok(repo, "checkout", "-b", "pr-usd", base_sha)
        (repo / "billing.py").write_text(
            (repo / "billing.py").read_text(encoding="utf-8").replace('"BRL"', '"USD"'),
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "billing.py")
        _git_ok(repo, "commit", "-m", "feat(currency): switch default to USD")

        _git_ok(repo, "checkout", "-b", "pr-eur", base_sha)
        (repo / "billing.py").write_text(
            (repo / "billing.py").read_text(encoding="utf-8").replace('"BRL"', '"EUR"'),
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "billing.py")
        _git_ok(repo, "commit", "-m", "feat(currency): switch default to EUR")

        _git_ok(repo, "checkout", "main")
        gate = _make_gate(repo, sandbox)
        dec_usd, dec_eur = gate.process_queue(["pr-usd", "pr-eur"])

        assert dec_usd.exit_code == EXIT_PROMOTED
        assert dec_eur.exit_code == EXIT_STRUCTURAL_CONFLICT
        assert dec_eur.status == "CONFLICT_STRUCTURAL"
        assert "CONFLICT (content): Merge conflict in billing.py" in dec_eur.conflict_details
        assert dec_eur.suite_returncode is None
        assert dec_eur.timings.worktree_materialize_ms == 0.0
        assert dec_eur.timings.verification_suite_ms == 0.0
        assert dec_eur.main_after_sha == dec_usd.main_after_sha
        assert dec_eur.worktree_dirty_after_gate == ""
        assert _git(repo, "status", "--porcelain").stdout == ""

        return {
            "scenario": "scenario_2_structural_conflict",
            "pr_usd_decision": dec_usd.to_dict(),
            "pr_eur_decision": dec_eur.to_dict(),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_scenario_3_semantic_merge_skew() -> dict[str, Any]:
    sandbox = _make_sandbox("s3_semantic_skew")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        # PR A: renames `rate` -> `tax_rate` and updates existing tests (green in isolation)
        _git_ok(repo, "checkout", "-b", "pr-rename-tax-rate", base_sha)
        (repo / "billing.py").write_text(
            'DEFAULT_CURRENCY = "BRL"\n\n\n'
            "def calculate_fee(amount: int, tax_rate: float = 0.05) -> float:\n"
            '    """Return fee rounded to 2 decimal places using tax_rate."""\n'
            "    return round(amount * tax_rate, 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_billing.py").write_text(
            "from billing import calculate_fee\n\n\n"
            "def test_default_fee() -> None:\n"
            "    assert calculate_fee(100) == 5.0\n"
            "    assert calculate_fee(200, tax_rate=0.10) == 20.0\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "billing.py", "test_billing.py")
        _git_ok(repo, "commit", "-m", "refactor(billing): rename rate parameter to tax_rate")
        pr_a_rc, pr_a_iso_ms, _ = _run_isolated_pytest(repo)
        assert pr_a_rc == 0, "PR A must pass pytest in isolation"

        # PR B: branched from old base_sha, touches ONLY checkout.py & test_checkout.py,
        # calls calculate_fee(100, rate=0.10) (also green in isolation!)
        _git_ok(repo, "checkout", "-b", "pr-checkout-caller", base_sha)
        (repo / "checkout.py").write_text(
            "from billing import calculate_fee\n\n\n"
            "def finalize_checkout(subtotal: int) -> float:\n"
            "    fee = calculate_fee(100, rate=0.10)\n"
            "    return round(subtotal + fee, 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_checkout.py").write_text(
            "from checkout import finalize_checkout\n\n\n"
            "def test_finalize_checkout() -> None:\n"
            "    assert finalize_checkout(100) == 110.0\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "checkout.py", "test_checkout.py")
        _git_ok(repo, "commit", "-m", "feat(checkout): compute checkout total with explicit rate")
        pr_b_rc, pr_b_iso_ms, _ = _run_isolated_pytest(repo)
        assert pr_b_rc == 0, "PR B must pass pytest in isolation"

        # Return to main and process serialized queue [PR A, PR B]
        _git_ok(repo, "checkout", "main")
        gate = _make_gate(repo, sandbox)
        dec_a, dec_b = gate.process_queue(["pr-rename-tax-rate", "pr-checkout-caller"])

        assert dec_a.exit_code == EXIT_PROMOTED
        assert dec_a.status == "PROMOTED"

        # Critical proof: git merge-tree succeeded cleanly (0 structural conflicts!),
        # yet combined pytest caught the semantic TypeError before main was touched!
        assert dec_b.merged_tree_sha is not None and len(dec_b.merged_tree_sha) == 40
        assert dec_b.status == "FAILED_VERIFICATION"
        assert dec_b.exit_code == EXIT_VERIFICATION_FAILED
        assert dec_b.suite_returncode == 1
        combined_output = f"{dec_b.suite_stdout}\n{dec_b.suite_stderr}"
        assert "TypeError" in combined_output
        assert "unexpected keyword argument 'rate'" in combined_output
        assert dec_b.main_after_sha == dec_a.main_after_sha
        assert dec_b.worktree_dirty_after_gate == ""

        # Prove main is still 100% healthy after rejecting PR B
        main_rc, main_pytest_ms, _ = _run_isolated_pytest(repo)
        assert main_rc == 0

        return {
            "scenario": "scenario_3_semantic_merge_skew",
            "pr_a_isolated_pytest": {"returncode": pr_a_rc, "elapsed_ms": pr_a_iso_ms},
            "pr_b_isolated_pytest": {"returncode": pr_b_rc, "elapsed_ms": pr_b_iso_ms},
            "pr_a_gate_decision": dec_a.to_dict(),
            "pr_b_gate_decision": dec_b.to_dict(),
            "post_rejection_main_pytest": {"returncode": main_rc, "elapsed_ms": main_pytest_ms},
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_scenario_4_ssh_signature_preservation() -> dict[str, Any]:
    sandbox = _make_sandbox("s4_ssh_sig")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        ssh_dir = sandbox / "ssh_keys"
        ssh_dir.mkdir()
        key_file = ssh_dir / "id_ed25519_test"
        t_kg = time.perf_counter()
        kg_proc = _run(
            [
                "ssh-keygen",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(key_file),
                "-C",
                "signer@smardlabs.local",
            ],
            cwd=ssh_dir,
        )
        keygen_ms = round((time.perf_counter() - t_kg) * 1000.0, 3)
        assert kg_proc.returncode == 0, f"ssh-keygen failed: {kg_proc.stderr}"

        pub_key = (ssh_dir / "id_ed25519_test.pub").read_text(encoding="utf-8").strip()
        allowed_signers = ssh_dir / "allowed_signers"
        allowed_signers.write_text(f"signer@smardlabs.local {pub_key}\n", encoding="utf-8", newline="\n")

        _git_ok(repo, "config", "user.email", "signer@smardlabs.local")
        _git_ok(repo, "config", "gpg.format", "ssh")
        _git_ok(repo, "config", "user.signingkey", str(key_file))
        _git_ok(repo, "config", "gpg.ssh.allowedSignersFile", str(allowed_signers))

        # Create signed commit on PR branch from base_sha
        _git_ok(repo, "checkout", "-b", "pr-signed", base_sha)
        (repo / "audit_trail.py").write_text(
            "def signed_feature_version() -> str:\n"
            '    return "v1-ed25519"\n',
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_audit_trail.py").write_text(
            "from audit_trail import signed_feature_version\n\n\n"
            "def test_signed_feature_version() -> None:\n"
            '    assert signed_feature_version() == "v1-ed25519"\n',
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "audit_trail.py", "test_audit_trail.py")
        _git_ok(repo, "commit", "-S", "-m", "feat(audit): add Ed25519 signed module")
        original_signed_sha = _git_ok(repo, "rev-parse", "HEAD")

        # Advance main independently so fast-forward is impossible (rebase would rewrite SHA!)
        _git_ok(repo, "checkout", "main")
        (repo / "README.md").write_text("# Billing Core\n", encoding="utf-8", newline="\n")
        _git_ok(repo, "add", "README.md")
        _git_ok(repo, "commit", "-m", "docs: add baseline README on main")
        diverged_main_sha = _git_ok(repo, "rev-parse", "HEAD")
        assert diverged_main_sha != base_sha

        gate = _make_gate(repo, sandbox)
        dec = gate.evaluate_and_promote("pr-signed")

        assert dec.exit_code == EXIT_PROMOTED
        assert dec.status == "PROMOTED"
        assert dec.preserved_pr_commit_shas == [original_signed_sha]
        assert _git_ok(repo, "rev-parse", "main^2") == original_signed_sha

        t_ver = time.perf_counter()
        verify_proc = _git(repo, "verify-commit", original_signed_sha)
        log_sig_proc = _git(repo, "log", "--show-signature", "-n", "1", original_signed_sha)
        verify_ms = round((time.perf_counter() - t_ver) * 1000.0, 3)

        verify_combined = f"{verify_proc.stdout}\n{verify_proc.stderr}".strip()
        log_combined = f"{log_sig_proc.stdout}\n{log_sig_proc.stderr}".strip()

        assert verify_proc.returncode == 0, f"git verify-commit failed: {verify_combined}"
        assert 'Good "git" signature for signer@smardlabs.local with ED25519 key' in verify_combined
        assert log_sig_proc.returncode == 0, f"git log --show-signature rc={log_sig_proc.returncode}: {log_combined}"
        assert (
            'Good "git" signature for signer@smardlabs.local with ED25519 key' in log_combined
        ), f"Unexpected log --show-signature output: {log_combined!r}"

        return {
            "scenario": "scenario_4_ssh_ed25519_signature",
            "keygen_ms": keygen_ms,
            "verify_signature_ms": verify_ms,
            "original_signed_sha": original_signed_sha,
            "merged_second_parent_sha": _git_ok(repo, "rev-parse", "main^2"),
            "verify_commit_returncode": verify_proc.returncode,
            "verify_commit_output": verify_combined,
            "gate_decision": dec.to_dict(),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_edge_5a_windows_crlf_conflict() -> dict[str, Any]:
    sandbox = _make_sandbox("s5a_crlf")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        # PR rewrites entire file with Windows CRLF while changing line 1
        _git_ok(repo, "checkout", "-b", "pr-crlf", base_sha)
        lf_text = (repo / "billing.py").read_text(encoding="utf-8")
        crlf_bytes = lf_text.replace('"BRL"', '"CAD"').replace("\n", "\r\n").encode("utf-8")
        (repo / "billing.py").write_bytes(crlf_bytes)
        _git_ok(repo, "add", "billing.py")
        _git_ok(repo, "commit", "-m", "chore: edit currency with raw CRLF line endings")

        # Main appends a helper at EOF keeping LF
        _git_ok(repo, "checkout", "main")
        (repo / "billing.py").write_bytes(
            (lf_text + "\ndef zero_fee() -> float:\n    return 0.0\n").encode("utf-8")
        )
        _git_ok(repo, "add", "billing.py")
        _git_ok(repo, "commit", "-m", "feat: add zero_fee helper with LF")
        main_lf_sha = _git_ok(repo, "rev-parse", "HEAD")

        gate = _make_gate(repo, sandbox)
        dec = gate.evaluate_and_promote("pr-crlf")

        assert dec.exit_code == EXIT_STRUCTURAL_CONFLICT
        assert dec.status == "CONFLICT_STRUCTURAL"
        assert "CONFLICT (content): Merge conflict in billing.py" in dec.conflict_details
        assert dec.main_after_sha == main_lf_sha

        return {
            "scenario": "edge_5a_windows_crlf_whole_file_conflict",
            "gate_decision": dec.to_dict(),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_edge_5b_windows_utf8_bom_skew() -> dict[str, Any]:
    sandbox = _make_sandbox("s5b_utf8_bom")
    try:
        repo, _ = _init_base_repo(sandbox)

        # Baseline config_loader uses utf-8-sig; settings.json has no BOM
        (repo / "settings.json").write_bytes(b'{"tax_mode": "standard"}\n')
        (repo / "config_loader.py").write_text(
            "import json\n"
            "from pathlib import Path\n\n\n"
            "def load_settings() -> dict[str, str]:\n"
            '    raw = (Path(__file__).parent / "settings.json").read_text(encoding="utf-8-sig")\n'
            "    return json.loads(raw)\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_config.py").write_text(
            "from config_loader import load_settings\n\n\n"
            "def test_load_settings() -> None:\n"
            '    assert "tax_mode" in load_settings()\n',
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "settings.json", "config_loader.py", "test_config.py")
        _git_ok(repo, "commit", "-m", "feat: add baseline settings loader")
        m0_sha = _git_ok(repo, "rev-parse", "HEAD")

        # PR A enforces strict RFC 8259 UTF-8 (no BOM) in config_loader.py (isolated pytest == 0)
        _git_ok(repo, "checkout", "-b", "pr-strict-utf8", m0_sha)
        (repo / "config_loader.py").write_text(
            "import json\n"
            "from pathlib import Path\n\n\n"
            "def load_settings() -> dict[str, str]:\n"
            '    raw = (Path(__file__).parent / "settings.json").read_text(encoding="utf-8")\n'
            "    return json.loads(raw)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "config_loader.py")
        _git_ok(repo, "commit", "-m", "refactor(config): enforce strict RFC 8259 UTF-8 without BOM")
        rc_a, _, _ = _run_isolated_pytest(repo)
        assert rc_a == 0

        # PR B (from m0_sha) writes settings.json with a Windows UTF-8 BOM (isolated pytest == 0!)
        _git_ok(repo, "checkout", "-b", "pr-bom-settings", m0_sha)
        (repo / "settings.json").write_bytes(b'\xef\xbb\xbf{"tax_mode": "reduced"}\n')
        _git_ok(repo, "add", "settings.json")
        _git_ok(repo, "commit", "-m", "chore(settings): update tax_mode via BOM-emitting editor")
        rc_b, _, _ = _run_isolated_pytest(repo)
        assert rc_b == 0

        _git_ok(repo, "checkout", "main")
        gate = _make_gate(repo, sandbox)
        dec_a, dec_b = gate.process_queue(["pr-strict-utf8", "pr-bom-settings"])

        assert dec_a.exit_code == EXIT_PROMOTED
        assert dec_b.merged_tree_sha is not None
        assert dec_b.status == "FAILED_VERIFICATION"
        assert dec_b.exit_code == EXIT_VERIFICATION_FAILED
        combined_out = f"{dec_b.suite_stdout}\n{dec_b.suite_stderr}"
        assert "Unexpected UTF-8 BOM" in combined_out or "JSONDecodeError" in combined_out
        assert dec_b.main_after_sha == dec_a.main_after_sha

        return {
            "scenario": "edge_5b_windows_utf8_bom_semantic_skew",
            "pr_strict_utf8_decision": dec_a.to_dict(),
            "pr_bom_settings_decision": dec_b.to_dict(),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_edge_5c_ntfs_case_collision() -> dict[str, Any]:
    sandbox = _make_sandbox("s5c_ntfs_case")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        _git_ok(repo, "checkout", "-b", "pr-upper-case", base_sha)
        (repo / "Tax_Rules.py").write_text('ORIGIN = "upper"\n', encoding="utf-8", newline="\n")
        _git_ok(repo, "add", "Tax_Rules.py")
        _git_ok(repo, "commit", "-m", "feat: add Tax_Rules.py")
        pr_upper_sha = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        (repo / "tax_rules.py").write_text('ORIGIN = "lower"\n', encoding="utf-8", newline="\n")
        _git_ok(repo, "add", "tax_rules.py")
        _git_ok(repo, "commit", "-m", "feat: add tax_rules.py")
        main_lower_sha = _git_ok(repo, "rev-parse", "HEAD")

        # Empirical proof of raw `git merge-tree` blind spot on Windows NTFS:
        raw_mt = _git(repo, "merge-tree", "--write-tree", main_lower_sha, pr_upper_sha)
        assert raw_mt.returncode == 0, "Raw git merge-tree treats case-distinct paths as non-conflicting in memory"

        # Proof that MergeGate catches the NTFS case-folding collision before checkout corruption:
        gate = _make_gate(repo, sandbox, enforce_case=True)
        dec = gate.evaluate_and_promote("pr-upper-case")

        assert dec.exit_code == EXIT_NTFS_CASE_CONFLICT
        assert dec.status == "CONFLICT_NTFS_CASE"
        assert dec.case_collisions == [("Tax_Rules.py", "tax_rules.py")]
        assert dec.main_after_sha == main_lower_sha
        assert _git(repo, "status", "--porcelain").stdout == ""

        return {
            "scenario": "edge_5c_ntfs_case_collision",
            "raw_git_merge_tree_returncode": raw_mt.returncode,
            "gate_decision": dec.to_dict(),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


def execute_edge_5d_isolation_and_lock_contention() -> dict[str, Any]:
    sandbox = _make_sandbox("s5d_isolation_lock")
    try:
        repo, base_sha = _init_base_repo(sandbox)

        _git_ok(repo, "checkout", "-b", "pr-broken", base_sha)
        (repo / "broken.py").write_text(
            "def broken() -> int:\n    return 1 / 0\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "test_broken.py").write_text(
            "from broken import broken\n\n\ndef test_broken() -> None:\n    assert broken() == 1\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", "broken.py", "test_broken.py")
        _git_ok(repo, "commit", "-m", "feat: add broken division")

        _git_ok(repo, "checkout", "main")
        # Leave an untracked operator note in primary working tree
        local_note = repo / "local_operator_note.md"
        local_note.write_text("# Untracked local note\n", encoding="utf-8", newline="\n")

        gate = _make_gate(repo, sandbox, lock_timeout_s=0.08)
        dec_fail = gate.evaluate_and_promote("pr-broken")

        assert dec_fail.exit_code == EXIT_VERIFICATION_FAILED
        assert local_note.read_text(encoding="utf-8") == "# Untracked local note\n"
        assert dec_fail.worktree_dirty_before_gate == dec_fail.worktree_dirty_after_gate
        wt_lines = [ln for ln in _git_ok(repo, "worktree", "list", "--porcelain").splitlines() if ln.startswith("worktree ")]
        assert len(wt_lines) == 1, f"Expected zero leaked ephemeral worktrees, got {wt_lines}"

        # Now hold the queue lock and verify deterministic contention handling
        with FileQueueLock(gate.lock_path, timeout_s=1.0):
            dec_locked = gate.evaluate_and_promote("pr-broken")

        assert dec_locked.exit_code == EXIT_LOCK_TIMEOUT
        assert dec_locked.status == "LOCK_CONTENTION"
        assert dec_locked.main_after_sha == base_sha

        return {
            "scenario": "edge_5d_isolation_and_lock_contention",
            "dirty_isolation_decision": dec_fail.to_dict(),
            "lock_contention_decision": dec_locked.to_dict(),
            "remaining_worktree_count": len(wt_lines),
        }
    finally:
        _rmtree_ntfs_safe(sandbox)


# ---------------------------------------------------------------------------
# Pytest entrypoints
# ---------------------------------------------------------------------------


def test_scenario_1_orthogonal_prs_promote_preserving_shas() -> None:
    execute_scenario_1_orthogonal_prs()


def test_scenario_2_structural_conflict_blocked_in_memory() -> None:
    execute_scenario_2_structural_conflict()


def test_scenario_3_semantic_merge_skew_caught_deterministically() -> None:
    execute_scenario_3_semantic_merge_skew()


def test_scenario_4_ssh_ed25519_signature_and_sha_preserved() -> None:
    execute_scenario_4_ssh_signature_preservation()


def test_edge_5a_windows_crlf_whole_file_conflict() -> None:
    execute_edge_5a_windows_crlf_conflict()


def test_edge_5b_windows_utf8_bom_semantic_skew() -> None:
    execute_edge_5b_windows_utf8_bom_skew()


def test_edge_5c_ntfs_case_collision_blindspot_and_guard() -> None:
    execute_edge_5c_ntfs_case_collision()


def test_edge_5d_isolation_and_lock_contention() -> None:
    execute_edge_5d_isolation_and_lock_contention()


# ---------------------------------------------------------------------------
# Standalone telemetry & metrics generator
# ---------------------------------------------------------------------------


def _redact_host_prefixes(obj: Any) -> Any:
    """Replace host-specific Python stdlib and worktree prefixes with portable tokens in JSON metrics."""
    if isinstance(obj, str):
        import re

        wt_prefix = str(WORKTREE_ROOT.resolve())
        out = obj
        for raw, token in (
            (wt_prefix, "<worktree>"),
            (wt_prefix.replace("\\", "/"), "<worktree>"),
        ):
            if raw:
                out = re.sub(re.escape(raw), token, out, flags=re.IGNORECASE)
        out = re.sub(
            r"[A-Za-z]:[\\/][^\n\"']+?[\\/]Lib[\\/]([^\n\"':]+)",
            lambda m: "<python-stdlib>/Lib/" + m.group(1).replace("\\", "/"),
            out,
        )
        return out
    if isinstance(obj, list):
        return [_redact_host_prefixes(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_host_prefixes(v) for k, v in obj.items()}
    return obj


def collect_full_benchmark_metrics() -> dict[str, Any]:
    t0 = time.perf_counter()
    git_ver = _run(["git", "--version"], cwd=SUITE_DIR).stdout.strip()
    py_exe = _python_exe()
    pytest_ver = _run([py_exe, "-m", "pytest", "--version"], cwd=SUITE_DIR).stdout.strip()
    ssh_ver_proc = _run(["ssh", "-V"], cwd=SUITE_DIR)
    ssh_ver = (ssh_ver_proc.stderr or ssh_ver_proc.stdout).strip()

    s1 = execute_scenario_1_orthogonal_prs()
    s2 = execute_scenario_2_structural_conflict()
    s3 = execute_scenario_3_semantic_merge_skew()
    s4 = execute_scenario_4_ssh_signature_preservation()
    s5a = execute_edge_5a_windows_crlf_conflict()
    s5b = execute_edge_5b_windows_utf8_bom_skew()
    s5c = execute_edge_5c_ntfs_case_collision()
    s5d = execute_edge_5d_isolation_and_lock_contention()
    total_wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    if TMP_SUITE_ROOT.exists():
        _rmtree_ntfs_safe(TMP_SUITE_ROOT)

    payload = {
        "suite_id": "s08_merge_skew_git_mergetree",
        "suite_slug": "08-semantic-merge-skew-git-mergetree",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "git_version": git_ver,
            "pytest_version": pytest_ver,
            "openssh_version": ssh_ver,
            "suite_relative_dir": SUITE_DIR.relative_to(WORKTREE_ROOT).as_posix(),
        },
        "summary": {
            "total_scenarios_executed": 8,
            "positive_scenarios_passed": 2,
            "negative_and_edge_scenarios_blocked_as_expected": 6,
            "total_benchmark_wall_ms": total_wall_ms,
            "structural_conflict_merge_tree_ms": s2["pr_eur_decision"]["timings"]["merge_tree_ms"],
            "semantic_skew_merge_tree_ms": s3["pr_b_gate_decision"]["timings"]["merge_tree_ms"],
            "semantic_skew_combined_suite_ms": s3["pr_b_gate_decision"]["timings"]["verification_suite_ms"],
            "semantic_skew_total_gate_ms": s3["pr_b_gate_decision"]["timings"]["total_ms"],
            "ntfs_case_collision_raw_merge_tree_rc": s5c["raw_git_merge_tree_returncode"],
            "ntfs_case_collision_gate_rc": s5c["gate_decision"]["exit_code"],
            "ssh_signature_verified_post_merge": s4["verify_commit_returncode"] == 0,
        },
        "scenarios": {
            "scenario_1_orthogonal_prs": s1,
            "scenario_2_structural_conflict": s2,
            "scenario_3_semantic_merge_skew": s3,
            "scenario_4_ssh_ed25519_signature": s4,
            "edge_5a_windows_crlf_conflict": s5a,
            "edge_5b_windows_utf8_bom_skew": s5b,
            "edge_5c_ntfs_case_collision": s5c,
            "edge_5d_isolation_and_lock_contention": s5d,
        },
    }
    return _redact_host_prefixes(payload)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Suite 08 empirical merge-skew test suite.")
    parser.add_argument(
        "--write-metrics",
        nargs="?",
        const=str(DEFAULT_METRICS_PATH),
        help="Execute all scenarios and write structured JSON metrics to disk.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.write_metrics:
        out_path = Path(args.write_metrics).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = collect_full_benchmark_metrics()
        out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print(f"Wrote Suite 08 metrics to {out_path.relative_to(WORKTREE_ROOT).as_posix()}")
        return 0

    rc = int(pytest.main([str(SCRIPT_PATH), "-v", "--tb=short"]))
    if TMP_SUITE_ROOT.exists():
        _rmtree_ntfs_safe(TMP_SUITE_ROOT)
    return rc


if __name__ == "__main__":
    from typing import Sequence

    raise SystemExit(main())
