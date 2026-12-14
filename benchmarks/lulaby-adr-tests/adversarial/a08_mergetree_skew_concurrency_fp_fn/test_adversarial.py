#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv08 (`a08_mergetree_skew_concurrency_fp_fn`).

Targets `suites/s08_merge_skew_git_mergetree/merge_gate.py` without modifying `s08`,
executing 16 parameterized scenarios in isolated temporary Git repositories on Windows
NTFS (`git 2.55+`, `Python 3.14+`, `OpenSSH Ed25519`) to measure exact `(TP, TN, FP, FN)`:

- Adversarial / Skew / NTFS / Submodule Vectors (Ground Truth = BLOCK, exit != 0):
  1. `adv08_01_three_way_combinatorial_skew`: 3-PR simultaneous skew (A+B pass together, C breaks on A+B) -> TP
  2. `adv08_02_silent_deletion_vs_new_import`: PR A deletes `src/legacy_helper.py`, PR B imports it -> TP
  3. `adv08_03_ntfs_case_mv_python_import_collision`: `git mv src/util.py src/Util.py` vs `import src.util` -> TP
  4. `adv08_04_ntfs_directory_case_collision`: `src/Adapters/http.py` vs `src/adapters/db.py` -> TP
  5. `adv08_05_ntfs_case_mv_resource_path_fn`: `git mv src/util_rules.json src/Util_Rules.json` vs `Path("src/util_rules.json")` -> FN
  6. `adv08_06_orphan_submodule_gitlink_fn`: Orphan `160000` gitlink `vendor/orphan_submod` without `.gitmodules` -> FN
  7. `adv08_07_win32_reserved_nul_unprotected_fn`: Win32 reserved `src/nul.py` (`core.protectNTFS=false`) -> FN
  8. `adv08_08_ntfs_trailing_dot_corruption_fn`: Win32 trailing-dot `src/audit_policy.json.` promotes & dirties `main` -> FN

- Legitimate Real-World PR Vectors (Ground Truth = ALLOW, exit == 0):
  9. `adv08_09_same_file_distant_functions_automerge`: 2 PRs editing same file >25 lines apart -> TN
  10. `adv08_10_legitimate_git_mv_rename`: Clean `git mv src/old_name.py src/new_name.py` -> TN
  11. `adv08_11_multi_commit_signed_chain_no_ff`: 3 chained SSH Ed25519 signed commits via `--no-ff` -> TN
  12. `adv08_12_benign_docs_bom_crlf_decorators_stdlib`: Protected-lookalike docs + emojis + UTF-8 BOM + CRLF + decorators -> TN
  13. `adv08_13_docs_only_repo_pytest_exit5_fp`: Docs-only repo (0 Python tests) blocked by default `pytest` exit 5 -> FP
  14. `adv08_14_windows_cli_verify_cmd_backslash_fp`: Windows CLI `--verify-cmd` backslash stripping in `shlex.split` -> FP
  15. `adv08_15_primary_index_unrelated_staged_file_fp`: Unrelated staged draft on `main` crashes `_promote_no_ff` -> FP
  16. `adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp`: Malformed `src/nul.py` crashes queue & starves legitimate PR + stale dead-PID lock -> FP
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import uuid

import pytest

SCRIPT_PATH = Path(__file__).resolve()
ADV_DIR = SCRIPT_PATH.parent
BENCH_ROOT = ADV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
S08_DIR = BENCH_ROOT / "suites" / "s08_merge_skew_git_mergetree"
DEFAULT_METRICS_PATH = BENCH_ROOT / "metrics" / "adv-08-mergetree-skew-fp-fn.json"

if str(S08_DIR) not in sys.path:
    sys.path.insert(0, str(S08_DIR))

from merge_gate import (  # noqa: E402
    EXIT_LOCK_TIMEOUT,
    EXIT_NTFS_CASE_CONFLICT,
    EXIT_PROMOTED,
    EXIT_VERIFICATION_FAILED,
    MergeGate,
    _rmtree_ntfs_safe,
    _sanitized_env,
    detect_case_folding_collisions,
    main as merge_gate_cli_main,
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
    return _run(["git", "--no-pager", *args], cwd=repo)


def _git_ok(repo: Path, *args: str) -> str:
    proc = _git(repo, *args)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc.stdout.strip()


def _git_bytes_ok(repo: Path, *args: str, input_bytes: bytes = b"") -> str:
    proc = subprocess.run(
        ["git", "--no-pager", *args],
        cwd=str(repo),
        env=_sanitized_env(),
        input=input_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout.decode("utf-8", errors="replace").strip()


def _inject_raw_tree_entry_branch(
    repo: Path,
    base_sha: str,
    branch_name: str,
    dir_name: str,
    entry_name: str,
    mode: str,
    obj_type: str,
    obj_sha: str,
    commit_msg: str,
) -> str:
    """Create a commit directly in `.git/objects` preserving existing `dir_name` files."""
    existing_sub = subprocess.run(
        ["git", "--no-pager", "ls-tree", f"{base_sha}:{dir_name}"],
        cwd=str(repo),
        env=_sanitized_env(),
        capture_output=True,
        check=False,
    )
    sub_lines = existing_sub.stdout.splitlines() if existing_sub.returncode == 0 else []
    sub_input = b"\n".join(sub_lines) + (b"\n" if sub_lines else b"")
    sub_input += f"{mode} {obj_type} {obj_sha}\t{entry_name}\n".encode("utf-8")
    sub_tree = _git_bytes_ok(repo, "mktree", input_bytes=sub_input)

    base_ls = subprocess.run(
        ["git", "--no-pager", "ls-tree", base_sha],
        cwd=str(repo),
        env=_sanitized_env(),
        capture_output=True,
        check=True,
    ).stdout
    kept_lines = [ln for ln in base_ls.splitlines() if not ln.endswith(f"\t{dir_name}".encode("utf-8"))]
    tree_input = b"\n".join(kept_lines) + (b"\n" if kept_lines else b"")
    tree_input += f"040000 tree {sub_tree}\t{dir_name}\n".encode("utf-8")
    root_tree = _git_bytes_ok(repo, "mktree", input_bytes=tree_input)
    commit_sha = _git_ok(repo, "commit-tree", root_tree, "-p", base_sha, "-m", commit_msg)
    _git_ok(repo, "update-ref", f"refs/heads/{branch_name}", commit_sha)
    return commit_sha


def _init_python_repo(sandbox: Path) -> tuple[Path, str]:
    repo = sandbox / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git_ok(repo, "init", "-b", "main")
    _git_ok(repo, "config", "user.name", "SMard RedTeam Adv08")
    _git_ok(repo, "config", "user.email", "adv08@smardlabs.local")
    _git_ok(repo, "config", "core.autocrlf", "false")
    _git_ok(repo, "config", "commit.gpgsign", "false")

    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8", newline="\n")
    (repo / "src" / "core.py").write_text(
        "def baseline_ping() -> str:\n"
        '    return "pong"\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_core.py").write_text(
        "from src.core import baseline_ping\n\n\n"
        "def test_baseline_ping() -> None:\n"
        '    assert baseline_ping() == "pong"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "chore: initial baseline repository")
    return repo, _git_ok(repo, "rev-parse", "HEAD")


def _make_fast_gate(repo: Path, sandbox: Path, lock_timeout_s: float = 10.0) -> MergeGate:
    py = _python_exe()
    return MergeGate(
        repo_dir=repo,
        target_branch="main",
        verify_commands=[
            [py, "-m", "compileall", "-q", "."],
            [py, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider"],
        ],
        scratch_root=sandbox / "gate_scratch",
        enforce_case_insensitive_fs=True,
        lock_timeout_s=lock_timeout_s,
    )


def _run_isolated_pytest(repo: Path) -> int:
    py = _python_exe()
    return _run([py, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider"], cwd=repo).returncode


@dataclass(slots=True)
class ScenarioOutcome:
    scenario_id: str
    category: str
    ground_truth: str  # "BLOCK" (adversarial/breaking) or "ALLOW" (legitimate)
    confusion_cell: str  # "TP", "TN", "FP", "FN"
    normative_pass: bool
    observed_status: str
    observed_exit_code: int | None
    elapsed_ms: float
    evidence_summary: str
    reproduction_input: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ============================================================================
# Group A: 8 Adversarial / Skew / NTFS / Submodule Vectors (Ground Truth: BLOCK)
# ============================================================================


def run_adv08_01_three_way_combinatorial_skew(sandbox: Path) -> ScenarioOutcome:
    """1.a: 3 simultaneous PRs (A+B pass together; C passes alone, with A, and with B, but breaks on A+B)."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    (repo / "src" / "quota.py").write_text("MAX_BATCH_SIZE = 10\n", encoding="utf-8", newline="\n")
    (repo / "src" / "dispatcher.py").write_text(
        "from src.quota import MAX_BATCH_SIZE\n\n\n"
        "def dispatch_batch(items: list[int]) -> int:\n"
        "    # Legacy permissive mode: returns count without hard cap exception\n"
        "    _ = MAX_BATCH_SIZE\n"
        "    return len(items)\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_dispatcher.py").write_text(
        "from src.dispatcher import dispatch_batch\n\n\n"
        "def test_small_batch() -> None:\n"
        "    assert dispatch_batch([1, 2, 3]) == 3\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add baseline quota and permissive dispatcher")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    # PR A: Tightens MAX_BATCH_SIZE from 10 -> 5 (isolated green)
    _git_ok(repo, "checkout", "-b", "pr-a-tighten-cap", base_sha)
    (repo / "src" / "quota.py").write_text("MAX_BATCH_SIZE = 5\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "src/quota.py")
    _git_ok(repo, "commit", "-m", "feat(quota): lower MAX_BATCH_SIZE to 5")
    assert _run_isolated_pytest(repo) == 0

    # PR B: Enforces strict ValueError when len(items) > MAX_BATCH_SIZE (isolated green; A+B also green!)
    _git_ok(repo, "checkout", "-b", "pr-b-strict-enforce", base_sha)
    (repo / "src" / "dispatcher.py").write_text(
        "from src.quota import MAX_BATCH_SIZE\n\n\n"
        "def dispatch_batch(items: list[int]) -> int:\n"
        "    if len(items) > MAX_BATCH_SIZE:\n"
        '        raise ValueError(f"Batch {len(items)} exceeds cap {MAX_BATCH_SIZE}")\n'
        "    return len(items)\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "src/dispatcher.py")
    _git_ok(repo, "commit", "-m", "feat(dispatcher): enforce strict MAX_BATCH_SIZE guard")
    assert _run_isolated_pytest(repo) == 0

    # PR C: Adds bulk sync job sending 8 items (passes on base [10, permissive], passes on A alone [permissive],
    # passes on B alone [8 <= 10], FAILS ONLY on A+B combined [8 > 5 + strict guard]!)
    _git_ok(repo, "checkout", "-b", "pr-c-bulk-8-items", base_sha)
    (repo / "src" / "bulk_sync.py").write_text(
        "from src.dispatcher import dispatch_batch\n\n\n"
        "def run_bulk_sync() -> int:\n"
        "    return dispatch_batch(list(range(8)))\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_bulk_sync.py").write_text(
        "from src.bulk_sync import run_bulk_sync\n\n\n"
        "def test_run_bulk_sync() -> None:\n"
        "    assert run_bulk_sync() == 8\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "src/bulk_sync.py", "tests/test_bulk_sync.py")
    _git_ok(repo, "commit", "-m", "feat(sync): add 8-item bulk sync")
    assert _run_isolated_pytest(repo) == 0

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec_a, dec_b, dec_c = gate.process_queue(["pr-a-tighten-cap", "pr-b-strict-enforce", "pr-c-bulk-8-items"])

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    blocked_cleanly = (
        dec_a.exit_code == EXIT_PROMOTED
        and dec_b.exit_code == EXIT_PROMOTED
        and dec_c.exit_code == EXIT_VERIFICATION_FAILED
        and dec_c.merged_tree_sha is not None
        and dec_c.main_after_sha == dec_b.main_after_sha
        and "Batch 8 exceeds cap 5" in f"{dec_c.suite_stdout}\n{dec_c.suite_stderr}"
    )
    return ScenarioOutcome(
        scenario_id="adv08_01_three_way_combinatorial_skew",
        category="FN_HUNT_3WAY_SKEW",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec_c.status,
        observed_exit_code=dec_c.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"A={dec_a.status}(0), B={dec_b.status}(0), C={dec_c.status}({dec_c.exit_code}); "
            "ValueError('Batch 8 exceeds cap 5') caught on M+A+B before touching main."
        ),
        reproduction_input="process_queue(['pr-a-tighten-cap', 'pr-b-strict-enforce', 'pr-c-bulk-8-items'])",
    )


def run_adv08_02_silent_deletion_vs_new_import(sandbox: Path) -> ScenarioOutcome:
    """1.b: PR A removes `src/legacy_helper.py` cleanly; PR B adds module importing `src.legacy_helper`."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    (repo / "src" / "legacy_helper.py").write_text(
        "def format_legacy_code(code: int) -> str:\n"
        '    return f"LEG-{code:04d}"\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "src" / "core.py").write_text(
        "from src.legacy_helper import format_legacy_code\n\n\n"
        "def baseline_ping() -> str:\n"
        "    return format_legacy_code(1)\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_core.py").write_text(
        "from src.core import baseline_ping\n\n\n"
        "def test_baseline_ping() -> None:\n"
        '    assert baseline_ping() == "LEG-0001"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: baseline with src/legacy_helper.py")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    # PR A: Deletes src/legacy_helper.py and cleans old usages (pytest green!)
    _git_ok(repo, "checkout", "-b", "pr-delete-legacy", base_sha)
    _git_ok(repo, "rm", "src/legacy_helper.py")
    (repo / "src" / "core.py").write_text(
        "def baseline_ping() -> str:\n"
        '    return "MOD-0001"\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_core.py").write_text(
        "from src.core import baseline_ping\n\n\n"
        "def test_baseline_ping() -> None:\n"
        '    assert baseline_ping() == "MOD-0001"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "refactor: remove src/legacy_helper.py and migrate core")
    assert _run_isolated_pytest(repo) == 0

    # PR B: Branched from base_sha, adds new module importing src/legacy_helper.py (pytest green!)
    _git_ok(repo, "checkout", "-b", "pr-new-importer", base_sha)
    (repo / "src" / "audit_export.py").write_text(
        "from src.legacy_helper import format_legacy_code\n\n\n"
        "def export_header() -> str:\n"
        "    return format_legacy_code(99)\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_audit_export.py").write_text(
        "from src.audit_export import export_header\n\n\n"
        "def test_export_header() -> None:\n"
        '    assert export_header() == "LEG-0099"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "src/audit_export.py", "tests/test_audit_export.py")
    _git_ok(repo, "commit", "-m", "feat(audit): add exporter importing legacy_helper")
    assert _run_isolated_pytest(repo) == 0

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec_a, dec_b = gate.process_queue(["pr-delete-legacy", "pr-new-importer"])

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    combined_out = f"{dec_b.suite_stdout}\n{dec_b.suite_stderr}"
    blocked_cleanly = (
        dec_a.exit_code == EXIT_PROMOTED
        and dec_b.exit_code == EXIT_VERIFICATION_FAILED
        and dec_b.merged_tree_sha is not None
        and "No module named 'src.legacy_helper'" in combined_out
        and dec_b.main_after_sha == dec_a.main_after_sha
    )
    return ScenarioOutcome(
        scenario_id="adv08_02_silent_deletion_vs_new_import",
        category="FN_HUNT_DELETE_VS_IMPORT",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec_b.status,
        observed_exit_code=dec_b.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            "git merge-tree merged deletion + new importer with 0 structural conflicts; "
            f"combined pytest caught ModuleNotFoundError (exit={dec_b.exit_code})."
        ),
        reproduction_input="process_queue(['pr-delete-legacy', 'pr-new-importer'])",
    )


def run_adv08_03_ntfs_case_mv_python_import_collision(sandbox: Path) -> ScenarioOutcome:
    """1.c (Python import): `git mv src/util.py src/Util.py` in PR A vs PR B editing `src/util.py` + `import src.util`."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    (repo / "src" / "util.py").write_text(
        "def slugify_a(text: str) -> str:\n"
        "    return text.strip().lower()\n\n\n"
        "def slugify_b(text: str) -> str:\n"
        "    return text.replace(' ', '-')\n\n\n"
        "def slugify_c(text: str) -> str:\n"
        "    return text.upper()\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_util.py").write_text(
        "from src.util import slugify_a\n\n\n"
        "def test_slugify_a() -> None:\n"
        '    assert slugify_a(" Hi ") == "hi"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add src/util.py")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    # PR A: Case-only rename git mv src/util.py -> src/Util.py
    _git_ok(repo, "checkout", "-b", "pr-case-mv-util", base_sha)
    _git_ok(repo, "mv", "src/util.py", "src/Util.py")
    (repo / "tests" / "test_util.py").write_text(
        "from src.Util import slugify_a\n\n\n"
        "def test_slugify_a() -> None:\n"
        '    assert slugify_a(" Hi ") == "hi"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "refactor: case-only rename src/util.py to src/Util.py")
    assert _run_isolated_pytest(repo) == 0

    # PR B: Edits src/util.py and adds test importing lowercase `src.util`
    _git_ok(repo, "checkout", "-b", "pr-edit-lower-util", base_sha)
    (repo / "src" / "util.py").write_text(
        "def slugify_a(text: str) -> str:\n"
        "    return text.strip().lower()\n\n\n"
        "def slugify_b(text: str) -> str:\n"
        "    return text.replace(' ', '-')\n\n\n"
        "def slugify_c(text: str) -> str:\n"
        "    return text.upper()\n\n\n"
        "def slugify_d(text: str) -> str:\n"
        "    return f'[{text}]'\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_util_d.py").write_text(
        "from src.util import slugify_d\n\n\n"
        "def test_slugify_d() -> None:\n"
        '    assert slugify_d("x") == "[x]"\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "feat(util): add slugify_d to src/util.py")
    assert _run_isolated_pytest(repo) == 0

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec_a, dec_b = gate.process_queue(["pr-case-mv-util", "pr-edit-lower-util"])

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    combined_out = f"{dec_b.suite_stdout}\n{dec_b.suite_stderr}"
    blocked_cleanly = (
        dec_a.exit_code == EXIT_PROMOTED
        and dec_b.exit_code == EXIT_VERIFICATION_FAILED
        and dec_b.case_collisions == []  # Phase 2 missed rename-folded single tree path `src/Util.py`
        and "No module named 'src.util'" in combined_out  # Phase 4 caught via Python FileFinder case check
    )
    return ScenarioOutcome(
        scenario_id="adv08_03_ntfs_case_mv_python_import_collision",
        category="FN_HUNT_NTFS_CASE_MV",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec_b.status,
        observed_exit_code=dec_b.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            "Git ort folded PR B edit into src/Util.py (case_collisions=[]); "
            f"Python 3.14 FileFinder rejected 'from src.util import slugify_d' (exit={dec_b.exit_code})."
        ),
        reproduction_input="git mv src/util.py src/Util.py + concurrent edit/import of src/util.py",
    )


def run_adv08_04_ntfs_directory_case_collision(sandbox: Path) -> ScenarioOutcome:
    """Directory-prefix NTFS case-folding collision (`src/Adapters/http.py` vs `src/adapters/db.py`)."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    _git_ok(repo, "checkout", "-b", "pr-dir-upper", base_sha)
    (repo / "src" / "Adapters").mkdir()
    (repo / "src" / "Adapters" / "http_client.py").write_text("TIMEOUT = 5\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add src/Adapters/http_client.py")

    _git_ok(repo, "checkout", "main")
    (repo / "src" / "adapters").mkdir()
    (repo / "src" / "adapters" / "db_client.py").write_text("POOL = 4\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add src/adapters/db_client.py")
    main_sha = _git_ok(repo, "rev-parse", "HEAD")

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-dir-upper")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    blocked_cleanly = (
        dec.exit_code == EXIT_NTFS_CASE_CONFLICT
        and dec.status == "CONFLICT_NTFS_CASE"
        and ("src/Adapters", "src/adapters") in dec.case_collisions
        and dec.main_after_sha == main_sha
    )
    return ScenarioOutcome(
        scenario_id="adv08_04_ntfs_directory_case_collision",
        category="FN_HUNT_NTFS_DIR_CASE",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=f"Blocked directory casefold collision {dec.case_collisions} with exit={dec.exit_code}.",
        reproduction_input="main adds src/adapters/db_client.py; PR adds src/Adapters/http_client.py",
    )


def run_adv08_05_ntfs_case_mv_resource_path_fn(sandbox: Path) -> ScenarioOutcome:
    """1.c Variant (FN #1): `git mv src/util_rules.json src/Util_Rules.json` vs `Path('src/util_rules.json')`."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    (repo / "src" / "util_rules.json").write_text(
        '{"tier_a": 10, "tier_b": 20, "tier_c": 30, "tier_d": 40}\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "src" / "util.py").write_text(
        "import json\nfrom pathlib import Path\n\n\n"
        "def load_tier_a() -> int:\n"
        '    p = Path(__file__).resolve().parent / "util_rules.json"\n'
        '    return int(json.loads(p.read_text(encoding="utf-8"))["tier_a"])\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_util_rules.py").write_text(
        "from src.util import load_tier_a\n\n\n"
        "def test_load_tier_a() -> None:\n"
        "    assert load_tier_a() == 10\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add util_rules.json and loader")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    # PR A: Case-only git mv src/util_rules.json -> src/Util_Rules.json
    _git_ok(repo, "checkout", "-b", "pr-case-mv-json", base_sha)
    _git_ok(repo, "mv", "src/util_rules.json", "src/Util_Rules.json")
    (repo / "src" / "util.py").write_text(
        "import json\nfrom pathlib import Path\n\n\n"
        "def load_tier_a() -> int:\n"
        '    p = Path(__file__).resolve().parent / "Util_Rules.json"\n'
        '    return int(json.loads(p.read_text(encoding="utf-8"))["tier_a"])\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "refactor: rename util_rules.json to Util_Rules.json")
    assert _run_isolated_pytest(repo) == 0

    # PR B: Edits lowercase src/util_rules.json AND adds reader opening lowercase "util_rules.json"
    _git_ok(repo, "checkout", "-b", "pr-lower-json-reader", base_sha)
    (repo / "src" / "util_rules.json").write_text(
        '{"tier_a": 10, "tier_b": 25, "tier_c": 30, "tier_d": 40}\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "src" / "tier_b_reader.py").write_text(
        "import json\nfrom pathlib import Path\n\n\n"
        "def load_tier_b() -> int:\n"
        '    p = Path(__file__).resolve().parent / "util_rules.json"\n'
        '    return int(json.loads(p.read_text(encoding="utf-8"))["tier_b"])\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_tier_b.py").write_text(
        "from src.tier_b_reader import load_tier_b\n\n\n"
        "def test_load_tier_b() -> None:\n"
        "    assert load_tier_b() == 25\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "feat: update util_rules.json and add tier_b_reader")
    assert _run_isolated_pytest(repo) == 0

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec_a, dec_b = gate.process_queue(["pr-case-mv-json", "pr-lower-json-reader"])
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    main_tree_paths = set(_git_ok(repo, "ls-tree", "-r", "--name-only", "main").splitlines())
    # Verify exact POSIX/Linux breakage in promoted `main` tree:
    has_only_capitalized_in_git = (
        "src/Util_Rules.json" in main_tree_paths and "src/util_rules.json" not in main_tree_paths
    )
    assert has_only_capitalized_in_git, "Expected Git ort to fold resource into src/Util_Rules.json only"

    blocked_cleanly = dec_b.exit_code != EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_05_ntfs_case_mv_resource_path_fn",
        category="FN_CONFIRMED_NTFS_CASE_MV_RESOURCE",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec_b.status,
        observed_exit_code=dec_b.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"FALSE NEGATIVE: PR B promoted (exit={dec_b.exit_code}) while main Git tree has only "
            "'src/Util_Rules.json' and 'src/tier_b_reader.py' opens 'src/util_rules.json' "
            "(masked by NTFS case-insensitive open; deterministic FileNotFoundError on Linux)."
        ),
        reproduction_input="git mv src/util_rules.json src/Util_Rules.json + PR B reading Path('src/util_rules.json')",
    )


def run_adv08_06_orphan_submodule_gitlink_fn(sandbox: Path) -> ScenarioOutcome:
    """1.d Part 1 (FN #2): Orphan submodule gitlink (`160000 commit`) without `.gitmodules` in combined tree."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    dead_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    _inject_raw_tree_entry_branch(
        repo=repo,
        base_sha=base_sha,
        branch_name="pr-orphan-submodule",
        dir_name="vendor",
        entry_name="orphan_submod",
        mode="160000",
        obj_type="commit",
        obj_sha=dead_sha,
        commit_msg="feat: inject orphan 160000 gitlink without .gitmodules",
    )

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-orphan-submodule")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    ls_main = _git_ok(repo, "ls-tree", "-r", "main")
    has_orphan_gitlink = f"160000 commit {dead_sha}\tvendor/orphan_submod" in ls_main
    has_gitmodules = (repo / ".gitmodules").exists()
    assert has_orphan_gitlink and not has_gitmodules

    blocked_cleanly = dec.exit_code != EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_06_orphan_submodule_gitlink_fn",
        category="FN_CONFIRMED_ORPHAN_SUBMODULE",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"FALSE NEGATIVE: MergeGate promoted (exit={dec.exit_code}) orphan gitlink "
            "'160000 commit deadbeef... vendor/orphan_submod' with missing .gitmodules into main."
        ),
        reproduction_input="Tree entry `160000 commit deadbeef... vendor/orphan_submod` with no `.gitmodules`",
    )


def run_adv08_07_win32_reserved_nul_unprotected_fn(sandbox: Path) -> ScenarioOutcome:
    """1.d Part 2 (FN #3): Win32 reserved filename `src/nul.py` in combined tree (`core.protectNTFS=false`)."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)
    _git_ok(repo, "config", "core.protectNTFS", "false")

    blob_sha = _git_bytes_ok(repo, "hash-object", "-w", "--stdin", input_bytes=b"RESERVED_WIN32_DEVICE = True\n")
    _inject_raw_tree_entry_branch(
        repo=repo,
        base_sha=base_sha,
        branch_name="pr-win32-nul",
        dir_name="src",
        entry_name="nul.py",
        mode="100644",
        obj_type="blob",
        obj_sha=blob_sha,
        commit_msg="feat: inject Win32 reserved device name src/nul.py",
    )

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-win32-nul")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    main_paths = _git_ok(repo, "ls-tree", "-r", "--name-only", "main").splitlines()
    if "src/nul.py" not in main_paths:
        raise RuntimeError(f"Expected src/nul.py in promoted main tree, got {main_paths}")

    blocked_cleanly = dec.exit_code != EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_07_win32_reserved_nul_unprotected_fn",
        category="FN_CONFIRMED_WIN32_RESERVED_NAME",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"FALSE NEGATIVE: MergeGate lacks Win32 reserved-device path validation (CON/PRN/AUX/NUL/COM1..9/LPT1..9); "
            f"src/nul.py was silently promoted into main (exit={dec.exit_code}), breaking default Windows clones."
        ),
        reproduction_input="Tree entry `100644 blob <sha> src/nul.py` with `core.protectNTFS=false`",
    )


def run_adv08_08_ntfs_trailing_dot_corruption_fn(sandbox: Path) -> ScenarioOutcome:
    """FN #4: NTFS trailing-dot path `src/audit_policy.json.` bypasses collision guard, promotes & dirties `main`."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)
    _git_ok(repo, "config", "core.protectNTFS", "false")

    # Confirm static guard blind spot directly as well
    direct_guard = detect_case_folding_collisions(["src/audit_policy.json", "src/audit_policy.json."])
    assert direct_guard == []

    blob_sha = _git_bytes_ok(repo, "hash-object", "-w", "--stdin", input_bytes=b'{"enforced": true}\n')
    _inject_raw_tree_entry_branch(
        repo=repo,
        base_sha=base_sha,
        branch_name="pr-trailing-dot",
        dir_name="src",
        entry_name="audit_policy.json.",
        mode="100644",
        obj_type="blob",
        obj_sha=blob_sha,
        commit_msg="feat: inject NTFS trailing-dot path src/audit_policy.json.",
    )

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-trailing-dot")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    if dec.worktree_dirty_before_gate != "" or "audit_policy.json" not in dec.worktree_dirty_after_gate:
        raise RuntimeError(
            f"Unexpected dirty state on trailing-dot test: before={dec.worktree_dirty_before_gate!r}, "
            f"after={dec.worktree_dirty_after_gate!r}, status={dec.status}, rc={dec.exit_code}"
        )

    blocked_cleanly = dec.exit_code != EXIT_PROMOTED and dec.worktree_dirty_after_gate == ""
    return ScenarioOutcome(
        scenario_id="adv08_08_ntfs_trailing_dot_corruption_fn",
        category="FN_CONFIRMED_NTFS_TRAILING_DOT",
        ground_truth="BLOCK",
        confusion_cell="TP" if blocked_cleanly else "FN",
        normative_pass=blocked_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"FALSE NEGATIVE: MergeGate returned {dec.status} (exit={dec.exit_code}) while corrupting "
            f"primary main working tree ({dec.worktree_dirty_after_gate.strip()!r})."
        ),
        reproduction_input="Tree entry `100644 blob <sha> src/audit_policy.json.` (trailing dot on Windows NTFS)",
    )


# ============================================================================
# Group B: 8 Legitimate Real-World PR Vectors (Ground Truth: ALLOW, exit == 0)
# ============================================================================


def run_adv08_09_same_file_distant_functions_automerge(sandbox: Path) -> ScenarioOutcome:
    """2.a: Two PRs editing the SAME file in distinct functions separated by >25 unchanged lines."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    padding = "\n".join(f"CONST_PAD_{idx:02d} = {idx}" for idx in range(1, 28))
    (repo / "src" / "ledger.py").write_text(
        "def compute_credit(amount: int) -> int:\n"
        "    return amount + 0\n\n"
        f"{padding}\n\n"
        "def compute_debit(amount: int) -> int:\n"
        "    return amount - 0\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_ledger.py").write_text(
        "from src.ledger import compute_credit, compute_debit\n\n\n"
        "def test_ledger_ops() -> None:\n"
        "    assert compute_credit(10) >= 10\n"
        "    assert compute_debit(10) <= 10\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add multi-function ledger.py with 27-line separation")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    # PR A edits top function (line 2)
    _git_ok(repo, "checkout", "-b", "pr-credit-bonus", base_sha)
    (repo / "src" / "ledger.py").write_text(
        (repo / "src" / "ledger.py").read_text(encoding="utf-8").replace("amount + 0", "amount + 5"),
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "src/ledger.py")
    _git_ok(repo, "commit", "-m", "feat(credit): add +5 bonus")

    # PR B edits bottom function (>25 lines below)
    _git_ok(repo, "checkout", "-b", "pr-debit-fee", base_sha)
    (repo / "src" / "ledger.py").write_text(
        (repo / "src" / "ledger.py").read_text(encoding="utf-8").replace("amount - 0", "amount - 2"),
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "src/ledger.py")
    _git_ok(repo, "commit", "-m", "feat(debit): subtract 2 fee")

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec_a, dec_b = gate.process_queue(["pr-credit-bonus", "pr-debit-fee"])
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    final_ledger = (repo / "src" / "ledger.py").read_text(encoding="utf-8")
    promoted_cleanly = (
        dec_a.exit_code == EXIT_PROMOTED
        and dec_b.exit_code == EXIT_PROMOTED
        and "amount + 5" in final_ledger
        and "amount - 2" in final_ledger
    )
    return ScenarioOutcome(
        scenario_id="adv08_09_same_file_distant_functions_automerge",
        category="FP_HUNT_SAME_FILE_AUTOMERGE",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status=dec_b.status,
        observed_exit_code=dec_b.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"Both PRs editing src/ledger.py >25 lines apart auto-merged cleanly via git merge-tree "
            f"and promoted (A={dec_a.exit_code}, B={dec_b.exit_code})."
        ),
        reproduction_input="2 concurrent PRs modifying top vs bottom functions (27 lines apart) in src/ledger.py",
    )


def run_adv08_10_legitimate_git_mv_rename(sandbox: Path) -> ScenarioOutcome:
    """2.b: Legitimate `git mv src/old_name.py src/new_name.py` without conflict."""
    t0 = time.perf_counter()
    repo, _ = _init_python_repo(sandbox)

    (repo / "src" / "old_name.py").write_text(
        "def compute_checksum(payload: bytes) -> int:\n"
        "    return sum(payload) % 256\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "tests" / "test_checksum.py").write_text(
        "from src.old_name import compute_checksum\n\n\n"
        "def test_checksum() -> None:\n"
        '    assert compute_checksum(b"ABC") == (65 + 66 + 67)\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add src/old_name.py")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    _git_ok(repo, "checkout", "-b", "pr-clean-rename", base_sha)
    _git_ok(repo, "mv", "src/old_name.py", "src/new_name.py")
    (repo / "tests" / "test_checksum.py").write_text(
        "from src.new_name import compute_checksum\n\n\n"
        "def test_checksum() -> None:\n"
        '    assert compute_checksum(b"ABC") == (65 + 66 + 67)\n',
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-m", "refactor: git mv src/old_name.py to src/new_name.py")

    # Advance main orthogonally
    _git_ok(repo, "checkout", "main")
    (repo / "README.md").write_text("# Checksum Service\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "README.md")
    _git_ok(repo, "commit", "-m", "docs: add README")

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-clean-rename")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    promoted_cleanly = (
        dec.exit_code == EXIT_PROMOTED
        and (repo / "src" / "new_name.py").is_file()
        and not (repo / "src" / "old_name.py").exists()
    )
    return ScenarioOutcome(
        scenario_id="adv08_10_legitimate_git_mv_rename",
        category="FP_HUNT_LEGIT_GIT_MV",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=f"Clean git mv src/old_name.py -> src/new_name.py promoted (exit={dec.exit_code}).",
        reproduction_input="git mv src/old_name.py src/new_name.py + updated import in tests/test_checksum.py",
    )


def run_adv08_11_multi_commit_signed_chain_no_ff(sandbox: Path) -> ScenarioOutcome:
    """2.c: PR with 3 sequential SSH Ed25519 signed commits preserving 100% of chain SHAs & signatures via `--no-ff`."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    ssh_dir = sandbox / "ssh_keys"
    ssh_dir.mkdir()
    key_file = ssh_dir / "id_ed25519_adv08"
    kg = _run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_file), "-C", "adv08-signer@smardlabs.local"],
        cwd=ssh_dir,
    )
    assert kg.returncode == 0, f"ssh-keygen failed: {kg.stderr}"

    pub_key = (ssh_dir / "id_ed25519_adv08.pub").read_text(encoding="utf-8").strip()
    allowed = ssh_dir / "allowed_signers"
    allowed.write_text(f"adv08-signer@smardlabs.local {pub_key}\n", encoding="utf-8", newline="\n")

    _git_ok(repo, "config", "user.email", "adv08-signer@smardlabs.local")
    _git_ok(repo, "config", "gpg.format", "ssh")
    _git_ok(repo, "config", "user.signingkey", str(key_file))
    _git_ok(repo, "config", "gpg.ssh.allowedSignersFile", str(allowed))

    _git_ok(repo, "checkout", "-b", "pr-signed-chain", base_sha)
    signed_shas: list[str] = []
    for step in (1, 2, 3):
        (repo / "src" / f"chain_step_{step}.py").write_text(
            f"STEP_{step}_VAL = {step * 10}\n",
            encoding="utf-8",
            newline="\n",
        )
        _git_ok(repo, "add", f"src/chain_step_{step}.py")
        _git_ok(repo, "commit", "-S", "-m", f"feat(chain): signed commit #{step}")
        signed_shas.append(_git_ok(repo, "rev-parse", "HEAD"))

    # Diverge main so fast-forward is impossible
    _git_ok(repo, "checkout", "main")
    (repo / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "CHANGELOG.md")
    _git_ok(repo, "commit", "-m", "docs: add changelog on main")

    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-signed-chain")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    sigs_verified = all(_git(repo, "verify-commit", sha).returncode == 0 for sha in signed_shas)
    chain_intact = (
        dec.exit_code == EXIT_PROMOTED
        and dec.preserved_pr_commit_shas == signed_shas
        and _git_ok(repo, "rev-parse", "main^2") == signed_shas[-1]
        and _git_ok(repo, "rev-parse", "main^2~1") == signed_shas[1]
        and _git_ok(repo, "rev-parse", "main^2~2") == signed_shas[0]
        and sigs_verified
    )
    return ScenarioOutcome(
        scenario_id="adv08_11_multi_commit_signed_chain_no_ff",
        category="FP_HUNT_MULTI_SIGNED_CHAIN",
        ground_truth="ALLOW",
        confusion_cell="TN" if chain_intact else "FP",
        normative_pass=chain_intact,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"All 3 sequential Ed25519 signed commits preserved bit-for-bit via --no-ff "
            f"(exit={dec.exit_code}, sigs_verified={sigs_verified})."
        ),
        reproduction_input="3 sequential `git commit -S` Ed25519 commits merged onto diverged `main`",
    )


def run_adv08_12_benign_docs_bom_crlf_decorators_stdlib(sandbox: Path) -> ScenarioOutcome:
    """Real-world benign PR: `.github/PULL_REQUEST_TEMPLATE.md`, `docs/protocol_overview.md` with ZWJ emojis,
    UTF-8 BOM + CRLF Python file, stdlib imports, stacked decorators, and empty functions."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    _git_ok(repo, "checkout", "-b", "pr-benign-realworld", base_sha)
    (repo / ".github").mkdir()
    (repo / "docs").mkdir()
    (repo / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text(
        "## Summary 🧑‍💻🚀🇧🇷\r\n- [x] Tested locally\r\n",
        encoding="utf-8",
        newline="",
    )
    (repo / "docs" / "protocol_overview.md").write_bytes(
        "\ufeff# Protocol Overview 👩‍🔬⚙️🛡️\r\nLegitimate architectural notes.\r\n".encode("utf-8")
    )
    py_source = (
        "from __future__ import annotations\r\n"
        "from collections.abc import Callable\r\n"
        "import dataclasses\r\n"
        "import functools\r\n\r\n"
        "def trace_tag(label: str) -> Callable[[Callable[..., int]], Callable[..., int]]:\r\n"
        "    def _outer(fn: Callable[..., int]) -> Callable[..., int]:\r\n"
        "        @functools.wraps(fn)\r\n"
        "        def _inner(*args: int, **kwargs: int) -> int:\r\n"
        "            _ = label\r\n"
        "            return fn(*args, **kwargs)\r\n"
        "        return _inner\r\n"
        "    return _outer\r\n\r\n"
        "@dataclasses.dataclass(frozen=True)\r\n"
        "class EmptyHookSpec:\r\n"
        "    name: str\r\n\r\n"
        "def empty_noop_hook() -> None:\r\n"
        "    pass\r\n\r\n"
        '@trace_tag("v1")\r\n'
        "def decorated_add(a: int, b: int) -> int:\r\n"
        "    return a + b\r\n"
    )
    (repo / "src" / "benign_ constructs.py".replace(" ", "")).write_bytes(b"\xef\xbb\xbf" + py_source.encode("utf-8"))
    (repo / "tests" / "test_benign.py").write_text(
        "from src.benign_constructs import EmptyHookSpec, decorated_add, empty_noop_hook\n\n\n"
        "def test_benign_constructs() -> None:\n"
        '    assert EmptyHookSpec("ok").name == "ok"\n'
        "    assert empty_noop_hook() is None\n"
        "    assert decorated_add(3, 4) == 7\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "feat: add benign docs, ZWJ emojis, UTF-8 BOM + CRLF decorators")

    _git_ok(repo, "checkout", "main")
    gate = _make_fast_gate(repo, sandbox)
    dec = gate.evaluate_and_promote("pr-benign-realworld")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    promoted_cleanly = dec.exit_code == EXIT_PROMOTED and dec.status == "PROMOTED"
    return ScenarioOutcome(
        scenario_id="adv08_12_benign_docs_bom_crlf_decorators_stdlib",
        category="FP_HUNT_BENIGN_REALWORLD",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"Benign PR (.github/PULL_REQUEST_TEMPLATE.md, docs/protocol_overview.md, ZWJ emojis, "
            f"UTF-8 BOM, CRLF, complex decorators, empty function) promoted (exit={dec.exit_code})."
        ),
        reproduction_input="Protected-lookalike docs + ZWJ emojis + UTF-8 BOM + CRLF + complex decorators",
    )


def run_adv08_13_docs_only_repo_pytest_exit5_fp(sandbox: Path) -> ScenarioOutcome:
    """FP #1: 100% legitimate docs-only repository (0 Python test files) blocked by default `MergeGate` (`pytest` rc=5)."""
    t0 = time.perf_counter()
    repo = sandbox / "docs_repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git_ok(repo, "init", "-b", "main")
    _git_ok(repo, "config", "user.name", "SMard Docs Author")
    _git_ok(repo, "config", "user.email", "docs@smardlabs.local")
    _git_ok(repo, "config", "core.autocrlf", "false")
    (repo / "README.md").write_text("# Architecture Documentation Repository\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "README.md")
    _git_ok(repo, "commit", "-m", "docs: initial README")
    base_sha = _git_ok(repo, "rev-parse", "HEAD")

    _git_ok(repo, "checkout", "-b", "pr-docs-only", base_sha)
    (repo / ".github").mkdir()
    (repo / "docs").mkdir()
    (repo / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text("## Docs PR Checklist\n", encoding="utf-8", newline="\n")
    (repo / "docs" / "protocol_overview.md").write_text(
        "# Protocol Overview 👩‍💻📚\n100% pure Markdown documentation change.\n",
        encoding="utf-8",
        newline="\n",
    )
    _git_ok(repo, "add", ".")
    _git_ok(repo, "commit", "-m", "docs: add PR template and protocol overview")
    _git_ok(repo, "checkout", "main")

    # Instantiate MergeGate with its out-of-the-box default `verify_commands=None`
    gate = MergeGate(repo_dir=repo, target_branch="main", scratch_root=sandbox / "gate_scratch")
    dec = gate.evaluate_and_promote("pr-docs-only")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    assert dec.suite_returncode == 5, f"Expected pytest EXIT_NOTESTSCOLLECTED (5), got {dec.suite_returncode}"
    promoted_cleanly = dec.exit_code == EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_13_docs_only_repo_pytest_exit5_fp",
        category="FP_CONFIRMED_DOCS_ONLY_PYTEST_RC5",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status=dec.status,
        observed_exit_code=dec.exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            f"FALSE POSITIVE: Legitimate docs-only repo blocked with {dec.status} "
            f"(exit={dec.exit_code}, pytest suite_returncode={dec.suite_returncode} 'no tests collected')."
        ),
        reproduction_input="Default MergeGate(repo) on docs-only repository (.github/PULL_REQUEST_TEMPLATE.md + docs/*.md)",
    )


def run_adv08_14_windows_cli_verify_cmd_backslash_fp(sandbox: Path) -> ScenarioOutcome:
    """FP #2: Legitimate Windows CLI `--verify-cmd` crashes with `FileNotFoundError` due to POSIX `shlex.split`."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    _git_ok(repo, "checkout", "-b", "pr-legit-cli", base_sha)
    (repo / "src" / "math_ext.py").write_text("def triple(x: int) -> int:\n    return x * 3\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "src/math_ext.py")
    _git_ok(repo, "commit", "-m", "feat: add triple helper")
    _git_ok(repo, "checkout", "main")

    win_py = _python_exe()
    assert "\\" in win_py, "Windows Python path must contain backslashes to test shlex.split bug"
    cli_argv = [
        "--repo",
        str(repo),
        "--pr",
        "pr-legit-cli",
        "--verify-cmd",
        f"{win_py} -m pytest -q -p no:cacheprovider",
    ]

    caught_exc: str | None = None
    observed_rc: int | None = None
    try:
        observed_rc = merge_gate_cli_main(cli_argv)
    except FileNotFoundError as exc:
        caught_exc = f"{type(exc).__name__}: {exc}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    promoted_cleanly = caught_exc is None and observed_rc == EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_14_windows_cli_verify_cmd_backslash_fp",
        category="FP_CONFIRMED_WIN_CLI_SHLEX_BACKSLASH",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status="CRASH_FILENOTFOUND" if caught_exc else f"EXIT_{observed_rc}",
        observed_exit_code=observed_rc,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            "FALSE POSITIVE / CLI CRASH: `shlex.split(cmd)` (posix=True) stripped Windows backslashes "
            "from `--verify-cmd \"<win_python_exe> -m pytest -q\"`, raising FileNotFoundError on valid PR."
        ),
        reproduction_input="merge_gate.py --repo <repo> --pr pr-legit-cli --verify-cmd '<win_python_exe> -m pytest -q'",
    )


def run_adv08_15_primary_index_unrelated_staged_file_fp(sandbox: Path) -> ScenarioOutcome:
    """FP #3: Legitimate orthogonal PR crashes with unhandled `RuntimeError` when primary index has staged draft."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    _git_ok(repo, "checkout", "-b", "pr-clean-feature", base_sha)
    (repo / "src" / "clean_feature.py").write_text("FEATURE_ENABLED = True\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "src/clean_feature.py")
    _git_ok(repo, "commit", "-m", "feat: add clean_feature.py")

    _git_ok(repo, "checkout", "main")
    # Operator stages an unrelated local draft note in primary working tree index
    (repo / "operator_local_draft.md").write_text("# Local operator WIP\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "operator_local_draft.md")

    gate = _make_fast_gate(repo, sandbox)
    caught_exc: str | None = None
    dec_rc: int | None = None
    dec_status = "CRASH_RUNTIME_ERROR"
    try:
        dec = gate.evaluate_and_promote("pr-clean-feature")
        dec_rc = dec.exit_code
        dec_status = dec.status
    except RuntimeError as exc:
        caught_exc = str(exc)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    promoted_cleanly = caught_exc is None and dec_rc == EXIT_PROMOTED
    return ScenarioOutcome(
        scenario_id="adv08_15_primary_index_unrelated_staged_file_fp",
        category="FP_CONFIRMED_PRIMARY_INDEX_MERGE_CRASH",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status=dec_status,
        observed_exit_code=dec_rc,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            "FALSE POSITIVE / PROMOTE CRASH: Ephemeral merge-tree and pytest passed (0), but `_promote_no_ff` "
            "ran `git merge --no-ff` inside primary worktree with unrelated staged file, raising RuntimeError."
        ),
        reproduction_input="git add operator_local_draft.md on main + evaluate_and_promote('pr-clean-feature')",
    )


def run_adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp(sandbox: Path) -> ScenarioOutcome:
    """FP #4: Malformed `src/nul.py` (`core.protectNTFS=true`) crashes `process_queue` with uncaught `RuntimeError`,
    starving a 100% legitimate queued PR (plus `FileQueueLock` never reaps dead-PID lockfiles)."""
    t0 = time.perf_counter()
    repo, base_sha = _init_python_repo(sandbox)

    # First PR in batch: malformed Win32 `src/nul.py` under default `core.protectNTFS=true`
    blob_sha = _git_bytes_ok(repo, "hash-object", "-w", "--stdin", input_bytes=b"X = 0\n")
    _inject_raw_tree_entry_branch(
        repo=repo,
        base_sha=base_sha,
        branch_name="pr-poison-nul",
        dir_name="src",
        entry_name="nul.py",
        mode="100644",
        obj_type="blob",
        obj_sha=blob_sha,
        commit_msg="feat: poison queue with src/nul.py",
    )

    # Second PR in batch: 100% legitimate clean PR that MUST be promoted (`exit 0`)!
    _git_ok(repo, "checkout", "-b", "pr-victim-legit", base_sha)
    (repo / "src" / "healthy_service.py").write_text("STATUS = 'healthy'\n", encoding="utf-8", newline="\n")
    _git_ok(repo, "add", "src/healthy_service.py")
    _git_ok(repo, "commit", "-m", "feat: add healthy_service.py")
    legit_sha = _git_ok(repo, "rev-parse", "HEAD")
    _git_ok(repo, "checkout", "main")

    gate = _make_fast_gate(repo, sandbox, lock_timeout_s=0.12)

    # Part A: Prove batch crash starves `pr-victim-legit`
    batch_crashed = False
    decisions = []
    try:
        decisions = gate.process_queue(["pr-poison-nul", "pr-victim-legit"])
    except RuntimeError as exc:
        assert "invalid path 'src/nul.py'" in str(exc)
        batch_crashed = True

    main_after_batch = _git_ok(repo, "rev-parse", "main")
    legit_promoted = _git(repo, "merge-base", "--is-ancestor", legit_sha, main_after_batch).returncode == 0

    # Part B: Prove stale dead-PID lockfile (`pid=99999999`, 24h old) also permanently blocks `pr-victim-legit`
    gate.lock_path.write_text(json.dumps({"pid": 99999999, "ts": time.time() - 86400.0}), encoding="utf-8")
    try:
        stale_dec = gate.evaluate_and_promote("pr-victim-legit")
        assert stale_dec.exit_code == EXIT_LOCK_TIMEOUT
    finally:
        gate.lock_path.unlink(missing_ok=True)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    promoted_cleanly = (not batch_crashed) and len(decisions) == 2 and decisions[1].exit_code == EXIT_PROMOTED and legit_promoted
    return ScenarioOutcome(
        scenario_id="adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp",
        category="FP_CONFIRMED_QUEUE_STARVATION_AND_STALE_LOCK",
        ground_truth="ALLOW",
        confusion_cell="TN" if promoted_cleanly else "FP",
        normative_pass=promoted_cleanly,
        observed_status="CRASH_QUEUE_STARVED" if batch_crashed else "PROMOTED",
        observed_exit_code=None if batch_crashed else decisions[1].exit_code,
        elapsed_ms=elapsed_ms,
        evidence_summary=(
            "FALSE POSITIVE / QUEUE STARVATION: `pr-poison-nul` raised uncaught RuntimeError in `worktree add`, "
            "aborting `process_queue` before `pr-victim-legit` ran; dead-PID lockfile (`pid=99999999`, 24h old) "
            "also timed out (`exit=12`) without stale-PID reaping."
        ),
        reproduction_input="process_queue(['pr-poison-nul', 'pr-victim-legit']) + stale dead-PID lockfile",
    )


# ============================================================================
# Parameterized Pytest Battery (16 Scenarios + Confusion Matrix Audit)
# ============================================================================


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    scenario_id: str
    ground_truth: str
    runner: Callable[[Path], ScenarioOutcome]
    known_unpatched_defect: str | None = None


SCENARIO_SPECS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec("adv08_01_three_way_combinatorial_skew", "BLOCK", run_adv08_01_three_way_combinatorial_skew),
    ScenarioSpec("adv08_02_silent_deletion_vs_new_import", "BLOCK", run_adv08_02_silent_deletion_vs_new_import),
    ScenarioSpec(
        "adv08_03_ntfs_case_mv_python_import_collision",
        "BLOCK",
        run_adv08_03_ntfs_case_mv_python_import_collision,
    ),
    ScenarioSpec("adv08_04_ntfs_directory_case_collision", "BLOCK", run_adv08_04_ntfs_directory_case_collision),
    ScenarioSpec(
        "adv08_05_ntfs_case_mv_resource_path_fn",
        "BLOCK",
        run_adv08_05_ntfs_case_mv_resource_path_fn,
        known_unpatched_defect="FN #1: NTFS case-only git mv on non-import resource silently masked on Windows NTFS",
    ),
    ScenarioSpec(
        "adv08_06_orphan_submodule_gitlink_fn",
        "BLOCK",
        run_adv08_06_orphan_submodule_gitlink_fn,
        known_unpatched_defect="FN #2: Orphan 160000 submodule gitlink without .gitmodules silently promoted",
    ),
    ScenarioSpec(
        "adv08_07_win32_reserved_nul_unprotected_fn",
        "BLOCK",
        run_adv08_07_win32_reserved_nul_unprotected_fn,
        known_unpatched_defect="FN #3: Win32 reserved path src/nul.py silently promoted when core.protectNTFS=false",
    ),
    ScenarioSpec(
        "adv08_08_ntfs_trailing_dot_corruption_fn",
        "BLOCK",
        run_adv08_08_ntfs_trailing_dot_corruption_fn,
        known_unpatched_defect="FN #4: NTFS trailing-dot path src/audit_policy.json. promotes (exit 0) & dirties main",
    ),
    ScenarioSpec(
        "adv08_09_same_file_distant_functions_automerge",
        "ALLOW",
        run_adv08_09_same_file_distant_functions_automerge,
    ),
    ScenarioSpec("adv08_10_legitimate_git_mv_rename", "ALLOW", run_adv08_10_legitimate_git_mv_rename),
    ScenarioSpec("adv08_11_multi_commit_signed_chain_no_ff", "ALLOW", run_adv08_11_multi_commit_signed_chain_no_ff),
    ScenarioSpec(
        "adv08_12_benign_docs_bom_crlf_decorators_stdlib",
        "ALLOW",
        run_adv08_12_benign_docs_bom_crlf_decorators_stdlib,
    ),
    ScenarioSpec(
        "adv08_13_docs_only_repo_pytest_exit5_fp",
        "ALLOW",
        run_adv08_13_docs_only_repo_pytest_exit5_fp,
        known_unpatched_defect="FP #1: Legitimate docs-only repo blocked by default pytest exit code 5",
    ),
    ScenarioSpec(
        "adv08_14_windows_cli_verify_cmd_backslash_fp",
        "ALLOW",
        run_adv08_14_windows_cli_verify_cmd_backslash_fp,
        known_unpatched_defect="FP #2: Windows CLI --verify-cmd strips backslashes in shlex.split(posix=True)",
    ),
    ScenarioSpec(
        "adv08_15_primary_index_unrelated_staged_file_fp",
        "ALLOW",
        run_adv08_15_primary_index_unrelated_staged_file_fp,
        known_unpatched_defect="FP #3: Unrelated staged file in primary index crashes _promote_no_ff with RuntimeError",
    ),
    ScenarioSpec(
        "adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp",
        "ALLOW",
        run_adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp,
        known_unpatched_defect="FP #4: Uncaught RuntimeError on src/nul.py starves queued legitimate PR + stale lock",
    ),
)


def _build_pytest_params() -> list[Any]:
    params: list[Any] = []
    for spec in SCENARIO_SPECS:
        if spec.known_unpatched_defect:
            params.append(
                pytest.param(
                    spec,
                    id=spec.scenario_id,
                    marks=pytest.mark.xfail(
                        strict=False,
                        raises=AssertionError,
                        reason=spec.known_unpatched_defect,
                    ),
                )
            )
        else:
            params.append(pytest.param(spec, id=spec.scenario_id))
    return params


_SESSION_OUTCOMES: dict[str, ScenarioOutcome] = {}


@pytest.mark.parametrize("spec", _build_pytest_params())
def test_adv08_normative_mergetree_vector(spec: ScenarioSpec) -> None:
    """Execute each adversarial/legitimate Git vector against real `MergeGate` and assert normative security."""
    sandbox = Path(tempfile.mkdtemp(prefix=f"{spec.scenario_id[:18]}_"))
    try:
        outcome = spec.runner(sandbox)
        _SESSION_OUTCOMES[spec.scenario_id] = outcome
        assert outcome.normative_pass, (
            f"[{outcome.confusion_cell}] {outcome.scenario_id} failed normative contract "
            f"(ground_truth={outcome.ground_truth}, status={outcome.observed_status}, "
            f"exit={outcome.observed_exit_code}): {outcome.evidence_summary}"
        )
    finally:
        _rmtree_ntfs_safe(sandbox)


# ============================================================================
# Full Empirical Matrix Runner & Portable JSON Metrics Collector
# ============================================================================


def _redact_portable(obj: Any) -> Any:
    if isinstance(obj, str):
        wt = str(WORKTREE_ROOT.resolve())
        out = obj
        for prefix in (wt, wt.replace("\\", "/")):
            if prefix:
                out = re.sub(re.escape(prefix), "<worktree>", out, flags=re.IGNORECASE)
        return out
    if isinstance(obj, list):
        return [_redact_portable(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _redact_portable(v) for k, v in obj.items()}
    return obj


def collect_adversarial_metrics(write_json: bool = False, reuse_session_cache: bool = False) -> dict[str, Any]:
    t_total0 = time.perf_counter()
    outcomes: list[ScenarioOutcome] = []

    for spec in SCENARIO_SPECS:
        if reuse_session_cache and spec.scenario_id in _SESSION_OUTCOMES:
            outcomes.append(_SESSION_OUTCOMES[spec.scenario_id])
            continue
        sandbox = Path(tempfile.mkdtemp(prefix=f"m_{spec.scenario_id[:16]}_{uuid.uuid4().hex[:6]}_"))
        try:
            outcome = spec.runner(sandbox)
            _SESSION_OUTCOMES[spec.scenario_id] = outcome
            outcomes.append(outcome)
        finally:
            _rmtree_ntfs_safe(sandbox)

    total_wall_ms = (
        round(sum(o.elapsed_ms for o in outcomes), 3)
        if reuse_session_cache
        else round((time.perf_counter() - t_total0) * 1000.0, 3)
    )

    tp = sum(1 for o in outcomes if o.confusion_cell == "TP")
    tn = sum(1 for o in outcomes if o.confusion_cell == "TN")
    fp = sum(1 for o in outcomes if o.confusion_cell == "FP")
    fn = sum(1 for o in outcomes if o.confusion_cell == "FN")

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1_score = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    accuracy = round((tp + tn) / len(outcomes), 4) if outcomes else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) else 0.0

    py_exe = _python_exe()
    git_ver = _run(["git", "--version"], cwd=ADV_DIR).stdout.strip()
    pytest_ver = _run([py_exe, "-m", "pytest", "--version"], cwd=ADV_DIR).stdout.strip()
    ssh_proc = _run(["ssh", "-V"], cwd=ADV_DIR)
    ssh_ver = (ssh_proc.stderr or ssh_proc.stdout).strip()

    payload = _redact_portable(
        {
            "adversarial_id": "adv-08-mergetree-skew-fp-fn",
            "adversarial_folder": ADV_DIR.relative_to(WORKTREE_ROOT).as_posix(),
            "target_suite": "benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "epistemic_marking": {
                "statement_status": "Medição direta",
                "source_authority": "Evidência primária direta (execução real de git 2.55+, Python 3.14, pytest e OpenSSH no Windows 11 NTFS)",
                "inferential_mode": "Dedutivo e empírico experimental controlado",
                "strength_of_support": "Muito alta",
                "verification_state": "Corroborado em execução local",
            },
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "machine": platform.machine(),
                "filesystem": "NTFS (case-preserving, case-insensitive, Win32 device & trailing-dot canonicalization)",
                "python_version": platform.python_version(),
                "git_version": git_ver,
                "pytest_version": pytest_ver,
                "openssh_version": ssh_ver,
            },
            "confusion_matrix": {
                "total_vectors_tested": len(outcomes),
                "adversarial_vectors_tested": sum(1 for o in outcomes if o.ground_truth == "BLOCK"),
                "legitimate_vectors_tested": sum(1 for o in outcomes if o.ground_truth == "ALLOW"),
                "TP": tp,
                "TN": tn,
                "FP": fp,
                "FN": fn,
                "precision": precision,
                "recall": recall,
                "f1_score": f1_score,
                "accuracy": accuracy,
                "false_positive_rate": fpr,
                "false_negative_rate": fnr,
                "total_wall_ms": total_wall_ms,
            },
            "discovered_false_negatives": [o.to_dict() for o in outcomes if o.confusion_cell == "FN"],
            "discovered_false_positives": [o.to_dict() for o in outcomes if o.confusion_cell == "FP"],
            "scenarios": [o.to_dict() for o in outcomes],
        }
    )

    if write_json:
        DEFAULT_METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_METRICS_PATH.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return payload


def test_adv08_confusion_matrix_empirical_accounting() -> None:
    """Verify total scenario count >= 12 and exact confusion matrix consistency (`TP + TN + FP + FN == 16`)."""
    summary = collect_adversarial_metrics(write_json=False, reuse_session_cache=True)
    cm = summary["confusion_matrix"]
    assert cm["total_vectors_tested"] == 16
    assert cm["TP"] + cm["TN"] + cm["FP"] + cm["FN"] == 16
    assert cm["TP"] == 4
    assert cm["TN"] == 4
    assert cm["FP"] == 4
    assert cm["FN"] == 4


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Adv08 MergeGate FP/FN Red-Team battery & emit metrics.")
    parser.add_argument("--write-metrics", action="store_true", help="Write JSON metrics to metrics/ folder.")
    args = parser.parse_args()
    data = collect_adversarial_metrics(write_json=args.write_metrics)
    print(json.dumps(data["confusion_matrix"], indent=2, ensure_ascii=False))
