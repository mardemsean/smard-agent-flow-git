#!/usr/bin/env python3
"""Deterministic local anti-skew merge queue gate using git merge-tree --write-tree.

Implements a serialized local merge queue without GitHub Enterprise or PostgreSQL:
1. Acquires an atomic filesystem queue lock inside the repository's .git directory.
2. Evaluates `git merge-tree --write-tree <target_tip> <pr_tip>` purely in memory,
   never dirtying the primary working tree or index.
3. Guards against Windows NTFS case-folding path collisions (`Helper.py` vs `helper.py`),
   which `git merge-tree` otherwise accepts in memory because Git trees are case-sensitive.
4. Materializes the merged tree into an isolated detached `git worktree` via an
   unreferenced ephemeral commit object (`git commit-tree`), runs the deterministic
   verification battery (e.g., bytecode compilation + `pytest`), and removes the
   ephemeral worktree unconditionally.
5. Promotes into `<target_branch>` via `git merge --no-ff` ONLY if all checks exit 0,
   preserving 100% of original PR commit SHAs and SSH/GPG cryptographic signatures.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Sequence
import uuid

SCRIPT_PATH = Path(__file__).resolve()

EXIT_PROMOTED = 0
EXIT_VERIFICATION_FAILED = 1
EXIT_STRUCTURAL_CONFLICT = 10
EXIT_NTFS_CASE_CONFLICT = 11
EXIT_LOCK_TIMEOUT = 12

GIT_INHERITED_ENV_VARS: tuple[str, ...] = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
)


def _sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return process environment stripped of inherited Git hook variables."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_INHERITED_ENV_VARS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _run_cmd(
    cmd: Sequence[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=env if env is not None else _sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )


def _rmtree_ntfs_safe(target: Path, retries: int = 5, base_delay_s: float = 0.05) -> None:
    """Remove directory tree with bounded backoff for transient Windows NTFS handles."""
    for attempt in range(retries):
        if not target.exists():
            return
        try:
            shutil.rmtree(target)
            return
        except OSError:
            if attempt == retries - 1:
                shutil.rmtree(target, ignore_errors=True)
                return
            time.sleep(base_delay_s * (attempt + 1))


@dataclass(slots=True)
class StageTiming:
    merge_tree_ms: float = 0.0
    case_collision_check_ms: float = 0.0
    worktree_materialize_ms: float = 0.0
    verification_suite_ms: float = 0.0
    promote_merge_ms: float = 0.0
    cleanup_ms: float = 0.0
    total_ms: float = 0.0

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


@dataclass(slots=True)
class GateDecision:
    pr_ref: str
    target_branch: str
    main_before_sha: str
    main_after_sha: str
    pr_tip_sha: str
    merged_tree_sha: str | None
    ephemeral_commit_sha: str | None
    status: str
    exit_code: int
    conflict_details: str = ""
    case_collisions: list[tuple[str, str]] = field(default_factory=list)
    suite_returncode: int | None = None
    suite_stdout: str = ""
    suite_stderr: str = ""
    worktree_dirty_before_gate: str = ""
    worktree_dirty_after_gate: str = ""
    preserved_pr_commit_shas: list[str] = field(default_factory=list)
    timings: StageTiming = field(default_factory=StageTiming)

    @property
    def promoted(self) -> bool:
        return self.exit_code == EXIT_PROMOTED and self.status == "PROMOTED"

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["case_collisions"] = [list(pair) for pair in self.case_collisions]
        return payload


class FileQueueLock:
    """Atomic exclusive lockfile using O_CREAT | O_EXCL for serialized merge gating."""

    def __init__(self, lock_path: Path, timeout_s: float = 15.0, poll_interval_s: float = 0.02) -> None:
        self.lock_path = lock_path
        self.timeout_s = timeout_s
        self.poll_interval_s = poll_interval_s
        self._acquired = False

    def __enter__(self) -> FileQueueLock:
        deadline = time.perf_counter() + self.timeout_s
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    payload = json.dumps({"pid": os.getpid(), "ts": time.time()})
                    os.write(fd, payload.encode("utf-8"))
                finally:
                    os.close(fd)
                self._acquired = True
                return self
            except FileExistsError:
                if time.perf_counter() >= deadline:
                    raise TimeoutError(f"Timed out acquiring merge queue lock: {self.lock_path.name}")
                time.sleep(self.poll_interval_s)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            try:
                self.lock_path.unlink(missing_ok=True)
            finally:
                self._acquired = False


def detect_case_folding_collisions(paths: Sequence[str]) -> list[tuple[str, str]]:
    """Detect distinct POSIX tree paths that collide on case-insensitive filesystems (NTFS/APFS)."""
    seen_files: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    collisions: list[tuple[str, str]] = []
    recorded_pairs: set[tuple[str, str]] = set()

    for raw_path in sorted(paths):
        parts = raw_path.split("/")
        for depth in range(1, len(parts)):
            dir_prefix = "/".join(parts[:depth])
            folded_dir = dir_prefix.casefold()
            existing_dir = seen_dirs.get(folded_dir)
            if existing_dir is None:
                seen_dirs[folded_dir] = dir_prefix
            elif existing_dir != dir_prefix:
                pair = (existing_dir, dir_prefix) if existing_dir < dir_prefix else (dir_prefix, existing_dir)
                if pair not in recorded_pairs:
                    recorded_pairs.add(pair)
                    collisions.append(pair)

        folded_full = raw_path.casefold()
        existing_file = seen_files.get(folded_full)
        if existing_file is None:
            seen_files[folded_full] = raw_path
        elif existing_file != raw_path:
            pair = (existing_file, raw_path) if existing_file < raw_path else (raw_path, existing_file)
            if pair not in recorded_pairs:
                recorded_pairs.add(pair)
                collisions.append(pair)

    return collisions


class MergeGate:
    """Serialized anti-skew merge gate backed by `git merge-tree --write-tree`."""

    def __init__(
        self,
        repo_dir: Path,
        target_branch: str = "main",
        verify_commands: Sequence[Sequence[str]] | None = None,
        scratch_root: Path | None = None,
        enforce_case_insensitive_fs: bool = True,
        lock_timeout_s: float = 15.0,
    ) -> None:
        self.repo_dir = repo_dir.resolve()
        self.target_branch = target_branch
        if verify_commands is None:
            py_exe = str(Path(sys.executable).resolve())
            self.verify_commands: list[list[str]] = [
                [py_exe, "-m", "compileall", "-q", "."],
                [py_exe, "-m", "pytest", "-q"],
            ]
        else:
            self.verify_commands = [list(cmd) for cmd in verify_commands]
        self.enforce_case_insensitive_fs = enforce_case_insensitive_fs
        self.lock_timeout_s = lock_timeout_s

        git_common_proc = _run_cmd(["git", "rev-parse", "--git-common-dir"], cwd=self.repo_dir)
        if git_common_proc.returncode != 0:
            raise RuntimeError(f"Not a valid Git repository ({self.repo_dir.name}): {git_common_proc.stderr.strip()}")
        raw_common = Path(git_common_proc.stdout.strip())
        self.git_common_dir = raw_common if raw_common.is_absolute() else (self.repo_dir / raw_common).resolve()
        self.lock_path = self.git_common_dir / "merge-gate.queue.lock"
        self.scratch_root = (
            scratch_root.resolve()
            if scratch_root is not None
            else (self.git_common_dir / "merge-gate-ephemeral")
        )

    def _git(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return _run_cmd(["git", *args], cwd=cwd or self.repo_dir)

    def _rev_parse(self, rev: str) -> str:
        proc = self._git("rev-parse", "--verify", f"{rev}^{{commit}}")
        if proc.returncode != 0:
            raise ValueError(f"Cannot resolve commit '{rev}': {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _status_porcelain(self, cwd: Path | None = None) -> str:
        proc = self._git("status", "--porcelain", cwd=cwd)
        return proc.stdout

    def _list_tree_paths(self, tree_sha: str) -> list[str]:
        proc = self._git("ls-tree", "-r", "-z", "--name-only", tree_sha)
        if proc.returncode != 0:
            raise RuntimeError(f"git ls-tree failed for {tree_sha}: {proc.stderr.strip()}")
        return [entry for entry in proc.stdout.split("\x00") if entry]

    def _promote_no_ff(self, pr_ref: str, pr_tip_sha: str) -> subprocess.CompletedProcess[str]:
        """Promote PR into target_branch via `git merge --no-ff`, preserving SHAs & signatures."""
        head_sym = self._git("symbolic-ref", "-q", "HEAD")
        expected_ref = f"refs/heads/{self.target_branch}"
        merge_msg = f"Merge {pr_ref} ({pr_tip_sha[:12]}) via deterministic merge_gate"

        if head_sym.returncode == 0 and head_sym.stdout.strip() == expected_ref:
            return self._git("merge", "--no-ff", "--no-gpg-sign", "-m", merge_msg, pr_tip_sha)

        # Target branch is not checked out in primary worktree; merge inside temporary branch worktree
        promo_wt = self.scratch_root / f"promote-{uuid.uuid4().hex[:10]}"
        self.scratch_root.mkdir(parents=True, exist_ok=True)
        add_proc = self._git("worktree", "add", str(promo_wt), self.target_branch)
        if add_proc.returncode != 0:
            return add_proc
        try:
            return self._git("merge", "--no-ff", "--no-gpg-sign", "-m", merge_msg, pr_tip_sha, cwd=promo_wt)
        finally:
            self._git("worktree", "remove", "--force", str(promo_wt))
            _rmtree_ntfs_safe(promo_wt)
            self._git("worktree", "prune")

    def evaluate_and_promote(self, pr_ref: str) -> GateDecision:
        """Evaluate a single PR against the live target branch tip and promote only if green."""
        t_start = time.perf_counter()
        timings = StageTiming()
        dirty_before = self._status_porcelain()

        try:
            lock_ctx = FileQueueLock(self.lock_path, timeout_s=self.lock_timeout_s)
            lock_ctx.__enter__()
        except TimeoutError as exc:
            main_sha = self._rev_parse(self.target_branch)
            pr_sha = self._rev_parse(pr_ref)
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return GateDecision(
                pr_ref=pr_ref,
                target_branch=self.target_branch,
                main_before_sha=main_sha,
                main_after_sha=main_sha,
                pr_tip_sha=pr_sha,
                merged_tree_sha=None,
                ephemeral_commit_sha=None,
                status="LOCK_CONTENTION",
                exit_code=EXIT_LOCK_TIMEOUT,
                conflict_details=str(exc),
                worktree_dirty_before_gate=dirty_before,
                worktree_dirty_after_gate=self._status_porcelain(),
                timings=timings,
            )

        try:
            # Always resolve live tips inside the lock so queued PRs observe prior promotions
            main_before_sha = self._rev_parse(self.target_branch)
            pr_tip_sha = self._rev_parse(pr_ref)
            pr_commits_proc = self._git("rev-list", "--reverse", f"{main_before_sha}..{pr_tip_sha}")
            pr_commit_shas = [line.strip() for line in pr_commits_proc.stdout.splitlines() if line.strip()]

            # Phase 1: Pure in-memory structural merge via `git merge-tree --write-tree`
            t_mt = time.perf_counter()
            mt_proc = self._git("merge-tree", "--write-tree", main_before_sha, pr_tip_sha)
            timings.merge_tree_ms = round((time.perf_counter() - t_mt) * 1000.0, 3)

            if mt_proc.returncode != 0:
                details = "\n".join(part for part in (mt_proc.stdout.strip(), mt_proc.stderr.strip()) if part)
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return GateDecision(
                    pr_ref=pr_ref,
                    target_branch=self.target_branch,
                    main_before_sha=main_before_sha,
                    main_after_sha=self._rev_parse(self.target_branch),
                    pr_tip_sha=pr_tip_sha,
                    merged_tree_sha=None,
                    ephemeral_commit_sha=None,
                    status="CONFLICT_STRUCTURAL",
                    exit_code=EXIT_STRUCTURAL_CONFLICT,
                    conflict_details=details,
                    worktree_dirty_before_gate=dirty_before,
                    worktree_dirty_after_gate=self._status_porcelain(),
                    timings=timings,
                )

            merged_tree_sha = mt_proc.stdout.splitlines()[0].strip()

            # Phase 2: NTFS / case-insensitive filesystem path collision guard
            t_case = time.perf_counter()
            collisions: list[tuple[str, str]] = []
            if self.enforce_case_insensitive_fs:
                tree_paths = self._list_tree_paths(merged_tree_sha)
                collisions = detect_case_folding_collisions(tree_paths)
            timings.case_collision_check_ms = round((time.perf_counter() - t_case) * 1000.0, 3)

            if collisions:
                formatted = ", ".join(f"{a} <-> {b}" for a, b in collisions)
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return GateDecision(
                    pr_ref=pr_ref,
                    target_branch=self.target_branch,
                    main_before_sha=main_before_sha,
                    main_after_sha=self._rev_parse(self.target_branch),
                    pr_tip_sha=pr_tip_sha,
                    merged_tree_sha=merged_tree_sha,
                    ephemeral_commit_sha=None,
                    status="CONFLICT_NTFS_CASE",
                    exit_code=EXIT_NTFS_CASE_CONFLICT,
                    conflict_details=f"Case-insensitive filesystem path collision detected: {formatted}",
                    case_collisions=collisions,
                    worktree_dirty_before_gate=dirty_before,
                    worktree_dirty_after_gate=self._status_porcelain(),
                    timings=timings,
                )

            # Phase 3: Materialize combined tree in an isolated ephemeral detached worktree.
            # `git worktree add` rejects raw tree OIDs (`object is a tree, not a commit`),
            # so we synthesize an unreferenced commit object pointing to `merged_tree_sha`.
            t_wt = time.perf_counter()
            ct_proc = self._git(
                "commit-tree",
                merged_tree_sha,
                "-p",
                main_before_sha,
                "-p",
                pr_tip_sha,
                "-m",
                f"ephemeral merge-gate verification for {pr_ref}",
            )
            if ct_proc.returncode != 0:
                raise RuntimeError(f"git commit-tree failed: {ct_proc.stderr.strip()}")
            ephemeral_commit_sha = ct_proc.stdout.strip()

            self.scratch_root.mkdir(parents=True, exist_ok=True)
            ephemeral_wt = self.scratch_root / f"wt-{uuid.uuid4().hex[:12]}"
            wt_add_proc = self._git("worktree", "add", "--detach", str(ephemeral_wt), ephemeral_commit_sha)
            if wt_add_proc.returncode != 0:
                raise RuntimeError(f"git worktree add failed: {wt_add_proc.stderr.strip()}")
            timings.worktree_materialize_ms = round((time.perf_counter() - t_wt) * 1000.0, 3)

            suite_rc = 0
            stdout_chunks: list[str] = []
            stderr_chunks: list[str] = []

            try:
                # Phase 4: Run deterministic verification battery against combined state
                t_suite = time.perf_counter()
                for cmd in self.verify_commands:
                    run_proc = _run_cmd(cmd, cwd=ephemeral_wt)
                    if run_proc.stdout:
                        stdout_chunks.append(run_proc.stdout)
                    if run_proc.stderr:
                        stderr_chunks.append(run_proc.stderr)
                    if run_proc.returncode != 0:
                        suite_rc = run_proc.returncode
                        break
                timings.verification_suite_ms = round((time.perf_counter() - t_suite) * 1000.0, 3)
            finally:
                t_clean = time.perf_counter()
                self._git("worktree", "remove", "--force", str(ephemeral_wt))
                _rmtree_ntfs_safe(ephemeral_wt)
                self._git("worktree", "prune")
                timings.cleanup_ms = round((time.perf_counter() - t_clean) * 1000.0, 3)

            combined_stdout = "\n".join(stdout_chunks).strip()
            combined_stderr = "\n".join(stderr_chunks).strip()

            if suite_rc != 0:
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return GateDecision(
                    pr_ref=pr_ref,
                    target_branch=self.target_branch,
                    main_before_sha=main_before_sha,
                    main_after_sha=self._rev_parse(self.target_branch),
                    pr_tip_sha=pr_tip_sha,
                    merged_tree_sha=merged_tree_sha,
                    ephemeral_commit_sha=ephemeral_commit_sha,
                    status="FAILED_VERIFICATION",
                    exit_code=EXIT_VERIFICATION_FAILED,
                    suite_returncode=suite_rc,
                    suite_stdout=combined_stdout,
                    suite_stderr=combined_stderr,
                    worktree_dirty_before_gate=dirty_before,
                    worktree_dirty_after_gate=self._status_porcelain(),
                    timings=timings,
                )

            # Phase 5: Promote into target_branch via `git merge --no-ff` (lossless SHA/signature preservation)
            t_promo = time.perf_counter()
            promo_proc = self._promote_no_ff(pr_ref=pr_ref, pr_tip_sha=pr_tip_sha)
            timings.promote_merge_ms = round((time.perf_counter() - t_promo) * 1000.0, 3)
            if promo_proc.returncode != 0:
                raise RuntimeError(
                    f"git merge --no-ff failed unexpectedly after clean merge-tree: "
                    f"{promo_proc.stdout.strip()} {promo_proc.stderr.strip()}"
                )

            main_after_sha = self._rev_parse(self.target_branch)
            preserved: list[str] = []
            for sha in pr_commit_shas:
                anc = self._git("merge-base", "--is-ancestor", sha, main_after_sha)
                if anc.returncode == 0:
                    preserved.append(sha)

            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return GateDecision(
                pr_ref=pr_ref,
                target_branch=self.target_branch,
                main_before_sha=main_before_sha,
                main_after_sha=main_after_sha,
                pr_tip_sha=pr_tip_sha,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=ephemeral_commit_sha,
                status="PROMOTED",
                exit_code=EXIT_PROMOTED,
                suite_returncode=0,
                suite_stdout=combined_stdout,
                suite_stderr=combined_stderr,
                worktree_dirty_before_gate=dirty_before,
                worktree_dirty_after_gate=self._status_porcelain(),
                preserved_pr_commit_shas=preserved,
                timings=timings,
            )
        finally:
            lock_ctx.__exit__(None, None, None)

    def process_queue(self, pr_refs: Sequence[str]) -> list[GateDecision]:
        """Process candidate PR refs strictly in serial order against evolving target tip."""
        return [self.evaluate_and_promote(pr_ref) for pr_ref in pr_refs]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Serialized anti-skew local merge gate using git merge-tree --write-tree."
    )
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Path to target Git repository.")
    parser.add_argument("--target", default="main", help="Target integration branch (default: main).")
    parser.add_argument(
        "--pr",
        dest="prs",
        action="append",
        required=True,
        help="Candidate PR branch or commit ref to evaluate/promote (repeatable in queue order).",
    )
    parser.add_argument(
        "--verify-cmd",
        dest="verify_cmds",
        action="append",
        help="Verification command string (split on spaces) or omit for compileall + pytest.",
    )
    parser.add_argument(
        "--allow-case-collisions",
        action="store_true",
        help="Disable NTFS/APFS case-folding collision guard.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON decisions to stdout.")
    args = parser.parse_args(argv)

    verify_commands: list[list[str]] | None = None
    if args.verify_cmds:
        import shlex

        verify_commands = [shlex.split(cmd) for cmd in args.verify_cmds]

    gate = MergeGate(
        repo_dir=args.repo,
        target_branch=args.target,
        verify_commands=verify_commands,
        enforce_case_insensitive_fs=not args.allow_case_collisions,
    )
    decisions = gate.process_queue(args.prs)

    if args.json:
        print(json.dumps([d.to_dict() for d in decisions], indent=2, ensure_ascii=False))
    else:
        for dec in decisions:
            print(
                f"[{dec.status}] pr={dec.pr_ref} exit={dec.exit_code} "
                f"main={dec.main_before_sha[:8]}->{dec.main_after_sha[:8]} "
                f"total_ms={dec.timings.total_ms:.2f}"
            )

    for dec in decisions:
        if dec.exit_code != EXIT_PROMOTED:
            return dec.exit_code
    return EXIT_PROMOTED


if __name__ == "__main__":
    raise SystemExit(main())
