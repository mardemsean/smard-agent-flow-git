#!/usr/bin/env python3
"""
Fail-closed cross-platform Git hook dispatcher provisioned inside `<worktree-git-dir>/smard-hooks/runtime/run_git_hook.py`.

Security & protocol invariants:
  - Verifies `<worktree-git-dir>/smard-hooks/runtime` containment and non-symlink ancestors BEFORE importing any
    sibling Python module (never dynamically loading code or chained hooks from the mutable working tree checkout).
  - Chains ONLY immutable snapshots stored inside `<worktree-git-dir>/smard-hooks/legacy/<stage>.legacy` (including
    extensionless Windows PE `MZ` executables such as `git-lfs`).
  - Locks `check_guardrails.py` and optional `dual_reviewer.py` to a single staged index SHA-256 snapshot across `pre-commit`.
  - On `pre-push`: validates strict 40/64-hex OIDs on `local_sha` and `remote_sha`, never lets unmerged target-commit
    `base_branch` config override `<remote>/HEAD` or `main`, and checks BOTH incremental `remote_sha..local_sha` AND
    cumulative `<base>..local_sha`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_HEX_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SAFE_REMOTE_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$")
_ALL_GIT_HOOK_STAGES = {
    "applypatch-msg", "pre-applypatch", "post-applypatch",
    "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
    "pre-rebase", "post-checkout", "post-merge", "pre-push",
    "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
    "sendemail-validate", "fsmonitor-watchman",
    "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
    "post-index-change",
}


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    return False


def _is_darwin_system_root_alias(cur: Path) -> bool:
    if sys.platform != "darwin":
        return False
    if cur.parent != Path("/") or cur.name not in {"var", "tmp", "etc"}:
        return False
    try:
        target = os.readlink(cur)
    except OSError:
        return False
    return target in {f"private/{cur.name}", f"/private/{cur.name}"}


def _assert_no_reparse_ancestors(target: Path) -> Path:
    if target.is_absolute():
        base = target
    elif os.name == 'nt' and target.drive:
        base = Path(os.path.abspath(target.drive)).joinpath(*target.parts[1:])
    elif os.name == 'nt' and target.root:
        base = Path(os.path.abspath('\\')).joinpath(*target.parts[1:])
    else:
        base = Path.cwd() / target
    parts = base.parts
    cur_lex = Path(parts[0]) if parts else base
    for seg in parts[1:]:
        if seg == ".":
            continue
        if seg == "..":
            if _lexists(cur_lex) and _is_reparse_or_symlink(cur_lex):
                raise RuntimeError(f"SECURITY BLOCKED: symlink/junction traversed before '..': {cur_lex}")
            cur_lex = cur_lex.parent
            continue
        cand_next = cur_lex / seg
        if _is_darwin_system_root_alias(cand_next):
            cur_lex = Path("/private") / cand_next.name
            continue
        cur_lex = cand_next
        if _lexists(cur_lex) and _is_reparse_or_symlink(cur_lex):
            raise RuntimeError(f"SECURITY BLOCKED: symlink/junction component rejected: {cur_lex}")
    raw_abs = Path(os.path.abspath(str(cur_lex)))
    for anc in (raw_abs, *raw_abs.parents):
        if anc.parent == anc:
            break
        if _is_darwin_system_root_alias(anc):
            continue
        if _lexists(anc) and _is_reparse_or_symlink(anc):
            raise RuntimeError(f"SECURITY BLOCKED: symlink/junction ancestor rejected: {anc}")
    return raw_abs.resolve(strict=True)


def _resolve_worktree_git_dir_direct(repo_root: Path) -> Path:
    dot_git = repo_root / ".git"
    if not _lexists(dot_git) or _is_reparse_or_symlink(dot_git):
        raise RuntimeError(f"SECURITY BLOCKED: missing or symlinked .git entry at {dot_git}")
    st = os.lstat(dot_git)
    if stat.S_ISDIR(st.st_mode):
        return _assert_no_reparse_ancestors(dot_git)
    if stat.S_ISREG(st.st_mode):
        first_line = dot_git.read_text(encoding="utf-8", errors="strict").splitlines()
        if not first_line or not first_line[0].strip().lower().startswith("gitdir:"):
            raise RuntimeError(f"SECURITY BLOCKED: malformed .git pointer file at {dot_git}")
        raw_gd = first_line[0].split(":", 1)[1].strip()
        norm_gd = raw_gd.replace("/", "\\")
        norm_rr = str(repo_root).replace("/", "\\")
        if not raw_gd or (os.name == "nt" and norm_gd.startswith("\\\\") and not norm_rr.startswith("\\\\")):
            raise RuntimeError(f"SECURITY BLOCKED: invalid or off-host UNC gitdir pointer in {dot_git}")
        gd_cand = Path(raw_gd) if Path(raw_gd).is_absolute() else (repo_root / raw_gd)
        return _assert_no_reparse_ancestors(gd_cand)
    raise RuntimeError(f"SECURITY BLOCKED: .git entry is neither directory nor regular pointer file: {dot_git}")


def _load_verified_guardrails(repo_root: Path, guardrails_py: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_guardrails", guardrails_py)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load verified module from {guardrails_py}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_guardrails"] = mod
    spec.loader.exec_module(mod)
    forbidden = mod._discover_checkout_roots_no_git(repo_root)
    exe_res = Path(sys.executable).resolve(strict=True)
    if mod._is_inside_any(exe_res, forbidden):
        raise RuntimeError(f"SECURITY BLOCKED: Python interpreter {exe_res} resides inside a repository worktree.")
    return mod


def _worktree_git_dir(cg: ModuleType, repo_root: Path) -> Path:
    proc = cg._git(repo_root, ["rev-parse", "--git-dir"])
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    p = Path(raw)
    cand = p if p.is_absolute() else (repo_root / p)
    return _assert_no_reparse_ancestors(cand)


def _staged_index_fingerprint(cg: ModuleType, repo_root: Path) -> str:
    ls = cg._git(repo_root, ["ls-files", "--stage", "-z"])
    df = cg._git(repo_root, ["diff", "--cached", "--raw", "--no-renames", "-z"])
    h = hashlib.sha256()
    h.update(ls.stdout)
    h.update(b"\x00---\x00")
    h.update(df.stdout)
    return h.hexdigest()


def _resolve_git_sh(cg: ModuleType, repo_root: Path, shell_name: str = "sh") -> str:
    if os.name != "nt":
        sh_bin = cg.which_trusted_external((shell_name,), repo_root=repo_root)
        if sh_bin:
            return sh_bin
        raise FileNotFoundError(f"Trusted POSIX `{shell_name}` executable outside worktrees not found for chained shell hook.")

    forbidden = cg._discover_checkout_roots_no_git(repo_root)
    git_bin = cg._git_bin(repo_root)
    git_root = Path(git_bin).resolve(strict=True).parent.parent
    probe_env = cg.trusted_subproc_env(repo_root)

    leaf_order = ("sh.exe", "bash.exe") if shell_name == "sh" else (f"{shell_name}.exe", "bash.exe")
    candidates: list[str] = []
    for leaf in leaf_order:
        for rel in (("bin", leaf), ("usr", "bin", leaf)):
            cur = git_root
            reparse_found = False
            for seg in rel:
                cur = cur / seg
                if _lexists(cur) and _is_reparse_or_symlink(cur):
                    reparse_found = True
                    break
            if reparse_found or not cur.is_file():
                continue
            resolved = cur.resolve(strict=True)
            if not cg._is_inside_any(resolved, forbidden) and str(resolved) not in candidates:
                candidates.append(str(resolved))
        ext_found = cg.which_trusted_external((leaf,), repo_root=repo_root)
        if ext_found and ext_found not in candidates and "system32" not in ext_found.lower() and "windowsapps" not in ext_found.lower():
            candidates.append(ext_found)

    for cand_bin in candidates:
        try:
            probe = subprocess.run([cand_bin, "-c", ":"], cwd=str(repo_root), env=probe_env, input=b"", capture_output=True, timeout=5)
            if probe.returncode == 0:
                return cand_bin
        except (OSError, subprocess.SubprocessError):
            continue
    raise FileNotFoundError(f"Trusted healthy POSIX `{shell_name}` executable outside worktrees not found for chained shell hook.")


def _build_legacy_cmd(cg: ModuleType, hook_path: Path, hook_args: list[str], repo_root: Path) -> list[str]:
    if os.name != "nt":
        return [str(hook_path), *hook_args]

    with hook_path.open("rb") as fh:
        raw_first = fh.readline(512)
    if raw_first.startswith(b"MZ") or hook_path.suffix.lower() == ".exe":
        return [str(hook_path), *hook_args]
    if raw_first.startswith(b"#!"):
        line = raw_first[2:].decode("utf-8", errors="replace").strip()
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError:
            tokens = line.split()
        if tokens:
            prog = tokens[0]
            extra = tokens[1:]
            if Path(prog).name.lower() in {"env", "env.exe"} and extra:
                if extra[0] == "-S" and len(extra) >= 2:
                    interp_name, rest = extra[1], extra[2:]
                else:
                    interp_name, rest = extra[0], extra[1:]
            else:
                interp_name, rest = Path(prog).name, extra

            low = interp_name.lower()
            if low in {"sh", "sh.exe", "bash", "bash.exe"}:
                base = low[:-4] if low.endswith(".exe") else low
                interp_bin = _resolve_git_sh(cg, repo_root, shell_name=base)
            elif low in {"python", "python3", "python.exe", "python3.exe"}:
                interp_bin = sys.executable
            else:
                base = low[:-4] if low.endswith(".exe") else low
                resolved = cg.which_trusted_external((f"{base}.exe",), repo_root=repo_root)
                if not resolved:
                    raise FileNotFoundError(f"Trusted external interpreter not found for legacy hook: {interp_name!r}")
                interp_bin = resolved
            return [interp_bin, *rest, str(hook_path), *hook_args]

    return [_resolve_git_sh(cg, repo_root), str(hook_path), *hook_args]


def _run_chained_previous_hooks(
    cg: ModuleType,
    repo_root: Path,
    stage: str,
    hook_args: list[str],
    stdin_bytes: bytes | None,
) -> int:
    if os.environ.get("SMARD_HOOK_CHAIN_ACTIVE") == "1":
        return 0
    wt_git_dir = _worktree_git_dir(cg, repo_root)
    smard_hooks_dir = wt_git_dir / "smard-hooks"
    legacy_dir = smard_hooks_dir / "legacy"
    if (_lexists(smard_hooks_dir) and _is_reparse_or_symlink(smard_hooks_dir)) or (
        _lexists(legacy_dir) and _is_reparse_or_symlink(legacy_dir)
    ):
        sys.stderr.write(f"[{stage}] BLOCKED: symlink or junction inside smard-hooks vault\n")
        return 1

    candidates = [
        legacy_dir / f"previous-hooks-{stage}.legacy",
        legacy_dir / f"git-hooks-{stage}.legacy",
    ]
    env = cg.trusted_subproc_env(repo_root)
    env["SMARD_HOOK_CHAIN_ACTIVE"] = "1"

    for cand in candidates:
        if not _lexists(cand):
            continue
        if _is_reparse_or_symlink(cand) or not cand.is_file():
            sys.stderr.write(f"[{stage}] BLOCKED: non-regular or symlinked chained hook {cand}\n")
            return 1
        if os.name != "nt" and not os.access(cand, os.X_OK):
            continue
        try:
            cmd = _build_legacy_cmd(cg, cand, hook_args, repo_root=repo_root)
        except FileNotFoundError as exc:
            sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): {exc}\n")
            return 1
        if stdin_bytes is None:
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env)
            return proc.returncode
        proc = subprocess.run(cmd, cwd=str(repo_root), input=stdin_bytes, env=env)
        if proc.returncode != 0:
            return proc.returncode
    return 0


def _parse_pre_push_updates(cg: ModuleType, stdin_bytes: bytes) -> tuple[list[tuple[str, str, str, str]], bool]:
    if not stdin_bytes:
        return [], False
    updates: list[tuple[str, str, str, str]] = []
    saw_record = False
    for raw_line in stdin_bytes.split(b"\n"):
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        if not raw_line:
            continue
        saw_record = True
        parts = raw_line.split(b" ")
        if len(parts) != 4 or any(not p for p in parts):
            raise RuntimeError(f"Fail-closed: malformed pre-push protocol record ({len(parts)} fields).")
        local_ref = parts[0].decode("utf-8", errors="surrogateescape")
        local_sha = parts[1].decode("ascii", errors="replace").lower()
        remote_ref = parts[2].decode("utf-8", errors="surrogateescape")
        remote_sha = parts[3].decode("ascii", errors="replace").lower()
        if not _HEX_OID_RE.fullmatch(local_sha) or not _HEX_OID_RE.fullmatch(remote_sha):
            raise RuntimeError("Fail-closed: malformed non-hex OID in pre-push protocol record.")
        if cg._is_zero_oid(local_sha):
            continue
        updates.append((local_ref, local_sha, remote_ref, remote_sha))
    only_deletions = saw_record and (len(updates) == 0)
    return updates, only_deletions


def _resolve_trusted_default_base(cg: ModuleType, repo_root: Path, safe_remote: str) -> tuple[str, str]:
    # Strictly resolve default base from remote HEAD or canonical `main` — never from unmerged target-commit config.
    if safe_remote:
        sym = cg._git(repo_root, ["symbolic-ref", "-q", f"refs/remotes/{safe_remote}/HEAD"], check=False)
        if sym.returncode == 0:
            sym_ref = sym.stdout.decode("utf-8", errors="replace").strip()
            prefix = f"refs/remotes/{safe_remote}/"
            if sym_ref.startswith(prefix):
                b_name = sym_ref[len(prefix) :]
                if cg._git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{sym_ref}^{{commit}}"], check=False).returncode == 0:
                    return b_name, sym_ref

    for main_ref in (
        ([f"refs/remotes/{safe_remote}/main"] if safe_remote else [])
        + ["refs/remotes/origin/main", "refs/heads/main"]
    ):
        if cg._git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{main_ref}^{{commit}}"], check=False).returncode == 0:
            return "main", main_ref

    return "main", ""


def _resolve_pre_push_ranges(
    cg: ModuleType,
    repo_root: Path,
    remote_name: str,
    local_ref: str,
    local_sha: str,
    remote_ref: str,
    remote_sha: str,
) -> tuple[list[list[str]], list[str]]:
    empty_oid = cg._git_empty_tree_oid(repo_root)
    rn = remote_name.strip() if remote_name else ""
    safe_remote = rn if (rn and ".." not in rn and _SAFE_REMOTE_RE.fullmatch(rn)) else ""
    default_base, cumulative_base_ref = _resolve_trusted_default_base(cg, repo_root, safe_remote)

    remote_branch = remote_ref[len("refs/heads/") :] if remote_ref.startswith("refs/heads/") else remote_ref

    if not cg._is_zero_oid(remote_sha):
        anc = cg._git(repo_root, ["merge-base", "--is-ancestor", "--", remote_sha, local_sha], check=False)
        if anc.returncode != 0:
            raise RuntimeError(
                f"Fail-closed: non-fast-forward push rewind rejected ({remote_sha[:12]} is not an ancestor of {local_sha[:12]})."
            )
        if remote_branch == default_base:
            return [["--base-ref", remote_sha, "--exact-base"]], ["--base-ref", remote_sha]
        if not cumulative_base_ref:
            raise RuntimeError(
                f"Fail-closed: base branch {default_base!r} is unavailable locally to enforce cumulative micro-PR limits; fetch {safe_remote or 'origin'}/{default_base}."
            )
        return (
            [["--base-ref", remote_sha, "--exact-base"], ["--base-ref", cumulative_base_ref]],
            ["--base-ref", cumulative_base_ref],
        )

    pushed_branch = remote_branch or (local_ref[len("refs/heads/") :] if local_ref.startswith("refs/heads/") else local_ref)
    if pushed_branch != default_base:
        if not cumulative_base_ref:
            raise RuntimeError(
                f"Fail-closed: base branch {default_base!r} is unavailable locally to enforce cumulative micro-PR limits on new branch {pushed_branch!r}; fetch {safe_remote or 'origin'}/{default_base}."
            )
        return [["--base-ref", cumulative_base_ref]], ["--base-ref", cumulative_base_ref]
    return [["--base-ref", empty_oid]], ["--base-ref", empty_oid]


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    explicit_repo_root: Path | None = None
    if len(raw) >= 2 and raw[0] == "--repo-root":
        if not raw[1].strip():
            sys.stderr.write("BLOCKED (fail-closed): --repo-root must not be empty or whitespace.\n")
            return 1
        if os.name == "nt":
            norm_arg_rr = raw[1].replace("/", "\\")
            if norm_arg_rr.startswith("\\\\") and not (
                norm_arg_rr.startswith("\\\\?\\")
                and len(norm_arg_rr) >= 7
                and norm_arg_rr[4].isalpha()
                and norm_arg_rr[5] == ":"
                and norm_arg_rr[6] == "\\"
            ):
                sys.stderr.write("BLOCKED (fail-closed): --repo-root rejects Windows UNC or device path.\n")
                return 1
        explicit_repo_root = Path(raw[1])
        raw = raw[2:]

    if not raw or raw[0] not in _ALL_GIT_HOOK_STAGES:
        sys.stderr.write("Usage: run_git_hook.py [--repo-root <path>] <git-hook-stage> [hook_args...]\n")
        return 1
    stage = raw[0]
    hook_args = raw[1:]

    this_file = Path(__file__)
    runtime_dir = this_file.parent
    raw_repo_root = explicit_repo_root if explicit_repo_root is not None else Path.cwd()
    try:
        repo_root = _assert_no_reparse_ancestors(raw_repo_root)
        this_file_res = _assert_no_reparse_ancestors(this_file)
        runtime_dir_res = _assert_no_reparse_ancestors(runtime_dir)
        expected_wt_git_dir = _resolve_worktree_git_dir_direct(repo_root)
        expected_runtime_dir = (expected_wt_git_dir / "smard-hooks" / "runtime").resolve(strict=True)
        if runtime_dir_res != expected_runtime_dir or this_file_res.parent != expected_runtime_dir:
            sys.stderr.write(
                f"[{stage}] BLOCKED (fail-closed): hook dispatcher must run strictly from {expected_runtime_dir}\n"
            )
            return 1
    except Exception as exc:
        sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): {exc}\n")
        return 1

    guardrails_py = runtime_dir_res / "check_guardrails.py"
    reviewer_py = runtime_dir_res / "dual_reviewer.py"
    if not _lexists(guardrails_py) or _is_reparse_or_symlink(guardrails_py) or not guardrails_py.is_file():
        sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): missing or symlinked {guardrails_py}\n")
        return 1
    require_reviewer = os.environ.get("SMARD_REQUIRE_REVIEWER", "").strip() == "1"
    has_reviewer = _lexists(reviewer_py) and not _is_reparse_or_symlink(reviewer_py) and reviewer_py.is_file()
    if require_reviewer and not has_reviewer:
        sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): SMARD_REQUIRE_REVIEWER=1 but missing {reviewer_py}\n")
        return 1

    try:
        cg = _load_verified_guardrails(repo_root, guardrails_py)
    except Exception as exc:
        sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): {exc}\n")
        return 1

    stdin_bytes: bytes | None
    if stage == "proc-receive":
        stdin_bytes = None
    elif stage in {"pre-push", "post-rewrite", "reference-transaction", "pre-receive", "post-receive"} and not sys.stdin.isatty():
        stdin_bytes = sys.stdin.buffer.read()
    else:
        stdin_bytes = b""

    rc = _run_chained_previous_hooks(cg, repo_root, stage, hook_args, stdin_bytes)
    if rc != 0 or stage not in {"pre-commit", "pre-push"}:
        return rc

    py = sys.executable
    env = cg.trusted_subproc_env(repo_root)
    root_args = ["--repo-root", str(repo_root)]

    if stage == "pre-commit":
        pre_fp = _staged_index_fingerprint(cg, repo_root)
        g_rc = subprocess.run(
            [py, "-I", str(guardrails_py), *root_args, "--mode", "pre-commit", "--require-gitleaks"],
            cwd=str(repo_root),
            env=env,
        ).returncode
        if g_rc != 0:
            return g_rc
        mid_fp = _staged_index_fingerprint(cg, repo_root)
        if mid_fp != pre_fp:
            sys.stderr.write("[pre-commit] BLOCKED (TOCTOU): staged Git index mutated during deterministic guardrails.\n")
            return 1
        if has_reviewer:
            r_rc = subprocess.run(
                [py, "-I", str(reviewer_py), *root_args, "--stage", "pre-commit", "--expected-index-fingerprint", pre_fp],
                cwd=str(repo_root),
                env=env,
            ).returncode
            if r_rc != 0:
                return r_rc
            post_fp = _staged_index_fingerprint(cg, repo_root)
            if post_fp != pre_fp:
                sys.stderr.write("[pre-commit] BLOCKED (TOCTOU): staged Git index mutated after dual reviewer pass.\n")
                return 1
        else:
            sys.stderr.write("[pre-commit] Note: optional local dual_reviewer.py not installed; deterministic guardrails passed.\n")
        return 0

    try:
        updates, only_deletions = _parse_pre_push_updates(cg, stdin_bytes)
    except RuntimeError as exc:
        sys.stderr.write(f"[pre-push] BLOCKED — {exc}\n")
        return 1

    if only_deletions:
        return 0

    remote_name = hook_args[0] if hook_args else "origin"
    if not updates:
        g_rc = subprocess.run(
            [py, "-I", str(guardrails_py), *root_args, "--mode", "pre-push", "--require-gitleaks"],
            cwd=str(repo_root),
            env=env,
        ).returncode
        if g_rc != 0:
            return g_rc
        if not has_reviewer:
            sys.stderr.write("[pre-push] Note: optional local dual_reviewer.py not installed; deterministic guardrails passed.\n")
            return 0
        return subprocess.run(
            [py, "-I", str(reviewer_py), *root_args, "--stage", "pre-push", "--reuse-valid-receipt"],
            cwd=str(repo_root),
            env=env,
        ).returncode

    for local_ref, local_sha, remote_ref, remote_sha in updates:
        try:
            guard_arg_sets, rev_base_args = _resolve_pre_push_ranges(
                cg, repo_root, remote_name, local_ref, local_sha, remote_ref, remote_sha
            )
        except RuntimeError as exc:
            sys.stderr.write(f"[pre-push] BLOCKED — {exc}\n")
            return 1
        dest_branch = remote_ref or local_ref
        for base_args in guard_arg_sets:
            g_cmd = [
                py,
                "-I",
                str(guardrails_py),
                *root_args,
                "--mode",
                "pre-push",
                "--require-gitleaks",
                "--target-ref",
                local_sha,
                "--target-branch",
                dest_branch,
                *base_args,
            ]
            g_rc = subprocess.run(g_cmd, cwd=str(repo_root), env=env).returncode
            if g_rc != 0:
                return g_rc
        if has_reviewer:
            r_cmd = [
                py,
                "-I",
                str(reviewer_py),
                *root_args,
                "--stage",
                "pre-push",
                "--target-ref",
                local_sha,
                "--reuse-valid-receipt",
                *rev_base_args,
            ]
            r_rc = subprocess.run(r_cmd, cwd=str(repo_root), env=env).returncode
            if r_rc != 0:
                return r_rc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
