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
_WIN_DRIVE_SHEBANG_RE = re.compile(
    r'^\s*"?([A-Za-z]:[\\/][^"\r\n]*?\.(?:exe|com))"?(?:\s+(.*))?$',
    re.IGNORECASE,
)
_ENV_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VERSIONED_PYTHON3_RE = re.compile(r"^python3\.\d+(?:\.exe)?$")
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


def _is_win_unc_path(p_str: str) -> bool:
    norm = p_str.replace("/", "\\")
    if norm.upper().startswith("\\\\?\\UNC\\"):
        return True
    if not norm.startswith("\\\\"):
        return False
    return not (
        norm.startswith("\\\\?\\")
        and len(norm) >= 7
        and norm[4].isalpha()
        and norm[5:7] == ":\\"
    )


def _norm_cmp_path(p: Path) -> Path:
    if os.name == "nt":
        s = str(p).replace("/", "\\")
        if s.startswith("\\\\?\\") and len(s) >= 7 and s[4].isalpha() and s[5:7] == ":\\":
            return Path(s[4:])
    return p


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
        if not raw_gd or (os.name == "nt" and _is_win_unc_path(raw_gd) and not _is_win_unc_path(str(repo_root))):
            raise RuntimeError(f"SECURITY BLOCKED: invalid or off-host UNC gitdir pointer in {dot_git}")
        gd_cand = Path(raw_gd) if Path(raw_gd).is_absolute() else (repo_root / raw_gd)
        return _assert_no_reparse_ancestors(gd_cand)
    raise RuntimeError(f"SECURITY BLOCKED: .git entry is neither directory nor regular pointer file: {dot_git}")


def _resolve_expected_common_dir(expected_wt_git_dir: Path, repo_root: Path) -> Path:
    commondir_file = expected_wt_git_dir / "commondir"
    if not _lexists(commondir_file):
        return expected_wt_git_dir
    if _is_reparse_or_symlink(commondir_file) or not commondir_file.is_file():
        raise RuntimeError(f"SECURITY BLOCKED: symlinked or non-regular commondir file: {commondir_file}")
    raw_cd = commondir_file.read_text(encoding="utf-8", errors="strict").strip()
    if not raw_cd or (os.name == "nt" and _is_win_unc_path(raw_cd) and not _is_win_unc_path(str(repo_root))):
        raise RuntimeError(f"SECURITY BLOCKED: invalid or off-host UNC commondir pointer in {commondir_file}")
    cd_cand = Path(raw_cd) if Path(raw_cd).is_absolute() else (expected_wt_git_dir / raw_cd)
    return _assert_no_reparse_ancestors(cd_cand)


_RECEIVE_QUARANTINE_STAGES = {
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
}


def _validate_git_env_overrides(repo_root: Path, expected_wt_git_dir: Path, *, stage: str = "pre-commit") -> None:
    if stage in _RECEIVE_QUARANTINE_STAGES:
        expected_common_q = _resolve_expected_common_dir(expected_wt_git_dir, repo_root)
        expected_objs_norm = _norm_cmp_path(_assert_no_reparse_ancestors(expected_common_q / "objects"))
        for single_q_var in ("GIT_OBJECT_DIRECTORY", "GIT_QUARANTINE_PATH"):
            raw_q = os.environ.get(single_q_var)
            if raw_q is not None:
                if not raw_q.strip() or (
                    os.name == "nt" and _is_win_unc_path(raw_q) and not _is_win_unc_path(str(repo_root))
                ):
                    raise RuntimeError(f"SECURITY BLOCKED: invalid {single_q_var} environment override.")
                q_cand = Path(raw_q) if Path(raw_q).is_absolute() else (repo_root / raw_q)
                res_q = _norm_cmp_path(_assert_no_reparse_ancestors(q_cand))
                if not (res_q == expected_objs_norm or res_q.is_relative_to(expected_objs_norm)):
                    raise RuntimeError(
                        f"SECURITY BLOCKED: {single_q_var} ({res_q}) escapes repository objects dir ({expected_objs_norm})."
                    )
        raw_alt = os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        if raw_alt is not None:
            alt_parts = [p for p in raw_alt.split(os.pathsep) if p.strip()]
            if not alt_parts or len(alt_parts) != len(raw_alt.split(os.pathsep)):
                raise RuntimeError("SECURITY BLOCKED: invalid GIT_ALTERNATE_OBJECT_DIRECTORIES environment override.")
            for alt_item in alt_parts:
                if os.name == "nt" and _is_win_unc_path(alt_item) and not _is_win_unc_path(str(repo_root)):
                    raise RuntimeError("SECURITY BLOCKED: UNC entry in GIT_ALTERNATE_OBJECT_DIRECTORIES.")
                a_cand = Path(alt_item) if Path(alt_item).is_absolute() else (repo_root / alt_item)
                res_a = _norm_cmp_path(_assert_no_reparse_ancestors(a_cand))
                if not (res_a == expected_objs_norm or res_a.is_relative_to(expected_objs_norm)):
                    raise RuntimeError(
                        f"SECURITY BLOCKED: GIT_ALTERNATE_OBJECT_DIRECTORIES entry ({res_a}) escapes ({expected_objs_norm})."
                    )
    else:
        for forbidden_var in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"):
            if forbidden_var in os.environ:
                raise RuntimeError(f"SECURITY BLOCKED: {forbidden_var} environment override is forbidden.")

    raw_git_dir = os.environ.get("GIT_DIR")
    if raw_git_dir:
        if not raw_git_dir.strip() or (
            os.name == "nt" and _is_win_unc_path(raw_git_dir) and not _is_win_unc_path(str(repo_root))
        ):
            raise RuntimeError("SECURITY BLOCKED: invalid GIT_DIR environment override.")
        resolved_git_dir = _assert_no_reparse_ancestors(Path(raw_git_dir))
        if _norm_cmp_path(resolved_git_dir) != _norm_cmp_path(expected_wt_git_dir):
            raise RuntimeError(
                f"SECURITY BLOCKED: GIT_DIR override ({resolved_git_dir}) does not match expected git dir ({expected_wt_git_dir})."
            )

    raw_work_tree = os.environ.get("GIT_WORK_TREE")
    if raw_work_tree is not None:
        if not raw_work_tree.strip() or (
            os.name == "nt" and _is_win_unc_path(raw_work_tree) and not _is_win_unc_path(str(repo_root))
        ):
            raise RuntimeError("SECURITY BLOCKED: invalid GIT_WORK_TREE environment override.")
        resolved_wt = _assert_no_reparse_ancestors(Path(raw_work_tree))
        if _norm_cmp_path(resolved_wt) != _norm_cmp_path(repo_root):
            raise RuntimeError(
                f"SECURITY BLOCKED: GIT_WORK_TREE override ({resolved_wt}) does not match repo root ({repo_root})."
            )

    raw_common_dir = os.environ.get("GIT_COMMON_DIR")
    if raw_common_dir is not None:
        if not raw_common_dir.strip() or (
            os.name == "nt" and _is_win_unc_path(raw_common_dir) and not _is_win_unc_path(str(repo_root))
        ):
            raise RuntimeError("SECURITY BLOCKED: invalid GIT_COMMON_DIR environment override.")
        resolved_common = _assert_no_reparse_ancestors(Path(raw_common_dir))
        expected_common = _resolve_expected_common_dir(expected_wt_git_dir, repo_root)
        if not resolved_common.is_dir() or _norm_cmp_path(resolved_common) != _norm_cmp_path(expected_common):
            raise RuntimeError(
                f"SECURITY BLOCKED: GIT_COMMON_DIR override ({resolved_common}) does not match expected common dir ({expected_common})."
            )

    raw_index = os.environ.get("GIT_INDEX_FILE")
    if raw_index is not None:
        if not raw_index.strip() or (
            os.name == "nt" and _is_win_unc_path(raw_index) and not _is_win_unc_path(str(repo_root))
        ):
            raise RuntimeError("SECURITY BLOCKED: invalid GIT_INDEX_FILE environment override.")
        idx_p = Path(raw_index)
        if not idx_p.is_absolute():
            if os.name == "nt" and idx_p.drive:
                idx_p = Path(os.path.abspath(idx_p.drive)).joinpath(*idx_p.parts[1:])
            elif os.name == "nt" and idx_p.root:
                idx_p = Path(os.path.abspath("\\")).joinpath(*idx_p.parts[1:])
            else:
                idx_p = Path.cwd() / idx_p
        idx_parent_res = _assert_no_reparse_ancestors(idx_p.parent)
        idx_leaf = idx_p.name
        if not idx_leaf or idx_leaf in {".", ".."}:
            raise RuntimeError(f"SECURITY BLOCKED: invalid GIT_INDEX_FILE path: {raw_index!r}")
        idx_cand = idx_parent_res / idx_leaf
        if _lexists(idx_cand) and _is_reparse_or_symlink(idx_cand):
            raise RuntimeError(f"SECURITY BLOCKED: symlinked GIT_INDEX_FILE rejected: {idx_cand}")
        try:
            _norm_cmp_path(idx_parent_res).relative_to(_norm_cmp_path(expected_wt_git_dir))
        except ValueError as exc:
            raise RuntimeError(
                f"SECURITY BLOCKED: GIT_INDEX_FILE parent ({idx_parent_res}) is outside worktree git dir ({expected_wt_git_dir})."
            ) from exc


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


def _build_legacy_invocation(
    cg: ModuleType,
    hook_path: Path,
    hook_args: list[str],
    repo_root: Path,
) -> tuple[list[str], dict[str, str]]:
    if os.name != "nt":
        return [str(hook_path), *hook_args], {}

    with hook_path.open("rb") as fh:
        raw_first = fh.readline(512)
    if raw_first.startswith(b"MZ") or hook_path.suffix.lower() == ".exe":
        return [str(hook_path), *hook_args], {}
    if raw_first.startswith(b"#!"):
        line = raw_first[2:].decode("utf-8", errors="replace").strip()
        win_match = _WIN_DRIVE_SHEBANG_RE.match(line)
        if win_match:
            prog = win_match.group(1)
            raw_extra = (win_match.group(2) or "").strip()
            if raw_extra:
                try:
                    extra = shlex.split(raw_extra, posix=True)
                except ValueError:
                    extra = raw_extra.split()
            else:
                extra = []
            tokens = [prog, *extra]
        else:
            try:
                tokens = shlex.split(line, posix=True)
            except ValueError:
                tokens = line.split()
        if tokens:
            prog = tokens[0]
            extra = tokens[1:]
            env_overrides: dict[str, str] = {}
            if Path(prog).name.lower() in {"env", "env.exe"} and extra:
                env_tokens = list(extra)
                seen_double_dash = False
                seen_split = False
                while env_tokens:
                    tok = env_tokens[0]
                    if not seen_double_dash:
                        if tok == "--":
                            seen_double_dash = True
                            env_tokens.pop(0)
                            continue
                        if tok in {"-i", "--ignore-environment"}:
                            env_overrides["__SMARD_CLEAR_ENV__"] = "1"
                            env_tokens.pop(0)
                            continue
                        if tok == "-S" and not seen_split:
                            seen_split = True
                            env_tokens.pop(0)
                            if not env_tokens:
                                raise FileNotFoundError("Unsupported env flag in legacy hook shebang: '-S'")
                            payload = env_tokens.pop(0)
                            try:
                                split_payload = shlex.split(payload, posix=True)
                            except ValueError:
                                split_payload = payload.split()
                            env_tokens = split_payload + env_tokens
                            continue
                        if tok.startswith("-S") and len(tok) > 2 and not seen_split:
                            seen_split = True
                            env_tokens.pop(0)
                            payload = tok[2:]
                            try:
                                split_payload = shlex.split(payload, posix=True)
                            except ValueError:
                                split_payload = payload.split()
                            env_tokens = split_payload + env_tokens
                            continue
                        if tok.startswith("-"):
                            raise FileNotFoundError(f"Unsupported env flag in legacy hook shebang: {tok!r}")
                    if "=" in tok:
                        key, val = tok.split("=", 1)
                        if key and _ENV_IDENT_RE.fullmatch(key):
                            if key.upper() not in {"PATH", "SMARD_HOOK_CHAIN_ACTIVE"}:
                                env_overrides[key] = val
                            env_tokens.pop(0)
                            continue
                    break
                if not env_tokens:
                    raise FileNotFoundError("Legacy hook env shebang specifies no interpreter.")
                interp_raw, rest = env_tokens[0], env_tokens[1:]
                interp_name = Path(interp_raw).name
            else:
                interp_name, rest = Path(prog).name, extra

            low = interp_name.lower()
            if low in {"sh", "sh.exe", "bash", "bash.exe"}:
                base = low[:-4] if low.endswith(".exe") else low
                interp_bin = _resolve_git_sh(cg, repo_root, shell_name=base)
            elif low in {"python", "python3", "python.exe", "python3.exe"}:
                interp_bin = sys.executable
            else:
                if low.endswith((".exe", ".com")):
                    cand_names = (low,) if len(low) > 4 else ()
                else:
                    cand_names = (f"{low}.exe",) if low else ()
                resolved = cg.which_trusted_external(cand_names, repo_root=repo_root) if cand_names else None
                if not resolved and _VERSIONED_PYTHON3_RE.fullmatch(low):
                    resolved = sys.executable
                if not resolved:
                    raise FileNotFoundError(f"Trusted external interpreter not found for legacy hook: {interp_name!r}")
                interp_bin = resolved
            return [interp_bin, *rest, str(hook_path), *hook_args], env_overrides

    return [_resolve_git_sh(cg, repo_root), str(hook_path), *hook_args], {}


def _build_legacy_cmd(
    cg: ModuleType,
    hook_path: Path,
    hook_args: list[str],
    repo_root: Path,
    env_overrides: dict[str, str] | None = None,
) -> list[str]:
    cmd, overrides = _build_legacy_invocation(cg, hook_path, hook_args, repo_root)
    if env_overrides is not None:
        env_overrides.update(overrides)
    return cmd


_STDIN_PROTOCOL_STAGES = frozenset(
    {"proc-receive", "pre-push", "post-rewrite", "reference-transaction", "pre-receive", "post-receive"}
)


def _run_chained_previous_hooks(
    cg: ModuleType,
    repo_root: Path,
    stage: str,
    hook_args: list[str],
    stdin_bytes: bytes | None,
    wt_git_dir: Path | None = None,
) -> int:
    if os.environ.get("SMARD_HOOK_CHAIN_ACTIVE") == "1":
        return 0
    resolved_wt_git_dir = (
        _assert_no_reparse_ancestors(wt_git_dir) if wt_git_dir is not None else _worktree_git_dir(cg, repo_root)
    )
    smard_hooks_dir = resolved_wt_git_dir / "smard-hooks"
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
    if stage in _RECEIVE_QUARANTINE_STAGES:
        for q_key in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"):
            if q_key in os.environ:
                env[q_key] = os.environ[q_key]

    runnable_items: list[tuple[list[str], dict[str, str]]] = []
    for cand in candidates:
        if not _lexists(cand):
            continue
        if _is_reparse_or_symlink(cand) or not cand.is_file():
            sys.stderr.write(f"[{stage}] BLOCKED: non-regular or symlinked chained hook {cand}\n")
            return 1
        if os.name != "nt" and not os.access(cand, os.X_OK):
            continue
        overrides: dict[str, str] = {}
        try:
            cmd = _build_legacy_cmd(cg, cand, hook_args, repo_root=repo_root, env_overrides=overrides)
        except FileNotFoundError as exc:
            sys.stderr.write(f"[{stage}] BLOCKED (fail-closed): {exc}\n")
            return 1
        runnable_items.append((cmd, overrides))

    if not runnable_items:
        return 0

    if stage == "proc-receive" and len(runnable_items) > 1:
        sys.stderr.write(
            "[proc-receive] BLOCKED (fail-closed): multiple chained proc-receive hooks cannot share unreplayable packet-line stdin.\n"
        )
        return 1

    def _env_for_item(overrides: dict[str, str]) -> dict[str, str]:
        if not overrides:
            return env
        if overrides.get("__SMARD_CLEAR_ENV__") == "1":
            merged: dict[str, str] = {
                "PATH": env["PATH"],
                "SMARD_HOOK_CHAIN_ACTIVE": "1",
            }
            if os.name == "nt":
                for sys_k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
                    if sys_k in env:
                        merged[sys_k] = env[sys_k]
            if stage in _RECEIVE_QUARANTINE_STAGES:
                for q_key in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"):
                    if q_key in env:
                        merged[q_key] = env[q_key]
        else:
            merged = dict(env)
        for k, v in overrides.items():
            if k != "__SMARD_CLEAR_ENV__" and k.upper() not in {"PATH", "SMARD_HOOK_CHAIN_ACTIVE"}:
                merged[k] = v
        return merged

    if stdin_bytes is None:
        if stage == "proc-receive":
            cmd0, ov0 = runnable_items[0]
            return subprocess.run(cmd0, cwd=str(repo_root), env=_env_for_item(ov0)).returncode
        elif stage in _STDIN_PROTOCOL_STAGES:
            if not sys.stdin.isatty():
                stdin_bytes = sys.stdin.buffer.read()
            elif len(runnable_items) > 1:
                sys.stderr.write(
                    f"[{stage}] BLOCKED (fail-closed): multiple chained {stage} hooks cannot share interactive TTY stdin.\n"
                )
                return 1
            else:
                cmd0, ov0 = runnable_items[0]
                return subprocess.run(cmd0, cwd=str(repo_root), env=_env_for_item(ov0)).returncode
        else:
            if len(runnable_items) == 1:
                cmd0, ov0 = runnable_items[0]
                return subprocess.run(cmd0, cwd=str(repo_root), env=_env_for_item(ov0)).returncode
            stdin_bytes = b""

    for cmd, overrides in runnable_items:
        proc = subprocess.run(cmd, cwd=str(repo_root), input=stdin_bytes, env=_env_for_item(overrides))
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
        # Matches _resolve_pre_push_ranges -> tuple[list[list[str]], list[str]] unpacked as (guard_arg_sets, rev_base_args) in main():
        # check_guardrails.py runs each arg list in guardrails_inc_and_cum_args; dual_reviewer.py runs the flat reviewer_incremental_args list.
        guardrails_inc_and_cum_args: list[list[str]] = [
            ["--base-ref", remote_sha, "--exact-base"],
            ["--base-ref", cumulative_base_ref],
        ]
        reviewer_incremental_args: list[str] = ["--base-ref", remote_sha, "--exact-base"]
        return guardrails_inc_and_cum_args, reviewer_incremental_args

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
        if os.name == "nt" and _is_win_unc_path(raw[1]):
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
        if (
            _norm_cmp_path(runtime_dir_res) != _norm_cmp_path(expected_runtime_dir)
            or _norm_cmp_path(this_file_res.parent) != _norm_cmp_path(expected_runtime_dir)
        ):
            sys.stderr.write(
                f"[{stage}] BLOCKED (fail-closed): hook dispatcher must run strictly from {expected_runtime_dir}\n"
            )
            return 1
        _validate_git_env_overrides(repo_root, expected_wt_git_dir, stage=stage)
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
    elif stage in _STDIN_PROTOCOL_STAGES:
        stdin_bytes = sys.stdin.buffer.read() if not sys.stdin.isatty() else None
    else:
        stdin_bytes = None

    rc = _run_chained_previous_hooks(
        cg, repo_root, stage, hook_args, stdin_bytes, wt_git_dir=expected_wt_git_dir
    )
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

    remote_name = hook_args[0] if hook_args else "origin"
    remote_url = hook_args[1] if len(hook_args) > 1 else ""
    try:
        updates, only_deletions = _parse_pre_push_updates(cg, stdin_bytes or b"")
        verify_remote_fn = getattr(cg, "verify_remote_target_identity", None)
        if callable(verify_remote_fn):
            head_probe = cg._git(repo_root, ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"], check=False)
            # verify_remote_target_identity enforces baseline + worktree + target commit identity (falling back to baseline + worktree only on unborn HEAD)
            head_ref_arg = "HEAD" if head_probe.returncode == 0 else ("0" * 40)
            verify_remote_fn(repo_root, remote_name, remote_url, target_sha=head_ref_arg)
            checked_shas = [u[1] for u in updates if not cg._is_zero_oid(u[1])]
            for l_sha in dict.fromkeys(checked_shas):
                verify_remote_fn(repo_root, remote_name, remote_url, target_sha=l_sha)
    except (RuntimeError, ValueError) as exc:
        sys.stderr.write(f"[pre-push] BLOCKED — {exc}\n")
        return 1

    if only_deletions:
        return 0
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
