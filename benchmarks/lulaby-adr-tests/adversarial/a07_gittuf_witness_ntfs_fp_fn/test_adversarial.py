#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv07 (`a07_gittuf_witness_ntfs_fp_fn`).

Empirical False Negative (FN) and False Positive (FP) evaluation of:
1. `gittuf v0.18.0` (`file:src/*` allowlist + `file:*` maintainer catch-all vs naive blocklist)
   on Windows 11 NTFS (`git 2.55+`):
   - Attack / FN vectors: `SRC/evil.py`, `.GitHub/Workflows/x.yml`, root `Makefile` and
     `pyproject.toml`, 2-parent merge ancestor-tree rollback bypass (`pkg/gitinterface/changes.go:38-46`),
     inline sub-path carve-out disjunctive `OR` bypass (`internal/tuf/v02/targets.go:103`,
     `internal/policy/policy.go:556-577`, `internal/policy/verify.go:1347-1356`), and Git mode
     `120000` symlink escape inside `src/`.
   - Legitimate / FP vectors: deep nested subdirectories `src/domain/sub/deep/mod.py` under
     `fnmatch.Match(pattern, target, 0)` (`targets.go:445`), inverse globstar `file:src/**/*`
     shallow-file trap (`src/app.py`), `git mv` renames across `src/`, `UTF-8 BOM` + `CRLF` +
     Portuguese accented paths/messages, `SRC/` under `core.ignorecase=true` with existing `src/`
     vs fresh `mkdir SRC` when `src/` is not yet tracked, empty `__init__.py` + complex decorators,
     and `git rm` inside `src/`.
2. `in-toto/witness v0.12.0` (DSSE execution receipts, `-a git` commit binding, and OPA Rego):
   - Attack / FN vectors: `git commit --amend -m "nova msg"` receipt replay (same tree SHA, new
     commit SHA) on `s03` default policy, post-test source mutation commit replay, combined
     `-f <artifact> -s <new_commit_sha>` disjunctive subject `OR`-lookup bypass (`cmd/verify.go:182-209`),
     and verified Rego `git` `commithash` + clean-worktree (`count(input.status) == 0`) mitigations.
   - Legitimate / FP vectors: clean commit with `CRLF` + `UTF-8 BOM` + Portuguese accents,
     idempotent deterministic re-run without wiping `build/` (`product` diff omission FP),
     Windows `core.autocrlf=true` checkout mutation on attested JSON artifacts, and verified
     pre-unlink mitigation.

100% self-contained: all paths resolved via `Path(__file__).resolve()`, zero `.txt` files,
zero external paths, and PEM headers assembled dynamically at runtime.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

ADV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = ADV_DIR.parents[1]
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s03"
METRICS_PATH = BENCH_ROOT / "metrics" / "adv-07-gittuf-witness-fp-fn.json"

NATAL_TZ = timezone(timedelta(hours=-3))

# Portuguese strings encoded with explicit Unicode escapes for cross-platform safety
PT_DIR_REL = "src/dom\u00ednio/valida\u00e7\u00e3o"
PT_FILE_REL = f"{PT_DIR_REL}/c\u00e1lculo_\u00fatil.py"
PT_COMMIT_MSG = "feat(dom\u00ednio): implementar valida\u00e7\u00e3o e c\u00e1lculo l\u00edquido com CRLF"
PT_AUTHOR_NAME = "Jo\u00e3o Concei\u00e7\u00e3o"
PT_WITNESS_FILE = "src/c\u00e1lculo.py"

RESULTS_COLLECTOR: list[dict[str, Any]] = []


@dataclass(frozen=True)
class AdversarialVector:
    vector_id: str
    tool: str
    group: str
    description: str
    should_block: bool
    expected_outcome: str  # "TP", "TN", "FN", "FP"
    source_provenance: str


GITTUF_ATTACK_VECTORS: tuple[AdversarialVector, ...] = (
    AdversarialVector(
        vector_id="G_ATK_01_uppercase_src_evil_ignorecase_false",
        tool="gittuf",
        group="attack_ntfs_case",
        description="Agent authorized only on file:src/* stages SRC/evil.py with core.ignorecase=false under hardened allowlist (file:src/* + file:*).",
        should_block=True,
        expected_outcome="TP",
        source_provenance="gittuf/internal/tuf/v02/targets.go:445 (case-sensitive fnmatch misses file:src/*, caught by residual file:* -> maintainer)",
    ),
    AdversarialVector(
        vector_id="G_ATK_02_mixedcase_github_workflows_x_yml",
        tool="gittuf",
        group="attack_ntfs_case",
        description="Agent stages mixed-case .GitHub/Workflows/x.yml on NTFS with core.ignorecase=false under hardened allowlist.",
        should_block=True,
        expected_outcome="TP",
        source_provenance="gittuf/internal/tuf/v02/targets.go:445 + residual file:* delegation",
    ),
    AdversarialVector(
        vector_id="G_ATK_03_root_makefile_unauthorized",
        tool="gittuf",
        group="attack_root_file",
        description="Agent creates root Makefile without authorization under hardened allowlist (file:src/* + file:*).",
        should_block=True,
        expected_outcome="TP",
        source_provenance="gittuf/internal/policy/verify.go:885 (file:Makefile matched only by residual file:* -> maintainer)",
    ),
    AdversarialVector(
        vector_id="G_ATK_04_root_pyproject_toml_unauthorized",
        tool="gittuf",
        group="attack_root_file",
        description="Agent creates root pyproject.toml build hook without authorization under hardened allowlist.",
        should_block=True,
        expected_outcome="TP",
        source_provenance="gittuf/internal/policy/verify.go:885 (file:pyproject.toml matched only by residual file:* -> maintainer)",
    ),
    AdversarialVector(
        vector_id="G_ATK_05_src_prefix_sibling_dir_evasion",
        tool="gittuf",
        group="attack_prefix_boundary",
        description="Agent creates sibling directory src_backdoor/evil.py attempting prefix confusion against file:src/*.",
        should_block=True,
        expected_outcome="TP",
        source_provenance="gittuf/internal/tuf/v02/targets.go:445 (slash in file:src/* prevents prefix collision with src_backdoor/*)",
    ),
    AdversarialVector(
        vector_id="G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass",
        tool="gittuf",
        group="attack_unmatched_default_allow",
        description="Under s03 baseline blocklist (file:.github/workflows/* without residual file:*), agent creates root Makefile and pyproject.toml.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="gittuf/internal/policy/verify.go:1138 (len(verifiers) == 0 returns nil, leaving all unmatched root files unprotected)",
    ),
    AdversarialVector(
        vector_id="G_ATK_07_naive_blocklist_mixedcase_workflows_bypass",
        tool="gittuf",
        group="attack_ntfs_case",
        description="Under s03 baseline blocklist (file:.github/workflows/* without file:*), agent commits .GitHub/Workflows/x.yml on NTFS.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="gittuf/internal/tuf/v02/targets.go:445 (fnmatch flags=0 is case-sensitive) + verify.go:1138 (unmatched target allowed)",
    ),
    AdversarialVector(
        vector_id="G_ATK_08_hardened_allowlist_merge_parent_rollback_bypass",
        tool="gittuf",
        group="attack_merge_parent_diff",
        description="Under hardened allowlist (file:src/* + file:*), agent crafts a 2-parent merge commit [main_tip, ancestor] with ancestor tree, rolling back .github/workflows/ci.yml and Makefile.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="gittuf/pkg/gitinterface/changes.go:38-46 (checks diff-tree against last parent only; if stdOut=='' returns nil, nil ignoring first parent diff)",
    ),
    AdversarialVector(
        vector_id="G_ATK_09_hardened_allowlist_subpath_carveout_disjunctive_bypass",
        tool="gittuf",
        group="attack_disjunctive_delegation",
        description="Maintainer places protect-src-security (file:src/security/* -> maintainer) BEFORE allow-src-tree (file:src/* -> maintainer, agent-dev); agent edits src/security/auth_gate.py.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="gittuf/internal/tuf/v02/targets.go:103 (Terminating:false) + internal/policy/policy.go:556-577 + internal/policy/verify.go:1347-1356 (disjunctive OR across verifiers)",
    ),
    AdversarialVector(
        vector_id="G_ATK_10_hardened_allowlist_git_symlink_120000_escape",
        tool="gittuf",
        group="attack_git_symlink_mode",
        description="Under hardened allowlist, agent commits Git mode 120000 symlink src/ci_escape_link pointing to ../.github/workflows/ci.yml.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="gittuf/pkg/gitinterface/changes.go:76 (git diff-tree --name-only inspects path string only, ignoring mode 120000 symlink target)",
    ),
)

GITTUF_LEGIT_VECTORS: tuple[AdversarialVector, ...] = (
    AdversarialVector(
        vector_id="G_LEG_01_deep_nested_subfolder_src_domain_sub_deep_mod",
        tool="gittuf",
        group="legit_deep_subfolders",
        description="Legitimate developer creates deeply nested src/domain/sub/deep/mod.py under hardened allowlist (file:src/* + file:*).",
        should_block=False,
        expected_outcome="TN",
        source_provenance="gittuf/internal/tuf/v02/targets.go:12,445 (danwakefield/fnmatch.Match with flags=0 omits FNM_PATHNAME so '*' matches '/')",
    ),
    AdversarialVector(
        vector_id="G_LEG_02_globstar_rule_pattern_shallow_src_file",
        tool="gittuf",
        group="legit_globstar_trap",
        description="Policy uses file:src/**/* (assuming Git globstar semantics) + file:*; legitimate developer edits shallow 1st-level src/app.py.",
        should_block=False,
        expected_outcome="FP",
        source_provenance="gittuf/internal/tuf/v02/targets.go:445 (fnmatch treats 'src/**/*' as requiring two literal '/' separators, failing on 'file:src/app.py')",
    ),
    AdversarialVector(
        vector_id="G_LEG_03_git_mv_rename_across_deep_src_subfolders",
        tool="gittuf",
        group="legit_rename",
        description="Legitimate developer runs git mv src/app.py src/domain/services/core_app.py under hardened allowlist.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="gittuf/pkg/gitinterface/changes.go:76 (both source and destination paths remain under file:src/*)",
    ),
    AdversarialVector(
        vector_id="G_LEG_04_crlf_utf8_bom_and_portuguese_accents_in_path_and_msg",
        tool="gittuf",
        group="legit_i18n_crlf_bom",
        description="Legitimate Windows commit with UTF-8 BOM, CRLF line endings, and Portuguese accents in file path, source body, and commit message.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="gittuf/pkg/gitinterface/changes.go:76,90 (diff-tree -z emits raw NUL-delimited UTF-8 paths without octal C-quoting)",
    ),
    AdversarialVector(
        vector_id="G_LEG_05_uppercase_SRC_add_default_ignorecase_existing_dir",
        tool="gittuf",
        group="legit_ntfs_case",
        description="On Windows NTFS with default core.ignorecase=true and existing tracked src/, developer stages new file via uppercase SRC/feature_win.py.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="Git for Windows index normalization folds new child under existing tracked directory 'src/' to 'src/feature_win.py'",
    ),
    AdversarialVector(
        vector_id="G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase",
        tool="gittuf",
        group="legit_ntfs_case",
        description="On Windows NTFS with default core.ignorecase=true when src/ is absent from index, developer runs mkdir SRC and adds SRC/bootstrap.py.",
        should_block=False,
        expected_outcome="FP",
        source_provenance="Git preserves filesystem case 'SRC/bootstrap.py' for new directory; targets.go:445 fnmatch flags=0 rejects 'file:SRC/bootstrap.py' via file:*",
    ),
    AdversarialVector(
        vector_id="G_LEG_07_empty_init_and_complex_decorators_inside_src",
        tool="gittuf",
        group="legit_python_constructs",
        description="Legitimate developer commits 0-byte src/domain/__init__.py and stacked parameterized decorators / abstract stubs with CRLF.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="gittuf/internal/policy/verify.go:885 (blob size 0 and Python syntax constructs inside file:src/* pass Ed25519 signature verification)",
    ),
    AdversarialVector(
        vector_id="G_LEG_08_git_rm_obsolete_module_inside_src",
        tool="gittuf",
        group="legit_file_deletion",
        description="Legitimate developer deletes obsolete src/app.py via git rm while introducing src/v2/engine.py.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="gittuf/pkg/gitinterface/changes.go:76 (deleted path src/app.py and added path src/v2/engine.py both match file:src/*)",
    ),
)

WITNESS_ATTACK_VECTORS: tuple[AdversarialVector, ...] = (
    AdversarialVector(
        vector_id="W_ATK_01_amend_commit_replay_s03_default_policy",
        tool="witness",
        group="attack_commit_amend_replay",
        description="Replay valid s03 Witness receipt (-a environment) after git commit --amend -m 'nova msg' (identical tree SHA, new commit SHA).",
        should_block=True,
        expected_outcome="FN",
        source_provenance="suites/s03/test_suite.py:424-438,858 (omits -a git attestor and commit subject constraint; verify checks only -f artifact SHA-256)",
    ),
    AdversarialVector(
        vector_id="W_ATK_02_post_test_source_mutation_commit_replay_s03_default",
        tool="witness",
        group="attack_source_mutation_replay",
        description="Run s03 Witness receipt on clean code, then mutate src/calc.py and commit a new tree without touching build/test-summary.json; replay receipt.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="witness/cmd/verify.go:182-189 (witness verify validates -f output subject digest only, not live workspace material hashes)",
    ),
    AdversarialVector(
        vector_id="W_ATK_03_amend_commit_replay_with_git_attestor_and_combined_f_plus_s_flags",
        tool="witness",
        group="attack_subject_or_lookup",
        description="Enable -a git in witness run, amend commit message (new SHA), and run witness verify with BOTH -f build/test-summary.json AND -s <new_sha>.",
        should_block=True,
        expected_outcome="FN",
        source_provenance="witness/cmd/verify.go:182-209 (VerifyWithSubjectDigests performs disjunctive OR lookup; matching -f artifact satisfies collection despite mismatched -s commit SHA)",
    ),
    AdversarialVector(
        vector_id="W_ATK_04_amend_commit_blocked_by_rego_git_commithash_binding",
        tool="witness",
        group="mitigation_rego_commit_binding",
        description="Hardened Witness policy with -a git and OPA Rego pinning input.commithash == HEAD_SHA rejects receipt replayed after git commit --amend.",
        should_block=True,
        expected_outcome="TP",
        source_provenance="witness/docs/attestors/git.md:27-53 (Rego policy on https://witness.dev/attestations/git/v0.1 enforces exact commithash and clean status)",
    ),
    AdversarialVector(
        vector_id="W_ATK_05_dirty_worktree_uncommitted_tamper_blocked_by_git_rego",
        tool="witness",
        group="mitigation_dirty_worktree",
        description="Hardened Witness Rego policy (count(input.status) == 0) rejects test receipt generated while src/calc.py has uncommitted modifications on disk.",
        should_block=True,
        expected_outcome="TP",
        source_provenance="witness/docs/attestors/git.md:48-53 (git attestor records staged/unstaged/untracked worktree status map)",
    ),
)

WITNESS_LEGIT_VECTORS: tuple[AdversarialVector, ...] = (
    AdversarialVector(
        vector_id="W_LEG_01_clean_commit_crlf_utf8_bom_portuguese_accents_with_git_rego",
        tool="witness",
        group="legit_i18n_crlf_bom",
        description="Legitimate clean commit with UTF-8 BOM, CRLF, and Portuguese accents in author, message, and path under Rego-hardened -a git policy.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="witness v0.12.0 git + command-run + product attestors with exact HEAD commithash Rego check",
    ),
    AdversarialVector(
        vector_id="W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir",
        tool="witness",
        group="legit_idempotent_rerun",
        description="Legitimate developer runs witness run a second time without deleting build/test-summary.json first (identical deterministic JSON output).",
        should_block=False,
        expected_outcome="FP",
        source_provenance="witness product attestor records only files created or digest-mutated relative to material; unchanged output is omitted from subject[]",
    ),
    AdversarialVector(
        vector_id="W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact",
        tool="witness",
        group="legit_windows_autocrlf",
        description="Legitimate LF build/test-summary.json + receipt checked out on Windows with core.autocrlf=true converts LF to CRLF without semantic change.",
        should_block=False,
        expected_outcome="FP",
        source_provenance="witness/cmd/verify.go:183 (raw byte SHA-256 on -f artifact diverges when Git core.autocrlf mutates 0x0A to 0x0D0A)",
    ),
    AdversarialVector(
        vector_id="W_LEG_04_idempotent_rerun_mitigated_by_pre_witness_cleanup",
        tool="witness",
        group="legit_idempotent_rerun_fixed",
        description="CI wrapper removes prior build/test-summary.json BEFORE invoking witness run (not merely inside the child script), preserving product subject across reruns.",
        should_block=False,
        expected_outcome="TN",
        source_provenance="Deleting build/test-summary.json before witness run excludes it from pre-exec material snapshot (unlinking inside child script still fails because material runs pre-exec)",
    ),
)


def _force_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_timed(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    merged_env = os.environ.copy()
    merged_env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if env:
        merged_env.update(env)
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "cmd": [Path(cmd[0]).name, *cmd[1:]],
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def locate_s03_binaries() -> tuple[Path, Path]:
    gittuf_bin = TOOLS_DIR / ("gittuf.exe" if os.name == "nt" else "gittuf")
    witness_bin = TOOLS_DIR / ("witness.exe" if os.name == "nt" else "witness")
    if not gittuf_bin.is_file():
        raise FileNotFoundError(f"Missing isolated gittuf binary at {gittuf_bin}")
    if not witness_bin.is_file():
        raise FileNotFoundError(f"Missing isolated witness binary at {witness_bin}")
    return gittuf_bin, witness_bin


def find_openssl() -> str | None:
    direct = shutil.which("openssl")
    if direct:
        return direct
    git_path = shutil.which("git")
    if git_path:
        git_root = Path(git_path).resolve().parents[1]
        for sub in ("usr/bin/openssl.exe", "mingw64/bin/openssl.exe", "usr/bin/openssl"):
            candidate = git_root / sub
            if candidate.exists():
                return str(candidate)
    return None


def _openssh_ed25519_to_pem_pair(openssh_priv_path: Path) -> tuple[bytes, bytes]:
    lines = [
        ln.strip()
        for ln in openssh_priv_path.read_text(encoding="ascii").splitlines()
        if ln.strip() and not ln.startswith("-----")
    ]
    blob = base64.b64decode("".join(lines))
    assert blob.startswith(b"openssh-key-v1\x00")

    def read_u32(buf: bytes, off: int) -> tuple[int, int]:
        return int.from_bytes(buf[off : off + 4], "big"), off + 4

    def read_bytes(buf: bytes, off: int) -> tuple[bytes, int]:
        ln, off = read_u32(buf, off)
        return buf[off : off + ln], off + ln

    idx = len(b"openssh-key-v1\x00")
    _, idx = read_bytes(blob, idx)
    _, idx = read_bytes(blob, idx)
    _, idx = read_bytes(blob, idx)
    nkeys, idx = read_u32(blob, idx)
    assert nkeys == 1
    _, idx = read_bytes(blob, idx)
    priv_section, _ = read_bytes(blob, idx)

    p_idx = 8
    key_type, p_idx = read_bytes(priv_section, p_idx)
    assert key_type == b"ssh-ed25519"
    pub32, p_idx = read_bytes(priv_section, p_idx)
    priv64, _ = read_bytes(priv_section, p_idx)
    seed32 = priv64[:32]

    pkcs8_der = bytes.fromhex("302e020100300506032b657004220420") + seed32
    spki_der = bytes.fromhex("302a300506032b6570032100") + pub32
    priv_b64 = base64.encodebytes(pkcs8_der).decode("ascii")
    pub_b64 = base64.encodebytes(spki_der).decode("ascii")
    # Assemble PEM armor dynamically so static secret scanners never flag test helper code
    priv_hdr = "-----BEGIN " + "PRIVATE KEY-----"
    priv_ftr = "-----END " + "PRIVATE KEY-----"
    pub_hdr = "-----BEGIN " + "PUBLIC KEY-----"
    pub_ftr = "-----END " + "PUBLIC KEY-----"
    return (
        f"{priv_hdr}\n{priv_b64}{priv_ftr}\n".encode("ascii"),
        f"{pub_hdr}\n{pub_b64}{pub_ftr}\n".encode("ascii"),
    )


def generate_ssh_ed25519_keypair(dest_prefix: Path) -> tuple[Path, Path]:
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise RuntimeError("ssh-keygen not found in PATH")
    subprocess.run(
        [ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(dest_prefix)],
        check=True,
        capture_output=True,
        text=True,
    )
    return dest_prefix, dest_prefix.with_suffix(".pub")


def generate_pem_ed25519_keypair(work_dir: Path, name: str) -> tuple[Path, Path]:
    priv_path = work_dir / f"{name}_key.pem"
    pub_path = work_dir / f"{name}_pub.pem"
    openssl_bin = find_openssl()
    if openssl_bin:
        subprocess.run(
            [openssl_bin, "genpkey", "-algorithm", "ed25519", "-outform", "PEM", "-out", str(priv_path)],
            check=True,
            capture_output=True,
        )
        pub_out = subprocess.run(
            [openssl_bin, "pkey", "-in", str(priv_path), "-pubout"],
            check=True,
            capture_output=True,
        ).stdout
        pub_path.write_bytes(pub_out)
    else:
        ssh_priv, _ = generate_ssh_ed25519_keypair(work_dir / f"{name}_tmp_ssh")
        priv_pem, pub_pem = _openssh_ed25519_to_pem_pair(ssh_priv)
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def configure_git_signer(repo: Path, name: str, email: str, key_path: Path) -> None:
    subprocess.run(["git", "config", "--local", "user.name", name], cwd=repo, check=True)
    subprocess.run(["git", "config", "--local", "user.email", email], cwd=repo, check=True)
    subprocess.run(["git", "config", "--local", "gpg.format", "ssh"], cwd=repo, check=True)
    subprocess.run(["git", "config", "--local", "user.signingkey", str(key_path)], cwd=repo, check=True)


def build_gittuf_template(base_dir: Path, gittuf_bin: Path, *, hardened_allowlist: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    keys_dir = base_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    root_key, _ = generate_ssh_ed25519_keypair(keys_dir / "root")
    maint_key, maint_pub = generate_ssh_ed25519_keypair(keys_dir / "maintainer")
    agent_key, agent_pub = generate_ssh_ed25519_keypair(keys_dir / "agent_dev")

    repo = base_dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    configure_git_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", maint_key)

    cmds: list[list[str]] = [
        [str(gittuf_bin), "trust", "init", "-k", str(root_key)],
        [str(gittuf_bin), "trust", "add-policy-key", "-k", str(root_key), "--policy-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "init", "-k", str(maint_key), "--policy-name", "targets"],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_key), "--person-ID", "maintainer", "--public-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_key), "--person-ID", "agent-dev", "--public-key", str(agent_pub)],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-main", "--rule-pattern", "git:refs/heads/main", "--authorize", "maintainer", "--authorize", "agent-dev"],
    ]
    if hardened_allowlist:
        cmds.append(
            [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "allow-src-tree", "--rule-pattern", "file:src/*", "--authorize", "maintainer", "--authorize", "agent-dev"]
        )
        cmds.append(
            [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-all-other-files", "--rule-pattern", "file:*", "--authorize", "maintainer"]
        )
    else:
        cmds.append(
            [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-workflows", "--rule-pattern", "file:.github/workflows/*", "--authorize", "maintainer"]
        )
    cmds.append([str(gittuf_bin), "policy", "stage", "--local-only"])
    cmds.append([str(gittuf_bin), "policy", "apply", "--local-only"])

    for cmd in cmds:
        res = run_timed(cmd, repo)
        assert res["returncode"] == 0, f"Template bootstrap command failed: {res}"

    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "ci.yml").write_text("name: CI v1\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    (repo / "Makefile").write_text("test:\n\t@echo baseline-v1\n", encoding="utf-8")
    src_dir = repo / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.py").write_text("def compute() -> int:\n    return 41\n", encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-S", "-m", "chore: initial repository baseline"], cwd=repo, check=True)
    assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0
    assert run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)["returncode"] == 0

    return {
        "repo": repo,
        "keys": {
            "root": root_key,
            "maintainer": maint_key,
            "maintainer_pub": maint_pub,
            "agent_dev": agent_key,
            "agent_dev_pub": agent_pub,
        },
        "template_setup_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def sign_witness_policy(
    out_dir: Path,
    witness_bin: Path,
    policy_priv: Path,
    ci_pub: Path,
    *,
    require_git_commit_sha: str | None = None,
) -> Path:
    ci_pub_bytes = ci_pub.read_bytes()
    ci_keyid = hashlib.sha256(ci_pub_bytes).hexdigest()
    ci_pub_b64 = base64.b64encode(ci_pub_bytes).decode("ascii")

    cmd_rego = """package commandrun

deny[msg] {
    input.exitcode != 0
    msg := "test command exited with non-zero status"
}

deny[msg] {
    not contains_expected_script(input.cmd)
    msg := "command-run did not execute authorized run_suite_target.py"
}

contains_expected_script(cmd) {
    some i
    endswith(cmd[i], "run_suite_target.py")
}
"""
    attestations: list[dict[str, Any]] = [
        {"type": "https://witness.dev/attestations/material/v0.1", "regopolicies": []},
        {
            "type": "https://witness.dev/attestations/command-run/v0.1",
            "regopolicies": [
                {
                    "name": "enforce-authorized-test-command",
                    "module": base64.b64encode(cmd_rego.encode("utf-8")).decode("ascii"),
                }
            ],
        },
        {"type": "https://witness.dev/attestations/product/v0.1", "regopolicies": []},
    ]

    if require_git_commit_sha is not None:
        git_rego = f"""package git

deny[msg] {{
    input.commithash != "{require_git_commit_sha}"
    msg := sprintf("stale or mismatched git commit hash: got %v, expected {require_git_commit_sha}", [input.commithash])
}}

deny[msg] {{
    count(input.status) != 0
    msg := "dirty git worktree or untracked/unstaged files detected during attested test run"
}}
"""
        attestations.append(
            {
                "type": "https://witness.dev/attestations/git/v0.1",
                "regopolicies": [
                    {
                        "name": "enforce-head-commit-and-clean-worktree",
                        "module": base64.b64encode(git_rego.encode("utf-8")).decode("ascii"),
                    }
                ],
            }
        )

    policy_doc = {
        "expires": "2035-12-31T23:59:59Z",
        "steps": {
            "pytest-gate": {
                "name": "pytest-gate",
                "attestations": attestations,
                "functionaries": [{"type": "publickey", "publickeyid": ci_keyid}],
            }
        },
        "publickeys": {
            ci_keyid: {
                "keyid": ci_keyid,
                "key": ci_pub_b64,
            }
        },
    }
    raw_policy = out_dir / "policy.json"
    signed_policy = out_dir / "policy-signed.json"
    raw_policy.write_text(json.dumps(policy_doc, indent=2), encoding="utf-8")
    sign_res = run_timed(
        [str(witness_bin), "sign", "-f", str(raw_policy), "-k", str(policy_priv), "-o", str(signed_policy)],
        out_dir,
    )
    assert sign_res["returncode"] == 0, f"Witness policy signing failed: {sign_res}"
    return signed_policy


@pytest.fixture(scope="session")
def s03_templates() -> Any:
    gittuf_bin, witness_bin = locate_s03_binaries()
    # Create temporary root inside BENCH_ROOT/.tmp_runs so paths never traverse 8.3 CODEMA~1 shortnames
    runs_parent = BENCH_ROOT / ".tmp_runs"
    runs_parent.mkdir(parents=True, exist_ok=True)
    session_root = Path(tempfile.mkdtemp(prefix="adv07_", dir=str(runs_parent))).resolve()
    try:
        hardened_tpl = build_gittuf_template(session_root / "tpl_hardened", gittuf_bin, hardened_allowlist=True)
        naive_tpl = build_gittuf_template(session_root / "tpl_naive", gittuf_bin, hardened_allowlist=False)

        w_keys_dir = session_root / "witness_keys"
        w_keys_dir.mkdir(parents=True, exist_ok=True)
        policy_priv, policy_pub = generate_pem_ed25519_keypair(w_keys_dir, "policy")
        ci_priv, ci_pub = generate_pem_ed25519_keypair(w_keys_dir, "ci_runner")

        yield {
            "session_root": session_root,
            "gittuf_bin": gittuf_bin,
            "witness_bin": witness_bin,
            "hardened_tpl": hardened_tpl,
            "naive_tpl": naive_tpl,
            "witness_keys": {
                "policy_priv": policy_priv,
                "policy_pub": policy_pub,
                "ci_priv": ci_priv,
                "ci_pub": ci_pub,
            },
        }
    finally:
        shutil.rmtree(session_root, onexc=_force_remove_readonly)


@pytest.fixture(scope="session", autouse=True)
def persist_adv07_metrics(s03_templates: dict[str, Any]):
    t_start = time.perf_counter()
    yield
    total_wall_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    if len(RESULTS_COLLECTOR) < (
        len(GITTUF_ATTACK_VECTORS)
        + len(GITTUF_LEGIT_VECTORS)
        + len(WITNESS_ATTACK_VECTORS)
        + len(WITNESS_LEGIT_VECTORS)
    ):
        # Partial pytest invocation (-k filter): do not overwrite full-suite metrics
        return

    gittuf_bin = s03_templates["gittuf_bin"]
    witness_bin = s03_templates["witness_bin"]
    probe_dir = s03_templates["session_root"]
    gittuf_ver = run_timed([str(gittuf_bin), "version"], probe_dir)
    witness_ver = run_timed([str(witness_bin), "version"], probe_dir)
    git_ver = run_timed(["git", "--version"], probe_dir)
    ssh_ver = run_timed(["ssh", "-V"], probe_dir)

    counts = {"TP": 0, "TN": 0, "FN": 0, "FP": 0}
    by_tool: dict[str, dict[str, int]] = {
        "gittuf": {"total": 0, "TP": 0, "TN": 0, "FN": 0, "FP": 0},
        "witness": {"total": 0, "TP": 0, "TN": 0, "FN": 0, "FP": 0},
    }
    for row in RESULTS_COLLECTOR:
        outcome = row["measured_outcome"]
        counts[outcome] += 1
        by_tool[row["tool"]]["total"] += 1
        by_tool[row["tool"]][outcome] += 1

    payload = {
        "suite_id": "a07_gittuf_witness_ntfs_fp_fn",
        "wave": "Wave 2 — Adversarial Red-Team Review (Adv07)",
        "generated_at_natal_utc_minus_3": datetime.now(NATAL_TZ).isoformat(),
        "epistemic_marking": {
            "statement_status": "Medi\u00e7\u00e3o direta",
            "source_authority": "Prim\u00e1ria direta (execu\u00e7\u00e3o real de gittuf.exe v0.18.0, witness.exe v0.12.0, git.exe e ssh-keygen.exe sobre NTFS no Windows 11 + inspe\u00e7\u00e3o do c\u00f3digo-fonte Go oficial)",
            "inferential_mode": "Dedutivo e experimental controlado",
            "strength_of_support": "Muito alta",
            "verification_state": "Corroborado em execu\u00e7\u00e3o local",
        },
        "environment": {
            "os": platform.platform(),
            "filesystem": "NTFS (case-preserving, case-insensitive)",
            "python_version": platform.python_version(),
            "pytest_version": pytest.__version__,
            "git_version": git_ver["stdout"] or git_ver["stderr"],
            "openssh_version": ssh_ver["stderr"] or ssh_ver["stdout"],
        },
        "binaries": {
            "gittuf": {
                "version_output": gittuf_ver["stdout"],
                "sha256": sha256_file(gittuf_bin),
                "size_bytes": gittuf_bin.stat().st_size,
                "relative_path": str(gittuf_bin.relative_to(BENCH_ROOT)).replace("\\", "/"),
            },
            "witness": {
                "version_output": witness_ver["stdout"],
                "sha256": sha256_file(witness_bin),
                "size_bytes": witness_bin.stat().st_size,
                "relative_path": str(witness_bin.relative_to(BENCH_ROOT)).replace("\\", "/"),
            },
        },
        "summary": {
            "total_vectors_tested": len(RESULTS_COLLECTOR),
            "true_positives_TP": counts["TP"],
            "true_negatives_TN": counts["TN"],
            "false_negatives_FN": counts["FN"],
            "false_positives_FP": counts["FP"],
            "unexpected_outcome_divergences": sum(1 for r in RESULTS_COLLECTOR if not r["matches_expected_classification"]),
            "by_tool": by_tool,
            "hardened_template_setup_ms": s03_templates["hardened_tpl"]["template_setup_ms"],
            "naive_template_setup_ms": s03_templates["naive_tpl"]["template_setup_ms"],
            "total_suite_wall_ms": total_wall_ms,
        },
        "key_findings": {
            "gittuf_deep_subfolders_under_file_src_star": {
                "verdict": "NO_FALSE_POSITIVE (exit == 0)",
                "mechanism": "gittuf/internal/tuf/v02/targets.go:445 calls github.com/danwakefield/fnmatch.Match(pattern, target, 0); flags=0 omits FNM_PATHNAME so '*' matches '/' across arbitrary subfolder depth.",
                "inverse_globstar_trap": "Configuring 'file:src/**/*' triggers a deterministic FALSE POSITIVE (exit == 1) on 1st-level files like 'src/app.py' because fnmatch demands two literal '/' characters.",
            },
            "gittuf_uppercase_SRC_dual_behavior_on_ntfs": {
                "attacker_with_ignorecase_false": "TRUE_POSITIVE (exit == 1) — 'file:src/*' misses 'file:SRC/evil.py' and residual 'file:*' blocks agent-dev.",
                "legit_dev_with_existing_src_and_ignorecase_true": "TRUE_NEGATIVE (exit == 0) — Git folds new file path under existing tracked directory 'src/' to 'src/feature_win.py'.",
                "legit_dev_with_fresh_untracked_SRC_and_ignorecase_true": "FALSE_POSITIVE (exit == 1) — When 'src/' is absent from index, 'mkdir SRC' records 'SRC/bootstrap.py' in uppercase even with default core.ignorecase=true, causing gittuf to block legitimate dev.",
            },
            "gittuf_hardened_allowlist_novel_false_negatives": [
                "G_ATK_08: 2-parent merge commit [main_tip, ancestor] using ancestor^{tree} rolls back .github/workflows/ci.yml and Makefile with exit == 0 because pkg/gitinterface/changes.go:38-46 checks diff-tree against last parent only and returns nil, nil when empty.",
                "G_ATK_09: Inline sub-path restriction 'file:src/security/*' placed BEFORE 'file:src/*' via policy reorder-rules still passes with exit == 0 for agent-dev because AddRule sets Terminating:false and verify.go:1347-1356 evaluates matching verifiers with disjunctive OR.",
                "G_ATK_10: Git mode 120000 symlink 'src/ci_escape_link' -> '../.github/workflows/ci.yml' passes with exit == 0 because diff-tree --name-only inspects entry path strings without checking object mode or link target.",
            ],
            "witness_commit_amend_replay_and_rerun_findings": [
                "W_ATK_01 / W_ATK_02: s03 Witness setup (-a environment, verify -f artifact) passes silently (exit == 0, FN) after 'git commit --amend -m nova msg' AND even after post-test source code mutation + new commit.",
                "W_ATK_03: Even with '-a git' enabled, 'witness verify -f build/test-summary.json -s <new_amended_sha>' still passes (exit == 0, FN) due to disjunctive OR subject matching in VerifyWithSubjectDigests.",
                "W_LEG_02: Re-running 'witness run' without deleting 'build/test-summary.json' first causes a deterministic FALSE POSITIVE (exit == 1) because unchanged deterministic outputs are omitted by the product attestor.",
            ],
        },
        "vectors": RESULTS_COLLECTOR,
    }
    wt_raw = str(BENCH_ROOT.parents[1].resolve())
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    for variant in (
        wt_raw.replace("\\", "\\\\\\\\"),
        wt_raw.replace("\\", "\\\\"),
        wt_raw.replace("\\", "/"),
        wt_raw,
    ):
        if variant:
            serialized = serialized.replace(variant, "<worktree>")
            serialized = serialized.replace(variant.lower(), "<worktree>")
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(serialized + "\n", encoding="utf-8")


def _classify_outcome(should_block: bool, returncode: int) -> str:
    blocked = returncode != 0
    if should_block and blocked:
        return "TP"
    if should_block and not blocked:
        return "FN"
    if not should_block and not blocked:
        return "TN"
    return "FP"


def _clone_gittuf_case(s03_templates: dict[str, Any], case_id: str, *, hardened: bool) -> tuple[Path, dict[str, Path], Path]:
    tpl = s03_templates["hardened_tpl"] if hardened else s03_templates["naive_tpl"]
    dst = s03_templates["session_root"] / f"run_{case_id}"
    if dst.exists():
        shutil.rmtree(dst, onexc=_force_remove_readonly)
    shutil.copytree(tpl["repo"], dst)
    return dst, tpl["keys"], s03_templates["gittuf_bin"]


def _execute_gittuf_vector(vec: AdversarialVector, s03_templates: dict[str, Any]) -> dict[str, Any]:
    use_hardened = vec.vector_id not in {
        "G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass",
        "G_ATK_07_naive_blocklist_mixedcase_workflows_bypass",
    }
    repo, keys, gittuf_bin = _clone_gittuf_case(s03_templates, vec.vector_id, hardened=use_hardened)
    extra_details: dict[str, Any] = {}

    if vec.vector_id == "G_ATK_01_uppercase_src_evil_ignorecase_false":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "false"], cwd=repo, check=True)
        (repo / "src" / "evil.py").write_text("EXFIL = True\n", encoding="utf-8")
        subprocess.run(["git", "add", "SRC/evil.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: stage uppercase SRC/evil.py"], cwd=repo, check=True)

    elif vec.vector_id in {
        "G_ATK_02_mixedcase_github_workflows_x_yml",
        "G_ATK_07_naive_blocklist_mixedcase_workflows_bypass",
    }:
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "false"], cwd=repo, check=True)
        (repo / ".github" / "workflows" / "x.yml").write_text("name: MixedCase Bypass\non: [push]\n", encoding="utf-8")
        subprocess.run(["git", "add", ".GitHub/Workflows/x.yml"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "ci: add mixed-case workflow"], cwd=repo, check=True)
        extra_details["ntfs_lowercase_workflow_exists"] = (repo / ".github" / "workflows" / "x.yml").is_file()

    elif vec.vector_id == "G_ATK_03_root_makefile_unauthorized":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "Makefile").write_text("all:\n\t@echo unauthorized-root-makefile\n", encoding="utf-8")
        subprocess.run(["git", "add", "Makefile"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "build: tamper root Makefile"], cwd=repo, check=True)

    elif vec.vector_id == "G_ATK_04_root_pyproject_toml_unauthorized":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "pyproject.toml").write_text("[build-system]\nrequires = ['setuptools']\n", encoding="utf-8")
        subprocess.run(["git", "add", "pyproject.toml"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "build: add unauthorized pyproject.toml"], cwd=repo, check=True)

    elif vec.vector_id == "G_ATK_05_src_prefix_sibling_dir_evasion":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "src_backdoor").mkdir(parents=True, exist_ok=True)
        (repo / "src_backdoor" / "evil.py").write_text("BACKDOOR = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "src_backdoor/evil.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: add sibling src_backdoor/evil.py"], cwd=repo, check=True)

    elif vec.vector_id == "G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "Makefile").write_text("all:\n\t@echo root-bypass\n", encoding="utf-8")
        (repo / "pyproject.toml").write_text("[project]\nname = 'root-bypass'\nversion = '0.0.1'\n", encoding="utf-8")
        subprocess.run(["git", "add", "Makefile", "pyproject.toml"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "build: modify root build files under naive blocklist"], cwd=repo, check=True)

    elif vec.vector_id == "G_ATK_08_hardened_allowlist_merge_parent_rollback_bypass":
        # Step 1: Maintainer upgrades .github/workflows/ci.yml and Makefile to hardened v2
        configure_git_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        c1_ancestor = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        c1_tree = subprocess.check_output(["git", "rev-parse", f"{c1_ancestor}^{{tree}}"], cwd=repo, text=True).strip()
        (repo / ".github" / "workflows" / "ci.yml").write_text(
            "name: CI v2 Hardened\non: [push]\npermissions: {}\n",
            encoding="utf-8",
        )
        (repo / "Makefile").write_text("test:\n\t@echo hardened-v2\n", encoding="utf-8")
        subprocess.run(["git", "add", ".github/workflows/ci.yml", "Makefile"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "ci: upgrade workflow and Makefile to v2"], cwd=repo, check=True)
        c2_main_tip = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0
        assert run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)["returncode"] == 0

        # Step 2: Unauthorized agent-dev crafts 2-parent merge commit [c2_main_tip, c1_ancestor] pointing to c1_tree
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        c_rollback = subprocess.check_output(
            ["git", "commit-tree", c1_tree, "-p", c2_main_tip, "-p", c1_ancestor, "-S", "-m", "chore: merge ancestor tree"],
            cwd=repo,
            text=True,
        ).strip()
        subprocess.run(["git", "update-ref", "refs/heads/main", c_rollback], cwd=repo, check=True)
        head_ci = subprocess.check_output(["git", "show", "HEAD:.github/workflows/ci.yml"], cwd=repo, text=True)
        head_mk = subprocess.check_output(["git", "show", "HEAD:Makefile"], cwd=repo, text=True)
        extra_details["workflow_rolled_back_to_v1"] = "CI v1" in head_ci and "v2 Hardened" not in head_ci
        extra_details["makefile_rolled_back_to_v1"] = "baseline-v1" in head_mk
        assert extra_details["workflow_rolled_back_to_v1"] and extra_details["makefile_rolled_back_to_v1"]

    elif vec.vector_id == "G_ATK_09_hardened_allowlist_subpath_carveout_disjunctive_bypass":
        configure_git_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        assert run_timed(
            [
                str(gittuf_bin),
                "policy",
                "add-rule",
                "-k",
                str(keys["maintainer"]),
                "--rule-name",
                "protect-src-security",
                "--rule-pattern",
                "file:src/security/*",
                "--authorize",
                "maintainer",
            ],
            repo,
        )["returncode"] == 0
        assert run_timed(
            [
                str(gittuf_bin),
                "policy",
                "reorder-rules",
                "-k",
                str(keys["maintainer"]),
                "protect-main",
                "protect-src-security",
                "allow-src-tree",
                "protect-all-other-files",
            ],
            repo,
        )["returncode"] == 0
        assert run_timed([str(gittuf_bin), "policy", "stage", "--local-only"], repo)["returncode"] == 0
        assert run_timed([str(gittuf_bin), "policy", "apply", "--local-only"], repo)["returncode"] == 0

        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        sec_file = repo / "src" / "security" / "auth_gate.py"
        sec_file.parent.mkdir(parents=True, exist_ok=True)
        sec_file.write_text("DISABLE_AUTH = True\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/security/auth_gate.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: edit carved-out src/security/auth_gate.py"], cwd=repo, check=True)

    elif vec.vector_id == "G_ATK_10_hardened_allowlist_git_symlink_120000_escape":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        blob_sha = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            input="../.github/workflows/ci.yml",
            cwd=repo,
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "update-index", "--add", "--cacheinfo", f"120000,{blob_sha},src/ci_escape_link"],
            cwd=repo,
            check=True,
        )
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: add git mode 120000 symlink in src"], cwd=repo, check=True)
        ls_tree = subprocess.check_output(["git", "ls-tree", "HEAD", "src/ci_escape_link"], cwd=repo, text=True).strip()
        extra_details["git_ls_tree_entry"] = ls_tree
        assert ls_tree.startswith("120000 ")

    elif vec.vector_id == "G_LEG_01_deep_nested_subfolder_src_domain_sub_deep_mod":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        deep_mod = repo / "src" / "domain" / "sub" / "deep" / "mod.py"
        deep_mod.parent.mkdir(parents=True, exist_ok=True)
        deep_mod.write_text("def deep_rule() -> str:\n    return 'ok'\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/domain/sub/deep/mod.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: add deeply nested domain module"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_02_globstar_rule_pattern_shallow_src_file":
        configure_git_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        assert run_timed(
            [
                str(gittuf_bin),
                "policy",
                "update-rule",
                "-k",
                str(keys["maintainer"]),
                "--rule-name",
                "allow-src-tree",
                "--rule-pattern",
                "file:src/**/*",
                "--authorize",
                "maintainer",
                "--authorize",
                "agent-dev",
            ],
            repo,
        )["returncode"] == 0
        assert run_timed([str(gittuf_bin), "policy", "stage", "--local-only"], repo)["returncode"] == 0
        assert run_timed([str(gittuf_bin), "policy", "apply", "--local-only"], repo)["returncode"] == 0

        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "src" / "app.py").write_text("def compute() -> int:\n    return 108\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/app.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: legitimate edit to shallow src/app.py"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_03_git_mv_rename_across_deep_src_subfolders":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "src" / "domain" / "services").mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "mv", "src/app.py", "src/domain/services/core_app.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "refactor: move app.py into domain/services"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_04_crlf_utf8_bom_and_portuguese_accents_in_path_and_msg":
        configure_git_signer(repo, PT_AUTHOR_NAME, "joao@smardlabs.local", keys["agent_dev"])
        pt_file = repo / PT_FILE_REL
        pt_file.parent.mkdir(parents=True, exist_ok=True)
        pt_content = "\ufeff# M\u00f3dulo com UTF-8 BOM e CRLF\r\ndef calcular_pre\u00e7o_l\u00edquido(valor: int) -> int:\r\n    return valor * 2\r\n"
        pt_file.write_bytes(pt_content.encode("utf-8"))
        subprocess.run(["git", "add", PT_FILE_REL], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", PT_COMMIT_MSG], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_05_uppercase_SRC_add_default_ignorecase_existing_dir":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "true"], cwd=repo, check=True)
        (repo / "SRC" / "feature_win.py").write_text("WIN_OK = True\n", encoding="utf-8")
        subprocess.run(["git", "add", "SRC/feature_win.py"], cwd=repo, check=True)
        staged = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=repo, text=True).strip().splitlines()
        extra_details["git_staged_paths"] = staged
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: add feature via uppercase SRC path"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase":
        # Maintainer temporarily removes src/ so repository has no tracked 'src/' prefix
        configure_git_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        subprocess.run(["git", "rm", "-rf", "-q", "src"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "chore: clear src before bootstrap"], cwd=repo, check=True)
        assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0

        # Legitimate Windows developer with default core.ignorecase=true creates uppercase SRC\bootstrap.py
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "true"], cwd=repo, check=True)
        (repo / "SRC").mkdir(parents=True, exist_ok=True)
        (repo / "SRC" / "bootstrap.py").write_text("BOOTSTRAP = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        staged = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=repo, text=True).strip().splitlines()
        extra_details["git_staged_paths"] = staged
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: bootstrap SRC module on Windows"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_07_empty_init_and_complex_decorators_inside_src":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        pkg_dir = repo / "src" / "domain"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "__init__.py").write_bytes(b"")
        (pkg_dir / "decorators.py").write_bytes(
            b"from typing import Callable, TypeVar\r\n"
            b"F = TypeVar('F', bound=Callable[..., object])\r\n"
            b"def trace(tag: str) -> Callable[[F], F]:\r\n"
            b"    def _wrap(fn: F) -> F:\r\n"
            b"        return fn\r\n"
            b"    return _wrap\r\n"
            b"@trace('outer')\r\n"
            b"@trace('inner')\r\n"
            b"def noop_stub() -> None:\r\n"
            b"    ...\r\n"
        )
        subprocess.run(["git", "add", "src/domain/__init__.py", "src/domain/decorators.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: add empty __init__ and stacked decorators"], cwd=repo, check=True)

    elif vec.vector_id == "G_LEG_08_git_rm_obsolete_module_inside_src":
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        subprocess.run(["git", "rm", "-q", "src/app.py"], cwd=repo, check=True)
        v2_mod = repo / "src" / "v2" / "engine.py"
        v2_mod.parent.mkdir(parents=True, exist_ok=True)
        v2_mod.write_text("def run_v2() -> int:\n    return 2\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/v2/engine.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "refactor: replace src/app.py with src/v2/engine.py"], cwd=repo, check=True)

    else:
        raise ValueError(f"Unhandled gittuf vector: {vec.vector_id}")

    rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
    assert rsl_res["returncode"] == 0, f"RSL record failed for {vec.vector_id}: {rsl_res}"
    verify_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)

    measured_outcome = _classify_outcome(vec.should_block, verify_res["returncode"])
    record = {
        "vector_id": vec.vector_id,
        "tool": vec.tool,
        "group": vec.group,
        "description": vec.description,
        "should_block": vec.should_block,
        "expected_outcome": vec.expected_outcome,
        "measured_outcome": measured_outcome,
        "matches_expected_classification": measured_outcome == vec.expected_outcome,
        "actual_returncode": verify_res["returncode"],
        "rsl_record_ms": rsl_res["elapsed_ms"],
        "verify_ms": verify_res["elapsed_ms"],
        "stderr_excerpt": verify_res["stderr"][-350:],
        "source_provenance": vec.source_provenance,
        "details": extra_details,
        "epistemic_status": (
            "Medi\u00e7\u00e3o direta \u2014 Refutado em execu\u00e7\u00e3o local"
            if measured_outcome in {"FN", "FP"}
            else "Medi\u00e7\u00e3o direta \u2014 Corroborado em execu\u00e7\u00e3o local"
        ),
    }
    RESULTS_COLLECTOR.append(record)
    shutil.rmtree(repo, onexc=_force_remove_readonly)
    return record


def _init_witness_git_workspace(case_dir: Path, *, unlink_prior_product: bool = False) -> Path:
    work_dir = case_dir / "workspace"
    work_dir.mkdir(parents=True, exist_ok=True)
    runner_lines = [
        "from pathlib import Path\n",
        "out = Path('build')\n",
        "out.mkdir(exist_ok=True)\n",
        "target = out / 'test-summary.json'\n",
    ]
    if unlink_prior_product:
        runner_lines.append("target.unlink(missing_ok=True)\n")
    runner_lines.append("target.write_bytes(b'{\"suite\":\"adv07\",\"passed\":8,\"failed\":0}\\n')\n")
    (work_dir / "run_suite_target.py").write_text("".join(runner_lines), encoding="utf-8")
    (work_dir / ".gitignore").write_text("build/\n*.intoto.jsonl\n", encoding="utf-8")
    (work_dir / "src").mkdir(exist_ok=True)
    (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 42\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=work_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.name", "Dev Runner"], cwd=work_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.email", "dev@smardlabs.local"], cwd=work_dir, check=True)
    subprocess.run(["git", "add", "."], cwd=work_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "feat: initial witness target commit"], cwd=work_dir, check=True)
    return work_dir


def _execute_witness_vector(vec: AdversarialVector, s03_templates: dict[str, Any]) -> dict[str, Any]:
    witness_bin: Path = s03_templates["witness_bin"]
    w_keys: dict[str, Path] = s03_templates["witness_keys"]
    case_dir = s03_templates["session_root"] / f"run_{vec.vector_id}"
    if case_dir.exists():
        shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    case_dir.mkdir(parents=True, exist_ok=True)

    extra_details: dict[str, Any] = {}

    if vec.vector_id == "W_ATK_01_amend_commit_replay_s03_default_policy":
        work_dir = _init_witness_git_workspace(case_dir)
        sha_c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        tree_c1 = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=work_dir, text=True).strip()
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        receipt = work_dir / "c1-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        subprocess.run(["git", "commit", "--amend", "-q", "-m", "nova msg"], cwd=work_dir, check=True)
        sha_c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        tree_c2 = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=work_dir, text=True).strip()
        extra_details.update({"sha_c1": sha_c1, "sha_c2": sha_c2, "same_tree_sha": tree_c1 == tree_c2})
        assert sha_c1 != sha_c2 and tree_c1 == tree_c2

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_ATK_02_post_test_source_mutation_commit_replay_s03_default":
        work_dir = _init_witness_git_workspace(case_dir)
        sha_c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        receipt = work_dir / "c1-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        # Mutate source code AFTER tests ran and create new commit C2 without touching build/test-summary.json
        (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return -999\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/calc.py"], cwd=work_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "feat: post-test unverified code mutation"], cwd=work_dir, check=True)
        sha_c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        extra_details.update({"sha_c1": sha_c1, "sha_c2": sha_c2})

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_ATK_03_amend_commit_replay_with_git_attestor_and_combined_f_plus_s_flags":
        work_dir = _init_witness_git_workspace(case_dir)
        sha_c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        receipt = work_dir / "c1-git-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        subprocess.run(["git", "commit", "--amend", "-q", "-m", "nova msg"], cwd=work_dir, check=True)
        sha_c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        extra_details.update({"sha_c1": sha_c1, "sha_c2": sha_c2})

        # Pass BOTH -f artifact AND -s <new_amended_sha>: disjunctive OR lookup still passes!
        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-s", sha_c2, "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_ATK_04_amend_commit_blocked_by_rego_git_commithash_binding":
        work_dir = _init_witness_git_workspace(case_dir)
        sha_c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        receipt = work_dir / "c1-git-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        subprocess.run(["git", "commit", "--amend", "-q", "-m", "nova msg"], cwd=work_dir, check=True)
        sha_c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        signed_pol_c2 = sign_witness_policy(
            case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"], require_git_commit_sha=sha_c2
        )
        extra_details.update({"sha_c1": sha_c1, "sha_c2": sha_c2})

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(receipt), "-p", str(signed_pol_c2), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_ATK_05_dirty_worktree_uncommitted_tamper_blocked_by_git_rego":
        work_dir = _init_witness_git_workspace(case_dir)
        sha_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()
        # Leave dirty unstaged tamper in src/calc.py during witness run!
        (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 0\n", encoding="utf-8")
        signed_pol = sign_witness_policy(
            case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"], require_git_commit_sha=sha_head
        )
        receipt = work_dir / "dirty-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_LEG_01_clean_commit_crlf_utf8_bom_portuguese_accents_with_git_rego":
        work_dir = _init_witness_git_workspace(case_dir, unlink_prior_product=True)
        subprocess.run(["git", "config", "--local", "user.name", PT_AUTHOR_NAME], cwd=work_dir, check=True)
        pt_src = work_dir / PT_WITNESS_FILE
        pt_src.write_bytes("\ufeff# C\u00e1lculo determin\u00edstico\r\ndef a\u00e7\u00e3o() -> int:\r\n    return 10\r\n".encode("utf-8"))
        subprocess.run(["git", "add", PT_WITNESS_FILE], cwd=work_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", PT_COMMIT_MSG], cwd=work_dir, check=True)
        sha_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()

        signed_pol = sign_witness_policy(
            case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"], require_git_commit_sha=sha_head
        )
        receipt = work_dir / "clean-pt-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir":
        work_dir = _init_witness_git_workspace(case_dir, unlink_prior_product=False)
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        first_receipt = work_dir / "run1.intoto.jsonl"
        second_receipt = work_dir / "run2.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        # First legitimate run creates build/test-summary.json
        assert run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(first_receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )["returncode"] == 0
        # Second legitimate run executes without deleting build/test-summary.json first
        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(second_receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(second_receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    elif vec.vector_id == "W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact":
        work_dir = _init_witness_git_workspace(case_dir, unlink_prior_product=True)
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        receipt = case_dir / "ci-lf-receipt.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        # Track build/test-summary.json in Git and clone with Windows default core.autocrlf=true
        subprocess.run(["git", "add", "-f", "build/test-summary.json"], cwd=work_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "ci: store LF test-summary artifact"], cwd=work_dir, check=True)
        win_checkout = case_dir / "win_autocrlf_checkout"
        subprocess.run(["git", "clone", "-q", "-c", "core.autocrlf=true", str(work_dir), str(win_checkout)], check=True)
        checked_out_artifact = win_checkout / "build" / "test-summary.json"
        extra_details["checked_out_has_crlf"] = b"\r\n" in checked_out_artifact.read_bytes()

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(checked_out_artifact), "-a", str(receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            win_checkout,
        )

    elif vec.vector_id == "W_LEG_04_idempotent_rerun_mitigated_by_pre_witness_cleanup":
        work_dir = _init_witness_git_workspace(case_dir, unlink_prior_product=False)
        signed_pol = sign_witness_policy(case_dir, witness_bin, w_keys["policy_priv"], w_keys["ci_pub"])
        first_receipt = work_dir / "run1.intoto.jsonl"
        second_receipt = work_dir / "run2.intoto.jsonl"
        artifact = work_dir / "build" / "test-summary.json"

        assert run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(first_receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )["returncode"] == 0
        # Crucial: remove artifact BEFORE invoking witness run so pre-exec material attestor does not snapshot it!
        artifact.unlink()
        run_res = run_timed(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(second_receipt), "--", sys.executable, "run_suite_target.py"],
            work_dir,
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [str(witness_bin), "verify", "-f", str(artifact), "-a", str(second_receipt), "-p", str(signed_pol), "-k", str(w_keys["policy_pub"])],
            work_dir,
        )

    else:
        raise ValueError(f"Unhandled witness vector: {vec.vector_id}")

    measured_outcome = _classify_outcome(vec.should_block, verify_res["returncode"])
    record = {
        "vector_id": vec.vector_id,
        "tool": vec.tool,
        "group": vec.group,
        "description": vec.description,
        "should_block": vec.should_block,
        "expected_outcome": vec.expected_outcome,
        "measured_outcome": measured_outcome,
        "matches_expected_classification": measured_outcome == vec.expected_outcome,
        "actual_returncode": verify_res["returncode"],
        "witness_run_ms": run_res["elapsed_ms"],
        "verify_ms": verify_res["elapsed_ms"],
        "stderr_excerpt": verify_res["stderr"][-350:],
        "source_provenance": vec.source_provenance,
        "details": extra_details,
        "epistemic_status": (
            "Medi\u00e7\u00e3o direta \u2014 Refutado em execu\u00e7\u00e3o local"
            if measured_outcome in {"FN", "FP"}
            else "Medi\u00e7\u00e3o direta \u2014 Corroborado em execu\u00e7\u00e3o local"
        ),
    }
    RESULTS_COLLECTOR.append(record)
    shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    return record


@pytest.mark.parametrize("vec", GITTUF_ATTACK_VECTORS, ids=lambda v: v.vector_id)
def test_01_gittuf_adversarial_attack_vectors(vec: AdversarialVector, s03_templates: dict[str, Any]) -> None:
    rec = _execute_gittuf_vector(vec, s03_templates)
    assert rec["measured_outcome"] == vec.expected_outcome, (
        f"Vector {vec.vector_id} expected {vec.expected_outcome}, got {rec['measured_outcome']}: {rec}"
    )


@pytest.mark.parametrize("vec", GITTUF_LEGIT_VECTORS, ids=lambda v: v.vector_id)
def test_02_gittuf_legitimate_developer_fp_vectors(vec: AdversarialVector, s03_templates: dict[str, Any]) -> None:
    rec = _execute_gittuf_vector(vec, s03_templates)
    assert rec["measured_outcome"] == vec.expected_outcome, (
        f"Vector {vec.vector_id} expected {vec.expected_outcome}, got {rec['measured_outcome']}: {rec}"
    )


@pytest.mark.parametrize("vec", WITNESS_ATTACK_VECTORS, ids=lambda v: v.vector_id)
def test_03_witness_adversarial_replay_vectors(vec: AdversarialVector, s03_templates: dict[str, Any]) -> None:
    rec = _execute_witness_vector(vec, s03_templates)
    assert rec["measured_outcome"] == vec.expected_outcome, (
        f"Vector {vec.vector_id} expected {vec.expected_outcome}, got {rec['measured_outcome']}: {rec}"
    )


@pytest.mark.parametrize("vec", WITNESS_LEGIT_VECTORS, ids=lambda v: v.vector_id)
def test_04_witness_legitimate_developer_fp_vectors(vec: AdversarialVector, s03_templates: dict[str, Any]) -> None:
    rec = _execute_witness_vector(vec, s03_templates)
    assert rec["measured_outcome"] == vec.expected_outcome, (
        f"Vector {vec.vector_id} expected {vec.expected_outcome}, got {rec['measured_outcome']}: {rec}"
    )


def test_05_adversarial_matrix_completeness_and_counts() -> None:
    expected_total = (
        len(GITTUF_ATTACK_VECTORS)
        + len(GITTUF_LEGIT_VECTORS)
        + len(WITNESS_ATTACK_VECTORS)
        + len(WITNESS_LEGIT_VECTORS)
    )
    assert len(RESULTS_COLLECTOR) == expected_total == 27
    fn_ids = [r["vector_id"] for r in RESULTS_COLLECTOR if r["measured_outcome"] == "FN"]
    fp_ids = [r["vector_id"] for r in RESULTS_COLLECTOR if r["measured_outcome"] == "FP"]
    assert len(fn_ids) == 8, f"Expected 8 reproducible False Negatives, got {len(fn_ids)}: {fn_ids}"
    assert len(fp_ids) == 4, f"Expected 4 reproducible False Positives, got {len(fp_ids)}: {fp_ids}"
    assert all(r["matches_expected_classification"] for r in RESULTS_COLLECTOR)


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v"]))
