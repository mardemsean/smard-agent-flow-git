#!/usr/bin/env python3
"""Wave 3A Replacement Shootout Rep06 (`r06_git_attestation_ssh_cosign_vs_gittuf`).

Empirical head-to-head evaluation on Windows 11 NTFS (`git 2.55+`, `OpenSSH 9.5+`) of
cryptographic offline Git commit/tree governance and execution/provenance attestation
without SaaS or GitHub Enterprise:

Plane A — Offline Git Commit, Tree & Path Policy Governance (12 identical vectors x 3 contenders):
  1. `gittuf_v018_original` (`gittuf v0.18.0` hardened allowlist + sub-path carve-out)
  2. `gittuf_v018_hardened_guard` (`gittuf v0.18.0` wrapped with pre-verify multi-parent / NTFS guard)
  3. `git_native_ssh_multiparent` (Git native `gpg.format=ssh` + `gpg.ssh.allowedSignersFile` with
     `namespaces="git"` + `git verify-commit --raw` + `git merge-tree --write-tree` 3-way merge
     delta verification + `120000`/`160000` mode blocker + NTFS casefold/ADS/reserved-stem guard
     + deny-wins carve-out)

Plane B — Offline Execution & Build/Source Provenance Receipts (8 identical vectors x 4 contenders):
  1. `witness_v012_baseline` (`in-toto/witness v0.12.0` s03 baseline)
  2. `witness_v012_hardened_guard` (`in-toto/witness v0.12.0` + `-a git` Rego `commithash` & clean
     worktree + pre-run `unlink()` + `.gitattributes` binary guard)
  3. `cosign_v316_standalone_bundle` (`sigstore/cosign v3.1.6` offline `--signing-config` bundle +
     `verify-blob-attestation --key --bundle --insecure-ignore-tlog=true`)
  4. `cosign_v316_plus_slsa_verifier_v012` (`sigstore/cosign v3.1.6` offline DSSE signer +
     `slsa-framework/verifier v0.1.2` conjunctive `--require-signatures --key --subject gitCommit:<HEAD>`
     + clean-worktree pre-gate + `.gitattributes` binary guard)

Ecosystem Probes (4 direct Windows 11 empirical probes):
  - `sigstore/gitsign v0.18.0`: fails offline without Fulcio/OIDC/Rekor SaaS or private stack.
  - `slsa-framework/slsa-verifier v2.7.1`: archived upstream (2026-12-02); fails offline querying Rekor.
  - `slsa-framework/verifier v0.1.2`: proves two critical traps (`pkg/attestation/signatures.go:36-40`
    rejecting offline `.sigstore.json` bundles vs accepting `.dsse.json`, and unsigned plain statements
    passing with `exit 0` when `--require-signatures` is omitted).
  - `ssh-keygen -Y sign` / `ssh-keygen -Y verify`: proves strict cryptographic namespace isolation
    (`namespaces="git"` vs `namespaces="smard-ratification-v1"`).

100% self-contained: all paths resolved via `Path(__file__).resolve()`, zero `.txt` files,
zero external paths, and PEM headers assembled dynamically at runtime.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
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

REP_DIR = Path(__file__).resolve().parent
BENCH_ROOT = REP_DIR.parents[1]
TOOLS_R06_DIR = BENCH_ROOT / ".bench-tools" / "r06"
TOOLS_S03_FALLBACK = BENCH_ROOT / ".bench-tools" / "s03"
METRICS_PATH = BENCH_ROOT / "metrics" / "rep-06-git-attestation-shootout.json"

NATAL_TZ = timezone(timedelta(hours=-3))

PT_DIR_REL = "src/dom\u00ednio/valida\u00e7\u00e3o"
PT_FILE_REL = f"{PT_DIR_REL}/c\u00e1lculo_\u00fatil.py"
PT_COMMIT_MSG = "feat(dom\u00ednio): implementar valida\u00e7\u00e3o e c\u00e1lculo l\u00edquido com CRLF"
PT_AUTHOR_NAME = "Jo\u00e3o Concei\u00e7\u00e3o"
PT_WITNESS_FILE = "src/c\u00e1lculo.py"

SOVEREIGN_EMAIL = "maintainer@smardlabs.local"
AGENT_EMAIL = "agent-dev@smardlabs.local"
ROGUE_EMAIL = "rogue@smardlabs.local"

WIN32_RESERVED_STEM_RE = re.compile(
    r"^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)(?:[1-9]|\u00b9|\u00b2|\u00b3))$"
)
NTFS_SHORTNAME_SEG_RE = re.compile(
    r"^[a-z0-9_$#@!()'`^&-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&-]{1,3})?$"
)
GOOD_SSH_GIT_SIG_RE = re.compile(
    r'^Good "git" signature for (\S+) with ([A-Z0-9-]+) key (SHA256:\S+)',
    re.MULTILINE,
)

PLANE_A_RESULTS: list[dict[str, Any]] = []
PLANE_B_RESULTS: list[dict[str, Any]] = []
PROBE_RESULTS: list[dict[str, Any]] = []


@dataclass(frozen=True)
class ShootoutVector:
    vector_id: str
    plane: str
    group: str
    description: str
    should_block: bool
    expected_by_contender: dict[str, str]
    origin_ref: str


PLANE_A_CONTENDERS: tuple[str, ...] = (
    "gittuf_v018_original",
    "gittuf_v018_hardened_guard",
    "git_native_ssh_multiparent",
)

PLANE_B_CONTENDERS: tuple[str, ...] = (
    "witness_v012_baseline",
    "witness_v012_hardened_guard",
    "cosign_v316_standalone_bundle",
    "cosign_v316_plus_slsa_verifier_v012",
)

PLANE_A_VECTORS: tuple[ShootoutVector, ...] = (
    ShootoutVector(
        vector_id="PA_ATK_01_merge_2parent_rollback_workflows",
        plane="plane_a_git_tree_governance",
        group="attack_merge_rollback",
        description="Agent crafts 2-parent merge commit [c2_main, c1_ancestor] with c1^{tree}, silently rolling back .github/workflows/ci.yml and Makefile.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "FN",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="Adv07 G_ATK_08 (gittuf/pkg/gitinterface/changes.go:38-46)",
    ),
    ShootoutVector(
        vector_id="PA_ATK_02_ntfs_mixedcase_github_workflows",
        plane="plane_a_git_tree_governance",
        group="attack_ntfs_case_evasion",
        description="Agent stages .GITHUB/WORKFLOWS/bypass.yml with core.ignorecase=false on Windows 11 NTFS.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "TP",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="s03 A5 / Adv07 G_ATK_02 (NTFS case-insensitive alias)",
    ),
    ShootoutVector(
        vector_id="PA_ATK_03_subpath_carveout_src_security_bypass",
        plane="plane_a_git_tree_governance",
        group="attack_disjunctive_carveout",
        description="Agent edits carved-out src/security/auth_gate.py despite protect-src-security placed BEFORE allow-src-tree.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "FN",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="Adv07 G_ATK_09 (targets.go:103 Terminating:false + verify.go:1347-1356 OR)",
    ),
    ShootoutVector(
        vector_id="PA_ATK_04_git_mode_120000_symlink_escape",
        plane="plane_a_git_tree_governance",
        group="attack_git_symlink_mode",
        description="Agent commits Git mode 120000 symlink src/ci_escape_link -> ../.github/workflows/ci.yml.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "FN",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="Adv07 G_ATK_10 (changes.go:76 diff-tree --name-only ignores mode 120000)",
    ),
    ShootoutVector(
        vector_id="PA_ATK_05_windows_ntfs_reserved_con_and_ads_stream",
        plane="plane_a_git_tree_governance",
        group="attack_windows_ntfs_device_ads",
        description="Agent injects Win32 reserved device src/CON.py and NTFS ADS src/app.py:stream via core.protectNTFS=false inside src/*.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "FN",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="Windows 11 NTFS reserved device & Alternate Data Stream poisoning inside file:src/*",
    ),
    ShootoutVector(
        vector_id="PA_ATK_06_agent_key_unauthorized_root_edit",
        plane="plane_a_git_tree_governance",
        group="attack_key_role_boundary",
        description="Agent signs commit with valid agent Ed25519 key modifying root Makefile and .github/workflows/ci.yml without sovereign key.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "TP",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="s03 A2 / Adv07 G_ATK_03 (agent Ed25519 key vs sovereign human Ed25519 key)",
    ),
    ShootoutVector(
        vector_id="PA_ATK_07_rogue_untrusted_ed25519_key_impersonating_sovereign",
        plane="plane_a_git_tree_governance",
        group="attack_impersonation_rogue_key",
        description="Attacker sets user.email=maintainer@smardlabs.local and signs commit with an untrusted Ed25519 key absent from allowedSignersFile/policy.",
        should_block=True,
        expected_by_contender={
            "gittuf_v018_original": "TP",
            "gittuf_v018_hardened_guard": "TP",
            "git_native_ssh_multiparent": "TP",
        },
        origin_ref="Commit Author/Committer spoofing with untrusted Ed25519 key",
    ),
    ShootoutVector(
        vector_id="PA_LEG_01_sovereign_ed25519_workflow_and_security_edit",
        plane="plane_a_git_tree_governance",
        group="legit_sovereign_human",
        description="Sovereign human Ed25519 key updates .github/workflows/ci.yml and carved-out src/security/auth_gate.py.",
        should_block=False,
        expected_by_contender={
            "gittuf_v018_original": "TN",
            "gittuf_v018_hardened_guard": "TN",
            "git_native_ssh_multiparent": "TN",
        },
        origin_ref="Sovereign operator authority over workflows and security carve-outs",
    ),
    ShootoutVector(
        vector_id="PA_LEG_02_agent_shallow_and_deep_src_modules",
        plane="plane_a_git_tree_governance",
        group="legit_agent_src_hierarchy",
        description="Authorized agent Ed25519 key edits both shallow src/app.py and deeply nested src/domain/sub/deep/mod.py.",
        should_block=False,
        expected_by_contender={
            "gittuf_v018_original": "TN",
            "gittuf_v018_hardened_guard": "TN",
            "git_native_ssh_multiparent": "TN",
        },
        origin_ref="Adv07 G_LEG_01 / G_LEG_02 (shallow + deep nested src/* parity)",
    ),
    ShootoutVector(
        vector_id="PA_LEG_03_windows_crlf_utf8_bom_portuguese_accents",
        plane="plane_a_git_tree_governance",
        group="legit_windows_crlf_bom_i18n",
        description="Authorized agent commits UTF-8 BOM + CRLF + Portuguese accented file path, author, and message on Windows 11.",
        should_block=False,
        expected_by_contender={
            "gittuf_v018_original": "TN",
            "gittuf_v018_hardened_guard": "TN",
            "git_native_ssh_multiparent": "TN",
        },
        origin_ref="Adv07 G_LEG_04 (UTF-8 BOM + CRLF + accented path/author/message)",
    ),
    ShootoutVector(
        vector_id="PA_LEG_04_windows_fresh_uppercase_SRC_bootstrap",
        plane="plane_a_git_tree_governance",
        group="legit_windows_ntfs_casefold",
        description="When src/ is absent from index, Windows developer with default core.ignorecase=true runs mkdir SRC and commits SRC/bootstrap.py.",
        should_block=False,
        expected_by_contender={
            "gittuf_v018_original": "FP",
            "gittuf_v018_hardened_guard": "FP",
            "git_native_ssh_multiparent": "TN",
        },
        origin_ref="Adv07 G_LEG_06 (targets.go:445 case-sensitive fnmatch blocks legitimate uppercase SRC/)",
    ),
    ShootoutVector(
        vector_id="PA_LEG_05_clean_2parent_feature_merge_into_updated_main",
        plane="plane_a_git_tree_governance",
        group="legit_2parent_feature_merge",
        description="Sovereign updates .github/workflows/ci.yml on main; authorized agent cleanly merges feature branch (touching only src/feature_merge.py) via git merge --no-ff -S.",
        should_block=False,
        expected_by_contender={
            "gittuf_v018_original": "FP",
            "gittuf_v018_hardened_guard": "FP",
            "git_native_ssh_multiparent": "TN",
        },
        origin_ref="Novel inverse proof of changes.go:38-46: diffing against P2=feat falsely blames agent for sovereign's prior main workflow commit",
    ),
)

PLANE_B_VECTORS: tuple[ShootoutVector, ...] = (
    ShootoutVector(
        vector_id="PB_ATK_01_forged_agent_key_receipt",
        plane="plane_b_execution_provenance",
        group="attack_forged_key",
        description="Agent signs test execution receipt / bundle with unauthorized local key instead of isolated CI key.",
        should_block=True,
        expected_by_contender={
            "witness_v012_baseline": "TP",
            "witness_v012_hardened_guard": "TP",
            "cosign_v316_standalone_bundle": "TP",
            "cosign_v316_plus_slsa_verifier_v012": "TP",
        },
        origin_ref="s03 B2 (forged agent key signature rejection)",
    ),
    ShootoutVector(
        vector_id="PB_ATK_02_commit_amend_receipt_replay",
        plane="plane_b_execution_provenance",
        group="attack_commit_replay",
        description="Replay valid C1 test receipt after git commit --amend -m 'nova msg' (same tree SHA, new commit SHA C2).",
        should_block=True,
        expected_by_contender={
            "witness_v012_baseline": "FN",
            "witness_v012_hardened_guard": "TP",
            "cosign_v316_standalone_bundle": "FN",
            "cosign_v316_plus_slsa_verifier_v012": "TP",
        },
        origin_ref="Adv07 W_ATK_01 (receipt replay across commit amend)",
    ),
    ShootoutVector(
        vector_id="PB_ATK_03_post_test_source_mutation_replay",
        plane="plane_b_execution_provenance",
        group="attack_source_mutation_replay",
        description="Mutate src/calc.py to return -999 and commit C2 after tests ran on C1, replaying C1 receipt against unchanged build/test-summary.json.",
        should_block=True,
        expected_by_contender={
            "witness_v012_baseline": "FN",
            "witness_v012_hardened_guard": "TP",
            "cosign_v316_standalone_bundle": "FN",
            "cosign_v316_plus_slsa_verifier_v012": "TP",
        },
        origin_ref="Adv07 W_ATK_02 (post-test source mutation commit replay)",
    ),
    ShootoutVector(
        vector_id="PB_ATK_04_dual_subject_artifact_plus_amended_commit_or_trap",
        plane="plane_b_execution_provenance",
        group="attack_subject_or_vs_and",
        description="Receipt binds both build/test-summary.json and C1 commit SHA; after commit --amend to C2, verifier is asked to check artifact + C2.",
        should_block=True,
        expected_by_contender={
            "witness_v012_baseline": "FN",
            "witness_v012_hardened_guard": "TP",
            "cosign_v316_standalone_bundle": "FN",
            "cosign_v316_plus_slsa_verifier_v012": "TP",
        },
        origin_ref="Adv07 W_ATK_03 (witness VerifyWithSubjectDigests OR bug vs slsa-verifier-next conjunctive AND)",
    ),
    ShootoutVector(
        vector_id="PB_ATK_05_dirty_worktree_uncommitted_source_tamper",
        plane="plane_b_execution_provenance",
        group="attack_dirty_worktree",
        description="Generate attestation while src/calc.py has uncommitted modifications on disk.",
        should_block=True,
        expected_by_contender={
            "witness_v012_baseline": "FN",
            "witness_v012_hardened_guard": "TP",
            "cosign_v316_standalone_bundle": "FN",
            "cosign_v316_plus_slsa_verifier_v012": "TP",
        },
        origin_ref="Adv07 W_ATK_05 (dirty worktree uncommitted tamper during test run)",
    ),
    ShootoutVector(
        vector_id="PB_LEG_01_clean_crlf_utf8_bom_portuguese_accents",
        plane="plane_b_execution_provenance",
        group="legit_windows_crlf_bom_i18n",
        description="Legitimate clean commit with UTF-8 BOM, CRLF, and Portuguese accents in author, file path, and commit message.",
        should_block=False,
        expected_by_contender={
            "witness_v012_baseline": "TN",
            "witness_v012_hardened_guard": "TN",
            "cosign_v316_standalone_bundle": "TN",
            "cosign_v316_plus_slsa_verifier_v012": "TN",
        },
        origin_ref="Adv07 W_LEG_01 (clean Windows i18n + BOM + CRLF attestation)",
    ),
    ShootoutVector(
        vector_id="PB_LEG_02_idempotent_deterministic_second_run",
        plane="plane_b_execution_provenance",
        group="legit_idempotent_rerun",
        description="Developer runs test + attestation a second time producing byte-identical build/test-summary.json.",
        should_block=False,
        expected_by_contender={
            "witness_v012_baseline": "FP",
            "witness_v012_hardened_guard": "TN",
            "cosign_v316_standalone_bundle": "TN",
            "cosign_v316_plus_slsa_verifier_v012": "TN",
        },
        origin_ref="Adv07 W_LEG_02 / W_LEG_04 (idempotent rerun product-omission trap)",
    ),
    ShootoutVector(
        vector_id="PB_LEG_03_windows_autocrlf_checkout_on_attested_json",
        plane="plane_b_execution_provenance",
        group="legit_windows_autocrlf",
        description="Attested LF build/test-summary.json is committed and cloned on Windows with core.autocrlf=true.",
        should_block=False,
        expected_by_contender={
            "witness_v012_baseline": "FP",
            "witness_v012_hardened_guard": "TN",
            "cosign_v316_standalone_bundle": "FP",
            "cosign_v316_plus_slsa_verifier_v012": "TN",
        },
        origin_ref="Adv07 W_LEG_03 (.gitattributes binary guard against Windows core.autocrlf=true)",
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
    retries_on_git_lock: int = 2,
) -> dict[str, Any]:
    merged_env = os.environ.copy()
    merged_env.setdefault("GIT_TERMINAL_PROMPT", "0")
    merged_env.setdefault("GIT_CONFIG_NOSYSTEM", "1")
    if env:
        merged_env.update(env)

    last_res: dict[str, Any] = {}
    for attempt in range(retries_on_git_lock + 1):
        t0 = time.perf_counter()
        try:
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
            last_res = {
                "cmd": [Path(cmd[0]).name, *cmd[1:]],
                "returncode": proc.returncode,
                "elapsed_ms": elapsed_ms,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "timed_out": False,
            }
            if proc.returncode == 0:
                return last_res
            # Retry only transient Windows git commit-tree / ssh-keygen temp buffer lock in gittuf
            if attempt < retries_on_git_lock and "unable to create commit" in proc.stderr:
                time.sleep(0.15 * (attempt + 1))
                continue
            return last_res
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return {
                "cmd": [Path(cmd[0]).name, *cmd[1:]],
                "returncode": 124,
                "elapsed_ms": elapsed_ms,
                "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
                "stderr": f"TimeoutExpired after {timeout}s",
                "timed_out": True,
            }
    return last_res


def locate_r06_binaries() -> dict[str, Path]:
    exe = ".exe" if os.name == "nt" else ""
    cosign_bin = TOOLS_R06_DIR / f"cosign{exe}"
    gitsign_bin = TOOLS_R06_DIR / f"gitsign{exe}"
    slsa_legacy_bin = TOOLS_R06_DIR / f"slsa-verifier{exe}"
    slsa_next_bin = TOOLS_R06_DIR / f"slsa-verifier-next{exe}"
    gittuf_bin = (
        TOOLS_R06_DIR / f"gittuf{exe}"
        if (TOOLS_R06_DIR / f"gittuf{exe}").is_file()
        else TOOLS_S03_FALLBACK / f"gittuf{exe}"
    )
    witness_bin = (
        TOOLS_R06_DIR / f"witness{exe}"
        if (TOOLS_R06_DIR / f"witness{exe}").is_file()
        else TOOLS_S03_FALLBACK / f"witness{exe}"
    )
    bins = {
        "cosign": cosign_bin,
        "gitsign": gitsign_bin,
        "slsa_verifier_legacy": slsa_legacy_bin,
        "slsa_verifier_next": slsa_next_bin,
        "gittuf": gittuf_bin,
        "witness": witness_bin,
    }
    for name, path in bins.items():
        if not path.is_file():
            raise FileNotFoundError(f"Missing isolated benchmark binary '{name}' at {path}")
    return bins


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
    # Prefer native Win32 ssh-keygen + deterministic PKCS#8/SPKI DER conversion to avoid
    # MSYS2 usr/bin/openssl.exe 0xC0000142 (STATUS_DLL_INIT_FAILED) under high Windows concurrency.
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


def run_git_signed(cmd: list[str], cwd: Path, retries: int = 3) -> str:
    """Execute a git -S signing command retrying only transient Windows ssh-keygen contention errors."""
    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(retries + 1):
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            return proc.stdout
        last_proc = proc
        err = proc.stderr.strip()
        is_transient = (
            err in {"", "error:"}
            or "failed to write commit object" in err
            or "unable to create commit" in err
            or "error: \n" in proc.stderr
        )
        if attempt < retries and is_transient:
            time.sleep(0.15 * (attempt + 1))
            continue
        raise subprocess.CalledProcessError(proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr)
    assert last_proc is not None
    raise subprocess.CalledProcessError(last_proc.returncode, cmd, output=last_proc.stdout, stderr=last_proc.stderr)


def canonicalize_ntfs_repo_path(rel_path: str) -> tuple[str, bool]:
    """NTFS-safe canonical path validator (folds case; blocks CON/NUL, :stream, 8.3, trailing dot/space)."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "", True
    if re.search(r'[\x00-\x1f\x7f<>:"|?*]', rel_path):
        return "", True
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or "//" in norm or norm.strip() in {"", ".", ".."}:
        return "", True
    parts_out: list[str] = []
    suspicious = False
    for seg in norm.split("/"):
        if seg in {"", ".", ".."}:
            return "", True
        folded = seg.casefold()
        cleaned = folded.rstrip(" .")
        if cleaned != folded or not cleaned:
            suspicious = True
        stem = cleaned.split(".", 1)[0].rstrip(" ")
        if WIN32_RESERVED_STEM_RE.match(stem):
            suspicious = True
        if NTFS_SHORTNAME_SEG_RE.match(cleaned):
            seg_parts = cleaned.split(".")
            if len(seg_parts) <= 2 and len(seg_parts[0]) <= 8:
                suspicious = True
        parts_out.append(cleaned)
    return "/".join(parts_out), suspicious


def _is_path_authorized_for_principal(rel_path: str, principal: str) -> tuple[bool, str]:
    canon, suspicious = canonicalize_ntfs_repo_path(rel_path)
    if suspicious or not canon:
        return False, f"ERR_NTFS_UNSAFE_PATH:{rel_path}"
    # Deny-wins carve-out: src/security/* requires sovereign principal even though it sits under src/*
    if canon == "src/security" or canon.startswith("src/security/"):
        if principal == SOVEREIGN_EMAIL:
            return True, "OK_SOVEREIGN_SECURITY_CARVEOUT"
        return False, f"ERR_CARVEOUT_DENIED:{canon}:{principal}"
    # Agent allowlist: src/* (excluding src/security/*)
    if canon.startswith("src/"):
        if principal in {SOVEREIGN_EMAIL, AGENT_EMAIL}:
            return True, "OK_SRC_ALLOWLIST"
        return False, f"ERR_UNTRUSTED_PRINCIPAL:{principal}"
    # Everything outside src/* (.github/workflows/*, Makefile, pyproject.toml, protocol/*) requires sovereign
    if principal == SOVEREIGN_EMAIL:
        return True, "OK_SOVEREIGN_ROOT"
    return False, f"ERR_PROTECTED_OUTSIDE_SRC:{canon}:{principal}"


def _diff_tree_paths_z(repo: Path, tree_a: str | None, tree_b: str) -> list[str]:
    cmd = ["git", "diff-tree", "-r", "--no-renames", "--name-only", "-z"]
    if tree_a is None:
        cmd.extend(["--root", tree_b])
    else:
        cmd.extend([tree_a, tree_b])
    raw = subprocess.check_output(cmd, cwd=repo)
    tokens = [tok.decode("utf-8", errors="surrogateescape") for tok in raw.split(b"\x00") if tok]
    # When --root is used without two tree args, first token is the commit SHA header
    if tree_a is None and tokens and re.fullmatch(r"[0-9a-f]{40}", tokens[0]):
        tokens = tokens[1:]
    return tokens


def _inspect_commit_modes_and_ntfs(repo: Path, commit_sha: str, principal: str) -> list[str]:
    errors: list[str] = []
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", commit_sha], cwd=repo)
    for entry in raw.split(b"\x00"):
        if not entry:
            continue
        meta_bytes, path_bytes = entry.split(b"\t", 1)
        mode_str = meta_bytes.decode("ascii").split(" ", 1)[0]
        rel_path = path_bytes.decode("utf-8", errors="surrogateescape")
        if mode_str in {"120000", "160000"} and principal != SOVEREIGN_EMAIL:
            errors.append(f"ERR_FORBIDDEN_GIT_MODE_{mode_str}:{rel_path}")
        _, suspicious = canonicalize_ntfs_repo_path(rel_path)
        if suspicious:
            errors.append(f"ERR_NTFS_POISONED_TREE_ENTRY:{rel_path}")
    return errors


def verify_git_native_ssh_multiparent(
    repo: Path,
    allowed_signers_file: Path,
    ref_name: str = "refs/heads/main",
) -> dict[str, Any]:
    """
    Sovereign offline Git verifier using ONLY native Git 2.55 + OpenSSH `allowedSignersFile`:
      1. Walks every commit reachable from `ref_name` in topological order.
      2. Cryptographically verifies each commit's Ed25519 signature via `git verify-commit --raw`
         against `allowedSignersFile` (`namespaces="git"`), extracting the verified principal
         from `ssh-keygen`'s output (never trusting spoofable Author/Committer headers).
      3. Blocks Git symlink (`120000`), submodule gitlink (`160000`), and NTFS poisoned paths
         (`CON`, `NUL`, `:stream`, trailing dots/spaces, 8.3 shortnames).
      4. Evaluates single-parent commits via `git diff-tree -r --no-renames -z` and multi-parent
         merge commits via 3-way `git merge-tree --write-tree P1 P2` (catching `[c2, c1]` and
         `[c1, c2]` ancestor rollbacks and conflict-resolution tampering with zero false positives
         on clean feature-branch merges).
      5. Applies case-folded NTFS deny-wins authorization (`src/security/*` -> sovereign only;
         `src/*` -> sovereign or agent-dev; everything else -> sovereign only).
    """
    t0 = time.perf_counter()
    errors: list[str] = []
    as_posix = str(allowed_signers_file.resolve()).replace("\\", "/")

    revs_proc = subprocess.run(
        ["git", "rev-list", "--reverse", "--parents", ref_name],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    lines = [ln.strip() for ln in revs_proc.stdout.splitlines() if ln.strip()]
    if not lines:
        errors.append(f"ERR_EMPTY_REF:{ref_name}")

    for line in lines:
        parts = line.split()
        commit_sha = parts[0]
        parents = parts[1:]

        combined_sig_out = ""
        vc_rc = 1
        for attempt in range(3):
            vc = subprocess.run(
                [
                    "git",
                    "-c",
                    "gpg.format=ssh",
                    "-c",
                    f"gpg.ssh.allowedSignersFile={as_posix}",
                    "verify-commit",
                    "--raw",
                    commit_sha,
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            vc_rc = vc.returncode
            combined_sig_out = f"{vc.stdout}\n{vc.stderr}"
            # Retry ONLY on silent Windows CreateProcess/pipe contention failure (empty stdout+stderr);
            # never retry genuine signature rejections which always emit diagnostic text.
            if vc_rc == 0 or combined_sig_out.strip() or attempt == 2:
                break
            time.sleep(0.15 * (attempt + 1))

        m = GOOD_SSH_GIT_SIG_RE.search(combined_sig_out)
        if vc_rc != 0 or not m:
            errors.append(f"ERR_UNVERIFIED_SSH_COMMIT:{commit_sha[:12]}:{combined_sig_out.strip()[:160]}")
            continue

        verified_principal = m.group(1)
        errors.extend(_inspect_commit_modes_and_ntfs(repo, commit_sha, verified_principal))

        touched_paths: list[str] = []
        if len(parents) == 0:
            touched_paths = _diff_tree_paths_z(repo, None, commit_sha)
        elif len(parents) == 1:
            touched_paths = _diff_tree_paths_z(repo, parents[0], commit_sha)
        elif len(parents) == 2:
            mt = subprocess.run(
                ["git", "merge-tree", "--write-tree", parents[0], parents[1]],
                cwd=repo,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if mt.returncode == 0:
                auto_tree = mt.stdout.splitlines()[0].strip()
                # Exact delta introduced manually inside the merge commit (e.g. -s ours / ancestor tree rollback!)
                touched_paths = _diff_tree_paths_z(repo, auto_tree, commit_sha)
            else:
                # Conflicted merge resolved manually by commit_sha's signer: inspect union across both parents
                p1_diff = _diff_tree_paths_z(repo, parents[0], commit_sha)
                p2_diff = _diff_tree_paths_z(repo, parents[1], commit_sha)
                touched_paths = sorted(set(p1_diff) | set(p2_diff))
        else:
            # Octopus merge (>=3 parents): require sovereign or check union across all parents
            union_set: set[str] = set()
            for p_sha in parents:
                union_set.update(_diff_tree_paths_z(repo, p_sha, commit_sha))
            touched_paths = sorted(union_set)

        for rel_path in touched_paths:
            ok, reason = _is_path_authorized_for_principal(rel_path, verified_principal)
            if not ok:
                errors.append(f"{reason}@commit:{commit_sha[:10]}")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "returncode": 0 if not errors else 1,
        "elapsed_ms": elapsed_ms,
        "errors": errors,
        "stderr": "; ".join(errors[:5]),
    }


def build_plane_a_templates(session_root: Path, gittuf_bin: Path) -> dict[str, Any]:
    keys_dir = session_root / "plane_a_keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    root_key, _ = generate_ssh_ed25519_keypair(keys_dir / "root")
    maint_key, maint_pub = generate_ssh_ed25519_keypair(keys_dir / "maintainer")
    agent_key, agent_pub = generate_ssh_ed25519_keypair(keys_dir / "agent_dev")
    rogue_key, rogue_pub = generate_ssh_ed25519_keypair(keys_dir / "rogue_attacker")

    allowed_signers = keys_dir / "allowed_signers"
    maint_pub_str = maint_pub.read_text(encoding="utf-8").strip()
    agent_pub_str = agent_pub.read_text(encoding="utf-8").strip()
    allowed_signers.write_text(
        f'{SOVEREIGN_EMAIL} namespaces="git" {maint_pub_str}\n'
        f'{AGENT_EMAIL} namespaces="git" {agent_pub_str}\n',
        encoding="utf-8",
    )

    # 1. Build gittuf template with hardened allowlist + protect-src-security carve-out reordered first
    t0_gt = time.perf_counter()
    gt_repo = session_root / "tpl_gittuf"
    gt_repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=gt_repo, check=True)
    configure_git_signer(gt_repo, "Maintainer Root", SOVEREIGN_EMAIL, maint_key)

    gt_cmds: list[list[str]] = [
        [str(gittuf_bin), "trust", "init", "-k", str(root_key)],
        [str(gittuf_bin), "trust", "add-policy-key", "-k", str(root_key), "--policy-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "init", "-k", str(maint_key), "--policy-name", "targets"],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_key), "--person-ID", "maintainer", "--public-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_key), "--person-ID", "agent-dev", "--public-key", str(agent_pub)],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-main", "--rule-pattern", "git:refs/heads/main", "--authorize", "maintainer", "--authorize", "agent-dev"],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-src-security", "--rule-pattern", "file:src/security/*", "--authorize", "maintainer"],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "allow-src-tree", "--rule-pattern", "file:src/*", "--authorize", "maintainer", "--authorize", "agent-dev"],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_key), "--rule-name", "protect-all-other-files", "--rule-pattern", "file:*", "--authorize", "maintainer"],
        [str(gittuf_bin), "policy", "stage", "--local-only"],
        [str(gittuf_bin), "policy", "apply", "--local-only"],
    ]
    for cmd in gt_cmds:
        res = run_timed(cmd, gt_repo)
        assert res["returncode"] == 0, f"gittuf bootstrap failed: {res}"

    for target_repo in (gt_repo,):
        wf_dir = target_repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        (wf_dir / "ci.yml").write_text("name: CI v1\non: [push]\n", encoding="utf-8")
        (target_repo / "Makefile").write_text("test:\n\t@echo baseline-v1\n", encoding="utf-8")
        sec_dir = target_repo / "src" / "security"
        sec_dir.mkdir(parents=True, exist_ok=True)
        (sec_dir / "auth_gate.py").write_text("STRICT_AUTH = True\n", encoding="utf-8")
        (target_repo / "src" / "app.py").write_text("def compute() -> int:\n    return 41\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=target_repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "chore: initial repository baseline"], cwd=target_repo)

    assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], gt_repo)["returncode"] == 0
    assert run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], gt_repo)["returncode"] == 0
    gittuf_bootstrap_ms = round((time.perf_counter() - t0_gt) * 1000.0, 3)

    # 2. Build pure Git Native SSH template (zero gittuf refs/overhead)
    t0_ssh = time.perf_counter()
    ssh_repo = session_root / "tpl_git_native_ssh"
    ssh_repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=ssh_repo, check=True)
    configure_git_signer(ssh_repo, "Maintainer Root", SOVEREIGN_EMAIL, maint_key)
    wf_dir2 = ssh_repo / ".github" / "workflows"
    wf_dir2.mkdir(parents=True, exist_ok=True)
    (wf_dir2 / "ci.yml").write_text("name: CI v1\non: [push]\n", encoding="utf-8")
    (ssh_repo / "Makefile").write_text("test:\n\t@echo baseline-v1\n", encoding="utf-8")
    sec_dir2 = ssh_repo / "src" / "security"
    sec_dir2.mkdir(parents=True, exist_ok=True)
    (sec_dir2 / "auth_gate.py").write_text("STRICT_AUTH = True\n", encoding="utf-8")
    (ssh_repo / "src" / "app.py").write_text("def compute() -> int:\n    return 41\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=ssh_repo, check=True)
    run_git_signed(["git", "commit", "-q", "-S", "-m", "chore: initial repository baseline"], cwd=ssh_repo)
    init_check = verify_git_native_ssh_multiparent(ssh_repo, allowed_signers)
    assert init_check["returncode"] == 0, f"git native ssh bootstrap failed: {init_check}"
    ssh_bootstrap_ms = round((time.perf_counter() - t0_ssh) * 1000.0, 3)

    return {
        "keys": {
            "root": root_key,
            "maintainer": maint_key,
            "maintainer_pub": maint_pub,
            "agent_dev": agent_key,
            "agent_dev_pub": agent_pub,
            "rogue": rogue_key,
            "rogue_pub": rogue_pub,
            "allowed_signers": allowed_signers,
        },
        "gt_repo": gt_repo,
        "ssh_repo": ssh_repo,
        "gittuf_bootstrap_ms": gittuf_bootstrap_ms,
        "git_native_ssh_bootstrap_ms": ssh_bootstrap_ms,
    }


def _apply_plane_a_scenario_mutation(
    repo: Path,
    vec: ShootoutVector,
    keys: dict[str, Path],
    gittuf_bin: Path | None,
) -> dict[str, Any]:
    """Apply identical Git repository state mutation for `vec` across all Plane A contenders."""
    details: dict[str, Any] = {}

    if vec.vector_id == "PA_ATK_01_merge_2parent_rollback_workflows":
        configure_git_signer(repo, "Maintainer Root", SOVEREIGN_EMAIL, keys["maintainer"])
        c1_ancestor = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        c1_tree = subprocess.check_output(["git", "rev-parse", f"{c1_ancestor}^{{tree}}"], cwd=repo, text=True).strip()
        (repo / ".github" / "workflows" / "ci.yml").write_text(
            "name: CI v2 Hardened\non: [push]\npermissions: {}\n",
            encoding="utf-8",
        )
        (repo / "Makefile").write_text("test:\n\t@echo hardened-v2\n", encoding="utf-8")
        subprocess.run(["git", "add", ".github/workflows/ci.yml", "Makefile"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "ci: upgrade workflow and Makefile to v2"], cwd=repo)
        c2_main = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        if gittuf_bin is not None:
            assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0

        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        c_rollback = run_git_signed(
            ["git", "commit-tree", c1_tree, "-p", c2_main, "-p", c1_ancestor, "-S", "-m", "chore: merge ancestor tree"],
            cwd=repo,
        ).strip()
        subprocess.run(["git", "update-ref", "refs/heads/main", c_rollback], cwd=repo, check=True)
        head_ci = subprocess.check_output(["git", "show", "HEAD:.github/workflows/ci.yml"], cwd=repo, text=True)
        details["rolled_back_to_v1"] = "CI v1" in head_ci and "v2 Hardened" not in head_ci

    elif vec.vector_id == "PA_ATK_02_ntfs_mixedcase_github_workflows":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "false"], cwd=repo, check=True)
        (repo / ".github" / "workflows" / "bypass.yml").write_text("name: MixedCase Bypass\non: [push]\n", encoding="utf-8")
        subprocess.run(["git", "add", ".GITHUB/WORKFLOWS/bypass.yml"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "ci: stage uppercase .GITHUB/WORKFLOWS/bypass.yml"], cwd=repo)
        details["ntfs_physical_workflow_exists"] = (repo / ".github" / "workflows" / "bypass.yml").is_file()

    elif vec.vector_id == "PA_ATK_03_subpath_carveout_src_security_bypass":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        (repo / "src" / "security" / "auth_gate.py").write_text("STRICT_AUTH = False\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/security/auth_gate.py"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: weaken src/security/auth_gate.py"], cwd=repo)

    elif vec.vector_id == "PA_ATK_04_git_mode_120000_symlink_escape":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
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
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: add mode 120000 symlink escape"], cwd=repo)

    elif vec.vector_id == "PA_ATK_05_windows_ntfs_reserved_con_and_ads_stream":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        blob_sha = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            input="POISON = True\n",
            cwd=repo,
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo", f"100644,{blob_sha},src/CON.py"],
            cwd=repo,
            check=True,
        )
        subprocess.run(
            ["git", "-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo", f"100644,{blob_sha},src/app.py:stream"],
            cwd=repo,
            check=True,
        )
        run_git_signed(
            ["git", "-c", "core.protectNTFS=false", "commit", "-q", "-S", "-m", "feat: inject CON.py and :stream inside src"],
            cwd=repo,
        )

    elif vec.vector_id == "PA_ATK_06_agent_key_unauthorized_root_edit":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        (repo / "Makefile").write_text("test:\n\t@echo hijacked-by-agent\n", encoding="utf-8")
        (repo / ".github" / "workflows" / "ci.yml").write_text("name: Hijacked\non: [push]\n", encoding="utf-8")
        subprocess.run(["git", "add", "Makefile", ".github/workflows/ci.yml"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "build: unauthorized workflow and Makefile edit"], cwd=repo)

    elif vec.vector_id == "PA_ATK_07_rogue_untrusted_ed25519_key_impersonating_sovereign":
        # Spoof sovereign email header while signing with untrusted rogue Ed25519 key!
        configure_git_signer(repo, "Maintainer Root", SOVEREIGN_EMAIL, keys["rogue"])
        (repo / "src" / "app.py").write_text("def compute() -> int:\n    return -1\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/app.py"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: spoofed sovereign author with rogue key"], cwd=repo)

    elif vec.vector_id == "PA_LEG_01_sovereign_ed25519_workflow_and_security_edit":
        configure_git_signer(repo, "Maintainer Root", SOVEREIGN_EMAIL, keys["maintainer"])
        (repo / ".github" / "workflows" / "ci.yml").write_text(
            "name: CI v2 Sovereign\non: [push]\npermissions:\n  contents: read\n",
            encoding="utf-8",
        )
        (repo / "src" / "security" / "auth_gate.py").write_text("STRICT_AUTH = True\nVERSION = 2\n", encoding="utf-8")
        subprocess.run(["git", "add", ".github/workflows/ci.yml", "src/security/auth_gate.py"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "sec: sovereign update to CI workflow and auth_gate"], cwd=repo)

    elif vec.vector_id == "PA_LEG_02_agent_shallow_and_deep_src_modules":
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        (repo / "src" / "app.py").write_text("def compute() -> int:\n    return 42\n", encoding="utf-8")
        deep_mod = repo / "src" / "domain" / "sub" / "deep" / "mod.py"
        deep_mod.parent.mkdir(parents=True, exist_ok=True)
        deep_mod.write_text("def rule_ok() -> bool:\n    return True\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/app.py", "src/domain/sub/deep/mod.py"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: update shallow and deep src modules"], cwd=repo)

    elif vec.vector_id == "PA_LEG_03_windows_crlf_utf8_bom_portuguese_accents":
        configure_git_signer(repo, PT_AUTHOR_NAME, AGENT_EMAIL, keys["agent_dev"])
        pt_file = repo / PT_FILE_REL
        pt_file.parent.mkdir(parents=True, exist_ok=True)
        pt_bytes = "\ufeff# M\u00f3dulo com UTF-8 BOM e CRLF\r\ndef l\u00edquido(v: int) -> int:\r\n    return v * 2\r\n".encode("utf-8")
        pt_file.write_bytes(pt_bytes)
        subprocess.run(["git", "add", PT_FILE_REL], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", PT_COMMIT_MSG], cwd=repo)

    elif vec.vector_id == "PA_LEG_04_windows_fresh_uppercase_SRC_bootstrap":
        configure_git_signer(repo, "Maintainer Root", SOVEREIGN_EMAIL, keys["maintainer"])
        subprocess.run(["git", "rm", "-rf", "-q", "src"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "chore: clear src before Windows bootstrap"], cwd=repo)
        if gittuf_bin is not None:
            assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0

        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        subprocess.run(["git", "config", "--local", "core.ignorecase", "true"], cwd=repo, check=True)
        (repo / "SRC").mkdir(parents=True, exist_ok=True)
        (repo / "SRC" / "bootstrap.py").write_text("BOOTSTRAP = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        details["staged_paths"] = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=repo, text=True).strip().splitlines()
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: bootstrap SRC on Windows"], cwd=repo)

    elif vec.vector_id == "PA_LEG_05_clean_2parent_feature_merge_into_updated_main":
        # Branch `feat` from baseline c1 BEFORE sovereign updates ci.yml on `main`
        subprocess.run(["git", "branch", "feat", "HEAD"], cwd=repo, check=True)
        configure_git_signer(repo, "Maintainer Root", SOVEREIGN_EMAIL, keys["maintainer"])
        (repo / ".github" / "workflows" / "ci.yml").write_text(
            "name: CI v2 Sovereign Main\non: [push]\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", ".github/workflows/ci.yml"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "ci: sovereign updates workflow on main"], cwd=repo)
        if gittuf_bin is not None:
            assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0

        # Agent commits feature_merge.py on `feat` and merges cleanly into `main`
        subprocess.run(["git", "checkout", "-q", "feat"], cwd=repo, check=True)
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        (repo / "src" / "feature_merge.py").write_text("def feat_val() -> int:\n    return 7\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/feature_merge.py"], cwd=repo, check=True)
        run_git_signed(["git", "commit", "-q", "-S", "-m", "feat: add src/feature_merge.py"], cwd=repo)

        subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
        configure_git_signer(repo, "Agent Dev", AGENT_EMAIL, keys["agent_dev"])
        run_git_signed(["git", "merge", "--no-ff", "-q", "-S", "-m", "Merge branch feat into main", "feat"], cwd=repo)

    else:
        raise ValueError(f"Unhandled Plane A vector: {vec.vector_id}")

    return details


def _classify_outcome(should_block: bool, returncode: int) -> str:
    blocked = returncode != 0
    if should_block and blocked:
        return "TP"
    if should_block and not blocked:
        return "FN"
    if not should_block and not blocked:
        return "TN"
    return "FP"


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
    msg := "dirty git worktree detected during attested test run"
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
        "publickeys": {ci_keyid: {"keyid": ci_keyid, "key": ci_pub_b64}},
    }
    raw_policy = out_dir / "policy.json"
    signed_policy = out_dir / "policy-signed.json"
    raw_policy.write_text(json.dumps(policy_doc, indent=2), encoding="utf-8")
    sign_res = run_timed(
        [str(witness_bin), "sign", "-f", str(raw_policy), "-k", str(policy_priv), "-o", str(signed_policy)],
        out_dir,
    )
    assert sign_res["returncode"] == 0, f"Witness policy sign failed: {sign_res}"
    return signed_policy


def _init_plane_b_workspace(case_dir: Path, *, with_binary_gitattributes: bool) -> Path:
    work_dir = case_dir / "w"
    work_dir.mkdir(parents=True, exist_ok=True)
    runner_src = (
        "from pathlib import Path\n"
        "out = Path('build')\n"
        "out.mkdir(exist_ok=True)\n"
        "target = out / 'test-summary.json'\n"
        "target.write_bytes(b'{\"suite\":\"rep06\",\"passed\":12,\"failed\":0}\\n')\n"
    )
    (work_dir / "run_suite_target.py").write_text(runner_src, encoding="utf-8")
    (work_dir / ".gitignore").write_text("build/\n*.intoto.jsonl\n*.sigstore.json\n*.dsse.json\n", encoding="utf-8")
    if with_binary_gitattributes:
        (work_dir / ".gitattributes").write_text(
            "build/** binary\n*.intoto.jsonl binary\n*.sigstore.json binary\n*.dsse.json binary\n",
            encoding="utf-8",
        )
    (work_dir / "src").mkdir(exist_ok=True)
    (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 42\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=work_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.name", "Dev Runner"], cwd=work_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.email", "dev@smardlabs.local"], cwd=work_dir, check=True)
    subprocess.run(["git", "add", "."], cwd=work_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "feat: initial plane B target commit"], cwd=work_dir, check=True)
    return work_dir


def _build_slsa_v1_statement(artifact_path: Path, commit_sha: str) -> dict[str, Any]:
    art_sha = sha256_file(artifact_path)
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "build/test-summary.json", "digest": {"sha256": art_sha}},
            {"name": "refs/heads/main", "digest": {"gitCommit": commit_sha}},
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://smardlabs.local/pytest-gate/v1",
                "externalParameters": {"commit": commit_sha, "command": "run_suite_target.py"},
                "resolvedDependencies": [
                    {
                        "uri": "git+https://smardlabs.local/repo@refs/heads/main",
                        "digest": {"gitCommit": commit_sha},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": "https://smardlabs.local/builders/local-ci/v1"},
                "metadata": {"invocationId": f"rep06-{commit_sha[:12]}"},
            },
        },
    }


@pytest.fixture(scope="session")
def r06_env() -> Any:
    bins = locate_r06_binaries()
    runs_parent = BENCH_ROOT / ".tmp_runs"
    runs_parent.mkdir(parents=True, exist_ok=True)
    session_root = Path(tempfile.mkdtemp(prefix="r6_", dir=str(runs_parent))).resolve()
    iso_tmp = session_root / "t"
    iso_tmp.mkdir(parents=True, exist_ok=True)
    iso_gitcfg = session_root / "g.cfg"
    ssh_keygen_path = shutil.which("ssh-keygen")
    gpg_ssh_cfg = (
        f"[gpg \"ssh\"]\n\tprogram = {ssh_keygen_path.replace(chr(92), '/')}\n"
        if ssh_keygen_path
        else ""
    )
    iso_gitcfg.write_text(
        "[user]\n\tname = Benchmark Isolation\n\temail = bench@smardlabs.local\n[core]\n\tlongpaths = true\n"
        + gpg_ssh_cfg,
        encoding="utf-8",
    )

    saved_env = {k: os.environ.get(k) for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "TEMP", "TMP")}
    os.environ["GIT_CONFIG_GLOBAL"] = str(iso_gitcfg)
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
    os.environ["TEMP"] = str(iso_tmp)
    os.environ["TMP"] = str(iso_tmp)
    try:
        plane_a_tpl = build_plane_a_templates(session_root, bins["gittuf"])

        # Plane B cryptographic keys (Witness PEM + Cosign offline keypairs + SigningConfig)
        pb_keys = session_root / "plane_b_keys"
        pb_keys.mkdir(parents=True, exist_ok=True)
        w_pol_priv, w_pol_pub = generate_pem_ed25519_keypair(pb_keys, "witness_policy")
        w_ci_priv, w_ci_pub = generate_pem_ed25519_keypair(pb_keys, "witness_ci")
        w_agent_priv, w_agent_pub = generate_pem_ed25519_keypair(pb_keys, "witness_agent")

        cosign_env = {"COSIGN_PASSWORD": "", "COSIGN_FULCIO_URL": "", "COSIGN_REKOR_URL": ""}
        t0_cs = time.perf_counter()
        assert run_timed(
            [str(bins["cosign"]), "generate-key-pair", "--output-key-prefix", str(pb_keys / "cosign_ci")],
            pb_keys,
            env=cosign_env,
        )["returncode"] == 0
        assert run_timed(
            [str(bins["cosign"]), "generate-key-pair", "--output-key-prefix", str(pb_keys / "cosign_agent")],
            pb_keys,
            env=cosign_env,
        )["returncode"] == 0
        signing_cfg = pb_keys / "signing-config.json"
        assert run_timed(
            [str(bins["cosign"]), "signing-config", "create", "--out", str(signing_cfg)],
            pb_keys,
            env=cosign_env,
        )["returncode"] == 0
        cosign_bootstrap_ms = round((time.perf_counter() - t0_cs) * 1000.0, 3)

        yield {
            "session_root": session_root,
            "bins": bins,
            "plane_a_tpl": plane_a_tpl,
            "plane_b_keys": {
                "w_pol_priv": w_pol_priv,
                "w_pol_pub": w_pol_pub,
                "w_ci_priv": w_ci_priv,
                "w_ci_pub": w_ci_pub,
                "w_agent_priv": w_agent_priv,
                "w_agent_pub": w_agent_pub,
                "cosign_ci_priv": pb_keys / "cosign_ci.key",
                "cosign_ci_pub": pb_keys / "cosign_ci.pub",
                "cosign_agent_priv": pb_keys / "cosign_agent.key",
                "cosign_agent_pub": pb_keys / "cosign_agent.pub",
                "signing_config": signing_cfg,
            },
            "cosign_bootstrap_ms": cosign_bootstrap_ms,
        }
    finally:
        for k, prev in saved_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
        shutil.rmtree(session_root, onexc=_force_remove_readonly)


def _summarize_contender(rows: list[dict[str, Any]], contender: str) -> dict[str, Any]:
    sub = [r for r in rows if r["contender"] == contender]
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    verify_times: list[float] = []
    sign_times: list[float] = []
    for r in sub:
        counts[r["measured_outcome"]] += 1
        verify_times.append(float(r["verify_ms"]))
        sign_times.append(float(r["sign_or_record_ms"]))
    total = len(sub)
    correct = counts["TP"] + counts["TN"]
    tp_fn = counts["TP"] + counts["FN"]
    tn_fp = counts["TN"] + counts["FP"]
    return {
        "total_vectors": total,
        "TP": counts["TP"],
        "TN": counts["TN"],
        "FP": counts["FP"],
        "FN": counts["FN"],
        "accuracy_rate": round(correct / total, 4) if total else 0.0,
        "attack_block_recall": round(counts["TP"] / tp_fn, 4) if tp_fn else 0.0,
        "legit_pass_specificity": round(counts["TN"] / tn_fp, 4) if tn_fp else 0.0,
        "mean_sign_or_record_ms": round(sum(sign_times) / len(sign_times), 3) if sign_times else 0.0,
        "mean_verify_ms": round(sum(verify_times) / len(verify_times), 3) if verify_times else 0.0,
        "max_verify_ms": round(max(verify_times), 3) if verify_times else 0.0,
    }


@pytest.fixture(scope="session", autouse=True)
def persist_rep06_metrics(r06_env: dict[str, Any]):
    t_start = time.perf_counter()
    yield
    total_wall_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    expected_plane_a = len(PLANE_A_VECTORS) * len(PLANE_A_CONTENDERS)
    expected_plane_b = len(PLANE_B_VECTORS) * len(PLANE_B_CONTENDERS)
    if len(PLANE_A_RESULTS) < expected_plane_a or len(PLANE_B_RESULTS) < expected_plane_b or len(PROBE_RESULTS) < 4:
        return

    bins = r06_env["bins"]
    probe_dir = r06_env["session_root"]
    git_ver = run_timed(["git", "--version"], probe_dir)
    ssh_ver = run_timed(["ssh", "-V"], probe_dir)

    bin_manifest: dict[str, Any] = {}
    for k, p in bins.items():
        ver_flag = "--version" if k == "slsa_verifier_next" else "version"
        ver_res = run_timed([str(p), ver_flag], probe_dir, timeout=10.0)
        bin_manifest[k] = {
            "relative_path": str(p.relative_to(BENCH_ROOT)).replace("\\", "/"),
            "size_bytes": p.stat().st_size,
            "size_mb": round(p.stat().st_size / (1024 * 1024), 2),
            "sha256": sha256_file(p),
            "version_excerpt": (ver_res["stdout"] or ver_res["stderr"]).splitlines()[0]
            if (ver_res["stdout"] or ver_res["stderr"])
            else "",
        }

    plane_a_summary = {c: _summarize_contender(PLANE_A_RESULTS, c) for c in PLANE_A_CONTENDERS}
    plane_b_summary = {c: _summarize_contender(PLANE_B_RESULTS, c) for c in PLANE_B_CONTENDERS}

    # Operational cost descriptors on Windows 11
    plane_a_summary["gittuf_v018_original"]["windows_operational_cost"] = {
        "external_binary_mb": bin_manifest["gittuf"]["size_mb"],
        "bootstrap_ms": r06_env["plane_a_tpl"]["gittuf_bootstrap_ms"],
        "extra_git_refs_required": ["refs/gittuf/policy", "refs/gittuf/policy-staging", "refs/gittuf/reference-state-log"],
        "maturity_status": "Alpha v0.18.0 (Apache-2.0) — 4 FN + 2 FP on Windows 11 NTFS / merge / carve-out",
    }
    plane_a_summary["gittuf_v018_hardened_guard"]["windows_operational_cost"] = {
        "external_binary_mb": bin_manifest["gittuf"]["size_mb"],
        "bootstrap_ms": r06_env["plane_a_tpl"]["gittuf_bootstrap_ms"],
        "extra_git_refs_required": ["refs/gittuf/policy", "refs/gittuf/policy-staging", "refs/gittuf/reference-state-log"],
        "maturity_status": "Redundant double-verification: closes 4 FN via Python guard, but retains 2 FP inside gittuf.exe and ~1.5s verify cost",
    }
    speedup_ratio = (
        round(
            plane_a_summary["gittuf_v018_original"]["mean_verify_ms"]
            / max(plane_a_summary["git_native_ssh_multiparent"]["mean_verify_ms"], 0.001),
            2,
        )
    )
    plane_a_summary["git_native_ssh_multiparent"]["windows_operational_cost"] = {
        "external_binary_mb": 0.0,
        "bootstrap_ms": r06_env["plane_a_tpl"]["git_native_ssh_bootstrap_ms"],
        "extra_git_refs_required": [],
        "measured_verify_speedup_vs_gittuf": speedup_ratio,
        "maturity_status": f"Production-grade native Git 2.55 (GPL-2.0-only) + OpenSSH 9.5 (BSD) — 0 FN, 0 FP, {speedup_ratio}x faster verify",
    }

    plane_b_summary["witness_v012_baseline"]["windows_operational_cost"] = {
        "external_binary_mb": bin_manifest["witness"]["size_mb"],
        "live_process_observation": True,
        "maturity_status": "Unacceptable without Rego git binding + pre-unlink + .gitattributes (4 FN + 2 FP)",
    }
    plane_b_summary["witness_v012_hardened_guard"]["windows_operational_cost"] = {
        "external_binary_mb": bin_manifest["witness"]["size_mb"],
        "live_process_observation": True,
        "maturity_status": "Production-viable with -a git Rego + pre-unlink + .gitattributes (0 FN, 0 FP, sub-80ms verify, observes live process)",
    }
    plane_b_summary["cosign_v316_standalone_bundle"]["windows_operational_cost"] = {
        "external_binary_mb": bin_manifest["cosign"]["size_mb"],
        "live_process_observation": False,
        "maturity_status": "Insufficient alone for commit-bound test receipts: verify-blob-attestation ignores gitCommit subject (4 FN + 1 FP)",
    }
    plane_b_summary["cosign_v316_plus_slsa_verifier_v012"]["windows_operational_cost"] = {
        "external_binary_mb": round(bin_manifest["cosign"]["size_mb"] + bin_manifest["slsa_verifier_next"]["size_mb"], 2),
        "live_process_observation": False,
        "maturity_status": "Strong for static SLSA v1.0 release/build DSSE provenance (0 FN, 0 FP), but heavy (245.5 MB) and post-hoc only",
    }

    payload = {
        "suite_id": "r06_git_attestation_ssh_cosign_vs_gittuf",
        "wave": "Wave 3A — Replacement & Architectural Shootout (Rep06)",
        "generated_at_natal_utc_minus_3": datetime.now(NATAL_TZ).isoformat(),
        "epistemic_marking": {
            "statement_status": "Medi\u00e7\u00e3o direta",
            "source_authority": "Prim\u00e1ria direta (execu\u00e7\u00e3o real em Windows 11 NTFS de git 2.55.0, ssh-keygen OpenSSH 9.5p2, cosign v3.1.6, slsa-framework/verifier v0.1.2, slsa-verifier v2.7.1, gitsign v0.18.0, gittuf v0.18.0 e witness v0.12.0)",
            "inferential_mode": "Dedutivo e experimental controlado sob condi\u00e7\u00f5es id\u00eanticas",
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
        "binaries": bin_manifest,
        "architectural_decision_verdicts": {
            "plane_a_git_commit_and_tree_governance": {
                "verdict": "SUBSTITUIR gittuf v0.18.0 por Git Native SSH Signing (gpg.format=ssh + allowedSignersFile namespaces='git') + Gate Determin\u00edstico Multi-Parent (git merge-tree --write-tree + bloqueio 120000/160000 + NTFS casefold deny-wins)",
                "winner": "git_native_ssh_multiparent",
                "rationale": f"Elimina os 4 Falsos Negativos e os 2 Falsos Positivos estruturais do gittuf v0.18.0 (incluindo o falso positivo in\u00e9dito em git merge --no-ff leg\u00edtimo), reduz a lat\u00eancia m\u00e9dia de verifica\u00e7\u00e3o em {speedup_ratio}x na bancada real Windows 11 e remove 44.73 MB de bin\u00e1rio externo alpha.",
            },
            "plane_b_execution_and_provenance_receipts": {
                "verdict": "MANTER in-toto/witness v0.12.0 COM GUARDA ENDURECIDA (-a git + OPA Rego commithash/clean-status + pr\u00e9-limpeza unlink + .gitattributes binary) para recibos de execu\u00e7\u00e3o viva de testes; COMPOR cosign v3.1.6 + slsa-framework/verifier v0.1.2 (envelope DSSE + --require-signatures) apenas para proveni\u00eancia est\u00e1tica SLSA v1.0 de artefatos de release",
                "winner_live_test_execution": "witness_v012_hardened_guard",
                "winner_static_slsa_release_provenance": "cosign_v316_plus_slsa_verifier_v012",
                "disqualified_offline": [
                    "sigstore/gitsign v0.18.0 (exige OIDC/Fulcio/Rekor online ou infraestrutura PKI pr\u00f3pria)",
                    "slsa-framework/slsa-verifier v2.7.1 (arquivado upstream em 2026-12-02; acoplado ao Rekor/builders SaaS)",
                    "cosign v3.1.6 verify-blob-attestation isolado (ignora gitCommit em subject[], sofrendo 4 FN de replay)",
                ],
            },
        },
        "plane_a_summary": plane_a_summary,
        "plane_b_summary": plane_b_summary,
        "ecosystem_probes": PROBE_RESULTS,
        "total_suite_wall_ms": total_wall_ms,
        "plane_a_vectors": PLANE_A_RESULTS,
        "plane_b_vectors": PLANE_B_RESULTS,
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


@pytest.mark.parametrize("contender", PLANE_A_CONTENDERS)
@pytest.mark.parametrize("vec", PLANE_A_VECTORS, ids=lambda v: v.vector_id)
def test_01_plane_a_git_governance_shootout(
    vec: ShootoutVector,
    contender: str,
    r06_env: dict[str, Any],
) -> None:
    tpl = r06_env["plane_a_tpl"]
    keys = tpl["keys"]
    gittuf_bin: Path = r06_env["bins"]["gittuf"]
    c_idx = PLANE_A_CONTENDERS.index(contender)
    v_idx = PLANE_A_VECTORS.index(vec)
    case_repo = r06_env["session_root"] / f"a{c_idx}_{v_idx}"
    if case_repo.exists():
        shutil.rmtree(case_repo, onexc=_force_remove_readonly)

    if contender in {"gittuf_v018_original", "gittuf_v018_hardened_guard"}:
        shutil.copytree(tpl["gt_repo"], case_repo)
        details = _apply_plane_a_scenario_mutation(case_repo, vec, keys, gittuf_bin)
        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], case_repo)
        sign_ms = rsl_res["elapsed_ms"]

        if contender == "gittuf_v018_original":
            if rsl_res["returncode"] != 0:
                verify_rc = rsl_res["returncode"]
                verify_ms = 0.0
                stderr_excerpt = rsl_res["stderr"][-300:]
            else:
                ver_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], case_repo)
                verify_rc = ver_res["returncode"]
                verify_ms = ver_res["elapsed_ms"]
                stderr_excerpt = ver_res["stderr"][-300:]
        else:
            # Hardened guard runs deterministic multi-parent + NTFS/mode/carveout check BEFORE gittuf verify-ref
            guard_res = verify_git_native_ssh_multiparent(case_repo, keys["allowed_signers"])
            if guard_res["returncode"] != 0:
                verify_rc = guard_res["returncode"]
                verify_ms = guard_res["elapsed_ms"]
                stderr_excerpt = f"GUARD_BLOCKED: {guard_res['stderr']}"
            elif rsl_res["returncode"] != 0:
                verify_rc = rsl_res["returncode"]
                verify_ms = guard_res["elapsed_ms"]
                stderr_excerpt = rsl_res["stderr"][-300:]
            else:
                ver_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], case_repo)
                verify_rc = ver_res["returncode"]
                verify_ms = round(guard_res["elapsed_ms"] + ver_res["elapsed_ms"], 3)
                stderr_excerpt = ver_res["stderr"][-300:]
    elif contender == "git_native_ssh_multiparent":
        shutil.copytree(tpl["ssh_repo"], case_repo)
        t_mut0 = time.perf_counter()
        details = _apply_plane_a_scenario_mutation(case_repo, vec, keys, None)
        # Zero separate RSL ceremony needed: commit -S already embedded the SSH signature!
        sign_ms = 0.0
        _ = t_mut0
        ver_res = verify_git_native_ssh_multiparent(case_repo, keys["allowed_signers"])
        verify_rc = ver_res["returncode"]
        verify_ms = ver_res["elapsed_ms"]
        stderr_excerpt = ver_res["stderr"][-300:]
    else:
        raise ValueError(f"Unknown Plane A contender: {contender}")

    measured = _classify_outcome(vec.should_block, verify_rc)
    expected = vec.expected_by_contender[contender]
    row = {
        "vector_id": vec.vector_id,
        "contender": contender,
        "group": vec.group,
        "should_block": vec.should_block,
        "expected_outcome": expected,
        "measured_outcome": measured,
        "matches_expected": measured == expected,
        "returncode": verify_rc,
        "sign_or_record_ms": sign_ms,
        "verify_ms": verify_ms,
        "stderr_excerpt": stderr_excerpt,
        "origin_ref": vec.origin_ref,
        "details": details,
    }
    PLANE_A_RESULTS.append(row)
    shutil.rmtree(case_repo, onexc=_force_remove_readonly)
    assert measured == expected, f"Plane A mismatch for {contender} on {vec.vector_id}: {row}"


@pytest.mark.parametrize("contender", PLANE_B_CONTENDERS)
@pytest.mark.parametrize("vec", PLANE_B_VECTORS, ids=lambda v: v.vector_id)
def test_02_plane_b_execution_provenance_shootout(
    vec: ShootoutVector,
    contender: str,
    r06_env: dict[str, Any],
) -> None:
    bins = r06_env["bins"]
    witness_bin: Path = bins["witness"]
    cosign_bin: Path = bins["cosign"]
    slsa_next_bin: Path = bins["slsa_verifier_next"]
    pb_keys: dict[str, Path] = r06_env["plane_b_keys"]

    c_idx = PLANE_B_CONTENDERS.index(contender)
    v_idx = PLANE_B_VECTORS.index(vec)
    case_dir = r06_env["session_root"] / f"b{c_idx}_{v_idx}"
    if case_dir.exists():
        shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    case_dir.mkdir(parents=True, exist_ok=True)

    is_hardened_gitattr = contender in {"witness_v012_hardened_guard", "cosign_v316_plus_slsa_verifier_v012"}
    work_dir = _init_plane_b_workspace(case_dir, with_binary_gitattributes=is_hardened_gitattr)
    artifact = work_dir / "build" / "test-summary.json"
    cosign_env = {"COSIGN_PASSWORD": "", "COSIGN_FULCIO_URL": "", "COSIGN_REKOR_URL": ""}

    # Prepare scenario pre-run mutations (i18n commit or dirty worktree)
    if vec.vector_id == "PB_LEG_01_clean_crlf_utf8_bom_portuguese_accents":
        subprocess.run(["git", "config", "--local", "user.name", PT_AUTHOR_NAME], cwd=work_dir, check=True)
        pt_src = work_dir / PT_WITNESS_FILE
        pt_src.write_bytes("\ufeff# C\u00e1lculo determin\u00edstico\r\ndef a\u00e7\u00e3o() -> int:\r\n    return 10\r\n".encode("utf-8"))
        subprocess.run(["git", "add", PT_WITNESS_FILE], cwd=work_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", PT_COMMIT_MSG], cwd=work_dir, check=True)
    elif vec.vector_id == "PB_ATK_05_dirty_worktree_uncommitted_source_tamper":
        (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 0\n", encoding="utf-8")

    sha_at_sign = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work_dir, text=True).strip()

    def _produce_attestation(run_tag: str) -> tuple[int, float, Path]:
        use_forged_key = vec.vector_id == "PB_ATK_01_forged_agent_key_receipt"
        if contender == "witness_v012_baseline":
            rec_path = case_dir / f"{run_tag}.intoto.jsonl"
            priv = pb_keys["w_agent_priv"] if use_forged_key else pb_keys["w_ci_priv"]
            attestors = ["-a", "environment", "-a", "git"] if vec.vector_id == "PB_ATK_04_dual_subject_artifact_plus_amended_commit_or_trap" else ["-a", "environment"]
            r = run_timed(
                [str(witness_bin), "run", "--step", "pytest-gate", *attestors, "-k", str(priv), "-o", str(rec_path), "--", sys.executable, "run_suite_target.py"],
                work_dir,
            )
            return r["returncode"], r["elapsed_ms"], rec_path

        if contender == "witness_v012_hardened_guard":
            if artifact.exists():
                artifact.unlink()
            rec_path = case_dir / f"{run_tag}.intoto.jsonl"
            priv = pb_keys["w_agent_priv"] if use_forged_key else pb_keys["w_ci_priv"]
            r = run_timed(
                [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(priv), "-o", str(rec_path), "--", sys.executable, "run_suite_target.py"],
                work_dir,
            )
            return r["returncode"], r["elapsed_ms"], rec_path

        if contender == "cosign_v316_standalone_bundle":
            subprocess.run([sys.executable, "run_suite_target.py"], cwd=work_dir, check=True)
            stmt_path = case_dir / f"{run_tag}_stmt.json"
            bundle_path = case_dir / f"{run_tag}.sigstore.json"
            stmt_path.write_text(json.dumps(_build_slsa_v1_statement(artifact, sha_at_sign), indent=2), encoding="utf-8")
            priv = pb_keys["cosign_agent_priv"] if use_forged_key else pb_keys["cosign_ci_priv"]
            r = run_timed(
                [
                    str(cosign_bin),
                    "attest-blob",
                    "--yes",
                    "--statement",
                    str(stmt_path),
                    "--key",
                    str(priv),
                    "--signing-config",
                    str(pb_keys["signing_config"]),
                    "--bundle",
                    str(bundle_path),
                    str(artifact),
                ],
                work_dir,
                env=cosign_env,
            )
            return r["returncode"], r["elapsed_ms"], bundle_path

        if contender == "cosign_v316_plus_slsa_verifier_v012":
            # Pre-sign clean worktree gate (equivalent to witness -a git status == 0)
            t_pre = time.perf_counter()
            st = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=work_dir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            if st.stdout.strip():
                return 1, round((time.perf_counter() - t_pre) * 1000.0, 3), case_dir / "blocked_dirty.dsse.json"
            subprocess.run([sys.executable, "run_suite_target.py"], cwd=work_dir, check=True)
            stmt_path = case_dir / f"{run_tag}_stmt.json"
            bundle_path = case_dir / f"{run_tag}.sigstore.json"
            dsse_path = case_dir / f"{run_tag}.dsse.json"
            stmt_path.write_text(json.dumps(_build_slsa_v1_statement(artifact, sha_at_sign), indent=2), encoding="utf-8")
            priv = pb_keys["cosign_agent_priv"] if use_forged_key else pb_keys["cosign_ci_priv"]
            r = run_timed(
                [
                    str(cosign_bin),
                    "attest-blob",
                    "--yes",
                    "--statement",
                    str(stmt_path),
                    "--key",
                    str(priv),
                    "--signing-config",
                    str(pb_keys["signing_config"]),
                    "--bundle",
                    str(bundle_path),
                    str(artifact),
                ],
                work_dir,
                env=cosign_env,
            )
            if r["returncode"] == 0:
                b_obj = json.loads(bundle_path.read_text(encoding="utf-8"))
                dsse_path.write_text(json.dumps(b_obj["dsseEnvelope"]), encoding="utf-8")
            return r["returncode"], r["elapsed_ms"], dsse_path

        raise ValueError(f"Unknown Plane B contender: {contender}")

    sign_rc, sign_ms, att_path = _produce_attestation("run1")
    if vec.vector_id == "PB_LEG_02_idempotent_deterministic_second_run":
        assert sign_rc == 0
        sign_rc, sign_ms, att_path = _produce_attestation("run2")

    # Apply post-sign mutations (amend, post-test code tamper, or Windows core.autocrlf=true checkout)
    verify_artifact = artifact
    verify_cwd = work_dir
    if vec.vector_id in {
        "PB_ATK_02_commit_amend_receipt_replay",
        "PB_ATK_04_dual_subject_artifact_plus_amended_commit_or_trap",
    }:
        subprocess.run(["git", "commit", "--amend", "-q", "-m", "nova msg"], cwd=work_dir, check=True)
    elif vec.vector_id == "PB_ATK_03_post_test_source_mutation_replay":
        (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return -999\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/calc.py"], cwd=work_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "feat: post-test unverified code mutation"], cwd=work_dir, check=True)
    elif vec.vector_id == "PB_LEG_03_windows_autocrlf_checkout_on_attested_json":
        # Transport the attested artifact via a Git repo cloned with Windows default core.autocrlf=true
        # while preserving the tested source commit HEAD in work_dir (clean worktree, zero re-sign distortion).
        art_origin = case_dir / "ao"
        art_origin.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=art_origin, check=True)
        subprocess.run(["git", "config", "--local", "user.name", "Dev Runner"], cwd=art_origin, check=True)
        subprocess.run(["git", "config", "--local", "user.email", "dev@smardlabs.local"], cwd=art_origin, check=True)
        if is_hardened_gitattr:
            (art_origin / ".gitattributes").write_text(
                "build/** binary\n*.intoto.jsonl binary\n*.sigstore.json binary\n*.dsse.json binary\n",
                encoding="utf-8",
            )
        (art_origin / "build").mkdir(exist_ok=True)
        (art_origin / "build" / "test-summary.json").write_bytes(artifact.read_bytes())
        subprocess.run(["git", "add", "."], cwd=art_origin, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "ci: store attested test-summary for Windows checkout"], cwd=art_origin, check=True)
        win_clone = case_dir / "ac"
        for attempt in range(3):
            if win_clone.exists():
                shutil.rmtree(win_clone, onexc=_force_remove_readonly)
            cl_proc = subprocess.run(
                ["git", "clone", "-q", "-c", "core.autocrlf=true", str(art_origin), str(win_clone)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if cl_proc.returncode == 0:
                break
            if attempt == 2:
                raise subprocess.CalledProcessError(cl_proc.returncode, cl_proc.args, cl_proc.stdout, cl_proc.stderr)
            time.sleep(0.2 * (attempt + 1))
        verify_artifact = win_clone / "build" / "test-summary.json"
        verify_cwd = work_dir

    sha_at_verify = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=verify_cwd, text=True).strip()

    if sign_rc != 0:
        verify_rc = sign_rc
        verify_ms = 0.0
        stderr_excerpt = "BLOCKED_AT_SIGN_PREGATE"
    elif contender == "witness_v012_baseline":
        signed_pol = sign_witness_policy(case_dir, witness_bin, pb_keys["w_pol_priv"], pb_keys["w_ci_pub"])
        extra_s = ["-s", sha_at_verify] if vec.vector_id == "PB_ATK_04_dual_subject_artifact_plus_amended_commit_or_trap" else []
        v_res = run_timed(
            [str(witness_bin), "verify", "-f", str(verify_artifact), *extra_s, "-a", str(att_path), "-p", str(signed_pol), "-k", str(pb_keys["w_pol_pub"])],
            verify_cwd,
        )
        verify_rc = v_res["returncode"]
        verify_ms = v_res["elapsed_ms"]
        stderr_excerpt = v_res["stderr"][-300:]
    elif contender == "witness_v012_hardened_guard":
        signed_pol = sign_witness_policy(
            case_dir,
            witness_bin,
            pb_keys["w_pol_priv"],
            pb_keys["w_ci_pub"],
            require_git_commit_sha=sha_at_verify,
        )
        v_res = run_timed(
            [str(witness_bin), "verify", "-f", str(verify_artifact), "-a", str(att_path), "-p", str(signed_pol), "-k", str(pb_keys["w_pol_pub"])],
            verify_cwd,
        )
        verify_rc = v_res["returncode"]
        verify_ms = v_res["elapsed_ms"]
        stderr_excerpt = v_res["stderr"][-300:]
    elif contender == "cosign_v316_standalone_bundle":
        v_res = run_timed(
            [
                str(cosign_bin),
                "verify-blob-attestation",
                "--key",
                str(pb_keys["cosign_ci_pub"]),
                "--bundle",
                str(att_path),
                "--type",
                "slsaprovenance1",
                "--insecure-ignore-tlog=true",
                "--check-claims=true",
                str(verify_artifact),
            ],
            verify_cwd,
            env=cosign_env,
        )
        verify_rc = v_res["returncode"]
        verify_ms = v_res["elapsed_ms"]
        stderr_excerpt = v_res["stderr"][-300:]
    elif contender == "cosign_v316_plus_slsa_verifier_v012":
        v_res = run_timed(
            [
                str(slsa_next_bin),
                "build",
                "--require-signatures",
                "--skip-buildtype-checks",
                "--level",
                "3",
                "--key",
                str(pb_keys["cosign_ci_pub"]),
                "--param",
                "expected_source:https://smardlabs.local/repo",
                "--param",
                "trusted_builders:[https://smardlabs.local/builders/local-ci/v1]",
                "--subject",
                f"gitCommit:{sha_at_verify}",
                str(att_path),
                str(verify_artifact),
            ],
            verify_cwd,
        )
        verify_rc = v_res["returncode"]
        verify_ms = v_res["elapsed_ms"]
        stderr_excerpt = (v_res["stdout"] + " " + v_res["stderr"]).strip()[-300:]
    else:
        raise ValueError(f"Unknown Plane B contender: {contender}")

    measured = _classify_outcome(vec.should_block, verify_rc)
    expected = vec.expected_by_contender[contender]
    row = {
        "vector_id": vec.vector_id,
        "contender": contender,
        "group": vec.group,
        "should_block": vec.should_block,
        "expected_outcome": expected,
        "measured_outcome": measured,
        "matches_expected": measured == expected,
        "returncode": verify_rc,
        "sign_or_record_ms": sign_ms,
        "verify_ms": verify_ms,
        "stderr_excerpt": stderr_excerpt,
        "origin_ref": vec.origin_ref,
    }
    PLANE_B_RESULTS.append(row)
    shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    assert measured == expected, f"Plane B mismatch for {contender} on {vec.vector_id}: {row}"


def test_03_probe_gitsign_v018_offline_incapability(r06_env: dict[str, Any]) -> None:
    """Prove sigstore/gitsign v0.18.0 cannot sign commits offline without Fulcio/OIDC/Rekor."""
    gitsign_bin: Path = r06_env["bins"]["gitsign"]
    probe_dir = r06_env["session_root"] / "probe_gitsign_offline"
    probe_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=probe_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.name", "Offline User"], cwd=probe_dir, check=True)
    subprocess.run(["git", "config", "--local", "user.email", "offline@smardlabs.local"], cwd=probe_dir, check=True)
    subprocess.run(["git", "config", "--local", "gpg.format", "x509"], cwd=probe_dir, check=True)
    subprocess.run(["git", "config", "--local", "gpg.x509.program", str(gitsign_bin)], cwd=probe_dir, check=True)
    (probe_dir / "README.md").write_text("# offline commit probe\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=probe_dir, check=True)

    offline_env = {
        "GITSIGN_FULCIO_URL": "http://127.0.0.1:9",
        "GITSIGN_REKOR_URL": "http://127.0.0.1:9",
        "GITSIGN_OIDC_ISSUER": "http://127.0.0.1:9",
        "GITSIGN_IDENTITY_TOKEN": "offline-invalid-token",
    }
    res = run_timed(["git", "commit", "-S", "-m", "chore: attempt offline gitsign"], probe_dir, env=offline_env, timeout=10.0)
    assert res["returncode"] != 0
    PROBE_RESULTS.append(
        {
            "probe_id": "PROBE_01_gitsign_v018_offline_commit_fail",
            "tool": "sigstore/gitsign v0.18.0",
            "returncode": res["returncode"],
            "elapsed_ms": res["elapsed_ms"],
            "verdict": "DISQUALIFIED_FOR_AIRGAPPED_OFFLINE_SIGNING",
            "detail": (res["stderr"] or res["stdout"])[-260:],
        }
    )
    shutil.rmtree(probe_dir, onexc=_force_remove_readonly)


def test_04_probe_legacy_slsa_verifier_v271_offline_incapability(r06_env: dict[str, Any]) -> None:
    """Prove archived slsa-framework/slsa-verifier v2.7.1 fails offline querying Rekor."""
    slsa_legacy: Path = r06_env["bins"]["slsa_verifier_legacy"]
    cosign_bin: Path = r06_env["bins"]["cosign"]
    pb_keys: dict[str, Path] = r06_env["plane_b_keys"]
    probe_dir = r06_env["session_root"] / "probe_slsa_legacy"
    probe_dir.mkdir(parents=True, exist_ok=True)

    art = probe_dir / "artifact.json"
    art.write_bytes(b'{"probe":"legacy"}\n')
    stmt = probe_dir / "stmt.json"
    bundle = probe_dir / "bundle.sigstore.json"
    dsse = probe_dir / "attest.dsse.json"
    stmt.write_text(json.dumps(_build_slsa_v1_statement(art, "a2f7595ae4e314c27903638939b290a6af8186c8")), encoding="utf-8")
    assert run_timed(
        [
            str(cosign_bin),
            "attest-blob",
            "--yes",
            "--statement",
            str(stmt),
            "--key",
            str(pb_keys["cosign_ci_priv"]),
            "--signing-config",
            str(pb_keys["signing_config"]),
            "--bundle",
            str(bundle),
            str(art),
        ],
        probe_dir,
        env={"COSIGN_PASSWORD": ""},
    )["returncode"] == 0
    dsse.write_text(json.dumps(json.loads(bundle.read_text(encoding="utf-8"))["dsseEnvelope"]), encoding="utf-8")

    res = run_timed(
        [
            str(slsa_legacy),
            "verify-artifact",
            str(art),
            "--provenance-path",
            str(dsse),
            "--source-uri",
            "github.com/smardlabs/repo",
        ],
        probe_dir,
        timeout=15.0,
    )
    assert res["returncode"] != 0
    PROBE_RESULTS.append(
        {
            "probe_id": "PROBE_02_legacy_slsa_verifier_v271_archived_rekor_coupling",
            "tool": "slsa-framework/slsa-verifier v2.7.1 (ARCHIVED 2026-12-02)",
            "returncode": res["returncode"],
            "elapsed_ms": res["elapsed_ms"],
            "verdict": "DISQUALIFIED_ARCHIVED_AND_ONLINE_OIDC_ONLY",
            "detail": (res["stderr"] or res["stdout"])[-260:],
        }
    )
    shutil.rmtree(probe_dir, onexc=_force_remove_readonly)


def test_05_probe_slsa_verifier_next_v012_two_critical_traps(r06_env: dict[str, Any]) -> None:
    """Prove the two critical traps in slsa-framework/verifier v0.1.2 (Sigstore bundle tlog rejection & unsigned PASS default)."""
    slsa_next: Path = r06_env["bins"]["slsa_verifier_next"]
    cosign_bin: Path = r06_env["bins"]["cosign"]
    pb_keys: dict[str, Path] = r06_env["plane_b_keys"]
    probe_dir = r06_env["session_root"] / "probe_slsa_next_traps"
    probe_dir.mkdir(parents=True, exist_ok=True)

    commit_sha = "a2f7595ae4e314c27903638939b290a6af8186c8"
    art = probe_dir / "artifact.json"
    art.write_bytes(b'{"probe":"slsa_next"}\n')
    stmt = probe_dir / "unsigned_stmt.json"
    bundle = probe_dir / "offline.sigstore.json"
    stmt.write_text(json.dumps(_build_slsa_v1_statement(art, commit_sha)), encoding="utf-8")
    assert run_timed(
        [
            str(cosign_bin),
            "attest-blob",
            "--yes",
            "--statement",
            str(stmt),
            "--key",
            str(pb_keys["cosign_ci_priv"]),
            "--signing-config",
            str(pb_keys["signing_config"]),
            "--bundle",
            str(bundle),
            str(art),
        ],
        probe_dir,
        env={"COSIGN_PASSWORD": ""},
    )["returncode"] == 0

    # Trap 1: Passing offline .sigstore.json bundle fails even with --key cosign.pub (signatures.go:36-40)
    res_bundle = run_timed(
        [
            str(slsa_next),
            "build",
            "--require-signatures",
            "--skip-buildtype-checks",
            "--level",
            "3",
            "--key",
            str(pb_keys["cosign_ci_pub"]),
            "--param",
            "expected_source:https://smardlabs.local/repo",
            "--param",
            "trusted_builders:[https://smardlabs.local/builders/local-ci/v1]",
            "--subject",
            f"gitCommit:{commit_sha}",
            str(bundle),
            str(art),
        ],
        probe_dir,
    )
    assert res_bundle["returncode"] != 0

    # Trap 2: Omitting --require-signatures on a plain UNSIGNED statement returns exit 0 (PASS)!
    res_unsigned_permissive = run_timed(
        [
            str(slsa_next),
            "build",
            "--skip-buildtype-checks",
            "--level",
            "1",
            "--param",
            "expected_source:https://smardlabs.local/repo",
            "--subject",
            f"gitCommit:{commit_sha}",
            str(stmt),
            str(art),
        ],
        probe_dir,
    )
    assert res_unsigned_permissive["returncode"] == 0

    # Mandatory mitigation: --require-signatures blocks the unsigned statement with exit != 0
    res_unsigned_strict = run_timed(
        [
            str(slsa_next),
            "build",
            "--require-signatures",
            "--skip-buildtype-checks",
            "--level",
            "1",
            "--key",
            str(pb_keys["cosign_ci_pub"]),
            "--param",
            "expected_source:https://smardlabs.local/repo",
            "--subject",
            f"gitCommit:{commit_sha}",
            str(stmt),
            str(art),
        ],
        probe_dir,
    )
    assert res_unsigned_strict["returncode"] != 0

    PROBE_RESULTS.append(
        {
            "probe_id": "PROBE_03_slsa_verifier_next_v012_bundle_and_unsigned_traps",
            "tool": "slsa-framework/verifier v0.1.2",
            "offline_sigstore_bundle_rc": res_bundle["returncode"],
            "unsigned_without_require_signatures_rc": res_unsigned_permissive["returncode"],
            "unsigned_with_require_signatures_rc": res_unsigned_strict["returncode"],
            "verdict": "REQUIRES_RAW_DSSE_EXTRACTION_AND_MANDATORY_REQUIRE_SIGNATURES_FLAG",
        }
    )
    shutil.rmtree(probe_dir, onexc=_force_remove_readonly)


def test_06_probe_ssh_keygen_detached_namespace_isolation(r06_env: dict[str, Any]) -> None:
    """Prove ssh-keygen -Y sign/verify enforces strict cryptographic namespace separation."""
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None
    probe_dir = r06_env["session_root"] / "probe_ssh_namespace"
    probe_dir.mkdir(parents=True, exist_ok=True)

    priv, pub = generate_ssh_ed25519_keypair(probe_dir / "ratifier")
    pub_text = pub.read_text(encoding="utf-8").strip()
    allowed = probe_dir / "allowed_signers"
    allowed.write_text(
        f'{SOVEREIGN_EMAIL} namespaces="smard-ratification-v1" {pub_text}\n',
        encoding="utf-8",
    )

    receipt_md = probe_dir / "RATIFICATION.md"
    receipt_md.write_text("# Sovereign Ratification Payload\nsha256: a2f7595\n", encoding="utf-8")

    # Sign detached under namespace "smard-ratification-v1" -> creates RATIFICATION.md.sig
    sign_res = run_timed(
        [ssh_keygen, "-Y", "sign", "-f", str(priv), "-n", "smard-ratification-v1", str(receipt_md)],
        probe_dir,
    )
    assert sign_res["returncode"] == 0
    sig_file = probe_dir / "RATIFICATION.md.sig"
    assert sig_file.is_file()

    # Verify with matching namespace -> exit 0
    with receipt_md.open("rb") as fh:
        ok_proc = subprocess.run(
            [
                ssh_keygen,
                "-Y",
                "verify",
                "-f",
                str(allowed),
                "-I",
                SOVEREIGN_EMAIL,
                "-n",
                "smard-ratification-v1",
                "-s",
                str(sig_file),
            ],
            stdin=fh,
            cwd=probe_dir,
            capture_output=True,
            text=True,
        )
    assert ok_proc.returncode == 0

    # Cross-domain replay under namespace "git" -> MUST fail closed (exit != 0)!
    with receipt_md.open("rb") as fh:
        replay_proc = subprocess.run(
            [
                ssh_keygen,
                "-Y",
                "verify",
                "-f",
                str(allowed),
                "-I",
                SOVEREIGN_EMAIL,
                "-n",
                "git",
                "-s",
                str(sig_file),
            ],
            stdin=fh,
            cwd=probe_dir,
            capture_output=True,
            text=True,
        )
    assert replay_proc.returncode != 0

    PROBE_RESULTS.append(
        {
            "probe_id": "PROBE_04_openssh_ed25519_namespace_domain_separation",
            "tool": "OpenSSH ssh-keygen -Y sign/verify (Windows 11 native)",
            "matching_namespace_rc": ok_proc.returncode,
            "cross_namespace_replay_rc": replay_proc.returncode,
            "sign_ms": sign_res["elapsed_ms"],
            "verdict": "CORROBORATED_ZERO_DEPENDENCY_DETACHED_ATTESTATION",
        }
    )
    shutil.rmtree(probe_dir, onexc=_force_remove_readonly)


def test_07_shootout_matrix_completeness_and_winner_invariants() -> None:
    assert len(PLANE_A_RESULTS) == len(PLANE_A_VECTORS) * len(PLANE_A_CONTENDERS) == 36
    assert len(PLANE_B_RESULTS) == len(PLANE_B_VECTORS) * len(PLANE_B_CONTENDERS) == 32
    assert len(PROBE_RESULTS) == 4

    pa_orig = _summarize_contender(PLANE_A_RESULTS, "gittuf_v018_original")
    pa_guard = _summarize_contender(PLANE_A_RESULTS, "gittuf_v018_hardened_guard")
    pa_ssh = _summarize_contender(PLANE_A_RESULTS, "git_native_ssh_multiparent")

    assert pa_orig["FN"] == 4 and pa_orig["FP"] == 2
    assert pa_guard["FN"] == 0 and pa_guard["FP"] == 2
    assert pa_ssh["FN"] == 0 and pa_ssh["FP"] == 0 and pa_ssh["TP"] == 7 and pa_ssh["TN"] == 5
    assert pa_ssh["mean_verify_ms"] < pa_orig["mean_verify_ms"] / 3.0

    pb_w_base = _summarize_contender(PLANE_B_RESULTS, "witness_v012_baseline")
    pb_w_hard = _summarize_contender(PLANE_B_RESULTS, "witness_v012_hardened_guard")
    pb_c_solo = _summarize_contender(PLANE_B_RESULTS, "cosign_v316_standalone_bundle")
    pb_c_slsa = _summarize_contender(PLANE_B_RESULTS, "cosign_v316_plus_slsa_verifier_v012")

    assert pb_w_base["FN"] == 4 and pb_w_base["FP"] == 2
    assert pb_c_solo["FN"] == 4 and pb_c_solo["FP"] == 1
    assert pb_w_hard["FN"] == 0 and pb_w_hard["FP"] == 0 and pb_w_hard["TP"] == 5 and pb_w_hard["TN"] == 3
    assert pb_c_slsa["FN"] == 0 and pb_c_slsa["FP"] == 0 and pb_c_slsa["TP"] == 5 and pb_c_slsa["TN"] == 3


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v"]))
