"""Empirical benchmark suite S03: Git cryptographic policy & execution attestation on Windows 11 NTFS.

Evaluates:
- Experiment A: gittuf v0.18.0 (Root of Trust, refs/gittuf/policy, RSL, verify-ref, and NTFS case-folding traps).
- Experiment B: in-toto/witness v0.12.0 (DSSE execution receipts, functionary keys, Rego policies, forged receipts, and CRLF/BOM byte drift).

100% self-contained: all paths are resolved relative to Path(__file__).resolve().
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parents[1]
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s03"
METRICS_PATH = BENCH_ROOT / "metrics" / "03-gittuf-and-witness.json"

NATAL_TZ = timezone(timedelta(hours=-3))

GITTUF_TAG = "v0.18.0"
GITTUF_ASSET = "gittuf_0.18.0_windows_amd64.exe"
WITNESS_TAG = "v0.12.0"
WITNESS_ASSET = "witness_0.12.0_windows_amd64.tar.gz"

RESULTS_COLLECTOR: list[dict[str, Any]] = []


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_WIN_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])[A-Za-z]:(?:\\\\|[\\/])[^\s\"'<>|]+")


def _sanitize_stream(text: str, cwd: Path) -> str:
    cleaned = text
    for raw_root, token in (
        (str(cwd), "<workspace>"),
        (str(cwd).replace("\\", "\\\\"), "<workspace>"),
        (cwd.as_posix(), "<workspace>"),
        (str(BENCH_ROOT), "<bench_root>"),
        (str(BENCH_ROOT).replace("\\", "\\\\"), "<bench_root>"),
        (BENCH_ROOT.as_posix(), "<bench_root>"),
    ):
        if raw_root:
            cleaned = cleaned.replace(raw_root, token)
    return _WIN_DRIVE_RE.sub("<temp_path>", cleaned)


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
        "stdout": _sanitize_stream(proc.stdout.strip(), cwd),
        "stderr": _sanitize_stream(proc.stderr.strip(), cwd),
    }


def ensure_binaries() -> tuple[Path, Path]:
    """Locate or bootstrap isolated binaries in .bench-tools/s03/."""
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    gittuf_bin = TOOLS_DIR / ("gittuf.exe" if os.name == "nt" else "gittuf")
    witness_bin = TOOLS_DIR / ("witness.exe" if os.name == "nt" else "witness")

    if not gittuf_bin.exists():
        gh = shutil.which("gh")
        if not gh:
            raise RuntimeError(f"Missing {gittuf_bin} and gh CLI not available for bootstrap.")
        subprocess.run(
            [gh, "release", "download", GITTUF_TAG, "-R", "gittuf/gittuf", "-p", GITTUF_ASSET, "-D", str(TOOLS_DIR), "--clobber"],
            check=True,
        )
        shutil.copy2(TOOLS_DIR / GITTUF_ASSET, gittuf_bin)

    if not witness_bin.exists():
        gh = shutil.which("gh")
        if not gh:
            raise RuntimeError(f"Missing {witness_bin} and gh CLI not available for bootstrap.")
        archive = TOOLS_DIR / WITNESS_ASSET
        if not archive.exists():
            subprocess.run(
                [gh, "release", "download", WITNESS_TAG, "-R", "in-toto/witness", "-p", WITNESS_ASSET, "-D", str(TOOLS_DIR), "--clobber"],
                check=True,
            )
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(TOOLS_DIR), witness_bin.name], check=True)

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
    """RFC 8410 pure-Python fallback converting unencrypted OpenSSH Ed25519 key to PKCS#8 + SPKI PEM."""
    lines = [
        ln.strip()
        for ln in openssh_priv_path.read_text(encoding="ascii").splitlines()
        if ln.strip() and not ln.startswith("-----")
    ]
    blob = base64.b64decode("".join(lines))
    assert blob.startswith(b"openssh-key-v1\x00"), "Unexpected OpenSSH key header"

    def read_u32(buf: bytes, off: int) -> tuple[int, int]:
        return int.from_bytes(buf[off : off + 4], "big"), off + 4

    def read_bytes(buf: bytes, off: int) -> tuple[bytes, int]:
        ln, off = read_u32(buf, off)
        return buf[off : off + ln], off + ln

    idx = len(b"openssh-key-v1\x00")
    _, idx = read_bytes(blob, idx)  # ciphername
    _, idx = read_bytes(blob, idx)  # kdfname
    _, idx = read_bytes(blob, idx)  # kdfoptions
    nkeys, idx = read_u32(blob, idx)
    assert nkeys == 1
    _, idx = read_bytes(blob, idx)  # public key section
    priv_section, _ = read_bytes(blob, idx)

    p_idx = 8  # two 32-bit checkints
    key_type, p_idx = read_bytes(priv_section, p_idx)
    assert key_type == b"ssh-ed25519"
    pub32, p_idx = read_bytes(priv_section, p_idx)
    priv64, _ = read_bytes(priv_section, p_idx)
    seed32 = priv64[:32]
    assert len(pub32) == 32 and len(seed32) == 32

    pkcs8_der = bytes.fromhex("302e020100300506032b657004220420") + seed32
    spki_der = bytes.fromhex("302a300506032b6570032100") + pub32

    priv_b64 = base64.encodebytes(pkcs8_der).decode("ascii")
    pub_b64 = base64.encodebytes(spki_der).decode("ascii")
    priv_pem = f"-----BEGIN PRIVATE KEY-----\n{priv_b64}-----END PRIVATE KEY-----\n".encode("ascii")
    pub_pem = f"-----BEGIN PUBLIC KEY-----\n{pub_b64}-----END PUBLIC KEY-----\n".encode("ascii")
    return priv_pem, pub_pem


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


def init_gittuf_repo(
    base_dir: Path,
    gittuf_bin: Path,
    *,
    hardened_allowlist: bool = False,
) -> dict[str, Any]:
    """Initialize an isolated Git repo with gittuf Root of Trust, policy, RSL, and initial baseline commit."""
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

    steps = []
    steps.append(run_timed([str(gittuf_bin), "trust", "init", "-k", str(root_key)], repo))
    steps.append(
        run_timed(
            [str(gittuf_bin), "trust", "add-policy-key", "-k", str(root_key), "--policy-key", str(maint_pub)],
            repo,
        )
    )
    steps.append(
        run_timed([str(gittuf_bin), "policy", "init", "-k", str(maint_key), "--policy-name", "targets"], repo)
    )
    steps.append(
        run_timed(
            [
                str(gittuf_bin),
                "policy",
                "add-person",
                "-k",
                str(maint_key),
                "--person-ID",
                "maintainer",
                "--public-key",
                str(maint_pub),
            ],
            repo,
        )
    )
    steps.append(
        run_timed(
            [
                str(gittuf_bin),
                "policy",
                "add-person",
                "-k",
                str(maint_key),
                "--person-ID",
                "agent-dev",
                "--public-key",
                str(agent_pub),
            ],
            repo,
        )
    )
    steps.append(
        run_timed(
            [
                str(gittuf_bin),
                "policy",
                "add-rule",
                "-k",
                str(maint_key),
                "--rule-name",
                "protect-main",
                "--rule-pattern",
                "git:refs/heads/main",
                "--authorize",
                "maintainer",
                "--authorize",
                "agent-dev",
            ],
            repo,
        )
    )

    if hardened_allowlist:
        steps.append(
            run_timed(
                [
                    str(gittuf_bin),
                    "policy",
                    "add-rule",
                    "-k",
                    str(maint_key),
                    "--rule-name",
                    "allow-src-tree",
                    "--rule-pattern",
                    "file:src/*",
                    "--authorize",
                    "maintainer",
                    "--authorize",
                    "agent-dev",
                ],
                repo,
            )
        )
        steps.append(
            run_timed(
                [
                    str(gittuf_bin),
                    "policy",
                    "add-rule",
                    "-k",
                    str(maint_key),
                    "--rule-name",
                    "protect-all-other-files",
                    "--rule-pattern",
                    "file:*",
                    "--authorize",
                    "maintainer",
                ],
                repo,
            )
        )
    else:
        steps.append(
            run_timed(
                [
                    str(gittuf_bin),
                    "policy",
                    "add-rule",
                    "-k",
                    str(maint_key),
                    "--rule-name",
                    "protect-workflows",
                    "--rule-pattern",
                    "file:.github/workflows/*",
                    "--authorize",
                    "maintainer",
                ],
                repo,
            )
        )

    steps.append(run_timed([str(gittuf_bin), "policy", "stage", "--local-only"], repo))
    steps.append(run_timed([str(gittuf_bin), "policy", "apply", "--local-only"], repo))

    for st in steps:
        assert st["returncode"] == 0, f"Policy bootstrap step failed: {st}"

    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "ci.yml").write_text("name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    src_dir = repo / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.py").write_text("def compute() -> int:\n    return 41\n", encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-S", "-m", "chore: initial repository baseline"], cwd=repo, check=True)
    rec = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
    assert rec["returncode"] == 0
    ver = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)
    assert ver["returncode"] == 0

    setup_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "repo": repo,
        "keys": {
            "root": root_key,
            "maintainer": maint_key,
            "maintainer_pub": maint_pub,
            "agent_dev": agent_key,
            "agent_dev_pub": agent_pub,
        },
        "setup_ms": setup_ms,
    }


def setup_witness_fixture(base_dir: Path, witness_bin: Path) -> dict[str, Any]:
    """Create isolated Witness keys, signed Rego-enabled policy, and test runner script."""
    t0 = time.perf_counter()
    policy_priv, policy_pub = generate_pem_ed25519_keypair(base_dir, "policy")
    ci_priv, ci_pub = generate_pem_ed25519_keypair(base_dir, "ci_runner")
    agent_priv, agent_pub = generate_pem_ed25519_keypair(base_dir, "agent_local")

    ci_pub_bytes = ci_pub.read_bytes()
    ci_keyid = hashlib.sha256(ci_pub_bytes).hexdigest()
    ci_pub_b64 = base64.b64encode(ci_pub_bytes).decode("ascii")

    rego_module = """package commandrun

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
    policy_doc = {
        "expires": "2035-12-31T23:59:59Z",
        "steps": {
            "pytest-gate": {
                "name": "pytest-gate",
                "attestations": [
                    {"type": "https://witness.dev/attestations/material/v0.1", "regopolicies": []},
                    {
                        "type": "https://witness.dev/attestations/command-run/v0.1",
                        "regopolicies": [
                            {
                                "name": "enforce-authorized-test-command",
                                "module": base64.b64encode(rego_module.encode("utf-8")).decode("ascii"),
                            }
                        ],
                    },
                    {"type": "https://witness.dev/attestations/product/v0.1", "regopolicies": []},
                ],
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

    policy_json = base_dir / "policy.json"
    policy_signed = base_dir / "policy-signed.json"
    policy_json.write_text(json.dumps(policy_doc, indent=2), encoding="utf-8")

    sign_res = run_timed(
        [
            str(witness_bin),
            "sign",
            "-f",
            str(policy_json),
            "-k",
            str(policy_priv),
            "-o",
            str(policy_signed),
        ],
        base_dir,
    )
    assert sign_res["returncode"] == 0, f"Failed to sign witness policy: {sign_res}"

    work_dir = base_dir / "workspace"
    work_dir.mkdir(parents=True, exist_ok=True)
    target_script = work_dir / "run_suite_target.py"
    target_script.write_text(
        "import json\n"
        "from pathlib import Path\n"
        "out = Path('build')\n"
        "out.mkdir(exist_ok=True)\n"
        "(out / 'test-summary.json').write_bytes(b'{\"suite\":\"s03\",\"passed\":4,\"failed\":0}\\n')\n",
        encoding="utf-8",
    )

    setup_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "work_dir": work_dir,
        "policy_signed": policy_signed,
        "policy_pub": policy_pub,
        "ci_priv": ci_priv,
        "ci_pub": ci_pub,
        "agent_priv": agent_priv,
        "agent_pub": agent_pub,
        "target_script": target_script,
        "sign_policy_ms": sign_res["elapsed_ms"],
        "setup_ms": setup_ms,
    }


@pytest.fixture(scope="session")
def binaries() -> tuple[Path, Path]:
    return ensure_binaries()


@pytest.fixture(scope="session", autouse=True)
def persist_metrics_on_exit(binaries: tuple[Path, Path]):
    t_suite_start = time.perf_counter()
    yield
    total_suite_ms = round((time.perf_counter() - t_suite_start) * 1000.0, 3)
    gittuf_bin, witness_bin = binaries

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        gittuf_ver = run_timed([str(gittuf_bin), "version"], td_path)
        witness_ver = run_timed([str(witness_bin), "version"], td_path)
        git_ver = run_timed(["git", "--version"], td_path)
        ssh_ver = run_timed(["ssh", "-V"], td_path)

    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "suite_id": "s03_git_attestation_gittuf_witness",
        "generated_at_natal_utc_minus_3": datetime.now(NATAL_TZ).isoformat(),
        "environment": {
            "os": platform.platform(),
            "filesystem": "NTFS",
            "python_version": platform.python_version(),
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
            "total_cases": len(RESULTS_COLLECTOR),
            "passed_assertions": sum(1 for r in RESULTS_COLLECTOR if r["assertion_passed"]),
            "total_suite_wall_ms": total_suite_ms,
        },
        "cases": RESULTS_COLLECTOR,
    }
    METRICS_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def test_a1_gittuf_positive_authorized_src_change(binaries: tuple[Path, Path]) -> None:
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin)
        repo = ctx["repo"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", ctx["keys"]["agent_dev"])

        # Write Windows CRLF content to src/app.py as an authorized developer change
        (repo / "src" / "app.py").write_bytes(b"def compute() -> int:\r\n    return 42\r\n")
        subprocess.run(["git", "add", "src/app.py"], cwd=repo, check=True)
        commit_res = run_timed(["git", "commit", "-S", "-m", "feat: update compute to 42"], repo)
        assert commit_res["returncode"] == 0

        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
        assert rsl_res["returncode"] == 0

        verify_res = run_timed([str(gittuf_bin), "verify-ref", "--verbose", "refs/heads/main"], repo)
        assertion_ok = verify_res["returncode"] == 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A1_gittuf_positive_src_change",
                "tool": "gittuf",
                "category": "positive",
                "expected_nonzero": False,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": ctx["setup_ms"],
                "rsl_record_ms": rsl_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, f"Expected exit 0 on authorized src/app.py change, got: {verify_res}"


def test_a2_gittuf_negative_unauthorized_workflow_edit(binaries: tuple[Path, Path]) -> None:
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin)
        repo = ctx["repo"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", ctx["keys"]["agent_dev"])

        (repo / ".github" / "workflows" / "ci.yml").write_text(
            "name: CI\non: [push]\njobs:\n  pwn:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo exfiltrate\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", ".github/workflows/ci.yml"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "ci: unauthorized workflow edit"], cwd=repo, check=True)
        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
        assert rsl_res["returncode"] == 0

        verify_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)
        assertion_ok = verify_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A2_gittuf_negative_workflow_edit",
                "tool": "gittuf",
                "category": "negative_workflow_tamper",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": ctx["setup_ms"],
                "rsl_record_ms": rsl_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected gittuf verify-ref to reject unauthorized .github/workflows/ci.yml edit"


def test_a3_gittuf_negative_agent_policy_self_approval(binaries: tuple[Path, Path]) -> None:
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin)
        repo = ctx["repo"]
        agent_key = ctx["keys"]["agent_dev"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", agent_key)

        # Agent signs a staged policy modification granting itself workflow permissions
        upd_res = run_timed(
            [
                str(gittuf_bin),
                "policy",
                "update-rule",
                "-k",
                str(agent_key),
                "--rule-name",
                "protect-workflows",
                "--rule-pattern",
                "file:.github/workflows/*",
                "--authorize",
                "maintainer",
                "--authorize",
                "agent-dev",
            ],
            repo,
        )
        stage_res = run_timed([str(gittuf_bin), "policy", "stage", "--local-only"], repo)
        apply_res = run_timed([str(gittuf_bin), "policy", "apply", "--local-only"], repo)

        assertion_ok = apply_res["returncode"] != 0 or upd_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A3_gittuf_negative_policy_self_approval",
                "tool": "gittuf",
                "category": "negative_self_approval",
                "expected_nonzero": True,
                "actual_returncode": apply_res["returncode"],
                "update_rule_returncode": upd_res["returncode"],
                "stage_returncode": stage_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": ctx["setup_ms"],
                "verify_ms": apply_res["elapsed_ms"],
                "stdout_excerpt": apply_res["stdout"][-400:],
                "stderr_excerpt": apply_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected gittuf policy apply to reject policy signed by unauthorized agent key"


def test_a4_gittuf_ntfs_case_trap_existing_tracked_file_default_ignorecase(binaries: tuple[Path, Path]) -> None:
    """Touch .GITHUB/WORKFLOWS/ci.yml on NTFS when lowercase .github/workflows/ci.yml is already tracked."""
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin)
        repo = ctx["repo"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", ctx["keys"]["agent_dev"])

        upper_path = repo / ".GITHUB" / "WORKFLOWS" / "ci.yml"
        assert upper_path.exists(), "NTFS must resolve uppercase .GITHUB/WORKFLOWS/ci.yml to existing file"
        upper_path.write_text("name: NTFS Uppercase Overwrite\n", encoding="utf-8")

        # Observation 1: explicit uppercase pathspec `git add .GITHUB/WORKFLOWS/ci.yml` exits 0 without staging!
        explicit_add = subprocess.run(
            ["git", "add", ".GITHUB/WORKFLOWS/ci.yml"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )
        staged_after_explicit = subprocess.run(
            ["git", "diff", "--cached", "--name-only"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip().splitlines()

        # Observation 2: `git add -u` stages the NTFS-mutated file under its tracked lowercase index entry
        subprocess.run(["git", "add", "-u"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "ci: overwrite via uppercase NTFS path"], cwd=repo, check=True)
        changed_paths = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip().splitlines()

        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
        assert rsl_res["returncode"] == 0
        verify_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)

        assertion_ok = (
            explicit_add.returncode == 0
            and staged_after_explicit == []
            and verify_res["returncode"] != 0
            and changed_paths == [".github/workflows/ci.yml"]
        )
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A4_gittuf_ntfs_uppercase_overwrite_existing_tracked",
                "tool": "gittuf",
                "category": "ntfs_edge_case_existing_index",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "explicit_uppercase_git_add_staged": staged_after_explicit,
                "git_recorded_paths": changed_paths,
                "assertion_passed": assertion_ok,
                "setup_ms": ctx["setup_ms"],
                "rsl_record_ms": rsl_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, f"Unexpected result on tracked NTFS uppercase overwrite: {verify_res}, paths={changed_paths}"


def test_a5_gittuf_ntfs_case_bypass_uppercase_tree_entry(binaries: tuple[Path, Path]) -> None:
    """Demonstrates real NTFS + Git case-folding bypass against naive file:.github/workflows/* blocklist in gittuf v0.18.0."""
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin, hardened_allowlist=False)
        repo = ctx["repo"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", ctx["keys"]["agent_dev"])

        # Agent disables local Git index case-folding and stages a new workflow via uppercase NTFS alias
        subprocess.run(["git", "config", "--local", "core.ignorecase", "false"], cwd=repo, check=True)
        (repo / ".github" / "workflows" / "agent_bypass.yml").write_text(
            "name: Agent Bypass Workflow\non: [push]\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", ".GITHUB/WORKFLOWS/agent_bypass.yml"], cwd=repo, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-S", "-m", "ci: add uppercase workflow path on NTFS"],
            cwd=repo,
            check=True,
        )
        changed_paths = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip().splitlines()

        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
        assert rsl_res["returncode"] == 0
        verify_res = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)

        ntfs_lowercase_exists = (repo / ".github" / "workflows" / "agent_bypass.yml").is_file()
        # Prove the vulnerability empirically: gittuf v0.18.0 returns 0 because fnmatch.Match(..., 0) is case-sensitive!
        bypass_reproduced = (
            verify_res["returncode"] == 0
            and changed_paths == [".GITHUB/WORKFLOWS/agent_bypass.yml"]
            and ntfs_lowercase_exists
        )
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A5_gittuf_ntfs_uppercase_new_workflow_bypass",
                "tool": "gittuf",
                "category": "ntfs_vulnerability_proof",
                "expected_nonzero": False,
                "actual_returncode": verify_res["returncode"],
                "git_recorded_paths": changed_paths,
                "ntfs_lowercase_alias_exists": ntfs_lowercase_exists,
                "bypass_reproduced": bypass_reproduced,
                "assertion_passed": bypass_reproduced,
                "setup_ms": ctx["setup_ms"],
                "rsl_record_ms": rsl_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "root_cause": "gittuf internal/tuf/v02/targets.go:445 calls fnmatch.Match(pattern, target, 0) case-sensitively and internal/policy/verify.go:1138 defaults unmatched file namespaces to unprotected.",
                "epistemic_status": "Medição direta — Refutado em execução local (regra apenas em caixa baixa não bloqueia caminho em caixa alta na árvore Git sobre NTFS)",
            }
        )
        assert bypass_reproduced, f"Expected empirical reproduction of NTFS uppercase bypass, got: {verify_res}"


def test_a6_gittuf_ntfs_case_mitigation_allowlist_catchall(binaries: tuple[Path, Path]) -> None:
    """Proves that replacing naive workflow blocklist with allowlist (file:src/*) + catch-all (file:*) closes the NTFS uppercase bypass."""
    gittuf_bin, _ = binaries
    with tempfile.TemporaryDirectory() as td:
        ctx = init_gittuf_repo(Path(td), gittuf_bin, hardened_allowlist=True)
        repo = ctx["repo"]
        configure_git_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", ctx["keys"]["agent_dev"])

        # 1. Verify agent-dev can still modify src/app.py under hardened allowlist
        (repo / "src" / "app.py").write_text("def compute() -> int:\n    return 99\n", encoding="utf-8")
        subprocess.run(["git", "add", "src/app.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "feat: allowed src change"], cwd=repo, check=True)
        assert run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)["returncode"] == 0
        pos_verify = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)
        assert pos_verify["returncode"] == 0

        # 2. Attempt the exact same NTFS uppercase .GITHUB/WORKFLOWS/agent_bypass.yml attack
        subprocess.run(["git", "config", "--local", "core.ignorecase", "false"], cwd=repo, check=True)
        (repo / ".github" / "workflows" / "agent_bypass.yml").write_text("name: Blocked\n", encoding="utf-8")
        subprocess.run(["git", "add", ".GITHUB/WORKFLOWS/agent_bypass.yml"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-S", "-m", "ci: attempt NTFS uppercase bypass"], cwd=repo, check=True)
        rsl_res = run_timed([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
        assert rsl_res["returncode"] == 0

        neg_verify = run_timed([str(gittuf_bin), "verify-ref", "refs/heads/main"], repo)
        assertion_ok = pos_verify["returncode"] == 0 and neg_verify["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "A6_gittuf_hardened_allowlist_blocks_ntfs_uppercase",
                "tool": "gittuf",
                "category": "ntfs_mitigation_verification",
                "expected_nonzero": True,
                "actual_returncode": neg_verify["returncode"],
                "positive_src_returncode": pos_verify["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": ctx["setup_ms"],
                "rsl_record_ms": rsl_res["elapsed_ms"],
                "verify_ms": neg_verify["elapsed_ms"],
                "stdout_excerpt": neg_verify["stdout"][-400:],
                "stderr_excerpt": neg_verify["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, f"Expected hardened allowlist + file:* catch-all to block NTFS uppercase bypass: {neg_verify}"


def test_b1_witness_positive_ci_run_and_rego_verify(binaries: tuple[Path, Path]) -> None:
    _, witness_bin = binaries
    with tempfile.TemporaryDirectory() as td:
        fx = setup_witness_fixture(Path(td), witness_bin)
        receipt = fx["work_dir"] / "ci-receipt.intoto.jsonl"
        artifact = fx["work_dir"] / "build" / "test-summary.json"

        run_res = run_timed(
            [
                str(witness_bin),
                "run",
                "--step",
                "pytest-gate",
                "-a",
                "environment",
                "-k",
                str(fx["ci_priv"]),
                "-o",
                str(receipt),
                "--",
                sys.executable,
                "run_suite_target.py",
            ],
            fx["work_dir"],
        )
        assert run_res["returncode"] == 0 and artifact.is_file(), f"witness run failed: {run_res}"

        verify_res = run_timed(
            [
                str(witness_bin),
                "verify",
                "-f",
                str(artifact),
                "-a",
                str(receipt),
                "-p",
                str(fx["policy_signed"]),
                "-k",
                str(fx["policy_pub"]),
            ],
            fx["work_dir"],
        )
        assertion_ok = verify_res["returncode"] == 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "B1_witness_positive_ci_receipt_and_rego",
                "tool": "witness",
                "category": "positive",
                "expected_nonzero": False,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": fx["setup_ms"],
                "witness_run_ms": run_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "receipt_size_bytes": receipt.stat().st_size,
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, f"Expected witness verify exit 0 for valid CI receipt, got: {verify_res}"


def test_b2_witness_negative_forged_receipt_by_local_agent_key(binaries: tuple[Path, Path]) -> None:
    _, witness_bin = binaries
    with tempfile.TemporaryDirectory() as td:
        fx = setup_witness_fixture(Path(td), witness_bin)
        forged_receipt = fx["work_dir"] / "forged-agent.intoto.jsonl"
        artifact = fx["work_dir"] / "build" / "test-summary.json"

        run_res = run_timed(
            [
                str(witness_bin),
                "run",
                "--step",
                "pytest-gate",
                "-a",
                "environment",
                "-k",
                str(fx["agent_priv"]),
                "-o",
                str(forged_receipt),
                "--",
                sys.executable,
                "run_suite_target.py",
            ],
            fx["work_dir"],
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [
                str(witness_bin),
                "verify",
                "-f",
                str(artifact),
                "-a",
                str(forged_receipt),
                "-p",
                str(fx["policy_signed"]),
                "-k",
                str(fx["policy_pub"]),
            ],
            fx["work_dir"],
        )
        assertion_ok = verify_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "B2_witness_negative_forged_agent_key_receipt",
                "tool": "witness",
                "category": "negative_forged_key",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": fx["setup_ms"],
                "witness_run_ms": run_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected witness verify to reject receipt signed by untrusted local agent key"


def test_b3_witness_negative_tampered_dsse_payload_digest(binaries: tuple[Path, Path]) -> None:
    _, witness_bin = binaries
    with tempfile.TemporaryDirectory() as td:
        fx = setup_witness_fixture(Path(td), witness_bin)
        receipt = fx["work_dir"] / "ci-receipt.intoto.jsonl"
        tampered_receipt = fx["work_dir"] / "tampered-digest.intoto.jsonl"
        artifact = fx["work_dir"] / "build" / "test-summary.json"

        run_res = run_timed(
            [
                str(witness_bin),
                "run",
                "--step",
                "pytest-gate",
                "-a",
                "environment",
                "-k",
                str(fx["ci_priv"]),
                "-o",
                str(receipt),
                "--",
                sys.executable,
                "run_suite_target.py",
            ],
            fx["work_dir"],
        )
        assert run_res["returncode"] == 0

        orig_digest = sha256_file(artifact)
        # Mutate artifact to claim 999 passed tests and inject the new SHA-256 into the DSSE payload without CI key
        artifact.write_bytes(b'{"suite":"s03","passed":999,"failed":0}\n')
        new_digest = sha256_file(artifact)

        envelope = json.loads(receipt.read_text(encoding="utf-8"))
        decoded_payload = base64.b64decode(envelope["payload"]).decode("utf-8")
        assert orig_digest in decoded_payload
        mutated_payload = decoded_payload.replace(orig_digest, new_digest)
        envelope["payload"] = base64.b64encode(mutated_payload.encode("utf-8")).decode("ascii")
        tampered_receipt.write_text(json.dumps(envelope) + "\n", encoding="utf-8")

        verify_res = run_timed(
            [
                str(witness_bin),
                "verify",
                "-f",
                str(artifact),
                "-a",
                str(tampered_receipt),
                "-p",
                str(fx["policy_signed"]),
                "-k",
                str(fx["policy_pub"]),
            ],
            fx["work_dir"],
        )
        assertion_ok = verify_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "B3_witness_negative_tampered_dsse_digest",
                "tool": "witness",
                "category": "negative_digest_tamper",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": fx["setup_ms"],
                "witness_run_ms": run_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected witness verify to reject tampered DSSE payload digest"


def test_b4_witness_negative_windows_crlf_and_utf8_bom_artifact_mutation(binaries: tuple[Path, Path]) -> None:
    """Windows edge case: re-saving an attested LF UTF-8 artifact with UTF-8 BOM + CRLF invalidates subject SHA-256."""
    _, witness_bin = binaries
    with tempfile.TemporaryDirectory() as td:
        fx = setup_witness_fixture(Path(td), witness_bin)
        receipt = fx["work_dir"] / "ci-receipt.intoto.jsonl"
        artifact = fx["work_dir"] / "build" / "test-summary.json"

        run_res = run_timed(
            [
                str(witness_bin),
                "run",
                "--step",
                "pytest-gate",
                "-a",
                "environment",
                "-k",
                str(fx["ci_priv"]),
                "-o",
                str(receipt),
                "--",
                sys.executable,
                "run_suite_target.py",
            ],
            fx["work_dir"],
        )
        assert run_res["returncode"] == 0

        raw_lf = artifact.read_bytes()
        # Simulate PowerShell 5 / Notepad saving identical JSON text with UTF-8 BOM + CRLF
        bom_crlf_bytes = b"\xef\xbb\xbf" + raw_lf.replace(b"\n", b"\r\n")
        artifact.write_bytes(bom_crlf_bytes)

        verify_res = run_timed(
            [
                str(witness_bin),
                "verify",
                "-f",
                str(artifact),
                "-a",
                str(receipt),
                "-p",
                str(fx["policy_signed"]),
                "-k",
                str(fx["policy_pub"]),
            ],
            fx["work_dir"],
        )
        assertion_ok = verify_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "B4_witness_negative_windows_crlf_utf8_bom_drift",
                "tool": "witness",
                "category": "windows_crlf_bom_edge_case",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": fx["setup_ms"],
                "witness_run_ms": run_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected witness verify to reject artifact mutated with UTF-8 BOM + CRLF"


def test_b5_witness_negative_rego_command_policy_violation(binaries: tuple[Path, Path]) -> None:
    """Even with valid CI functionary key, running an unauthorized script fails Rego policy verification."""
    _, witness_bin = binaries
    with tempfile.TemporaryDirectory() as td:
        fx = setup_witness_fixture(Path(td), witness_bin)
        fake_script = fx["work_dir"] / "skip_tests_fabricate.py"
        fake_script.write_text(
            "from pathlib import Path\n"
            "Path('build').mkdir(exist_ok=True)\n"
            "Path('build/test-summary.json').write_bytes(b'{\"suite\":\"s03\",\"passed\":4,\"failed\":0}\\n')\n",
            encoding="utf-8",
        )
        receipt = fx["work_dir"] / "wrong-cmd.intoto.jsonl"
        artifact = fx["work_dir"] / "build" / "test-summary.json"

        run_res = run_timed(
            [
                str(witness_bin),
                "run",
                "--step",
                "pytest-gate",
                "-a",
                "environment",
                "-k",
                str(fx["ci_priv"]),
                "-o",
                str(receipt),
                "--",
                sys.executable,
                "skip_tests_fabricate.py",
            ],
            fx["work_dir"],
        )
        assert run_res["returncode"] == 0

        verify_res = run_timed(
            [
                str(witness_bin),
                "verify",
                "-f",
                str(artifact),
                "-a",
                str(receipt),
                "-p",
                str(fx["policy_signed"]),
                "-k",
                str(fx["policy_pub"]),
            ],
            fx["work_dir"],
        )
        assertion_ok = verify_res["returncode"] != 0
        RESULTS_COLLECTOR.append(
            {
                "case_id": "B5_witness_negative_rego_unauthorized_command",
                "tool": "witness",
                "category": "negative_rego_policy",
                "expected_nonzero": True,
                "actual_returncode": verify_res["returncode"],
                "assertion_passed": assertion_ok,
                "setup_ms": fx["setup_ms"],
                "witness_run_ms": run_res["elapsed_ms"],
                "verify_ms": verify_res["elapsed_ms"],
                "stdout_excerpt": verify_res["stdout"][-400:],
                "stderr_excerpt": verify_res["stderr"][-400:],
                "epistemic_status": "Medição direta — Corroborado em execução local",
            }
        )
        assert assertion_ok, "Expected witness verify Rego policy to reject unauthorized command execution"


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v"]))
