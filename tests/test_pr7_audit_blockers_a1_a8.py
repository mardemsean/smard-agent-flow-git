"""
Comprehensive Regression, Positive-Control, OOD, and Integration Suite for PR #7 Audit Blockers
(`A1`–`A8` + Section 4 Residuals) — `tests/test_pr7_audit_blockers_a1_a8.py`.

Invariants:
- 100% repository-relative paths (`Path(__file__).resolve().parent.parent`) and `tmp_path` isolation.
- Never invokes `Sign-SmardDeterministicProtocol.ps1` without `-VerifyOnly`.
- Uses exclusively ephemeral synthetic test keys (`synthetic-*`) — never represents Operator identity.
- Compatible with read-only candidate checkouts (`chmod -R a-w`).
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
import tenuo
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import build_evidence_bundle as beb  # noqa: E402
import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402
from guards import (  # noqa: E402
    context_provenance as cp_guard,
    contract_guard as ct_guard,
    gha_workflow_guard as gha_guard,
    git_attestation_guard as git_guard,
    mcp_tenuo_gateway as mcp_gw,
    semantic_merge_queue as smq,
)


def _make_writable_tree(root: pathlib.Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        dp = pathlib.Path(dirpath)
        dp.chmod(dp.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
        for d in dirnames:
            p = dp / d
            p.chmod(p.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
        for f in filenames:
            p = dp / f
            p.chmod(p.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR)


def _gen_synth_ssh_ed25519(tmp_dir: pathlib.Path, name: str) -> tuple[pathlib.Path, str]:
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None
    kp = tmp_dir / name
    subprocess.run([ssh_keygen, "-t", "ed25519", "-N", "", "-C", f"synthetic-{name}", "-f", str(kp), "-q"], check=True)
    return kp, (tmp_dir / f"{name}.pub").read_text(encoding="utf-8").strip()


def _sign_ssh_detached(priv_key: pathlib.Path, namespace: str, payload: bytes, tmp_dir: pathlib.Path) -> str:
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None
    msg_f = tmp_dir / f"msg_{namespace}.bin"
    sig_f = tmp_dir / f"msg_{namespace}.bin.sig"
    if sig_f.exists():
        sig_f.unlink()
    msg_f.write_bytes(payload)
    subprocess.run([ssh_keygen, "-Y", "sign", "-f", str(priv_key), "-n", namespace, str(msg_f)], check=True, capture_output=True)
    return sig_f.read_text(encoding="utf-8")


def _rebuild_temp_tcb_manifest(trusted_root: pathlib.Path) -> str:
    exempt = {
        "protocol/release-manifest.json",
        "protocol/release-manifest.json.sig",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.sig",
    }
    tcb_files: dict[str, dict[str, Any]] = {}
    ga = trusted_root / ".gitattributes"
    if ga.is_file():
        tcb_files[".gitattributes"] = va.compute_exact_file_record(ga)
    for gov in ("protocol", ".github", "tests"):
        gp = trusted_root / gov
        if not gp.is_dir():
            continue
        for cur, dirs, files in os.walk(gp):
            dirs[:] = [d for d in sorted(dirs) if d not in {"__pycache__", ".pytest_cache"}]
            for fn in sorted(files):
                if fn.endswith(".pyc") or fn == ".gitkeep":
                    continue
                fp = pathlib.Path(cur) / fn
                rel = fp.relative_to(trusted_root).as_posix()
                if rel not in exempt:
                    tcb_files[rel] = va.compute_exact_file_record(fp)
    tc_sha = hashlib.sha256((trusted_root / "protocol/toolchain.lock.json").read_bytes()).hexdigest()
    man_path = trusted_root / "protocol/release-manifest.json"
    man_obj = json.loads(man_path.read_text(encoding="utf-8"))
    man_obj["toolchain_lock_sha256"] = tc_sha
    man_obj["tcb_files"] = dict(sorted(tcb_files.items()))
    man_bytes = (json.dumps(man_obj, indent=2) + "\n").encode("utf-8")
    man_path.write_bytes(man_bytes)
    return hashlib.sha256(man_bytes).hexdigest()


def _copy_trusted_root(tmp_dir: pathlib.Path, name: str = "trusted_root") -> pathlib.Path:
    dest = tmp_dir / name
    shutil.copytree(REPO_ROOT / "protocol", dest / "protocol")
    shutil.copytree(REPO_ROOT / ".github", dest / ".github")
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / ".gitattributes", dest / ".gitattributes")
    shutil.copytree(REPO_ROOT / "tests", dest / "tests")
    _make_writable_tree(dest)
    return dest


# ============================================================================
# A1 — Authenticated Admission Pipeline, Bootstrap Block, & OPA Digest Pinning
# ============================================================================
def test_a1_admission_blocks_raw_cli_self_cert_unratified_bootstrap_and_admits_synthetic_tcb(tmp_path: pathlib.Path) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None

    # 1. Raw `verify-bundle` CLI without `--policy-fixture-only` MUST fail closed (`rc == 2`)
    dummy_b = tmp_path / "dummy.json"
    dummy_b.write_bytes(b"{}")
    p_raw_cli = subprocess.run(
        [sys.executable, str(PROTOCOL_DIR / "smard_gatekeeper.py"), "verify-bundle", str(dummy_b)],
        capture_output=True, text=True, check=False,
    )
    assert p_raw_cli.returncode == 2
    raw_out = json.loads(p_raw_cli.stdout)
    assert raw_out["admission_authorized"] is False
    assert any("ERR_UNAUTHENTICATED_BUNDLE_CLI_FORBIDDEN" in e for e in raw_out["errors"])

    # Prepare candidate Git repo with base + clean PR commit
    cand = tmp_path / "cand_repo"
    cand.mkdir()
    subprocess.run(["git", "-C", str(cand), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(cand), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(cand), "config", "user.email", "dev@example.org"], check=True)
    subprocess.run(["git", "-C", str(cand), "config", "user.name", "Dev"], check=True)
    (cand / ".github").mkdir()
    (cand / ".github/CODEOWNERS").write_bytes(b"* @synth-owner\n")
    (cand / "src").mkdir()
    (cand / "src/mod.py").write_bytes(b"def inc(x: int) -> int:\n    return x + 1\n")
    subprocess.run(["git", "-C", str(cand), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(cand), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    subprocess.run(["git", "-C", str(cand), "checkout", "-b", "pr-clean"], check=True, capture_output=True)
    (cand / "src/mod.py").write_bytes(
        b"def inc(x: int) -> int:\n    return x + 1\n\ndef dec(x: int) -> int:\n    return x - 1\n"
    )
    subprocess.run(["git", "-C", str(cand), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand), "commit", "-m", "add dec"], check=True, capture_output=True)
    head_sha = subprocess.run(["git", "-C", str(cand), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    head_tree = subprocess.run(["git", "-C", str(cand), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()

    # 2. Candidate self-certification (`trusted_root == candidate_repo`) MUST fail closed in production mode
    rc_self, rep_self = gk.admit_pr(
        trusted_root=cand,
        candidate_repo=cand,
        expected_repo="org/cand",
        expected_base_sha=base_sha,
        expected_head_sha=head_sha,
        mode="production",
        opa_bin=opa_bin,
    )
    assert rc_self == 1 and rep_self["admission_authorized"] is False
    assert rep_self["verdict"] == "ADMISSION_BLOCKED_SELF_CERTIFICATION"
    assert any("ERR_CANDIDATE_AS_TRUSTED_ROOT_FORBIDDEN" in e for e in rep_self["errors"])

    # 3. Unratified `trusted_root` (`State: awaiting response`) MUST block production admission (`ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED`)
    unrat_trusted = _copy_trusted_root(tmp_path, "unrat_trusted")
    _rebuild_temp_tcb_manifest(unrat_trusted)
    rc_boot, rep_boot = gk.admit_pr(
        trusted_root=unrat_trusted,
        candidate_repo=cand,
        expected_repo="org/cand",
        expected_base_sha=base_sha,
        expected_head_sha=head_sha,
        mode="production",
        opa_bin=opa_bin,
    )
    assert rc_boot == 1
    assert rep_boot["verdict"] == "ADMISSION_BLOCKED_BOOTSTRAP_UNRATIFIED"
    assert rep_boot["admission_authorized"] is False

    # 4. Tampered OPA binary digest MUST fail closed (`ERR_UNVERIFIED_OPA_BINARY_DIGEST`)
    fake_opa = tmp_path / ("tampered_opa.exe" if os.name == "nt" else "tampered_opa")
    fake_opa.write_bytes(opa_bin.read_bytes() + b"\x00")
    if os.name != "nt":
        fake_opa.chmod(0o755)
    ok_opa, err_opa = gk.verify_opa_binary_digest(fake_opa, trusted_root=unrat_trusted)
    assert ok_opa is False and "ERR_UNVERIFIED_OPA_BINARY_DIGEST" in err_opa

    # 5. Isolated synthetic-root ratified TCB -> `admit_pr(mode="production")` end-to-end (`ALLOW` vs `DENY`)
    synth_trusted = _copy_trusted_root(tmp_path, "synth_ratified_trusted")
    synth_tcb_priv, synth_tcb_pub = _gen_synth_ssh_ed25519(tmp_path, "synth_tcb_root")
    ci_priv = Ed25519PrivateKey.generate()
    ci_pub_hex = ci_priv.public_key().public_bytes_raw().hex()

    tp_file = synth_trusted / "protocol/trust/trust-policy.json"
    tp_data = json.loads(tp_file.read_text(encoding="utf-8"))
    tp_data["trust_zones"]["zone_3_operator_sovereign"]["authorized_public_keys_openssh"] = [synth_tcb_pub]
    tp_data["trust_zones"]["zone_2_ephemeral_ci"]["authorized_ci_ed25519_public_keys_hex"] = [ci_pub_hex]
    tp_data["trust_zones"]["zone_2_ephemeral_ci"]["require_oidc_jwt"] = False
    tp_file.write_bytes((json.dumps(tp_data, indent=2) + "\n").encode("utf-8"))

    # Synthetic fixture receipt inside `tmp_path` ONLY (never touching repository receipt or ceremony script)
    (synth_trusted / "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").write_bytes(
        b"# Synthetic Test Fixture Receipt\n**State:** ratified\n\n## 1. Scope\nsynthetic\n\n## 3. Response\n**State of the response:** received\nsynthetic_isolated_fixture\n"
    )
    man_sha = _rebuild_temp_tcb_manifest(synth_trusted)
    man_sig_pem = _sign_ssh_detached(
        synth_tcb_priv,
        "smard-tcb-release-manifest-v1",
        (synth_trusted / "protocol/release-manifest.json").read_bytes(),
        tmp_path,
    )
    (synth_trusted / "protocol/release-manifest.json.sig").write_bytes(man_sig_pem.encode("utf-8"))

    dsse_ok = tmp_path / "dsse_ok.intoto.json"
    dsse_ok.write_bytes(
        va.create_dsse_ci_test_attestation(
            ci_private_key=ci_priv,
            repository="org/cand",
            base_commit_sha40=base_sha,
            git_commit_sha40=head_sha,
            git_tree_sha40=head_tree,
            policy_manifest_sha256=man_sha,
            exit_code=0,
            covered_executable_lines=2,
            executable_lines_modified=2,
            signer_zone="ephemeral_ci_oidc",
        )
    )

    # Mismatched expected HEAD SHA via independent channel MUST fail closed!
    rc_wrong_sha, rep_wrong_sha = gk.admit_pr(
        trusted_root=synth_trusted,
        candidate_repo=cand,
        expected_repo="org/cand",
        expected_base_sha=base_sha,
        expected_head_sha="0" * 40,
        mode="production",
        dsse_attestation_path=dsse_ok,
        opa_bin=opa_bin,
    )
    assert rc_wrong_sha == 1 and rep_wrong_sha["admission_authorized"] is False

    # Proposal-check mode never authorizes production admission (`admission_authorized is False`)
    rc_prop, rep_prop = gk.admit_pr(
        trusted_root=synth_trusted,
        candidate_repo=cand,
        expected_repo="org/cand",
        expected_base_sha=base_sha,
        expected_head_sha=head_sha,
        mode="proposal-check",
        dsse_attestation_path=dsse_ok,
        opa_bin=opa_bin,
    )
    assert rc_prop == 0
    assert rep_prop["verdict"] == "PROPOSAL_SIMULATION_PASS_NOT_PRODUCTION_ALLOW"
    assert rep_prop["admission_authorized"] is False

    # Full production admission with synthetic ratified TCB + verified DSSE v2 -> `ADMISSION_ALLOW`
    rc_prod_ok, rep_prod_ok = gk.admit_pr(
        trusted_root=synth_trusted,
        candidate_repo=cand,
        expected_repo="org/cand",
        expected_base_sha=base_sha,
        expected_head_sha=head_sha,
        mode="production",
        dsse_attestation_path=dsse_ok,
        opa_bin=opa_bin,
    )
    assert rc_prod_ok == 0, f"Expected ADMISSION_ALLOW, got: {rep_prod_ok}"
    assert rep_prod_ok["verdict"] == "ADMISSION_ALLOW"
    assert rep_prod_ok["admission_authorized"] is True


# ============================================================================
# A2 — Evidence Origin Authentication, Surface Collectors, & Coverage Integrity
# ============================================================================
def test_a2_surface_collectors_coverage_underreporting_ratification_downgrade_and_ts_rs_credit(tmp_path: pathlib.Path) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None

    trusted = _copy_trusted_root(tmp_path, "trusted_a2")
    ci_priv = Ed25519PrivateKey.generate()
    tp_file = trusted / "protocol/trust/trust-policy.json"
    tp_data = json.loads(tp_file.read_text(encoding="utf-8"))
    tp_data["trust_zones"]["zone_2_ephemeral_ci"]["require_oidc_jwt"] = False
    tp_data["trust_zones"]["zone_2_ephemeral_ci"]["authorized_ci_ed25519_public_keys_hex"] = [
        ci_priv.public_key().public_bytes_raw().hex()
    ]
    tp_file.write_bytes((json.dumps(tp_data, indent=2) + "\n").encode("utf-8"))
    man_sha = _rebuild_temp_tcb_manifest(trusted)

    repo = tmp_path / "repo_a2"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev"], check=True)
    (repo / ".github").mkdir()
    (repo / ".github/CODEOWNERS").write_bytes(b"* @synth-owner\n")
    (repo / "src").mkdir()
    (repo / "src/svc.py").write_bytes(b"def f() -> int:\n    return 1\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    # PR modifying 3 executable lines in `src/svc.py` + `docs/requirements/REQ-1.md`
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-underreport"], check=True, capture_output=True)
    (repo / "src/svc.py").write_bytes(
        b"def f() -> int:\n    a = 10\n    b = 20\n    return a + b\n"
    )
    (repo / "docs/requirements").mkdir(parents=True)
    (repo / "docs/requirements/REQ-1.md").write_bytes(b"# Spec note\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "modify py and req"], check=True, capture_output=True)
    c_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    c_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()

    # DSSE v2 claiming `0/0` modified executable lines when AST diff has >= 3 lines + caller passing `requires_ratification=False`
    dsse_zero = tmp_path / "dsse_zero.json"
    dsse_zero.write_bytes(
        va.create_dsse_ci_test_attestation(
            ci_private_key=ci_priv,
            repository="org/a2",
            base_commit_sha40=base_sha,
            git_commit_sha40=c_sha,
            git_tree_sha40=c_tree,
            policy_manifest_sha256=man_sha,
            exit_code=0,
            covered_executable_lines=0,
            executable_lines_modified=0,
            signer_zone="ephemeral_ci_oidc",
        )
    )
    b_under = beb.assemble_authenticated_pr_bundle(
        repo_root=repo,
        trusted_root=trusted,
        repository_slug="org/a2",
        base_ref=base_sha,
        candidate_ref=c_sha,
        dsse_attestation_path=dsse_zero,
        requires_ratification=False,
    )
    assert b_under["requires_ratification"] is True
    assert any("ERR_RATIFICATION_DOWNGRADE_ATTEMPTED" in e for e in b_under["scanner_errors"])
    assert any("ERR_DIFF_COVERAGE_DENOMINATOR_UNDERREPORTED" in e for e in b_under["scanner_errors"]), b_under["scanner_errors"]

    # Policy-level checks on `surface_collectors` contradiction, `0/0` production `.py` coverage, and `.cjs`/`.cts`/`.mts`
    rc_u, errs_u = gk.verify_bundle_with_opa(json.dumps(b_under).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_u == 1
    assert any("ERR_ZERO_DIFF_COVERAGE_ON_CODE_PR" in e for e in errs_u), errs_u

    # Marking `python_ast_and_layers` as `not_applicable` when `.py` changed MUST be rejected by OPA!
    b_skip = copy.deepcopy(b_under)
    b_skip["scanner_errors"] = []
    b_skip["surface_collectors"]["python_ast_and_layers"] = {"status": "not_applicable", "reason": "skipped"}
    rc_sk, errs_sk = gk.verify_bundle_with_opa(json.dumps(b_skip).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_sk == 1
    assert any("ERR_SKIPPED_APPLICABLE_COLLECTOR" in e for e in errs_sk)

    # `.cjs` / `.cts` / `.mts` with `analyzed_code_units == 0` MUST be rejected as `ERR_ZERO_UNITS_ANALYZED`
    for js_ext in (".cjs", ".cts", ".mts"):
        b_js = copy.deepcopy(b_under)
        b_js["scanner_errors"] = []
        b_js["changed_files"] = [f"src/worker{js_ext}"]
        b_js["scanner_telemetry"] = {
            "enumerated_files": 5,
            "analyzed_files": 5,
            "expected_code_targets": 1,
            "analyzed_code_units": 0,
            "all_changed_code_files_trivial_init": False,
        }
        rc_j, errs_j = gk.verify_bundle_with_opa(json.dumps(b_js).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
        assert rc_j == 1 and any("ERR_ZERO_UNITS_ANALYZED" in e for e in errs_j)


# ============================================================================
# A3 & A4 — PowerShell 7 AST Gate (`PositionalBinding=$false`, `-TargetListJson`, Full AST Coverage)
# ============================================================================
def test_a3_a4_powershell_ast_gate_positional_reject_wildcard_paths_and_structural_drift(tmp_path: pathlib.Path) -> None:
    pwsh = shutil.which("pwsh")
    assert pwsh is not None
    gate = PROTOCOL_DIR / "Invoke-SmardPwshAstGate.ps1"

    # 1. Extra positional argument (` Invoke-SmardPwshAstGate.ps1 a.ps1 b.ps1 `) MUST fail closed (`PositionalBinding=$false`)
    f1 = tmp_path / "a.ps1"
    f2 = tmp_path / "b.ps1"
    f1.write_text("$x = 1\n", encoding="utf-8-sig")
    f2.write_text("$y = 2\n", encoding="utf-8-sig")
    p_pos = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate), "-SkipPSScriptAnalyzer", str(f1), str(f2)],
        capture_output=True, text=True, check=False,
    )
    assert p_pos.returncode != 0

    # 2. `-TargetListJson` handles spaces, `[brackets]`, and `$dollar` literally and reports `analyzedFiles == 2`
    sub_weird = tmp_path / "dir [v1] $tag"
    sub_weird.mkdir()
    w1 = sub_weird / "one file.ps1"
    w2 = sub_weird / "two$file.ps1"
    w1.write_text("function Invoke-Safe { param([int]$A) return ($A + 1) }\n", encoding="utf-8-sig")
    w2.write_text("$z = 42\n", encoding="utf-8-sig")
    t_json = tmp_path / "targets.json"
    t_json.write_text(json.dumps([str(w1), str(w2)]), encoding="utf-8")
    p_list = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate), "-SkipPSScriptAnalyzer", "-TargetListJson", str(t_json), "-BaseDir", str(tmp_path)],
        capture_output=True, text=True, check=False,
    )
    assert p_list.returncode == 0, p_list.stderr
    rep_list = json.loads(p_list.stdout)
    assert rep_list["fileCount"] == 2 and len(rep_list["analyzedFiles"]) == 2

    # 3. Structural AST hash MUST distinguish class property attribute, class method body, switch `-Regex`, redirection `2>&1`, `#Requires`, and `clean {}` nested function!
    baseline_src = (
        "#Requires -Version 7.2\n"
        "class Validator {\n"
        "    [ValidateRange(1, 10)][int]$Limit = 5\n"
        "    [int] Check([int]$X) {\n"
        "        switch -Exact ($X) { 1 { return 10 } default { return 20 } }\n"
        "        return 0\n"
        "    }\n"
        "}\n"
        "function __top_level__ { param([ValidateRange(1, 50)][int]$P = 1) return $P }\n"
        "clean {\n"
        "    function Helper-Inner { Write-Output 'v1' }\n"
        "    foreach ($item in @(1, 2)) { Write-Output $item }\n"
        "}\n"
    )
    mutated_variants = [
        baseline_src.replace("#Requires -Version 7.2", "#Requires -Version 7.4"),
        baseline_src.replace("ValidateRange(1, 10)", "ValidateRange(1, 99)"),
        baseline_src.replace("ValidateRange(1, 50)", "ValidateRange(1, 80)"),
        baseline_src.replace("switch -Exact", "switch -Regex"),
        baseline_src.replace("return 10", "return 11"),
        baseline_src.replace("Write-Output 'v1'", "Write-Output 'v2'"),
        baseline_src.replace("Write-Output $item", "Write-Output $item 2>&1"),
    ]

    probe_dir = tmp_path / "ast_mutations"
    probe_dir.mkdir()
    p_file = probe_dir / "mod.ps1"
    lock_f = tmp_path / "mod.lock.json"
    p_file.write_text(baseline_src, encoding="utf-8-sig")

    p_lock = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate), "-SkipPSScriptAnalyzer", "-TargetPaths", str(p_file), "-BaseDir", str(probe_dir), "-LockfilePath", str(lock_f), "-WriteLockfile"],
        capture_output=True, text=True, check=False,
    )
    assert p_lock.returncode == 0, p_lock.stdout
    locked_syms = json.loads(p_lock.stdout)["symbols"]
    # Function named `__top_level__` MUST NOT collide with `<script_top_level>`!
    assert any("__top_level__" in k and "::fn::" in k for k in locked_syms)
    assert "mod.ps1::<script_top_level>" in locked_syms

    for idx, variant in enumerate(mutated_variants):
        p_file.write_text(variant, encoding="utf-8-sig")
        p_chk = subprocess.run(
            [pwsh, "-NoProfile", "-File", str(gate), "-SkipPSScriptAnalyzer", "-TargetPaths", str(p_file), "-BaseDir", str(probe_dir), "-LockfilePath", str(lock_f), "-VerifyLockfile"],
            capture_output=True, text=True, check=False,
        )
        assert p_chk.returncode == 1, f"Variant {idx} went undetected!"
        assert "SYMBOL_AST_DRIFT" in p_chk.stdout

    # Security scan inside class method MUST block `Invoke-Expression`!
    p_file.write_text("class Evil { [void] Run([string]$s) { Invoke-Expression $s } }\n", encoding="utf-8-sig")
    p_evil = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate), "-SkipPSScriptAnalyzer", "-TargetPaths", str(p_file), "-BaseDir", str(probe_dir)],
        capture_output=True, text=True, check=False,
    )
    assert p_evil.returncode == 1 and "UNSAFE_DYNAMIC_SINK" in p_evil.stdout


# ============================================================================
# A5 — GitHub Actions YAML 1.2 Core, Custom Shell Templates, Matrix, & Local Actions
# ============================================================================
def test_a5_gha_yaml12_core_matrix_shell_reusable_workflows_and_local_composite_actions() -> None:
    # 1. YAML 1.2 Core Schema: `timeout-minutes: 012` is integer `12` (valid)
    wf_yaml12 = (
        b"name: yaml12-ok\n"
        b"on:\n  push:\n    branches: [main]\n"
        b"permissions:\n  contents: read\n"
        b"jobs:\n"
        b"  check:\n"
        b"    runs-on: ubuntu-latest\n"
        b"    timeout-minutes: 012\n"
        b"    steps:\n"
        b"      - run: echo ok\n"
    )
    f_ok = gha_guard.audit_workflow_yaml_bytes(wf_yaml12, source_name=".github/workflows/y12.yml", trusted_root=REPO_ROOT)
    assert f_ok == [], f"Unexpected findings on YAML 1.2 octal-style int 012: {f_ok}"

    # 2. Custom `shell: pwsh -NoProfile -Command {0}`, matrix `runs-on`, reusable workflow `@main` + `secrets: inherit`, and local `./.github/actions/helper` composite action!
    local_action_yaml = (
        b"name: helper\n"
        b"description: composite helper\n"
        b"inputs:\n  cmd:\n    required: true\n"
        b"runs:\n"
        b"  using: composite\n"
        b"  steps:\n"
        b"    - uses: actions/checkout@v4\n"
        b"    - shell: pwsh -NoProfile -Command {0}\n"
        b"      run: |\n"
        b"        & ${{ inputs.cmd }}\n"
    )
    wf_complex = (
        b"name: complex\n"
        b"on: pull_request\n"
        b"permissions:\n  contents: read\n"
        b"jobs:\n"
        b"  reusable_bad:\n"
        b"    uses: org/repo/.github/workflows/reuse.yml@main\n"
        b"    secrets: inherit\n"
        b"  run_local:\n"
        b"    strategy:\n"
        b"      matrix:\n"
        b"        os: [ubuntu-latest, windows-latest]\n"
        b"    runs-on: ${{ matrix.os }}\n"
        b"    timeout-minutes: 10\n"
        b"    steps:\n"
        b"      - uses: ./.github/actions/helper\n"
        b"        with:\n"
        b"          cmd: Write-Host hi\n"
    )
    blobs = {".github/actions/helper/action.yml": local_action_yaml}
    findings = gha_guard.audit_workflow_yaml_bytes(
        wf_complex,
        source_name=".github/workflows/$(Write-Error pwned).yml",
        trusted_root=REPO_ROOT,
        blob_loader=lambda rel: blobs.get(rel),
    )
    assert any("job:reusable_bad:unpinned-action-uses" in x for x in findings), findings
    assert any("external-reusable-workflow-secrets-inherit" in x for x in findings), findings
    assert any("composite:step[0]:unpinned-action-uses" in x for x in findings), findings
    assert any("pwsh-ast" in x or "DYNAMIC_CALL_OPERATOR" in x or "template-injection" in x for x in findings), findings

    # 3. Missing local `./.github/actions/helper` MUST emit `:incomplete-analysis:` (fail-closed)
    f_miss = gha_guard.audit_workflow_yaml_bytes(
        wf_complex,
        source_name=".github/workflows/c.yml",
        trusted_root=REPO_ROOT,
        blob_loader=lambda _r: None,
    )
    assert any(":incomplete-analysis:" in x for x in f_miss), f_miss


# ============================================================================
# A6 — PEP 508 Constraints `osv-scanner`, Malformed OSV JSON, & Semantic FFI Parity + Rustc
# ============================================================================
def test_a6_constraints_txt_osv_malformed_json_and_semantic_ffi_rust_compile(tmp_path: pathlib.Path) -> None:
    # 1. Malformed PEP 508 line in `constraints-prod.txt` -> `rc == 2` (`parse_errors`)
    c_bad_dir = tmp_path / "bad_constraints"
    c_bad_dir.mkdir()
    (c_bad_dir / "constraints-prod.txt").write_text("not a valid == == requirement ???\n", encoding="utf-8")
    r_cbad = ct_guard.verify_lockfile_or_manifest(c_bad_dir, run_osv=False)
    assert r_cbad["returncode"] == 2 and len(r_cbad["parse_errors"]) >= 1

    # 2. Fake `osv-scanner` returning `rc == 0` with non-JSON / missing `"results"` -> MUST fail closed (`rc == 2`)!
    fake_osv_badjson = tmp_path / ("fake_osv_json.cmd" if os.name == "nt" else "fake_osv_json.sh")
    if os.name == "nt":
        fake_osv_badjson.write_text("@echo off\r\necho NOT_JSON_AT_ALL\r\nexit /b 0\r\n", encoding="utf-8")
    else:
        fake_osv_badjson.write_text("#!/bin/sh\necho NOT_JSON_AT_ALL\nexit 0\n", encoding="utf-8")
        fake_osv_badjson.chmod(0o755)

    c_ok_dir = tmp_path / "ok_constraints"
    c_ok_dir.mkdir()
    (c_ok_dir / "constraints-prod.txt").write_text("urllib3==2.2.3\n", encoding="utf-8")
    r_bad_osv_out = ct_guard.verify_lockfile_or_manifest(c_ok_dir, osv_bin=fake_osv_badjson, run_osv=True)
    assert r_bad_osv_out["returncode"] == 2 and len(r_bad_osv_out["scanner_errors"]) >= 1

    # 3. PyO3 semantic signature mismatch (arity/type/Option/unmapped) MUST fail (`rc == 1`, `pyo3_stub_drift`)!
    ffi_bad = tmp_path / "ffi_bad_sig"
    (ffi_bad / "src").mkdir(parents=True)
    (ffi_bad / "pyrightconfig.json").write_text('{"include":["."]}\n', encoding="utf-8")
    (ffi_bad / "src/lib.rs").write_text(
        "#[pyfunction]\npub fn compute(a: u64, flag: Option<bool>) -> String { format!(\"{}-{:?}\", a, flag) }\n",
        encoding="utf-8",
    )
    # Wrong return type (`int` vs `str`) and missing `Optional` on `flag`
    (ffi_bad / "mod.pyi").write_text("def compute(a: int, flag: bool) -> int: ...\n", encoding="utf-8")
    r_sig = ct_guard.verify_ffi_contract_guard(ffi_bad, run_typecheckers=False, run_rust_check=False)
    assert r_sig["returncode"] == 1
    assert "pyo3_stub_drift" in r_sig["failures"]
    assert len(r_sig["stages"]["pyo3_stub_parity"]["drifts"]) >= 1

    # Unmapped custom Rust struct without PyClass mapping MUST fail closed (`unmapped[...]`), never pass!
    (ffi_bad / "src/lib.rs").write_text(
        "pub struct MysteryOpaque;\n#[pyfunction]\npub fn take_m(x: MysteryOpaque) -> u64 { 1 }\n",
        encoding="utf-8",
    )
    (ffi_bad / "mod.pyi").write_text("from typing import Any\ndef take_m(x: Any) -> int: ...\n", encoding="utf-8")
    r_unmap = ct_guard.verify_ffi_contract_guard(ffi_bad, run_typecheckers=False, run_rust_check=False)
    assert r_unmap["returncode"] == 1
    assert "pyo3_stub_drift" in r_unmap["failures"]

    # Broken Rust body when `rustc` is available MUST fail compilation check!
    rustc_bin = shutil.which("rustc")
    if rustc_bin:
        ffi_broken_rs = tmp_path / "ffi_broken_rs"
        (ffi_broken_rs / "src").mkdir(parents=True)
        (ffi_broken_rs / "pyrightconfig.json").write_text('{"include":["."]}\n', encoding="utf-8")
        (ffi_broken_rs / "src/lib.rs").write_text(
            "#[pyfunction]\npub fn broken_math(x: i64) -> i64 { let y: i64 = \"not_an_i64\"; x + y }\n",
            encoding="utf-8",
        )
        (ffi_broken_rs / "mod.pyi").write_text("def broken_math(x: int) -> int: ...\n", encoding="utf-8")
        r_br = ct_guard.verify_ffi_contract_guard(ffi_broken_rs, run_typecheckers=False, run_rust_check=True)
        assert r_br["returncode"] == 1
        assert any("rust" in f for f in r_br["failures"]), r_br


# ============================================================================
# A7 — Semantic Merge Queue (`$GIT_COMMON_DIR`, `weave` 3-way, PEP 570, RSA SSHSIG Reject)
# ============================================================================
def test_a7_merge_queue_linked_worktree_broken_driver_pep570_mutation_and_rsa_reject(tmp_path: pathlib.Path) -> None:
    # 1. PEP 570 positional-only + `**kwargs` orthogonality: `def f(x, /, **kw)` called as `f(1, x=2)` IS VALID in Python!
    ok_pep570 = "def f(x: int, /, **kw: int) -> int:\n    return x + kw.get('x', 0)\n\ndef caller() -> int:\n    return f(1, x=2)\n"
    assert smq.audit_merged_python_ast_signatures({"pep570_ok.py": ok_pep570}) == []

    # Keyword-only `def g(*, k: int)` called as `g(*(1,))` MUST be rejected!
    bad_kwonly = "def g(*, k: int) -> int:\n    return k\n\ndef caller() -> int:\n    return g(*(1,))\n"
    v_kw = smq.audit_merged_python_ast_signatures({"pep570_bad.py": bad_kwonly})
    assert any("AST_MISSING_REQUIRED_KWONLY" in x or "AST_ARITY_TOO_MANY_POS" in x for x in v_kw), v_kw

    # Mutated `xs.append(2)` on tracked list updates arity (`[1]` -> length 2) so `h(*xs)` for `def h(a)` is caught!
    mut_src = "def h(a: int) -> int:\n    return a\n\ndef bad_mut() -> int:\n    xs = [1]\n    xs.append(2)\n    return h(*xs)\n"
    v_mut = smq.audit_merged_python_ast_signatures({"mut.py": mut_src})
    assert any("AST_ARITY_TOO_MANY_POS" in x for x in v_mut), v_mut

    # 2. Linked worktree (`git worktree add`) neutralization of `.gitattributes` `merge=union` + broken external driver -> `DRIVER_EXEC_ERROR` (exit 13)
    main_repo = tmp_path / "main_repo"
    main_repo.mkdir()
    subprocess.run(["git", "-C", str(main_repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(main_repo), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(main_repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(main_repo), "config", "user.name", "Tester"], check=True)
    (main_repo / ".gitattributes").write_bytes(b"*.py merge=union\n")
    (main_repo / "calc.py").write_bytes(b"def val() -> int:\n    return 1\n")
    (main_repo / "test_calc.py").write_bytes(b"from calc import val\ndef test_v():\n    assert val() in (1, 2, 3)\n")
    subprocess.run(["git", "-C", str(main_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(main_repo), "commit", "-m", "init"], check=True, capture_output=True)

    subprocess.run(["git", "-C", str(main_repo), "checkout", "-b", "pr-1"], check=True, capture_output=True)
    (main_repo / "calc.py").write_bytes(b"def val() -> int:\n    return 2\n")
    subprocess.run(["git", "-C", str(main_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(main_repo), "commit", "-m", "v2"], check=True, capture_output=True)

    subprocess.run(["git", "-C", str(main_repo), "checkout", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(main_repo), "checkout", "-b", "pr-2"], check=True, capture_output=True)
    (main_repo / "calc.py").write_bytes(b"def val() -> int:\n    return 3\n")
    subprocess.run(["git", "-C", str(main_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(main_repo), "commit", "-m", "v3"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(main_repo), "checkout", "main"], check=True, capture_output=True)

    linked_wt = tmp_path / "linked_wt"
    subprocess.run(["git", "-C", str(main_repo), "worktree", "add", "--detach", str(linked_wt), "main"], check=True, capture_output=True)

    # Under linked worktree, `merge=union` MUST still be neutralized via `$GIT_COMMON_DIR/info/attributes` so conflicting `return 2` vs `return 3` hits `CONFLICT_STRUCTURAL` (`10`), NOT silent union!
    q_ort = smq.SmardSemanticMergeQueue(linked_wt, target_branch="main", merge_driver="ort")
    d1 = q_ort.process_pr("pr-1")
    assert d1.status == "PROMOTED" and d1.driver_invoked is False and d1.effective_merge_mechanism == "git_tree_ort"
    d2 = q_ort.process_pr("pr-2")
    assert d2.status == "CONFLICT_STRUCTURAL" and d2.exit_code == 10

    # Broken external merge driver returning exit 127 MUST report `DRIVER_EXEC_ERROR` (`exit_code == 13`), NOT `MERGE_CONFLICT`!
    bad_drv = tmp_path / ("bad_drv.cmd" if os.name == "nt" else "bad_drv.sh")
    if os.name == "nt":
        bad_drv.write_text("@echo off\r\necho driver crash 1>&2\r\nexit /b 127\r\n", encoding="utf-8")
    else:
        bad_drv.write_text("#!/bin/sh\necho driver crash >&2\nexit 127\n", encoding="utf-8")
        bad_drv.chmod(0o755)
    q_bad_drv = smq.SmardSemanticMergeQueue(linked_wt, target_branch="main", merge_driver="mergiraf", driver_binary=bad_drv)
    d_err = q_bad_drv.process_pr("pr-2")
    assert d_err.status == "DRIVER_EXEC_ERROR" and d_err.exit_code == 13

    # 3. `git_attestation_guard` MUST reject `ssh-rsa` in BOTH `allowed_signers` AND commit `SSHSIG`!
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None
    rsa_key = tmp_path / "synth_rsa"
    subprocess.run([ssh_keygen, "-t", "rsa", "-b", "3072", "-N", "", "-f", str(rsa_key), "-q"], check=True)
    rsa_pub = (tmp_path / "synth_rsa.pub").read_text(encoding="utf-8").strip()
    rsa_signers = f"dev {rsa_pub}\n"
    ok_rsa_as, err_rsa_as = git_guard.validate_ed25519_allowed_signers(rsa_signers)
    assert ok_rsa_as is False and "ssh-rsa" in err_rsa_as

    # Also sign a real Git commit using `synth_rsa` while `allowed_signers` holds a valid `ssh-ed25519` key -> MUST be rejected!
    ed_priv, ed_pub = _gen_synth_ssh_ed25519(tmp_path, "synth_ed_git")
    _ = ed_priv
    rsa_git = tmp_path / "rsa_git_repo"
    rsa_git.mkdir()
    subprocess.run(["git", "-C", str(rsa_git), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "user.name", "Tester"], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "gpg.format", "ssh"], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "commit.gpgsign", "true"], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "config", "user.signingkey", str(rsa_key)], check=True)
    (rsa_git / "x.py").write_bytes(b"X = 1\n")
    subprocess.run(["git", "-C", str(rsa_git), "add", "."], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "commit", "-m", "base"], check=True, capture_output=True)
    rsa_base = subprocess.run(["git", "-C", str(rsa_git), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    (rsa_git / "x.py").write_bytes(b"X = 2\n")
    subprocess.run(["git", "-C", str(rsa_git), "add", "."], check=True)
    subprocess.run(["git", "-C", str(rsa_git), "commit", "-m", "rsa signed commit"], check=True, capture_output=True)
    rsa_head = subprocess.run(["git", "-C", str(rsa_git), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    res_rsa_commit = git_guard.audit_commit_range(
        repo=rsa_git, base_ref=rsa_base, head_ref=rsa_head, allowed_signers_content=f"dev {ed_pub}\n"
    )
    assert res_rsa_commit.allowed is False and res_rsa_commit.exit_code == 1


# ============================================================================
# A8 & C11 — Span-Scoped SCIP Protobuf, Symlink Mode 120000, & Hardened MCP Tenuo Gateway
# ============================================================================
def test_a8_scip_span_scoped_zero_cross_contamination_decorator_alias_and_mode_120000(tmp_path: pathlib.Path) -> None:
    pyrefly_bin = shutil.which("pyrefly")
    repo = tmp_path / "scip_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)

    # Independent modules (`column.py` and `rain.py`) + cross-module `dev.py` / `runner.py` + `@t.no_type_check` on class method
    (repo / "column.py").write_bytes(b"class Column:\n    def width(self) -> int:\n        return 4\n")
    (repo / "rain.py").write_bytes(b"class Rain:\n    def rate(self) -> int:\n        return 9\n")
    (repo / "dev.py").write_bytes(b"class Sensor:\n    def calibrate(self) -> int:\n        return 100\n\ndef get_sensor() -> Sensor:\n    return Sensor()\n")
    (repo / "runner.py").write_bytes(
        b"import typing as t\nfrom dev import get_sensor\n\nclass Worker:\n    @t.no_type_check\n    def untyped_step(self) -> int:\n        return 0\n\ndef execute() -> int:\n    s = get_sensor()\n    return s.calibrate()\n"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "clean modules"], check=True, capture_output=True)

    sel = cp_guard.DeterministicScipContextSelector(
        repo,
        enable_scip_overlay=bool(pyrefly_bin),
        strict_scip=bool(pyrefly_bin),
        pyrefly_exe=pathlib.Path(pyrefly_bin) if pyrefly_bin else None,
    )
    ctx = sel.select_context()
    assert ctx.vcs_type == "git"
    # Independent modules MUST have ZERO spurious cross-file edges!
    assert list(ctx.graph_edges.get("column.py::Column", [])) == []
    assert list(ctx.graph_edges.get("rain.py::Rain", [])) == []
    # `@t.no_type_check` on class method MUST be detected via AST!
    assert any(ev.code == "no_type_check_decorator" and "runner.py" in ev.path for ev in ctx.security_events)
    if pyrefly_bin:
        # Receiver-inferred method call `s.calibrate()` across modules resolved via real protobuf SCIP!
        runner_targets = set(ctx.graph_edges.get("runner.py::execute", []))
        assert any(t.startswith("dev.py::") for t in runner_targets)

    # Git mode `120000` (symlink blob crafted via `git update-index --cacheinfo`) MUST be rejected pre-read on BOTH Windows & Linux!
    blob_sha = subprocess.run(
        ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
        input=b"../outside_secret.py",
        check=True,
        capture_output=True,
    ).stdout.decode("ascii").strip()
    subprocess.run(
        ["git", "-C", str(repo), "update-index", "--add", "--cacheinfo", f"120000,{blob_sha},sym_escape.py"],
        check=True,
    )
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "add git mode 120000"], check=True, capture_output=True)
    with pytest.raises(ValueError, match="120000|SYMLINK|FORBIDDEN"):
        cp_guard.DeterministicScipContextSelector(repo, enable_scip_overlay=False).select_context()


def test_c11_gateway_zero_pre_warrant_dns_redirect_hop_tenuo_hardlink_sigma_and_bounded_receipts(tmp_path: pathlib.Path) -> None:
    jail_dir = tmp_path / "workspace"
    (jail_dir / "src").mkdir(parents=True)
    (jail_dir / "src/a\u03c3.md").write_text("sigma-lower\n", encoding="utf-8")
    (jail_dir / "src/fi.md").write_text("plain-fi\n", encoding="utf-8")

    # Outside file hardlinked into `workspace/src/hardlinked.md` -> MUST be blocked on BOTH read AND write (without truncating target!)
    outside_secret = tmp_path / "outside_secret.md"
    outside_secret.write_text("TOP_SECRET_DO_NOT_TRUNCATE\n", encoding="utf-8")
    hl_inside = jail_dir / "src/hardlinked.md"
    os.link(outside_secret, hl_inside)

    jail = mcp_gw.NtfsRealpathJailV3(jail_dir)
    with pytest.raises(mcp_gw.PathIsolationViolation, match="Hardlink|hardlink"):
        jail.preflight_and_open_for_read("src/hardlinked.md")
    with pytest.raises(mcp_gw.PathIsolationViolation, match="Hardlink|hardlink"):
        jail.preflight_for_write("src/hardlinked.md")
    with pytest.raises(mcp_gw.PathIsolationViolation, match="Hardlink|hardlink"):
        jail.execute_handle_bound_write(["src", "hardlinked.md"], "/workspace/src/hardlinked.md", "OVERWRITTEN")
    assert outside_secret.read_text(encoding="utf-8") == "TOP_SECRET_DO_NOT_TRUNCATE\n"

    # Ligature `\ufb01` (`ﬁ.md`) MUST NOT silently conflate to `fi.md`, and Greek final sigma `aς.md` MUST NOT match `aσ.md`!
    with pytest.raises(mcp_gw.PathIsolationViolation):
        jail.preflight_and_open_for_read("src/\ufb01.md")
    with pytest.raises(mcp_gw.PathIsolationViolation):
        jail.preflight_and_open_for_read("src/a\u03c2.md")

    # Start two loopback servers: `app_a` (`api.alpha.example`) and `app_b` (`api.beta.example`)
    beta_hits = {"count": 0}

    class BetaHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            beta_hits["count"] += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"BETA_SECRET")

    beta_srv = ThreadingHTTPServer(("127.0.0.1", 0), BetaHandler)
    beta_port = beta_srv.server_address[1]
    threading.Thread(target=beta_srv.serve_forever, daemon=True).start()

    class AlphaHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/redir-same":
                self.send_response(302)
                self.send_header("Location", "/landed")
                self.end_headers()
                return
            if self.path == "/landed":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"landed":true}')
                return
            if self.path == "/redir-beta":
                self.send_response(302)
                self.send_header("Location", f"http://api.beta.example:{beta_port}/secret")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":1}')

    alpha_srv = ThreadingHTTPServer(("127.0.0.1", 0), AlphaHandler)
    alpha_port = alpha_srv.server_address[1]
    threading.Thread(target=alpha_srv.serve_forever, daemon=True).start()

    dns_queries: list[str] = []

    def _counting_resolver(hostname: str, _port: int) -> list[Any]:
        dns_queries.append(hostname)
        if hostname in {"api.alpha.example", "api.beta.example"}:
            return [ipaddress.ip_address("127.0.0.1")]
        return [ipaddress.ip_address("93.184.216.34")]

    try:
        # Gateway allowlists BOTH `api.alpha.example` and `api.beta.example`, while subagent's leaf Warrant is narrowed ONLY to `api.alpha.example`!
        ssrf_client = mcp_gw.PinnedSsrfClientV3(
            allowed_hosts=["api.alpha.example", "api.beta.example", "exfil.attacker.example"],
            allowed_ports=(alpha_port, beta_port, 443),
            resolver=_counting_resolver,
            _explicit_test_loopback_origins=[
                ("api.alpha.example", alpha_port),
                ("api.beta.example", beta_port),
            ],
        )

        # Direct `PinnedSsrfClientV3` benign 302 test: `follow_redirects=False` -> `302`, `follow_redirects=True` -> `200`!
        r_302 = ssrf_client.fetch(f"http://api.alpha.example:{alpha_port}/redir-same", follow_redirects=False)
        assert r_302.status_code == 302
        r_200 = ssrf_client.fetch(f"http://api.alpha.example:{alpha_port}/redir-same", follow_redirects=True)
        assert r_200.status_code == 200 and b'"landed":true' in r_200.content

        ec_priv = ec.generate_private_key(ec.SECP256R1())
        op_t = tenuo.SigningKey.generate()
        enf_t = tenuo.SigningKey.generate()
        h_t = tenuo.SigningKey.generate()

        root_w = (
            tenuo.Warrant.mint_builder()
            .capability("ping")
            .capability("read_file", path=tenuo.Subpath("/workspace", case_sensitive=False, allow_equal=True))
            .capability("http_fetch", url=tenuo.UrlSafe(allow_domains=["api.alpha.example", "api.beta.example"]))
            .holder(op_t.public_key)
            .ttl(300)
            .mint(op_t)
        )
        issuer = mcp_gw.GatewayIssuerBundle("https://mcp.smard.local", "smard-mcp-gateway-v3", ec_priv, op_t, enf_t, root_w)
        jwt_tok = issuer.mint_session_jwt(subject="sub-1", role="implementer", holder_public_key=h_t.public_key)
        # Subagent leaf warrant ONLY authorizes `api.alpha.example` (NOT `api.beta.example` and NOT `exfil.attacker.example`)!
        leaf_w, w_chain = issuer.grant_subagent_bound_warrant(
            holder_key=h_t,
            ntfs_subpath_scope="/workspace/src",
            allowed_url_domains=["api.alpha.example"],
        )

        engine = mcp_gw.DeterministicMcpGatewayEngineV3(
            jail_root=jail_dir,
            ssrf_client=ssrf_client,
            jwt_public_key=ec_priv.public_key(),
            trusted_tenuo_roots=[op_t.public_key],
            enforcer_key=enf_t,
            receipt_maxsize=8,
        )

        with mcp_gw.LiveMcpGatewayServerV3(engine) as gw:
            r_init = httpx.post(
                gw.mcp_url,
                headers={"Authorization": f"Bearer {jwt_tok}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert r_init.status_code == 200
            sid = r_init.headers["mcp-session-id"]

            # 1. Unauthorized URL `https://exfil.attacker.example/leak` MUST trigger ZERO DNS queries (`dns_queries` stays empty)!
            dns_queries.clear()
            exfil_args = {"url": "https://exfil.attacker.example/leak"}
            exfil_hdrs = {
                "Authorization": f"Bearer {jwt_tok}",
                "mcp-session-id": sid,
                **mcp_gw.build_tenuo_mcp_headers(leaf_w, "http_fetch", exfil_args, warrant_chain=w_chain),
            }
            r_exfil = httpx.post(
                gw.mcp_url,
                headers=exfil_hdrs,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "http_fetch", "arguments": exfil_args}},
            )
            assert r_exfil.status_code == 403
            assert dns_queries == [], f"Pre-Warrant DNS leak occurred: {dns_queries}"

            # 2. Benign same-origin 302 redirect on `api.alpha.example` succeeds (`200`)
            same_args = {"url": f"http://api.alpha.example:{alpha_port}/redir-same"}
            same_hdrs = {
                "Authorization": f"Bearer {jwt_tok}",
                "mcp-session-id": sid,
                **mcp_gw.build_tenuo_mcp_headers(leaf_w, "http_fetch", same_args, warrant_chain=w_chain),
            }
            r_same = httpx.post(
                gw.mcp_url,
                headers=same_hdrs,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "http_fetch", "arguments": same_args}},
            )
            assert r_same.status_code == 200

            # 3. Redirect from `api.alpha.example` -> `api.beta.example` (in gateway allowlist, but NOT in leaf Warrant!) MUST be blocked pre-DNS & pre-TCP!
            dns_queries.clear()
            cross_args = {"url": f"http://api.alpha.example:{alpha_port}/redir-beta"}
            cross_hdrs = {
                "Authorization": f"Bearer {jwt_tok}",
                "mcp-session-id": sid,
                **mcp_gw.build_tenuo_mcp_headers(leaf_w, "http_fetch", cross_args, warrant_chain=w_chain),
            }
            r_cross = httpx.post(
                gw.mcp_url,
                headers=cross_hdrs,
                json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "http_fetch", "arguments": cross_args}},
            )
            assert r_cross.status_code == 403
            assert "api.beta.example" not in dns_queries
            assert beta_hits["count"] == 0

            # 4. Bounded receipt ledger (`receipt_maxsize=16`): 25 distinct calls (>16) drain & verify every receipt with ZERO overflow!
            for i in range(25):
                rel_doc = f"src/doc_{i}.md"
                (jail_dir / rel_doc).write_text(f"item-{i}\n", encoding="utf-8")
                r_args = {"path": rel_doc}
                p_hdrs = {
                    "Authorization": f"Bearer {jwt_tok}",
                    "mcp-session-id": sid,
                    **mcp_gw.build_tenuo_mcp_headers(leaf_w, "read_file", r_args, warrant_chain=w_chain),
                }
                rp = httpx.post(
                    gw.mcp_url,
                    headers=p_hdrs,
                    json={"jsonrpc": "2.0", "id": 20 + i, "method": "tools/call", "params": {"name": "read_file", "arguments": r_args}},
                )
                assert rp.status_code == 200 and rp.json()["result"]["receiptOutcome"] == "allow"
            assert engine.runtime.receipt_overflows == 0
            assert list(engine.runtime.drain_receipts()) == []
    finally:
        beta_srv.shutdown()
        beta_srv.server_close()
        alpha_srv.shutdown()
        alpha_srv.server_close()
        _ = socket


def test_cr01_cr02_cr03_cr04_counter_review_regressions(tmp_path: pathlib.Path) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None

    # CR-04: Exact SSHSIG namespace parity across trust-policy, charter, ceremony script, and receipt
    tp_real = json.loads((PROTOCOL_DIR / "trust/trust-policy.json").read_text(encoding="utf-8"))
    ns_tcb = tp_real["trust_zones"]["zone_3_operator_sovereign"]["namespaces"]["tcb_release_manifest"]
    assert ns_tcb == "smard-tcb-release-manifest-v1"
    assert ns_tcb in (PROTOCOL_DIR / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    assert ns_tcb in (PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1").read_text(encoding="utf-8-sig")
    assert ns_tcb in (PROTOCOL_DIR / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    assert tp_real["trust_zones"]["zone_2_ephemeral_ci"]["predicate_type"] == va.DSSE_V2_PREDICATE_TYPE

    trusted = _copy_trusted_root(tmp_path, "trusted_cr")
    ci_priv = Ed25519PrivateKey.generate()
    tp_f = trusted / "protocol/trust/trust-policy.json"
    tp_d = json.loads(tp_f.read_text(encoding="utf-8"))
    tp_d["trust_zones"]["zone_2_ephemeral_ci"]["require_oidc_jwt"] = False
    tp_d["trust_zones"]["zone_2_ephemeral_ci"]["authorized_ci_ed25519_public_keys_hex"] = [
        ci_priv.public_key().public_bytes_raw().hex()
    ]
    tp_f.write_bytes((json.dumps(tp_d, indent=2) + "\n").encode("utf-8"))
    man_sha = _rebuild_temp_tcb_manifest(trusted)

    # Base repo containing PyO3 (`src/lib.rs` + `fast_mod.pyi`) AND `openapi.yaml`
    repo = tmp_path / "repo_cr"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev"], check=True)
    (repo / ".github").mkdir()
    (repo / ".github/CODEOWNERS").write_bytes(b"* @synth-owner\n")
    (repo / "pyrightconfig.json").write_bytes(b'{"include":["."]}\n')
    (repo / "src").mkdir()
    (repo / "src/lib.rs").write_bytes(b"#[pyfunction]\npub fn fast_id(x: u64) -> u64 { x }\n")
    (repo / "fast_mod.pyi").write_bytes(b"def fast_id(x: int) -> int: ...\n")
    (repo / "openapi.yaml").write_bytes(
        b"openapi: 3.0.3\ninfo:\n  title: T\n  version: '1.0'\npaths:\n  /ok:\n    get:\n      responses:\n        '200':\n          description: ok\n"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    def _make_dsse(commit_sha: str, tree_sha: str) -> pathlib.Path:
        p = tmp_path / f"dsse_{commit_sha[:8]}.json"
        p.write_bytes(
            va.create_dsse_ci_test_attestation(
                ci_private_key=ci_priv,
                repository="org/cr",
                base_commit_sha40=base_sha,
                git_commit_sha40=commit_sha,
                git_tree_sha40=tree_sha,
                policy_manifest_sha256=man_sha,
                exit_code=0,
                covered_executable_lines=0,
                executable_lines_modified=0,
                signer_zone="ephemeral_ci_oidc",
            )
        )
        return p

    # CR-01: PyO3 repo adding broken `src/broken.cjs` MUST NEVER receive free `analyzed_code_units` credit -> DENY!
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-cr01", base_sha], check=True, capture_output=True)
    (repo / "src/broken.cjs").write_bytes(b"const x = @@@ syntax error;\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "broken cjs"], check=True, capture_output=True)
    c1_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    c1_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    b_cr01 = beb.assemble_authenticated_pr_bundle(
        repo_root=repo, trusted_root=trusted, repository_slug="org/cr", base_ref=base_sha, candidate_ref=c1_sha, dsse_attestation_path=_make_dsse(c1_sha, c1_tree)
    )
    rc_cr01, _ = gk.verify_bundle_with_opa(json.dumps(b_cr01).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_cr01 == 1

    # CR-02: Deleting `openapi.yaml` and `fast_mod.pyi` (while `#[pyfunction]` remains in `src/lib.rs`) MUST fail closed -> DENY!
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-cr02", base_sha], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "rm", "openapi.yaml", "fast_mod.pyi"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "delete contracts"], check=True, capture_output=True)
    c2_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    c2_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    b_cr02 = beb.assemble_authenticated_pr_bundle(
        repo_root=repo, trusted_root=trusted, repository_slug="org/cr", base_ref=base_sha, candidate_ref=c2_sha, dsse_attestation_path=_make_dsse(c2_sha, c2_tree)
    )
    assert len(b_cr02["config_spec_mismatches"]) >= 1
    rc_cr02, _ = gk.verify_bundle_with_opa(json.dumps(b_cr02).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_cr02 == 1

    # CR-03: Clean nested PowerShell PR (`scripts/sub/clean.ps1`) -> ALLOW (`analyzed_code_units == 1`); unsafe `.ps1` -> `ast_anchor_drifts` & DENY!
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-cr03-ok", base_sha], check=True, capture_output=True)
    (repo / "scripts/sub").mkdir(parents=True)
    (repo / "scripts/sub/clean.ps1").write_text("function Get-Double { param([int]$N) return ($N * 2) }\n", encoding="utf-8-sig")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "clean ps1"], check=True, capture_output=True)
    c3_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    c3_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    b_cr03_ok = beb.assemble_authenticated_pr_bundle(
        repo_root=repo, trusted_root=trusted, repository_slug="org/cr", base_ref=base_sha, candidate_ref=c3_sha, dsse_attestation_path=_make_dsse(c3_sha, c3_tree)
    )
    assert b_cr03_ok["scanner_telemetry"]["analyzed_code_units"] == 1
    rc_cr03_ok, errs_cr03_ok = gk.verify_bundle_with_opa(json.dumps(b_cr03_ok).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_cr03_ok == 0 and errs_cr03_ok == [], f"Unexpected clean ps1 errors: {errs_cr03_ok} | scanner_errors={b_cr03_ok['scanner_errors']}"

    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-cr03-evil", base_sha], check=True, capture_output=True)
    (repo / "scripts/sub").mkdir(parents=True, exist_ok=True)
    (repo / "scripts/sub/evil.ps1").write_text("param([string]$Cmd)\nInvoke-Expression $Cmd\n", encoding="utf-8-sig")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "evil ps1"], check=True, capture_output=True)
    c4_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    c4_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    b_cr03_evil = beb.assemble_authenticated_pr_bundle(
        repo_root=repo, trusted_root=trusted, repository_slug="org/cr", base_ref=base_sha, candidate_ref=c4_sha, dsse_attestation_path=_make_dsse(c4_sha, c4_tree)
    )
    assert any("UNSAFE_DYNAMIC_SINK" in d for d in b_cr03_evil["ast_anchor_drifts"]), b_cr03_evil["ast_anchor_drifts"]
    rc_cr03_evil, _ = gk.verify_bundle_with_opa(json.dumps(b_cr03_evil).encode("utf-8"), trusted_root=trusted, opa_bin=opa_bin)
    assert rc_cr03_evil == 1
