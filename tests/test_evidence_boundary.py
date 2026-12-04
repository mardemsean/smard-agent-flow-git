"""
Trust-Boundary, Complete TCB Manifest, Detached OpenSSH Signature, DSSE Receipt,
and Authenticated Bundle Assembler Tests (tests/test_evidence_boundary.py).

Uses exclusively synthetic temporary keys in `tmp_path` — never touches or represents
the Operator's real identity or ceremony script.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import build_evidence_bundle as beb  # noqa: E402
import smard_gatekeeper as gk  # noqa: E402
import verify_attestation as va  # noqa: E402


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


def _make_dsse_envelope(
    ci_priv: Ed25519PrivateKey,
    commit_sha40: str,
    tree_sha40: str,
    *,
    exit_code: int = 0,
    signer_zone: str = "ephemeral_ci_oidc",
) -> bytes:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "candidate-tree", "digest": {"sha1": commit_sha40}}],
        "predicateType": "https://witness.dev/attestations/command-run/v0.1",
        "predicate": {
            "git_commit_sha40": commit_sha40,
            "git_tree_sha40": tree_sha40,
            "signer_zone": signer_zone,
            "exit_code": exit_code,
        },
    }
    payload_raw = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")
    pae = va.dsse_pae("application/vnd.in-toto+json", payload_raw)
    sig = ci_priv.sign(pae)
    raw_pub = ci_priv.public_key().public_bytes_raw()
    kid = hashlib.sha256(raw_pub).hexdigest()
    env = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(payload_raw).decode("ascii"),
        "signatures": [{"keyid": kid, "sig": base64.b64encode(sig).decode("ascii")}],
    }
    return json.dumps(env).encode("utf-8")


def _generate_synthetic_openssh_ed25519_keypair(tmp_dir: pathlib.Path, name: str) -> tuple[pathlib.Path, str]:
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None, "ssh-keygen required"
    key_file = tmp_dir / name
    subprocess.run(
        [ssh_keygen, "-t", "ed25519", "-N", "", "-C", f"synthetic-{name}", "-f", str(key_file), "-q"],
        check=True,
    )
    pub_line = (tmp_dir / f"{name}.pub").read_text(encoding="utf-8").strip()
    return key_file, pub_line


def _sign_openssh_detached(priv_key_path: pathlib.Path, namespace: str, message: bytes, tmp_dir: pathlib.Path) -> str:
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None
    msg_p = tmp_dir / "to_sign.bin"
    msg_p.write_bytes(message)
    sig_p = tmp_dir / "to_sign.bin.sig"
    if sig_p.exists():
        sig_p.unlink()
    subprocess.run(
        [ssh_keygen, "-Y", "sign", "-f", str(priv_key_path), "-n", namespace, str(msg_p)],
        check=True,
        capture_output=True,
    )
    return sig_p.read_text(encoding="utf-8")


def test_tcb_release_manifest_verifies_current_worktree_and_blocks_ratified_without_sig(tmp_path: pathlib.Path) -> None:
    res = va.verify_tcb_release_manifest(REPO_ROOT, require_operator_signature=False)
    assert res.ok is True, f"TCB manifest failed: {res.errors}"
    assert res.ratification_state == "awaiting response"
    assert res.signature_verified is False
    assert res.verified_files >= 15

    # Requiring ratification on the awaiting-response proposal MUST fail closed!
    res_strict = va.verify_tcb_release_manifest(REPO_ROOT, require_operator_signature=True)
    assert res_strict.ok is False
    assert any("ERR_MISSING_DETACHED_OPERATOR_SIGNATURE" in e for e in res_strict.errors)


def test_openssh_detached_signature_pure_verifier_and_namespace_isolation(tmp_path: pathlib.Path) -> None:
    priv_a, pub_a = _generate_synthetic_openssh_ed25519_keypair(tmp_path, "synth_root_a")
    priv_b, _pub_b = _generate_synthetic_openssh_ed25519_keypair(tmp_path, "synth_untrusted_b")

    payload = b'{"manifest":"synthetic-test-payload-v1"}'
    sig_pem = _sign_openssh_detached(priv_a, "smard-protocol-ratification-v1", payload, tmp_path)

    # Positive control: authorized key + exact namespace + unmodified bytes -> verified=True
    ok_res = va.verify_openssh_detached_signature(
        message_bytes=payload,
        signature_pem=sig_pem,
        expected_namespace="smard-protocol-ratification-v1",
        authorized_openssh_pubkeys=[pub_a],
        principal_name="operator_sovereign",
    )
    assert ok_res["verified"] is True

    # Negative control 1: tampered payload byte -> rejected
    bad_msg = va.verify_openssh_detached_signature(
        message_bytes=payload + b" ",
        signature_pem=sig_pem,
        expected_namespace="smard-protocol-ratification-v1",
        authorized_openssh_pubkeys=[pub_a],
    )
    assert bad_msg["verified"] is False
    assert "ERR_INVALID_ED25519_SIGNATURE" in bad_msg["error"]

    # Negative control 2: wrong namespace (`git` commit sig replayed as ratification sig) -> rejected
    bad_ns = va.verify_openssh_detached_signature(
        message_bytes=payload,
        signature_pem=sig_pem,
        expected_namespace="git",
        authorized_openssh_pubkeys=[pub_a],
    )
    assert bad_ns["verified"] is False
    assert "ERR_SSHSIG_NAMESPACE_MISMATCH" in bad_ns["error"]

    # Negative control 3: untrusted signer key -> rejected
    sig_b = _sign_openssh_detached(priv_b, "smard-protocol-ratification-v1", payload, tmp_path)
    bad_key = va.verify_openssh_detached_signature(
        message_bytes=payload,
        signature_pem=sig_b,
        expected_namespace="smard-protocol-ratification-v1",
        authorized_openssh_pubkeys=[pub_a],
    )
    assert bad_key["verified"] is False
    assert "ERR_UNTRUSTED_SIGNER_KEY" in bad_key["error"]


def test_authenticated_bundle_assembler_and_git_cross_verification_closes_f01(tmp_path: pathlib.Path) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None, "OPA v1.23.0 binary required via SMARD_OPA_BIN or PATH"

    # Set up isolated trusted-root copy with synthetic CI key & segregated synthetic sovereign/root keys
    trusted = tmp_path / "trusted_base"
    shutil.copytree(REPO_ROOT / "protocol", trusted / "protocol")
    shutil.copytree(REPO_ROOT / ".github", trusted / ".github")
    trusted.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / ".gitattributes", trusted / ".gitattributes")
    shutil.copytree(REPO_ROOT / "tests", trusted / "tests")
    _make_writable_tree(trusted)

    synth_op_priv, synth_op_pub = _generate_synthetic_openssh_ed25519_keypair(tmp_path, "synth_sovereign")
    synth_root_priv, synth_root_pub = _generate_synthetic_openssh_ed25519_keypair(tmp_path, "synth_root_pol")
    ci_priv = Ed25519PrivateKey.generate()
    ci_pub_hex = ci_priv.public_key().public_bytes_raw().hex()

    tp_path = trusted / "protocol/trust/trust-policy.json"
    tp_obj = json.loads(tp_path.read_text(encoding="utf-8"))
    tp_obj["trust_zones"]["zone_3_operator_sovereign"]["authorized_public_keys_openssh"] = [synth_op_pub]
    tp_obj["trust_zones"]["zone_3_operator_sovereign"]["authorized_root_policy_keys_openssh"] = [synth_root_pub]
    tp_obj["trust_zones"]["zone_2_ephemeral_ci"]["require_oidc_jwt"] = False
    tp_obj["trust_zones"]["zone_2_ephemeral_ci"]["authorized_ci_ed25519_public_keys_hex"] = [ci_pub_hex]
    tp_path.write_bytes((json.dumps(tp_obj, indent=2) + "\n").encode("utf-8"))

    # Re-sync synthetic trusted_base manifest so TCB manifest verification passes
    man_path = trusted / "protocol/release-manifest.json"
    man_obj = json.loads(man_path.read_text(encoding="utf-8"))
    man_obj["tcb_files"]["protocol/trust/trust-policy.json"] = va.compute_exact_file_record(tp_path)
    man_path.write_bytes((json.dumps(man_obj, indent=2) + "\n").encode("utf-8"))
    man_sha = hashlib.sha256(man_path.read_bytes()).hexdigest()

    # Build isolated candidate Git repository with base commit and PR commit
    cand_repo = tmp_path / "cand_repo"
    cand_repo.mkdir()
    subprocess.run(["git", "-C", str(cand_repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(cand_repo), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "config", "user.email", "dev@example.org"], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "config", "user.name", "Dev"], check=True)
    (cand_repo / "src").mkdir()
    (cand_repo / "src/calc.py").write_bytes(b"def add(a: int, b: int) -> int:\n    return a + b\n")
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    subprocess.run(["git", "-C", str(cand_repo), "checkout", "-b", "feat/mul"], check=True, capture_output=True)
    (cand_repo / "src/calc.py").write_bytes(
        b"def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n"
    )
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "add mul"], check=True, capture_output=True)
    cand_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    cand_tree = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()

    dsse_file = tmp_path / "pytest.intoto.json"
    dsse_file.write_bytes(
        va.create_dsse_ci_test_attestation(
            ci_private_key=ci_priv,
            repository="org/cand",
            base_commit_sha40=base_sha,
            git_commit_sha40=cand_sha,
            git_tree_sha40=cand_tree,
            policy_manifest_sha256=man_sha,
            exit_code=0,
            covered_executable_lines=2,
            executable_lines_modified=2,
            signer_zone="ephemeral_ci_oidc",
        )
    )

    # 1. Assemble authenticated bundle for non-protected code PR -> ALLOW (exit 0)
    bundle_ok = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=cand_sha,
        dsse_attestation_path=dsse_file,
    )
    rc_ok, errs_ok = gk.verify_bundle_with_opa(
        json.dumps(bundle_ok).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_ok == 0 and errs_ok == [], f"Unexpected errors: {errs_ok}"

    # 2. Forged F01 self-declared bundle targeting nonexistent `deadbeef...` commit -> DENY!
    forged = dict(bundle_ok)
    forged["candidate_tree_commit_sha40"] = "deadbeef" * 5
    forged["bundle_provenance"] = {
        **bundle_ok["bundle_provenance"],
        "candidate_commit_sha40": "deadbeef" * 5,
    }
    forged["test_attestation"] = {
        **bundle_ok["test_attestation"],
        "git_commit_sha40": "deadbeef" * 5,
    }
    rc_forged, errs_forged = gk.verify_bundle_with_opa(
        json.dumps(forged).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_forged == 1
    assert any("ERR_UNKNOWN_GIT_COMMIT" in e for e in errs_forged)

    # 3. Protected path modification without detached root signature -> DENY; replay -> DENY; purpose-separated -> ALLOW
    (cand_repo / ".github/workflows").mkdir(parents=True)
    (cand_repo / ".github/workflows/check.yml").write_bytes(
        b"name: ci\non: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n"
    )
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "touch workflow"], check=True, capture_output=True)
    prot_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    prot_tree = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    dsse_prot = tmp_path / "prot.intoto.json"
    dsse_prot.write_bytes(
        va.create_dsse_ci_test_attestation(
            ci_private_key=ci_priv,
            repository="org/cand",
            base_commit_sha40=base_sha,
            git_commit_sha40=prot_sha,
            git_tree_sha40=prot_tree,
            policy_manifest_sha256=man_sha,
            exit_code=0,
            covered_executable_lines=2,
            executable_lines_modified=2,
            signer_zone="ephemeral_ci_oidc",
        )
    )

    bundle_unsigned_prot = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=prot_sha,
        dsse_attestation_path=dsse_prot,
    )
    rc_up, errs_up = gk.verify_bundle_with_opa(
        json.dumps(bundle_unsigned_prot).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_up == 1
    assert any("ERR_PROTECTED_POLICY_PATH" in e for e in errs_up)
    assert any("ERR_MISSING_HUMAN_RATIFICATION" in e for e in errs_up)

    # Sign purpose-bound PR ratification message (`smard-pr-ratification-v1`)
    rat_msg = beb.build_sovereign_binding_message(
        purpose=beb.PR_RATIFICATION_PURPOSE,
        repository_slug="org/cand",
        base_sha40=base_sha,
        cand_sha40=prot_sha,
        cand_tree_sha40=prot_tree,
        policy_manifest_sha256=man_sha,
    )
    rat_sig_txt = _sign_openssh_detached(synth_op_priv, "smard-pr-ratification-v1", rat_msg, tmp_path)
    rat_sig_file = tmp_path / "rat.sig"
    rat_sig_file.write_text(rat_sig_txt, encoding="utf-8")

    # Negative replay check: replaying PR ratification signature as root-policy override MUST FAIL!
    bundle_replayed = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=prot_sha,
        dsse_attestation_path=dsse_prot,
        ratification_sig_path=rat_sig_file,
        root_policy_sig_path=rat_sig_file,
    )
    assert bundle_replayed["root_policy_key_signed"] is False
    assert any("ERR_SSHSIG_NAMESPACE_MISMATCH" in e for e in bundle_replayed["scanner_errors"])

    # Positive control: distinct purpose + namespace + segregated root policy key -> ALLOW
    root_msg = beb.build_sovereign_binding_message(
        purpose=beb.ROOT_POLICY_OVERRIDE_PURPOSE,
        repository_slug="org/cand",
        base_sha40=base_sha,
        cand_sha40=prot_sha,
        cand_tree_sha40=prot_tree,
        policy_manifest_sha256=man_sha,
    )
    root_sig_txt = _sign_openssh_detached(synth_root_priv, "smard-root-policy-override-v1", root_msg, tmp_path)
    root_sig_file = tmp_path / "root_pol.sig"
    root_sig_file.write_text(root_sig_txt, encoding="utf-8")

    bundle_signed_prot = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=prot_sha,
        dsse_attestation_path=dsse_prot,
        ratification_sig_path=rat_sig_file,
        root_policy_sig_path=root_sig_file,
    )
    rc_sp, errs_sp = gk.verify_bundle_with_opa(
        json.dumps(bundle_signed_prot).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_sp == 0 and errs_sp == [], f"Unexpected errors: {errs_sp} | scanner_errors={bundle_signed_prot.get('scanner_errors')}"
