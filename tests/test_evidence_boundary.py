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
import pathlib
import shutil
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

    # Set up isolated trusted-root copy with synthetic CI key & synthetic sovereign key for boundary testing
    trusted = tmp_path / "trusted_base"
    shutil.copytree(REPO_ROOT / "protocol", trusted / "protocol")
    shutil.copytree(REPO_ROOT / ".github", trusted / ".github")
    shutil.copy2(REPO_ROOT / ".gitattributes", trusted / ".gitattributes")
    shutil.copytree(REPO_ROOT / "tests", trusted / "tests")

    synth_op_priv, synth_op_pub = _generate_synthetic_openssh_ed25519_keypair(tmp_path, "synth_sovereign")
    ci_priv = Ed25519PrivateKey.generate()
    ci_pub_hex = ci_priv.public_key().public_bytes_raw().hex()

    tp_path = trusted / "protocol/trust/trust-policy.json"
    tp_obj = json.loads(tp_path.read_text(encoding="utf-8"))
    tp_obj["trust_zones"]["zone_3_operator_sovereign"]["authorized_public_keys_openssh"] = [synth_op_pub]
    tp_obj["trust_zones"]["zone_2_ephemeral_ci"]["authorized_ci_ed25519_public_keys_hex"] = [ci_pub_hex]
    tp_path.write_text(json.dumps(tp_obj, indent=2) + "\n", encoding="utf-8")

    # Re-sync synthetic trusted_base manifest so TCB manifest verification passes
    man_path = trusted / "protocol/release-manifest.json"
    man_obj = json.loads(man_path.read_text(encoding="utf-8"))
    man_obj["tcb_files"]["protocol/trust/trust-policy.json"] = va.compute_exact_file_record(tp_path)
    man_path.write_text(json.dumps(man_obj, indent=2) + "\n", encoding="utf-8")

    # Build isolated candidate Git repository with base commit and PR commit
    cand_repo = tmp_path / "cand_repo"
    cand_repo.mkdir()
    subprocess.run(["git", "-C", str(cand_repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(cand_repo), "config", "user.email", "dev@example.org"], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "config", "user.name", "Dev"], check=True)
    (cand_repo / "src").mkdir()
    (cand_repo / "src/calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    subprocess.run(["git", "-C", str(cand_repo), "checkout", "-b", "feat/mul"], check=True, capture_output=True)
    (cand_repo / "src/calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "add mul"], check=True, capture_output=True)
    cand_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    cand_tree = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()

    dsse_file = tmp_path / "pytest.intoto.json"
    dsse_file.write_bytes(_make_dsse_envelope(ci_priv, cand_sha, cand_tree, exit_code=0))

    # 1. Assemble authenticated bundle for non-protected code PR -> ALLOW (exit 0)
    bundle_ok = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=cand_sha,
        dsse_attestation_path=dsse_file,
        covered_executable_lines=2,
        executable_lines_modified=2,
    )
    rc_ok, errs_ok = gk.verify_bundle_with_opa(
        json.dumps(bundle_ok).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_ok == 0 and errs_ok == []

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

    # 3. Protected path modification without detached root signature -> DENY; with detached signature -> ALLOW
    (cand_repo / ".github/workflows").mkdir(parents=True)
    (cand_repo / ".github/workflows/check.yml").write_text(
        "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(cand_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(cand_repo), "commit", "-m", "touch workflow"], check=True, capture_output=True)
    prot_sha = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    prot_tree = subprocess.run(["git", "-C", str(cand_repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    dsse_prot = tmp_path / "prot.intoto.json"
    dsse_prot.write_bytes(_make_dsse_envelope(ci_priv, prot_sha, prot_tree, exit_code=0))

    bundle_unsigned_prot = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=prot_sha,
        dsse_attestation_path=dsse_prot,
        covered_executable_lines=2,
        executable_lines_modified=2,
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

    # Sign exact binding message with synthetic sovereign key -> ALLOW
    man_sha = hashlib.sha256(man_path.read_bytes()).hexdigest()
    binding_msg = json.dumps(
        {
            "protocol": "SMARD-DETERMINISTIC-PROTOCOL-v1.0",
            "repository": "org/cand",
            "base_commit_sha40": base_sha,
            "candidate_commit_sha40": prot_sha,
            "candidate_tree_sha40": prot_tree,
            "policy_manifest_sha256": man_sha,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    sig_txt = _sign_openssh_detached(synth_op_priv, "smard-protocol-ratification-v1", binding_msg, tmp_path)
    sig_file = tmp_path / "rat.sig"
    sig_file.write_text(sig_txt, encoding="utf-8")

    bundle_signed_prot = beb.assemble_authenticated_pr_bundle(
        repo_root=cand_repo,
        trusted_root=trusted,
        repository_slug="org/cand",
        base_ref=base_sha,
        candidate_ref=prot_sha,
        dsse_attestation_path=dsse_prot,
        ratification_sig_path=sig_file,
        root_policy_sig_path=sig_file,
        covered_executable_lines=2,
        executable_lines_modified=2,
    )
    rc_sp, errs_sp = gk.verify_bundle_with_opa(
        json.dumps(bundle_signed_prot).encode("utf-8"),
        trusted_root=trusted,
        opa_bin=opa_bin,
        repo_root=cand_repo,
        base_ref=base_sha,
    )
    assert rc_sp == 0 and errs_sp == []
