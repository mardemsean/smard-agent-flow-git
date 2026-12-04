#!/usr/bin/env python3
"""
Cryptographic Attestation, Detached OpenSSH Signature, DSSE v2 Witness Receipt,
and Closed-Set TCB Release Manifest Verifier (protocol/verify_attestation.py).

Remediated invariants (A1 + A2 + Section 4 Manifest/Receipt/Encoding Residuals):
1. Pure-cryptography verification (zero shell/length-64 fallback):
   - Verifies OpenSSH `SSHSIG` v1 Ed25519 detached signatures with mandatory purpose-separated
     namespaces (`tcb_release_manifest`, `ratification_receipt`, `pr_ratification`, `root_policy_override`).
   - Verifies Zone-2 DSSE (`application/vnd.in-toto+json`) test execution envelopes against
     pinned Zone-2 CI Ed25519 public keys (plus optional GitHub Actions OIDC JWT verification
     when `require_oidc_jwt=True`), rejecting empty `subject` arrays, enforcing commit/tree/repo/base/
     manifest/step/argv/test_summary/diff_coverage bindings when `require_v2_claims=True`, and
     reporting honest `signer_zone` (`"ephemeral_ci_oidc"` vs `"zone2_pinned_ci_key"`).
2. Closed-set TCB Release Manifest verification (`protocol/release-manifest.json`):
   - Enforces strict UTF-8 decoding in `compute_exact_file_record` (`INVALID-UTF8` on malformed bytes).
   - Enforces `MANDATORY_TCB_PATHS` (including `protocol/pwsh-ast.lock.json` and all 6 guards),
     `toolchain_lock_sha256` parity, 0-byte `.gitkeep` verification, symlink/NTFS-junction rejection
     on every segment across `("protocol", ".github", "tests", "policy", "policies")`, and closed-set
     unmanifested-file detection across all governed directories.
3. Hardened ratification receipt state parser:
   - Rejects unclosed HTML comments (`<!--`), forbids `**State:**` or `**State of the response:**`
     inside HTML comments, and requires exact single-occurrence anchored fields in their canonical sections.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SSHSIG_ARMOR_HEADER = "-----BEGIN SSH SIGNATURE-----"
SSHSIG_ARMOR_FOOTER = "-----END SSH SIGNATURE-----"
SSHSIG_MAGIC = b"SSHSIG"
SSHSIG_VERSION = 1

DSSE_V2_PREDICATE_TYPE = "https://smard.protocol/attestations/ci-test-execution/v2"

MANDATORY_TCB_PATHS: frozenset[str] = frozenset({
    ".gitattributes",
    ".github/CODEOWNERS",
    ".github/workflows/smard-gate.yml",
    "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
    "protocol/Sign-SmardDeterministicProtocol.ps1",
    "protocol/Invoke-SmardPwshAstGate.ps1",
    "protocol/pwsh-ast.lock.json",
    "protocol/toolchain.lock.json",
    "protocol/trust/trust-policy.json",
    "protocol/verify_attestation.py",
    "protocol/smard_gatekeeper.py",
    "protocol/build_evidence_bundle.py",
    "protocol/policy/capabilities.hermetic.json",
    "protocol/policy/smard_pr_bundle_2020_12.schema.json",
    "protocol/policy/smard_pr_gate.rego",
    "protocol/guards/gha_workflow_guard.py",
    "protocol/guards/contract_guard.py",
    "protocol/guards/git_attestation_guard.py",
    "protocol/guards/semantic_merge_queue.py",
    "protocol/guards/context_provenance.py",
    "protocol/guards/mcp_tenuo_gateway.py",
})

GOVERNED_TCB_SCAN_DIRS: tuple[str, ...] = ("protocol", ".github", "tests", "policy", "policies")


def _strip_win32_verbatim(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def compute_exact_file_record(path: pathlib.Path) -> dict[str, Any]:
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
        enc = "UTF-16-OR-UTF-32-FORBIDDEN"
    else:
        body = raw[3:] if has_bom else raw
        try:
            body.decode("utf-8", errors="strict")
            enc = "UTF-8-BOM" if has_bom else "UTF-8"
        except UnicodeDecodeError:
            enc = "INVALID-UTF8"

    crlf_count = raw.count(b"\r\n")
    lf_only_count = raw.count(b"\n") - crlf_count
    if crlf_count > 0 and lf_only_count == 0:
        eol = "CRLF"
    elif lf_only_count > 0 and crlf_count == 0:
        eol = "LF"
    elif crlf_count == 0 and lf_only_count == 0:
        eol = "NONE"
    else:
        eol = "MIXED"
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "encoding": enc,
        "eol": eol,
    }


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH wire string length")
    (length,) = struct.unpack(">I", buf[offset : offset + 4])
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated SSH wire string payload")
    return buf[offset : offset + length], offset + length


def _write_ssh_string(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def parse_openssh_ed25519_public_key(openssh_line: str) -> tuple[Ed25519PublicKey, bytes, str]:
    """Parse `'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... [comment]'` and return `(pub_obj, raw32, fingerprint_sha256_hex)`."""
    parts = openssh_line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("Unsupported or malformed OpenSSH Ed25519 public key line")
    blob = base64.b64decode(parts[1], validate=True)
    ktype, off = _read_ssh_string(blob, 0)
    if ktype != b"ssh-ed25519":
        raise ValueError(f"Unexpected SSH key type inside blob: {ktype!r}")
    raw32, off = _read_ssh_string(blob, off)
    if off != len(blob) or len(raw32) != 32:
        raise ValueError("Malformed Ed25519 32-byte public key blob")
    fp_hex = hashlib.sha256(blob).hexdigest()
    return Ed25519PublicKey.from_public_bytes(raw32), raw32, fp_hex


def verify_openssh_detached_signature(
    *,
    message_bytes: bytes,
    signature_pem: str,
    expected_namespace: str,
    authorized_openssh_pubkeys: list[str],
    principal_name: str = "operator_sovereign",
    cross_check_ssh_keygen: bool = True,
) -> dict[str, Any]:
    """
    Verify an OpenSSH `SSHSIG` v1 Ed25519 detached signature over `message_bytes`
    against `authorized_openssh_pubkeys` and `expected_namespace`.
    """
    if not expected_namespace or not expected_namespace.strip():
        raise ValueError("ERR_EMPTY_SSH_NAMESPACE: expected_namespace must be non-empty")
    if not authorized_openssh_pubkeys:
        return {
            "verified": False,
            "error": "ERR_NO_AUTHORIZED_OPERATOR_KEYS: No sovereign OpenSSH Ed25519 public keys pinned in trust policy.",
        }

    lines = [ln.strip() for ln in signature_pem.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != SSHSIG_ARMOR_HEADER or lines[-1] != SSHSIG_ARMOR_FOOTER:
        return {"verified": False, "error": "ERR_MALFORMED_SSHSIG_ARMOR: Invalid SSH signature armor framing."}

    try:
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_BASE64: {exc}"}

    if len(blob) < 10 or blob[:6] != SSHSIG_MAGIC:
        return {"verified": False, "error": "ERR_INVALID_SSHSIG_MAGIC: Missing SSHSIG header."}
    (version,) = struct.unpack(">I", blob[6:10])
    if version != SSHSIG_VERSION:
        return {"verified": False, "error": f"ERR_UNSUPPORTED_SSHSIG_VERSION: {version}"}

    try:
        pubkey_blob, off = _read_ssh_string(blob, 10)
        namespace_bytes, off = _read_ssh_string(blob, off)
        _reserved, off = _read_ssh_string(blob, off)
        hash_alg_bytes, off = _read_ssh_string(blob, off)
        sig_struct, off = _read_ssh_string(blob, off)
        if off != len(blob):
            return {"verified": False, "error": "ERR_TRAILING_SSHSIG_BYTES: Trailing bytes in SSHSIG blob."}

        pk_type, pk_off = _read_ssh_string(pubkey_blob, 0)
        pk_raw32, pk_off = _read_ssh_string(pubkey_blob, pk_off)
        if pk_type != b"ssh-ed25519" or pk_off != len(pubkey_blob) or len(pk_raw32) != 32:
            return {"verified": False, "error": "ERR_UNSUPPORTED_SSHSIG_KEYTYPE: Only ssh-ed25519 is accepted."}

        sig_type, s_off = _read_ssh_string(sig_struct, 0)
        sig_raw64, s_off = _read_ssh_string(sig_struct, s_off)
        if sig_type != b"ssh-ed25519" or s_off != len(sig_struct) or len(sig_raw64) != 64:
            return {"verified": False, "error": "ERR_MALFORMED_ED25519_SIG_BLOB: Expected 64-byte ssh-ed25519 signature."}
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_WIRE: {exc}"}

    try:
        ns_str = namespace_bytes.decode("utf-8")
        hash_alg = hash_alg_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_TEXT: {exc}"}

    if ns_str != expected_namespace:
        return {
            "verified": False,
            "error": f"ERR_SSHSIG_NAMESPACE_MISMATCH: got {ns_str!r}, expected {expected_namespace!r}",
        }

    if hash_alg == "sha512":
        msg_digest = hashlib.sha512(message_bytes).digest()
    elif hash_alg == "sha256":
        msg_digest = hashlib.sha256(message_bytes).digest()
    else:
        return {"verified": False, "error": f"ERR_UNSUPPORTED_SSHSIG_HASH: {hash_alg!r}"}

    allowed_map: dict[bytes, tuple[Ed25519PublicKey, str, str]] = {}
    try:
        for entry in authorized_openssh_pubkeys:
            pub_obj, raw32, fp_hex = parse_openssh_ed25519_public_key(entry)
            allowed_map[raw32] = (pub_obj, fp_hex, entry.strip())
    except Exception as exc:
        return {"verified": False, "error": f"ERR_INVALID_TRUST_POLICY_PUBKEY: {exc}"}

    if pk_raw32 not in allowed_map:
        return {"verified": False, "error": "ERR_UNTRUSTED_SIGNER_KEY: Signer public key is not in authorized roots."}

    pub_obj, fp_hex, matched_openssh_line = allowed_map[pk_raw32]
    signed_data = (
        SSHSIG_MAGIC
        + _write_ssh_string(namespace_bytes)
        + _write_ssh_string(b"")
        + _write_ssh_string(hash_alg_bytes)
        + _write_ssh_string(msg_digest)
    )

    try:
        pub_obj.verify(sig_raw64, signed_data)
    except InvalidSignature:
        return {"verified": False, "error": "ERR_INVALID_ED25519_SIGNATURE: Cryptographic verification failed."}

    if cross_check_ssh_keygen:
        ssh_keygen = shutil.which("ssh-keygen")
        if ssh_keygen:
            with tempfile.TemporaryDirectory(prefix="smard_sshsig_") as td:
                td_path = pathlib.Path(td)
                allowed_file = td_path / "allowed_signers"
                sig_file = td_path / "payload.sig"
                msg_file = td_path / "payload.bin"
                allowed_file.write_text(
                    f'{principal_name} namespaces="{expected_namespace}" {matched_openssh_line}\n',
                    encoding="utf-8",
                )
                sig_file.write_text(signature_pem, encoding="utf-8")
                msg_file.write_bytes(message_bytes)
                with msg_file.open("rb") as stdin_f:
                    proc = subprocess.run(
                        [
                            ssh_keygen,
                            "-Y",
                            "verify",
                            "-f",
                            str(allowed_file),
                            "-I",
                            principal_name,
                            "-n",
                            expected_namespace,
                            "-s",
                            str(sig_file),
                        ],
                        stdin=stdin_f,
                        capture_output=True,
                        check=False,
                    )
                if proc.returncode != 0:
                    err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
                    return {
                        "verified": False,
                        "error": f"ERR_SSH_KEYGEN_VERIFY_MISMATCH: {err_txt}",
                    }

    return {
        "verified": True,
        "signer_role": principal_name,
        "namespace": ns_str,
        "signature_fingerprint_sha256": fp_hex,
        "signed_payload_sha256": hashlib.sha256(message_bytes).hexdigest(),
    }


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Dead Simple Signing Envelope (DSSE v1) Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def create_dsse_ci_test_attestation(
    *,
    ci_private_key: Ed25519PrivateKey,
    repository: str,
    base_commit_sha40: str,
    git_commit_sha40: str,
    git_tree_sha40: str,
    policy_manifest_sha256: str,
    exit_code: int,
    step_name: str = "ci-pytest-gate",
    command_argv: list[str] | None = None,
    tests_collected: int = 1,
    tests_passed: int = 1,
    tests_failed: int = 0,
    tests_skipped: int = 0,
    covered_executable_lines: int = 0,
    executable_lines_modified: int = 0,
    signer_zone: str = "zone2_pinned_ci_key",
    oidc_jwt: str | None = None,
) -> bytes:
    """Create a signed Zone-2 DSSE v2 `in-toto` CI test & diff-coverage attestation."""
    raw_pub = ci_private_key.public_key().public_bytes_raw()
    key_id = hashlib.sha256(raw_pub).hexdigest()
    pred: dict[str, Any] = {
        "repository": repository,
        "base_commit_sha40": base_commit_sha40.lower(),
        "git_commit_sha40": git_commit_sha40.lower(),
        "git_tree_sha40": git_tree_sha40.lower(),
        "policy_manifest_sha256": policy_manifest_sha256.lower(),
        "signer_zone": signer_zone,
        "step_name": step_name,
        "command_argv": list(command_argv or ["pytest", "-v"]),
        "exit_code": int(exit_code),
        "test_summary": {
            "collected": int(tests_collected),
            "passed": int(tests_passed),
            "failed": int(tests_failed),
            "skipped": int(tests_skipped),
        },
        "diff_coverage": {
            "covered_executable_lines": int(covered_executable_lines),
            "executable_lines_modified": int(executable_lines_modified),
        },
    }
    if oidc_jwt is not None:
        pred["oidc_jwt"] = oidc_jwt

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"git+commit:{git_commit_sha40.lower()}",
                "digest": {
                    "sha1": git_commit_sha40.lower(),
                    "gitTree": git_tree_sha40.lower(),
                },
            }
        ],
        "predicateType": DSSE_V2_PREDICATE_TYPE,
        "predicate": pred,
    }
    payload_raw = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_type = "application/vnd.in-toto+json"
    sig = ci_private_key.sign(dsse_pae(payload_type, payload_raw))
    envelope = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_raw).decode("ascii"),
        "signatures": [{"keyid": key_id, "sig": base64.b64encode(sig).decode("ascii")}],
    }
    return json.dumps(envelope, sort_keys=True, indent=2).encode("utf-8")


def _verify_oidc_jwt_binding(
    *,
    oidc_token: str,
    oidc_jwks: list[dict[str, Any]],
    expected_issuer: str,
    expected_repository: str | None,
    expected_commit_sha40: str,
    matched_ci_key_id: str,
) -> tuple[bool, str]:
    if not oidc_jwks:
        return False, "ERR_MISSING_OIDC_JWKS: OIDC JWT verification requested without pinned JWKS."
    try:
        import jwt
        from jwt import PyJWKSet
    except Exception as exc:
        return False, f"ERR_OIDC_JWT_LIBRARY_UNAVAILABLE: {exc}"

    try:
        jwk_set = PyJWKSet.from_dict({"keys": oidc_jwks})
        hdr = jwt.get_unverified_header(oidc_token)
        kid = hdr.get("kid")
        signing_key = None
        for jk in jwk_set.keys:
            if kid is None or jk.key_id == kid:
                signing_key = jk.key
                break
        if signing_key is None:
            return False, f"ERR_UNTRUSTED_OIDC_KID: kid={kid!r} not in pinned JWKS."
        claims = jwt.decode(
            oidc_token,
            signing_key,
            algorithms=["RS256", "ES256"],
            issuer=expected_issuer,
            options={"require": ["iss", "sub", "exp", "iat"], "verify_aud": False},
        )
    except Exception as exc:
        return False, f"ERR_OIDC_JWT_INVALID: {exc}"

    if expected_repository and claims.get("repository") != expected_repository:
        return False, f"ERR_OIDC_REPO_MISMATCH: {claims.get('repository')!r} != {expected_repository!r}"
    if str(claims.get("sha", "")).lower() != expected_commit_sha40.lower():
        return False, f"ERR_OIDC_SHA_MISMATCH: {claims.get('sha')!r} != {expected_commit_sha40!r}"
    cnf = claims.get("cnf")
    if isinstance(cnf, dict) and cnf.get("ci_ed25519_key_id") != matched_ci_key_id:
        return False, "ERR_OIDC_CNF_KEY_MISMATCH: OIDC token cnf.ci_ed25519_key_id != DSSE signer keyid."
    return True, ""


def verify_dsse_ci_test_attestation(
    *,
    envelope_bytes: bytes,
    expected_commit_sha40: str,
    expected_tree_sha40: str,
    authorized_ci_pubkeys_hex: list[str],
    forbidden_operator_pubkeys_openssh: list[str] | None = None,
    expected_repository: str | None = None,
    expected_base_sha40: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_step_name: str | None = None,
    require_v2_claims: bool = False,
    require_oidc_jwt: bool = False,
    oidc_jwks: list[dict[str, Any]] | None = None,
    expected_oidc_issuer: str = "https://token.actions.githubusercontent.com",
) -> dict[str, Any]:
    """
    Cryptographically verify a Zone-2 DSSE (`application/vnd.in-toto+json`) test execution
    envelope against pinned CI Ed25519 keys, enforcing separation from Operator keys,
    non-empty `subject` binding, and (when `require_v2_claims=True` or v2 expectations are passed)
    full v2 binding (`repository`, `base_commit_sha40`, `policy_manifest_sha256`, `step_name`,
    `command_argv`, `test_summary`, `diff_coverage`, and optional OIDC JWT).
    """
    if not authorized_ci_pubkeys_hex:
        return {
            "verified": False,
            "error": "ERR_NO_CI_ATTESTATION_KEYS: No Zone-2 CI Ed25519 public keys configured.",
        }

    operator_raw_set: set[bytes] = set()
    try:
        for op_line in forbidden_operator_pubkeys_openssh or []:
            _, raw32, _ = parse_openssh_ed25519_public_key(op_line)
            operator_raw_set.add(raw32)
    except Exception as exc:
        return {"verified": False, "error": f"ERR_INVALID_FORBIDDEN_OPERATOR_KEY: {exc}"}

    ci_keys: dict[str, Ed25519PublicKey] = {}
    for hex_k in authorized_ci_pubkeys_hex:
        try:
            raw = bytes.fromhex(hex_k.strip())
        except ValueError:
            return {"verified": False, "error": "ERR_INVALID_CI_PUBKEY_HEX: Non-hex Zone-2 CI key."}
        if len(raw) != 32:
            return {"verified": False, "error": "ERR_INVALID_CI_PUBKEY_LENGTH: Expected 32-byte hex Ed25519 key."}
        if raw in operator_raw_set:
            return {
                "verified": False,
                "error": "ERR_KEY_ZONE_COLLISION: Zone-3 Operator key cannot be used as Zone-2 CI key.",
            }
        key_id = hashlib.sha256(raw).hexdigest()
        ci_keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)

    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_DSSE_JSON: {exc}"}

    if not isinstance(envelope, dict):
        return {"verified": False, "error": "ERR_MALFORMED_DSSE_ROOT: Envelope must be an object."}

    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    signatures = envelope.get("signatures")
    if (
        payload_type != "application/vnd.in-toto+json"
        or not isinstance(payload_b64, str)
        or not isinstance(signatures, list)
        or not signatures
    ):
        return {"verified": False, "error": "ERR_INVALID_DSSE_FIELDS: Missing in-toto payloadType, payload, or signatures."}

    try:
        payload_raw = base64.b64decode(payload_b64, validate=True)
        statement = json.loads(payload_raw.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_DSSE_PAYLOAD: {exc}"}

    pae_bytes = dsse_pae(payload_type, payload_raw)
    matched_key_id: str | None = None
    for sig_entry in signatures:
        if not isinstance(sig_entry, dict) or not isinstance(sig_entry.get("sig"), str):
            continue
        try:
            sig_raw = base64.b64decode(sig_entry["sig"], validate=True)
        except Exception:
            continue
        if len(sig_raw) != 64:
            continue
        declared_kid = sig_entry.get("keyid")
        candidates = (
            [(declared_kid, ci_keys[declared_kid])]
            if isinstance(declared_kid, str) and declared_kid in ci_keys
            else list(ci_keys.items())
        )
        for kid, pub in candidates:
            try:
                pub.verify(sig_raw, pae_bytes)
                matched_key_id = kid
                break
            except InvalidSignature:
                continue
        if matched_key_id is not None:
            break

    if matched_key_id is None:
        return {"verified": False, "error": "ERR_DSSE_SIGNATURE_INVALID: No valid Zone-2 CI Ed25519 signature matched."}

    if not isinstance(statement, dict):
        return {"verified": False, "error": "ERR_INVALID_INTOTO_STATEMENT: Statement must be an object."}

    predicate = statement.get("predicate")
    subjects = statement.get("subject")
    if not isinstance(predicate, dict) or not isinstance(subjects, list) or len(subjects) == 0:
        return {"verified": False, "error": "ERR_EMPTY_OR_INVALID_INTOTO_SUBJECT: Non-empty subject and predicate required."}

    commit_sha = str(predicate.get("git_commit_sha40", "")).lower()
    tree_sha = str(predicate.get("git_tree_sha40", "")).lower()
    signer_zone = predicate.get("signer_zone")
    exit_code = predicate.get("exit_code")

    subj_commits: set[str] = set()
    subj_trees: set[str] = set()
    for s in subjects:
        if isinstance(s, dict) and isinstance(s.get("digest"), dict):
            d_obj = s["digest"]
            if isinstance(d_obj.get("sha1"), str) and d_obj["sha1"].strip():
                subj_commits.add(d_obj["sha1"].strip().lower())
            if isinstance(d_obj.get("gitTree"), str) and d_obj["gitTree"].strip():
                subj_trees.add(d_obj["gitTree"].strip().lower())

    if not subj_commits or commit_sha not in subj_commits:
        return {"verified": False, "error": "ERR_DSSE_SUBJECT_COMMIT_MISMATCH: Subject sha1 missing or disagrees with predicate commit."}
    if subj_trees and tree_sha not in subj_trees:
        return {"verified": False, "error": "ERR_DSSE_SUBJECT_TREE_MISMATCH: Subject gitTree disagrees with predicate tree."}

    if signer_zone not in {"ephemeral_ci_oidc", "zone2_pinned_ci_key"}:
        return {"verified": False, "error": f"ERR_FORGED_ATTESTATION_SIGNER: signer_zone={signer_zone!r}"}
    if commit_sha != expected_commit_sha40.lower():
        return {
            "verified": False,
            "error": f"ERR_STALE_COMMIT_DIGEST: receipt commit {commit_sha} != candidate {expected_commit_sha40}",
        }
    if tree_sha != expected_tree_sha40.lower():
        return {
            "verified": False,
            "error": f"ERR_STALE_TREE_DIGEST: receipt tree {tree_sha} != candidate tree {expected_tree_sha40}",
        }
    if type(exit_code) is not int:
        return {"verified": False, "error": "ERR_INVALID_ATTESTATION_EXIT_CODE: exit_code must be strict int."}

    enforce_v2 = (
        require_v2_claims
        or expected_repository is not None
        or expected_base_sha40 is not None
        or expected_manifest_sha256 is not None
        or expected_step_name is not None
    )

    diff_cov_out: dict[str, int] | None = None
    test_sum_out: dict[str, int] | None = None

    if enforce_v2:
        if statement.get("predicateType") != DSSE_V2_PREDICATE_TYPE:
            return {
                "verified": False,
                "error": f"ERR_DSSE_PREDICATE_TYPE_MISMATCH: got {statement.get('predicateType')!r}, expected {DSSE_V2_PREDICATE_TYPE!r}",
            }
        if expected_repository is not None and predicate.get("repository") != expected_repository:
            return {
                "verified": False,
                "error": f"ERR_DSSE_REPO_MISMATCH: receipt repo {predicate.get('repository')!r} != {expected_repository!r}",
            }
        if expected_base_sha40 is not None and str(predicate.get("base_commit_sha40", "")).lower() != expected_base_sha40.lower():
            return {
                "verified": False,
                "error": f"ERR_DSSE_BASE_COMMIT_MISMATCH: receipt base {predicate.get('base_commit_sha40')!r} != {expected_base_sha40!r}",
            }
        if (
            expected_manifest_sha256 is not None
            and str(predicate.get("policy_manifest_sha256", "")).lower() != expected_manifest_sha256.lower()
        ):
            return {
                "verified": False,
                "error": "ERR_DSSE_POLICY_MANIFEST_MISMATCH: receipt policy_manifest_sha256 != trusted release-manifest.json",
            }
        step_nm = predicate.get("step_name")
        if not isinstance(step_nm, str) or not step_nm.strip():
            return {"verified": False, "error": "ERR_DSSE_MISSING_STEP_NAME: step_name required in v2 attestation."}
        if expected_step_name is not None and step_nm != expected_step_name:
            return {"verified": False, "error": f"ERR_DSSE_STEP_MISMATCH: {step_nm!r} != {expected_step_name!r}"}

        argv_list = predicate.get("command_argv")
        if not isinstance(argv_list, list) or not argv_list or not all(isinstance(x, str) and x.strip() for x in argv_list):
            return {"verified": False, "error": "ERR_DSSE_INVALID_COMMAND_ARGV: non-empty command_argv required."}

        ts = predicate.get("test_summary")
        if not isinstance(ts, dict):
            return {"verified": False, "error": "ERR_DSSE_MISSING_TEST_SUMMARY: test_summary object required."}
        for k_ts in ("collected", "passed", "failed", "skipped"):
            if type(ts.get(k_ts)) is not int or ts[k_ts] < 0:
                return {"verified": False, "error": f"ERR_DSSE_INVALID_TEST_SUMMARY: '{k_ts}' must be strict int >= 0."}
        if exit_code == 0 and ts["failed"] > 0:
            return {"verified": False, "error": "ERR_DSSE_CONTRADICTORY_TEST_SUMMARY: exit_code=0 with failed > 0."}
        if exit_code == 0 and ts["collected"] <= 0:
            return {"verified": False, "error": "ERR_DSSE_ZERO_TESTS_COLLECTED: collected tests must be >= 1."}
        test_sum_out = {k: ts[k] for k in ("collected", "passed", "failed", "skipped")}

        dc = predicate.get("diff_coverage")
        if not isinstance(dc, dict):
            return {"verified": False, "error": "ERR_DSSE_MISSING_DIFF_COVERAGE: diff_coverage required in v2 attestation."}
        cov_l = dc.get("covered_executable_lines")
        mod_l = dc.get("executable_lines_modified")
        if type(cov_l) is not int or type(mod_l) is not int or cov_l < 0 or mod_l < 0 or cov_l > mod_l:
            return {"verified": False, "error": "ERR_DSSE_INVALID_DIFF_COVERAGE: invalid covered/modified line counts."}
        diff_cov_out = {"covered_executable_lines": cov_l, "executable_lines_modified": mod_l}

    oidc_jwt_val = predicate.get("oidc_jwt")
    oidc_verified = False
    if require_oidc_jwt or (isinstance(oidc_jwt_val, str) and oidc_jwt_val.strip()):
        if not isinstance(oidc_jwt_val, str) or not oidc_jwt_val.strip():
            return {"verified": False, "error": "ERR_MISSING_OIDC_JWT_IN_DSSE: require_oidc_jwt=True but oidc_jwt missing."}
        ok_oidc, oidc_err = _verify_oidc_jwt_binding(
            oidc_token=oidc_jwt_val.strip(),
            oidc_jwks=oidc_jwks or [],
            expected_issuer=expected_oidc_issuer,
            expected_repository=expected_repository,
            expected_commit_sha40=commit_sha,
            matched_ci_key_id=matched_key_id,
        )
        if not ok_oidc:
            return {"verified": False, "error": oidc_err}
        oidc_verified = True

    # Honest signer_zone reporting: in v2 mode without a verified OIDC JWT, downgrade to "zone2_pinned_ci_key"
    effective_zone = (
        "zone2_pinned_ci_key"
        if (enforce_v2 and signer_zone == "ephemeral_ci_oidc" and not oidc_verified)
        else str(signer_zone)
    )

    envelope_sha256 = hashlib.sha256(envelope_bytes).hexdigest()
    result: dict[str, Any] = {
        "verified": True,
        "signer_zone": effective_zone,
        "oidc_verified": oidc_verified,
        "ci_key_id": matched_key_id,
        "git_commit_sha40": commit_sha,
        "tree_sha40": tree_sha,
        "exit_code": exit_code,
        "envelope_sha256": envelope_sha256,
    }
    if diff_cov_out is not None:
        result["diff_coverage"] = diff_cov_out
    if test_sum_out is not None:
        result["test_summary"] = test_sum_out
    return result


def _parse_receipt_states_strict(receipt_text: str) -> tuple[str, str, list[str]]:
    """
    Strictly parse `**State:**` and `**State of the response:**` from `RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`:
    - Rejects unclosed `<!--` comments (`ERR_UNCLOSED_HTML_COMMENT_IN_RECEIPT`).
    - Rejects `**State:**` or `**State of the response:**` inside HTML comments (`ERR_COMMENTED_STATE_MARKER_FORBIDDEN`).
    - Requires exact count == 1 for `**State:**` (located before `## 1.`) and `**State of the response:**`
      (located inside `## 3.`), with consistent state-machine transitions.
    """
    errs: list[str] = []
    # Check balanced HTML comments
    pos = 0
    comment_Spans: list[tuple[int, int]] = []
    while True:
        start_c = receipt_text.find("<!--", pos)
        if start_c == -1:
            break
        end_c = receipt_text.find("-->", start_c + 4)
        if end_c == -1:
            return "invalid", "invalid", ["ERR_UNCLOSED_HTML_COMMENT_IN_RECEIPT"]
        comment_body = receipt_text[start_c + 4 : end_c]
        if "**State:**" in comment_body or "**State of the response:**" in comment_body:
            errs.append("ERR_COMMENTED_STATE_MARKER_FORBIDDEN")
        comment_Spans.append((start_c, end_c + 3))
        pos = end_c + 3

    if "-->" in re.sub(r"<!--[\s\S]*?-->", "", receipt_text):
        errs.append("ERR_STRAY_HTML_COMMENT_CLOSER_IN_RECEIPT")

    stripped = re.sub(r"<!--[\s\S]*?-->", "", receipt_text)
    state_matches = list(re.finditer(r"(?m)^\*\*State:\*\*\s*(?P<st>[^\r\n]+)\r?$", stripped))
    resp_matches = list(re.finditer(r"(?m)^\*\*State of the response:\*\*\s*(?P<rst>[^\r\n]+)\r?$", stripped))

    if len(state_matches) != 1:
        errs.append(f"ERR_INVALID_RECEIPT_STATE_COUNT: expected 1 '**State:**' line, got {len(state_matches)}")
        return "invalid", "invalid", errs
    if len(resp_matches) != 1:
        errs.append(f"ERR_INVALID_RECEIPT_RESPONSE_STATE_COUNT: expected 1 '**State of the response:**' line, got {len(resp_matches)}")
        return "invalid", "invalid", errs

    sec1_pos = stripped.find("\n## 1.")
    sec3_pos = stripped.find("\n## 3.")
    if sec1_pos != -1 and state_matches[0].start() > sec1_pos:
        errs.append("ERR_MISPLACED_RECEIPT_STATE: '**State:**' must appear in header before '## 1.'")
    if sec3_pos != -1 and resp_matches[0].start() < sec3_pos:
        errs.append("ERR_MISPLACED_RECEIPT_RESPONSE_STATE: '**State of the response:**' must appear in '## 3.'")

    doc_state = state_matches[0].group("st").strip()
    resp_state = resp_matches[0].group("rst").strip()

    allowed_states = {"proposal", "presented", "awaiting response", "ratified", "rejected", "paused", "superseded"}
    if doc_state not in allowed_states:
        errs.append(f"ERR_INVALID_RECEIPT_STATE_VALUE: {doc_state!r}")
    if doc_state in {"proposal", "presented", "awaiting response"} and resp_state != "not yet received":
        errs.append(f"ERR_INCONSISTENT_PENDING_RECEIPT_STATE: state={doc_state!r} vs response={resp_state!r}")
    elif doc_state == "ratified":
        if resp_state != "received":
            errs.append(f"ERR_FORGED_RATIFIED_STATE: state='ratified' vs response={resp_state!r}")
        if "[PENDING_OPERATOR_" in stripped:
            errs.append("ERR_FORGED_RATIFIED_PLACEHOLDERS: '[PENDING_OPERATOR_' still present")

    return doc_state, resp_state, errs


@dataclass(frozen=True)
class ManifestVerificationResult:
    ok: bool
    manifest_sha256: str
    verified_files: int
    ratification_state: str
    signature_verified: bool
    errors: list[str]


def _check_path_no_reparse_inside_root(repo_real: pathlib.Path, rel_posix: str) -> str | None:
    repo_str = str(repo_real).rstrip("\\/")
    cursor = repo_real
    for seg in rel_posix.split("/"):
        if seg in ("", ".", ".."):
            return f"ERR_INVALID_MANIFEST_REL_PATH: {rel_posix}"
        cursor = cursor / seg
        is_junc = hasattr(os.path, "isjunction") and os.path.isjunction(cursor)
        if cursor.is_symlink() or is_junc:
            return f"ERR_SYMLINK_OR_JUNCTION_IN_TCB: {rel_posix} (segment '{seg}')"
    real_t = _strip_win32_verbatim(os.path.realpath(cursor)).rstrip("\\/")
    in_root = (
        (real_t == repo_str or real_t.startswith(repo_str + os.sep))
        if os.name != "nt"
        else (real_t.casefold() == repo_str.casefold() or real_t.casefold().startswith(repo_str.casefold() + os.sep))
    )
    if not in_root:
        return f"ERR_TCB_REALPATH_ESCAPES_ROOT: {rel_posix}"
    return None


def verify_tcb_release_manifest(
    repo_root: pathlib.Path,
    *,
    manifest_rel_path: str = "protocol/release-manifest.json",
    trust_policy_rel_path: str = "protocol/trust/trust-policy.json",
    signature_path: pathlib.Path | None = None,
    require_operator_signature: bool = False,
) -> ManifestVerificationResult:
    """
    Verify closed-set TCB integrity in `protocol/release-manifest.json`, reject symlinks/junctions
    and unmanifested files across `("protocol", ".github", "tests", "policy", "policies")`, verify
    `MANDATORY_TCB_PATHS` + `toolchain_lock_sha256`, and verify detached OpenSSH Ed25519 signature.
    """
    errors: list[str] = []
    if not repo_root.exists() or not repo_root.is_dir():
        return ManifestVerificationResult(False, "", 0, "missing_root", False, [f"ERR_MISSING_REPO_ROOT: {repo_root}"])
    if repo_root.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(repo_root)):
        return ManifestVerificationResult(False, "", 0, "reparse_root", False, [f"ERR_SYMLINK_OR_JUNCTION_REPO_ROOT: {repo_root}"])

    repo_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(repo_root)))

    man_reparse_err = _check_path_no_reparse_inside_root(repo_real, manifest_rel_path)
    if man_reparse_err:
        return ManifestVerificationResult(False, "", 0, "reparse_manifest", False, [man_reparse_err])

    manifest_path = repo_real / manifest_rel_path
    if not manifest_path.is_file():
        return ManifestVerificationResult(False, "", 0, "missing_manifest", False, [f"ERR_MISSING_MANIFEST: {manifest_rel_path}"])

    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8", errors="strict"))
    except Exception as exc:
        return ManifestVerificationResult(False, manifest_sha256, 0, "invalid_json", False, [f"ERR_INVALID_MANIFEST_JSON: {exc}"])

    files_map = manifest.get("tcb_files")
    if not isinstance(files_map, dict) or not files_map:
        return ManifestVerificationResult(False, manifest_sha256, 0, "empty_manifest", False, ["ERR_EMPTY_TCB_FILES"])

    if manifest_rel_path in files_map:
        errors.append("ERR_SELF_HASH_FORBIDDEN: release-manifest.json must not contain a circular self-hash.")

    for req_tcb in sorted(MANDATORY_TCB_PATHS):
        if req_tcb not in files_map:
            errors.append(f"ERR_MISSING_MANDATORY_TCB_ENTRY: {req_tcb}")

    verified_count = 0
    seen_digests: dict[str, str] = {}
    for rel_posix, expected in sorted(files_map.items()):
        if not isinstance(expected, dict):
            errors.append(f"ERR_MALFORMED_TCB_RECORD: {rel_posix}")
            continue
        rep_err = _check_path_no_reparse_inside_root(repo_real, rel_posix)
        if rep_err:
            errors.append(rep_err)
            continue
        fp = repo_real / pathlib.Path(rel_posix)
        if not fp.is_file():
            errors.append(f"ERR_MISSING_TCB_FILE: {rel_posix}")
            continue
        actual = compute_exact_file_record(fp)
        if actual["encoding"] not in {"UTF-8", "UTF-8-BOM"}:
            errors.append(f"ERR_INVALID_TCB_FILE_ENCODING: {rel_posix} ({actual['encoding']})")
            continue
        if actual["sha256"] != expected.get("sha256"):
            errors.append(
                f"ERR_TCB_DIGEST_MISMATCH: {rel_posix} disk={actual['sha256']} != manifest={expected.get('sha256')}"
            )
            continue
        if actual["bytes"] != expected.get("bytes"):
            errors.append(f"ERR_TCB_SIZE_MISMATCH: {rel_posix} disk={actual['bytes']} != manifest={expected.get('bytes')}")
            continue
        if actual["encoding"] != expected.get("encoding") or actual["eol"] != expected.get("eol"):
            errors.append(
                f"ERR_TCB_ENCODING_EOL_MISMATCH: {rel_posix} disk=({actual['encoding']},{actual['eol']}) "
                f"!= manifest=({expected.get('encoding')},{expected.get('eol')})"
            )
            continue
        if actual["sha256"] in seen_digests:
            errors.append(f"ERR_DUPLICATE_TCB_CONTENT: {rel_posix} duplicates {seen_digests[actual['sha256']]}")
            continue
        seen_digests[actual["sha256"]] = rel_posix
        verified_count += 1

    # Verify toolchain_lock_sha256 matches protocol/toolchain.lock.json
    tc_lock_path = repo_real / "protocol/toolchain.lock.json"
    if tc_lock_path.is_file():
        actual_tc_sha = hashlib.sha256(tc_lock_path.read_bytes()).hexdigest()
        if manifest.get("toolchain_lock_sha256") != actual_tc_sha:
            errors.append(
                f"ERR_TOOLCHAIN_LOCK_SHA_MISMATCH: manifest={manifest.get('toolchain_lock_sha256')} != disk={actual_tc_sha}"
            )

    # Closed-set walk across ALL governed TCB & test directories without following symlinks/junctions
    exempt_rel = {
        manifest_rel_path,
        "protocol/release-manifest.json.sig",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.sig",
    }
    for gov_dir in GOVERNED_TCB_SCAN_DIRS:
        gp = repo_real / gov_dir
        if gp.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(gp)):
            errors.append(f"ERR_SYMLINK_OR_JUNCTION_IN_TCB: {gov_dir}")
            continue
        if not gp.is_dir():
            continue
        for cur_root, dirs, files in os.walk(gp, topdown=True, followlinks=False):
            cur_p = pathlib.Path(cur_root)
            kept_dirs: list[str] = []
            for d in sorted(dirs):
                dp = cur_p / d
                rel_d = dp.relative_to(repo_real).as_posix()
                if dp.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(dp)):
                    errors.append(f"ERR_SYMLINK_OR_JUNCTION_IN_TCB: {rel_d}")
                    continue
                if d in {"__pycache__", ".pytest_cache"}:
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for f in sorted(files):
                fp = cur_p / f
                rel_f = fp.relative_to(repo_real).as_posix()
                if fp.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(fp)):
                    errors.append(f"ERR_SYMLINK_OR_JUNCTION_IN_TCB: {rel_f}")
                    continue
                if f.endswith(".pyc"):
                    continue
                if f == ".gitkeep":
                    if fp.stat().st_size != 0:
                        errors.append(f"ERR_NON_EMPTY_GITKEEP: {rel_f} ({fp.stat().st_size} bytes)")
                    continue
                if rel_f not in files_map and rel_f not in exempt_rel:
                    errors.append(f"ERR_UNMANIFESTED_TCB_FILE: {rel_f}")

    # Strict receipt state parsing
    receipt_rel = "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    rec_reparse = _check_path_no_reparse_inside_root(repo_real, receipt_rel)
    receipt_path = repo_real / receipt_rel
    receipt_state = "missing"
    if rec_reparse:
        errors.append(rec_reparse)
    elif receipt_path.is_file():
        rec_meta = compute_exact_file_record(receipt_path)
        if rec_meta["encoding"] not in {"UTF-8", "UTF-8-BOM"}:
            errors.append(f"ERR_INVALID_RECEIPT_ENCODING: {rec_meta['encoding']}")
        else:
            r_text = receipt_path.read_text(encoding="utf-8-sig")
            receipt_state, _resp_st, r_errs = _parse_receipt_states_strict(r_text)
            errors.extend(r_errs)
    else:
        errors.append("ERR_MISSING_RECEIPT: protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md")

    trust_path = repo_real / trust_policy_rel_path
    op_keys: list[str] = []
    ssh_ns = "smard-tcb-release-manifest-v1"
    legacy_ssh_ns: str | None = None
    if trust_path.is_file():
        try:
            tp = json.loads(trust_path.read_text(encoding="utf-8", errors="strict"))
            z3 = tp.get("trust_zones", {}).get("zone_3_operator_sovereign", {})
            op_keys = list(z3.get("authorized_public_keys_openssh", []))
            ns_map = z3.get("namespaces", {})
            if isinstance(ns_map, dict) and isinstance(ns_map.get("tcb_release_manifest"), str):
                ssh_ns = ns_map["tcb_release_manifest"]
                if isinstance(z3.get("ssh_namespace"), str) and z3["ssh_namespace"] != ssh_ns:
                    legacy_ssh_ns = z3["ssh_namespace"]
            elif isinstance(z3.get("ssh_namespace"), str):
                ssh_ns = z3["ssh_namespace"]
        except Exception as exc:
            errors.append(f"ERR_INVALID_TRUST_POLICY_JSON: {exc}")
    else:
        errors.append(f"ERR_MISSING_TRUST_POLICY: {trust_policy_rel_path}")

    effective_sig_path = signature_path or (repo_real / "protocol/release-manifest.json.sig")
    sig_verified = False
    if effective_sig_path.is_file():
        sig_pem = effective_sig_path.read_text(encoding="utf-8")
        sig_res = verify_openssh_detached_signature(
            message_bytes=manifest_bytes,
            signature_pem=sig_pem,
            expected_namespace=ssh_ns,
            authorized_openssh_pubkeys=op_keys,
            principal_name="operator_sovereign",
        )
        if sig_res.get("verified") is not True and legacy_ssh_ns is not None:
            sig_res = verify_openssh_detached_signature(
                message_bytes=manifest_bytes,
                signature_pem=sig_pem,
                expected_namespace=legacy_ssh_ns,
                authorized_openssh_pubkeys=op_keys,
                principal_name="operator_sovereign",
            )
        if sig_res.get("verified") is True:
            sig_verified = True
        else:
            errors.append(str(sig_res.get("error", "ERR_SIGNATURE_VERIFICATION_FAILED")))
    elif require_operator_signature or receipt_state == "ratified":
        errors.append(
            "ERR_MISSING_DETACHED_OPERATOR_SIGNATURE: Ratification requires valid detached OpenSSH Ed25519 signature."
        )

    if require_operator_signature:
        if not op_keys:
            errors.append("ERR_NO_AUTHORIZED_OPERATOR_KEYS: Zone-3 operator keys empty in trust-policy.json.")
        if receipt_state != "ratified":
            errors.append(f"ERR_RECEIPT_NOT_RATIFIED: current state is {receipt_state!r}")

    ok = len(errors) == 0 and (sig_verified if require_operator_signature else True)
    return ManifestVerificationResult(
        ok=ok,
        manifest_sha256=manifest_sha256,
        verified_files=verified_count,
        ratification_state=receipt_state,
        signature_verified=sig_verified,
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SMARD TCB Release Manifest & Cryptographic Attestations")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_man = sub.add_parser("verify-manifest", help="Verify TCB release-manifest.json and optional detached SSH signature")
    p_man.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    p_man.add_argument("--sig", type=pathlib.Path, default=None)
    p_man.add_argument(
        "--require-ratified",
        action="store_true",
        help="Fail closed unless detached Operator Ed25519 signature is present, verified, and receipt is ratified",
    )

    args = parser.parse_args(argv)
    if args.cmd == "verify-manifest":
        res = verify_tcb_release_manifest(
            args.root,
            signature_path=args.sig,
            require_operator_signature=bool(args.require_ratified),
        )
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "manifest_sha256": res.manifest_sha256,
                    "verified_files": res.verified_files,
                    "ratification_state": res.ratification_state,
                    "signature_verified": res.signature_verified,
                    "errors": res.errors,
                },
                indent=2,
            )
        )
        return 0 if res.ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
